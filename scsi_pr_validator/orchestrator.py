"""Safe two-node failover orchestration with ordered readback."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .authority import HandoffAuthority, verify_readback
from .models import AuthorityToken, ReservationKey
from .plane import (
    PersistentReservationPlane,
    clear_request,
    preempt_request,
    register_request,
    reset_request,
)


@dataclass
class HandoffOutcome:
    ok: bool
    op_id: str
    lun_id: str
    new_registration_id: str | None
    token: AuthorityToken | None
    phases: list[dict[str, Any]] = field(default_factory=list)
    readback: dict[str, Any] | None = None
    readback_issues: list[str] = field(default_factory=list)
    compensation: list[dict[str, Any]] = field(default_factory=list)
    cutover_ms: int = 0
    deadline_ms: int = 5_000
    issues: list[str] = field(default_factory=list)
    error_code: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "op_id": self.op_id,
            "lun_id": self.lun_id,
            "new_registration_id": self.new_registration_id,
            "token": self.token.as_dict() if self.token else None,
            "phases": self.phases,
            "readback": self.readback,
            "readback_issues": self.readback_issues,
            "compensation": self.compensation,
            "cutover_ms": self.cutover_ms,
            "deadline_ms": self.deadline_ms,
            "within_deadline": self.cutover_ms <= self.deadline_ms,
            "issues": self.issues,
            "error_code": self.error_code,
        }

    def raise_if_failed(self) -> None:
        if not self.ok:
            raise RuntimeError(f"handoff failed: {self.issues or self.error_code}")


class FailoverOrchestrator:
    """Linearize registration, preemption, reset and authoritative readback.

    The order is deliberately fail-closed:

    1. mint a newer monotonic key-reuse grant;
    2. register the new host/generation and fence the old node's paths/queue;
    3. preempt the old owner and move the exclusive epoch to the new registration;
    4. issue a LUN reset barrier that aborts residual commands and bumps reset
       epoch without deleting the newly committed reservation;
    5. read one checksummed snapshot and only then mint the new I/O token.
    """

    def __init__(
        self,
        plane: PersistentReservationPlane,
        authority: HandoffAuthority | None = None,
    ) -> None:
        self.plane = plane
        self.authority = authority or HandoffAuthority(plane.limits, plane.clock)

    def safe_handoff(
        self,
        *,
        op_id: str,
        lun_id: str,
        old_node_id: str,
        new_node_id: str,
        new_path_id: str,
        key: Any,
        old_registration_id: str | None = None,
        command_delay_ms: int = 20,
        abort_queued: bool = True,
        perform_reset: bool = True,
        expected_old_epoch: int | None = None,
        voters: tuple[str, ...] = ("node-a", "node-b"),
    ) -> HandoffOutcome:
        issues: list[str] = []
        phases: list[dict[str, Any]] = []
        key_obj = ReservationKey.parse(key)
        start_ms = self.plane.clock.now
        before_snapshot = self.plane.snapshot(lun_id)
        grant_epoch = before_snapshot.handoff_epoch + 1
        grant = self.authority.issue(
            lun_id=lun_id,
            target_node_id=new_node_id,
            key_hex=key_obj.hex,
            epoch=grant_epoch,
            voters=voters,
        )

        self.plane.clock.advance(max(0, command_delay_ms))
        register_result = self.plane.execute(
            register_request(
                f"{op_id}-register",
                lun_id,
                node_id=new_node_id,
                path_id=new_path_id,
                key=key_obj,
                host_incarnation=2,
                handoff_grant=grant,
                logical_elapsed_ms=command_delay_ms,
            )
        )
        phases.append(register_result.to_dict())
        if not register_result.ok:
            return HandoffOutcome(
                ok=False,
                op_id=op_id,
                lun_id=lun_id,
                new_registration_id=None,
                token=None,
                phases=phases,
                cutover_ms=self.plane.clock.now - start_ms,
                deadline_ms=self.plane.limits.failover_deadline_ms,
                issues=[f"register failed: {register_result.error_code} {register_result.message}"],
                error_code=register_result.error_code,
            )
        new_registration_id = register_result.registration_id or ""

        self.plane.clock.advance(max(0, command_delay_ms))
        preempt_result = self.plane.execute(
            preempt_request(
                f"{op_id}-preempt",
                lun_id,
                registration_id=new_registration_id,
                key=key_obj,
                target_registration_id=old_registration_id,
                victim_node_id=old_node_id,
                abort_io=abort_queued,
                expected_epoch=expected_old_epoch,
                logical_elapsed_ms=command_delay_ms,
            )
        )
        phases.append(preempt_result.to_dict())
        if not preempt_result.ok:
            issues.append(
                f"preempt failed: {preempt_result.error_code} {preempt_result.message}"
            )

        reset_result = None
        if perform_reset and preempt_result.ok:
            self.plane.clock.advance(max(0, command_delay_ms))
            reset_result = self.plane.execute(
                reset_request(
                    f"{op_id}-reset",
                    lun_id,
                    reason="planned-two-node-failover",
                    preserve_reservations=True,
                    abort_all_io=True,
                    logical_elapsed_ms=command_delay_ms,
                )
            )
            phases.append(reset_result.to_dict())
            if not reset_result.ok:
                issues.append(
                    f"reset failed: {reset_result.error_code} {reset_result.message}"
                )

        self.plane.clock.advance(max(0, command_delay_ms))
        snapshot = self.plane.snapshot(lun_id)
        readback = snapshot.as_dict()
        expected_reservation_epoch = preempt_result.reservation_epoch_after
        expected_reset_epoch = (
            reset_result.reset_epoch_after if reset_result is not None else snapshot.reset_epoch
        )
        readback_issues = verify_readback(
            readback,
            expected_owner_registration_id=new_registration_id,
            expected_reservation_epoch=expected_reservation_epoch,
            expected_reset_epoch=expected_reset_epoch,
            expected_handoff_epoch=grant.epoch,
        )
        issues.extend(readback_issues)

        token = None
        if not readback_issues and preempt_result.ok:
            try:
                token = self.plane.mint_token(lun_id, new_registration_id)
            except Exception as exc:  # fail closed if token cannot be minted
                issues.append(f"token mint failed: {exc}")

        cutover_ms = self.plane.clock.now - start_ms
        if cutover_ms > self.plane.limits.failover_deadline_ms:
            issues.append(
                f"failover cutover {cutover_ms}ms exceeds "
                f"{self.plane.limits.failover_deadline_ms}ms"
            )
        ok = not issues and token is not None
        compensation_results: list[dict[str, Any]] = []
        if not ok and new_registration_id:
            # A multi-phase handoff is not one target command.  If any phase or
            # readback fails after a new registration was committed, fail closed
            # with CLEAR rather than leaving a mixed ownership/registration view.
            compensation = self.plane.execute(
                clear_request(
                    f"{op_id}-compensation-clear",
                    lun_id,
                    registration_id=new_registration_id,
                    reason="failed-handoff-compensation",
                )
            )
            compensation_results.append(compensation.to_dict())
            if not compensation.ok:
                issues.append(
                    f"compensation CLEAR failed: {compensation.error_code} "
                    f"{compensation.message}"
                )
            else:
                token = None
        return HandoffOutcome(
            ok=ok,
            op_id=op_id,
            lun_id=lun_id,
            new_registration_id=new_registration_id,
            token=token,
            phases=phases,
            readback=readback,
            readback_issues=readback_issues,
            compensation=compensation_results,
            cutover_ms=cutover_ms,
            deadline_ms=self.plane.limits.failover_deadline_ms,
            issues=issues,
            error_code=None if ok else "HANDOFF_VERIFICATION_FAILED",
        )
