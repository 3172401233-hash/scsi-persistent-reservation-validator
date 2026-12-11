"""Monotonic failover grants and atomic readback verification."""

from __future__ import annotations

from typing import Any

from .bounded import BoundedMap
from .limits import MemoryLimits
from .models import HandoffGrant


class HandoffAuthority:
    """Issues one-use, monotonic key-reuse grants.

    A SCSI key is only a 64-bit credential value.  In the validated failover
    protocol, reusing that value on a different compute node also requires a
    newer cluster/failover epoch grant.  Replaying an old grant or presenting
    no grant cannot move ownership back to a recovered old path.
    """

    def __init__(self, limits: MemoryLimits, clock: Any) -> None:
        self.limits = limits
        self.clock = clock
        self.grants = BoundedMap[str, HandoffGrant](
            limits.max_handoff_grants, "handoff-grants"
        )
        self._sequence = 0

    def issue(
        self,
        *,
        lun_id: str,
        target_node_id: str,
        key_hex: str,
        epoch: int,
        quorum: int = 2,
        voters: tuple[str, ...] = ("node-a", "node-b"),
    ) -> HandoffGrant:
        if epoch <= 0:
            raise ValueError("handoff epoch must be positive")
        self._sequence += 1
        grant = HandoffGrant(
            grant_id=f"grant-{self._sequence:06d}",
            lun_id=lun_id,
            target_node_id=target_node_id,
            key_hex=key_hex.lower().removeprefix("0x"),
            epoch=epoch,
            issued_at_ms=self.clock.now,
            quorum=quorum,
            voters=tuple(voters),
        )
        self.grants.put(grant.grant_id, grant, evict_oldest=True)
        return grant

    def get(self, grant_id: str) -> HandoffGrant | None:
        return self.grants.get(grant_id)


def verify_readback(
    snapshot: dict[str, Any],
    *,
    expected_owner_registration_id: str,
    expected_reservation_epoch: int,
    expected_reset_epoch: int,
    expected_handoff_epoch: int | None = None,
) -> list[str]:
    """Verify one linearizable snapshot against the committed handoff result."""
    issues: list[str] = []
    owner = snapshot.get("owner")
    if owner is None:
        issues.append("readback has no effective reservation owner")
    elif owner.get("owner_registration_id") != expected_owner_registration_id:
        issues.append(
            "readback owner mismatch: "
            f"expected {expected_owner_registration_id}, "
            f"got {owner.get('owner_registration_id')}"
        )
    if snapshot.get("reservation_epoch") != expected_reservation_epoch:
        issues.append(
            "reservation epoch readback mismatch: "
            f"expected {expected_reservation_epoch}, "
            f"got {snapshot.get('reservation_epoch')}"
        )
    if snapshot.get("reset_epoch") != expected_reset_epoch:
        issues.append(
            "reset epoch readback mismatch: "
            f"expected {expected_reset_epoch}, got {snapshot.get('reset_epoch')}"
        )
    if (
        expected_handoff_epoch is not None
        and snapshot.get("handoff_epoch") != expected_handoff_epoch
    ):
        issues.append(
            "handoff epoch readback mismatch: "
            f"expected {expected_handoff_epoch}, got {snapshot.get('handoff_epoch')}"
        )
    if not snapshot.get("checksum"):
        issues.append("readback snapshot lacks checksum")
    return issues
