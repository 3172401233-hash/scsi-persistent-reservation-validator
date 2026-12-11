"""Independent invariant auditor for the reservation plane."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import InvariantViolation
from .plane import PersistentReservationPlane


@dataclass
class ValidationReport:
    ok: bool
    issues: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def raise_if_failed(self) -> None:
        if not self.ok:
            raise InvariantViolation(
                "reservation invariant audit failed",
                details={"issues": self.issues},
            )

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "issues": list(self.issues), "counts": dict(self.counts)}


def validate_plane(plane: PersistentReservationPlane) -> ValidationReport:
    """Scan all LUNs and return every ownership, identity and capacity issue."""
    issues: list[str] = []
    counts: dict[str, int] = {
        "luns": len(plane.luns),
        "active_registrations": 0,
        "paths": 0,
        "waiting_io": 0,
        "generation_records": 0,
        "tombstones": 0,
        "effective_owner_scopes": 0,
        "committed_writes": 0,
        "rejected_writes": 0,
    }
    limits = plane.limits

    with plane._lock:  # audit is intentionally a white-box linear scan
        if len(plane.luns) > limits.max_luns:
            issues.append(f"lun count {len(plane.luns)} exceeds {limits.max_luns}")
        if len(plane.operations) > limits.max_operation_records:
            issues.append("operation ledger exceeds its hard cap")
        if len(plane.events) > limits.max_event_records:
            issues.append("event ring exceeds its hard cap")

        for lun in plane.luns.values():
            prefix = f"LUN {lun.lun_id}"
            counts["committed_writes"] += lun.write_count
            counts["rejected_writes"] += lun.rejected_write_count
            counts["waiting_io"] += len(lun.waiting)
            counts["generation_records"] += len(lun.generation_log)
            counts["tombstones"] += len(lun.tombstones)
            counts["paths"] += len(lun.paths)

            if len(lun.registrations) > limits.max_registrations_per_lun:
                issues.append(f"{prefix}: registrations exceed cap")
            if len(lun.paths) > limits.max_paths_per_lun:
                issues.append(f"{prefix}: paths exceed cap")
            if len(lun.waiting) > limits.max_waiting_io_per_lun:
                issues.append(f"{prefix}: waiting I/O exceed cap")
            if len(lun.generation_log) > limits.max_generation_records_per_lun:
                issues.append(f"{prefix}: generation records exceed cap")
            if len(lun.tombstones) > limits.max_tombstones_per_lun:
                issues.append(f"{prefix}: tombstones exceed cap")

            queued_bytes = sum(len(item.payload) for item in lun.waiting)
            if queued_bytes != lun.waiting_payload_bytes:
                issues.append(
                    f"{prefix}: queued payload accounting {lun.waiting_payload_bytes} "
                    f"does not match {queued_bytes}"
                )
            if queued_bytes > limits.max_waiting_payload_bytes_per_lun:
                issues.append(f"{prefix}: queued payload bytes exceed cap")

            active_keys: dict[int, str] = {}
            for registration_id, registration in lun.registrations.items():
                if registration.registration_id != registration_id:
                    issues.append(f"{prefix}: map key {registration_id} differs from registration id")
                if registration.is_active():
                    counts["active_registrations"] += 1
                    if registration.key.value in active_keys:
                        issues.append(
                            f"{prefix}: duplicate active key {registration.key.hex} "
                            f"for {active_keys[registration.key.value]} and {registration_id}"
                        )
                    active_keys[registration.key.value] = registration_id
                    if registration_id not in lun.paths and not all(
                        path_id in lun.paths for path_id in registration.path_ids
                    ):
                        issues.append(
                            f"{prefix}: registration {registration_id} references missing paths"
                        )

            for key_value, registration_id in lun.key_index.items():
                registration = lun.registrations.get(registration_id)
                if registration is None:
                    issues.append(f"{prefix}: key index points to missing registration {registration_id}")
                elif not registration.is_active():
                    issues.append(f"{prefix}: key index points to inactive registration {registration_id}")
                elif registration.key.value != key_value:
                    issues.append(f"{prefix}: key index value mismatch for {registration_id}")
                elif lun.key_index.get(registration.key.value) != registration_id:
                    issues.append(f"{prefix}: registration {registration_id} is not indexed by its key")

            for scope in lun.scopes.values():
                ownership = scope.ownership
                if ownership is None:
                    continue
                counts["effective_owner_scopes"] += 1
                registration = lun.registrations.get(ownership.owner_registration_id)
                if registration is None:
                    issues.append(
                        f"{prefix}/{scope.scope_id}: owner {ownership.owner_registration_id} "
                        "is missing from active registrations"
                    )
                    continue
                if not registration.is_active():
                    issues.append(
                        f"{prefix}/{scope.scope_id}: owner {registration.registration_id} "
                        f"state is {registration.state}"
                    )
                if registration.key.value != ownership.key.value:
                    issues.append(f"{prefix}/{scope.scope_id}: ownership key differs from registration")
                if ownership.reservation_epoch != lun.reservation_epoch:
                    issues.append(
                        f"{prefix}/{scope.scope_id}: owner epoch {ownership.reservation_epoch} "
                        f"is behind plane epoch {lun.reservation_epoch}"
                    )
                if ownership.reset_epoch != lun.reset_epoch:
                    issues.append(
                        f"{prefix}/{scope.scope_id}: owner reset epoch {ownership.reset_epoch} "
                        f"is behind plane reset epoch {lun.reset_epoch}"
                    )
                if not scope.range.contains(ownership.range):
                    issues.append(f"{prefix}/{scope.scope_id}: ownership range outside scope")

            # The default failover scope is the whole shared LUN.  The audit
            # makes the one-owner invariant explicit even if extra scopes exist.
            default_scope = lun.scopes.get("default")
            if default_scope is not None and default_scope.ownership is not None:
                owners = [default_scope.ownership.owner_registration_id]
                if len(set(owners)) != 1:
                    issues.append(f"{prefix}: default scope has multiple owners")

    return ValidationReport(ok=not issues, issues=issues, counts=counts)
