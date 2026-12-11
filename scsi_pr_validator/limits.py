"""Hard memory and timing limits.

Every long-lived collection in the reference plane is backed by one of the
bounded containers in :mod:`scsi_pr_validator.bounded`.  The defaults are
small enough for deterministic tests while still allowing a realistic fleet
validation run.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MemoryLimits:
    max_luns: int = 64
    max_registrations_per_lun: int = 16
    max_paths_per_lun: int = 32
    max_scopes_per_lun: int = 32
    max_waiting_io_per_lun: int = 1024
    max_waiting_payload_bytes_per_lun: int = 8 * 1024 * 1024
    max_inflight_io_per_lun: int = 256
    max_generation_records_per_lun: int = 512
    max_tombstones_per_lun: int = 256
    max_operation_records: int = 4096
    max_event_records: int = 8192
    max_handoff_grants: int = 1024
    max_io_payload_bytes: int = 1 << 20
    failover_deadline_ms: int = 5_000

    def validate(self) -> None:
        positive = {
            "max_luns": self.max_luns,
            "max_registrations_per_lun": self.max_registrations_per_lun,
            "max_paths_per_lun": self.max_paths_per_lun,
            "max_scopes_per_lun": self.max_scopes_per_lun,
            "max_waiting_io_per_lun": self.max_waiting_io_per_lun,
            "max_waiting_payload_bytes_per_lun": (
                self.max_waiting_payload_bytes_per_lun
            ),
            "max_inflight_io_per_lun": self.max_inflight_io_per_lun,
            "max_generation_records_per_lun": self.max_generation_records_per_lun,
            "max_tombstones_per_lun": self.max_tombstones_per_lun,
            "max_operation_records": self.max_operation_records,
            "max_event_records": self.max_event_records,
            "max_handoff_grants": self.max_handoff_grants,
            "max_io_payload_bytes": self.max_io_payload_bytes,
            "failover_deadline_ms": self.failover_deadline_ms,
        }
        invalid = [name for name, value in positive.items() if value <= 0]
        if invalid:
            raise ValueError(f"memory limits must be positive: {invalid}")

    @classmethod
    def tiny(cls) -> "MemoryLimits":
        return cls(
            max_luns=4,
            max_registrations_per_lun=2,
            max_paths_per_lun=3,
            max_scopes_per_lun=2,
            max_waiting_io_per_lun=4,
            max_waiting_payload_bytes_per_lun=4096,
            max_inflight_io_per_lun=2,
            max_generation_records_per_lun=8,
            max_tombstones_per_lun=4,
            max_operation_records=16,
            max_event_records=32,
            max_handoff_grants=8,
            max_io_payload_bytes=4096,
            failover_deadline_ms=5000,
        )
