"""Stable error codes for the SCSI persistent-reservation validator."""

from __future__ import annotations

from typing import Any


class ScsiPrError(Exception):
    """Base class for all modeled reservation protocol failures."""

    code = "SCSI_PR_ERROR"

    def __init__(
        self,
        message: str = "",
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message or self.code)
        if code:
            self.code = code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": str(self), "details": self.details}


class CapacityExceeded(ScsiPrError):
    code = "CAPACITY_EXCEEDED"


class UnknownLun(ScsiPrError):
    code = "UNKNOWN_LUN"


class UnknownPath(ScsiPrError):
    code = "UNKNOWN_PATH"


class UnknownRegistration(ScsiPrError):
    code = "UNKNOWN_REGISTRATION"


class InvalidRange(ScsiPrError):
    code = "INVALID_RANGE"


class InvalidKey(ScsiPrError):
    code = "INVALID_RESERVATION_KEY"


class AuthorityFenced(ScsiPrError):
    code = "AUTHORITY_FENCED"


class StaleGeneration(AuthorityFenced):
    code = "STALE_RESERVATION_GENERATION"


class StaleResetEpoch(AuthorityFenced):
    code = "STALE_RESET_EPOCH"


class KeyIdentityMismatch(AuthorityFenced):
    code = "KEY_IDENTITY_MISMATCH"


class ReservationConflict(ScsiPrError):
    code = "RESERVATION_CONFLICT"


class NoActiveReservation(ScsiPrError):
    code = "NO_ACTIVE_RESERVATION"


class IORejected(ScsiPrError):
    code = "IO_REJECTED"


class QueueFull(CapacityExceeded):
    code = "WAIT_QUEUE_FULL"


class OperationConflict(ScsiPrError):
    code = "OPERATION_CONFLICT"


class IdempotencyConflict(OperationConflict):
    code = "IDEMPOTENCY_CONFLICT"


class HandoffAuthorizationRequired(ScsiPrError):
    code = "HANDOFF_GRANT_REQUIRED"


class StaleHandoffEpoch(ScsiPrError):
    code = "STALE_HANDOFF_EPOCH"


class ReadbackInconsistent(ScsiPrError):
    code = "READBACK_INCONSISTENT"


class InvariantViolation(ScsiPrError):
    code = "INVARIANT_VIOLATION"


class ControlOperationFailed(ScsiPrError):
    code = "CONTROL_OPERATION_FAILED"
