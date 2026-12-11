"""Domain objects for SCSI persistent-reservation failover."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .errors import InvalidKey, InvalidRange

KEY_MASK = (1 << 64) - 1
DEREGISTER_KEY_VALUE = 0


class PathState:
    ACTIVE = "ACTIVE"
    RECOVERING = "RECOVERING"
    FENCED = "FENCED"
    DISCONNECTED = "DISCONNECTED"


class RegistrationState:
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    PREEMPTED = "PREEMPTED"
    REMOVED = "REMOVED"
    FENCED = "FENCED"


class IOState:
    QUEUED = "QUEUED"
    ADMITTED = "ADMITTED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


class ControlOutcome:
    COMMITTED = "COMMITTED"
    IDEMPOTENT = "IDEMPOTENT"
    REJECTED = "REJECTED"
    ROLLED_BACK = "ROLLED_BACK"


@dataclass(frozen=True)
class ByteRange:
    start: int
    end: int

    def __post_init__(self) -> None:
        if isinstance(self.start, bool) or isinstance(self.end, bool):
            raise InvalidRange("range endpoints must be integers")
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise InvalidRange("range endpoints must be integers")
        if self.start < 0 or self.end <= self.start:
            raise InvalidRange(
                f"invalid half-open byte range [{self.start}, {self.end})"
            )

    @property
    def length(self) -> int:
        return self.end - self.start

    def contains(self, other: "ByteRange") -> bool:
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: "ByteRange") -> bool:
        return self.start < other.end and other.start < self.end

    def as_list(self) -> list[int]:
        return [self.start, self.end]


@dataclass(frozen=True)
class ReservationKey:
    value: int

    def __post_init__(self) -> None:
        if isinstance(self.value, bool) or not isinstance(self.value, int):
            raise InvalidKey("reservation key must be a 64-bit integer")
        if not 0 <= self.value <= KEY_MASK:
            raise InvalidKey("reservation key must fit in 64 bits")

    @property
    def hex(self) -> str:
        return f"{self.value:016x}"

    @classmethod
    def parse(cls, value: Any) -> "ReservationKey":
        if isinstance(value, ReservationKey):
            return value
        if isinstance(value, int):
            return cls(value)
        text = str(value).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        text = text.replace(":", "").replace("-", "").replace(" ", "")
        if not text:
            return cls(DEREGISTER_KEY_VALUE)
        if len(text) > 16:
            raise InvalidKey(f"reservation key too long: {value!r}")
        try:
            return cls(int(text, 16))
        except ValueError as exc:
            raise InvalidKey(f"invalid reservation key: {value!r}") from exc

    @classmethod
    def deregister(cls) -> "ReservationKey":
        return cls(DEREGISTER_KEY_VALUE)

    def is_deregister(self) -> bool:
        return self.value == DEREGISTER_KEY_VALUE

    def __str__(self) -> str:
        return f"0x{self.hex}"


@dataclass
class PathEndpoint:
    path_id: str
    lun_id: str
    node_id: str
    initiator_port: str
    target_port: str
    state: str = PathState.ACTIVE
    path_generation: int = 1
    fenced_epoch: int = 0
    created_at_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "path_id": self.path_id,
            "lun_id": self.lun_id,
            "node_id": self.node_id,
            "initiator_port": self.initiator_port,
            "target_port": self.target_port,
            "state": self.state,
            "path_generation": self.path_generation,
            "fenced_epoch": self.fenced_epoch,
            "created_at_ms": self.created_at_ms,
        }


@dataclass
class Registration:
    registration_id: str
    key: ReservationKey
    node_id: str
    host_incarnation: int
    path_ids: list[str]
    registration_generation: int
    created_at_ms: int
    state: str = RegistrationState.ACTIVE
    fence_epoch: int = 0
    supersedes_id: str | None = None
    key_reuse_count: int = 0

    def is_active(self) -> bool:
        return self.state == RegistrationState.ACTIVE

    def as_dict(self) -> dict[str, Any]:
        return {
            "registration_id": self.registration_id,
            "key": self.key.hex,
            "node_id": self.node_id,
            "host_incarnation": self.host_incarnation,
            "path_ids": list(self.path_ids),
            "registration_generation": self.registration_generation,
            "created_at_ms": self.created_at_ms,
            "state": self.state,
            "fence_epoch": self.fence_epoch,
            "supersedes_id": self.supersedes_id,
            "key_reuse_count": self.key_reuse_count,
        }


@dataclass(frozen=True)
class AuthorityToken:
    registration_id: str
    key: ReservationKey
    reservation_epoch: int
    reset_epoch: int
    scope_id: str = "default"
    path_generation: int = 1

    def as_dict(self) -> dict[str, Any]:
        return {
            "registration_id": self.registration_id,
            "key": self.key.hex,
            "reservation_epoch": self.reservation_epoch,
            "reset_epoch": self.reset_epoch,
            "scope_id": self.scope_id,
            "path_generation": self.path_generation,
        }


@dataclass
class ReservationOwnership:
    scope_id: str
    range: ByteRange
    owner_registration_id: str
    key: ReservationKey
    reservation_epoch: int
    reset_epoch: int
    state_version: int
    mode: str = "EXCLUSIVE"
    acquired_at_ms: int = 0
    operation_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "scope_id": self.scope_id,
            "range": self.range.as_list(),
            "owner_registration_id": self.owner_registration_id,
            "key": self.key.hex,
            "reservation_epoch": self.reservation_epoch,
            "reset_epoch": self.reset_epoch,
            "state_version": self.state_version,
            "mode": self.mode,
            "acquired_at_ms": self.acquired_at_ms,
            "operation_id": self.operation_id,
        }


@dataclass
class GenerationRecord:
    state_version: int
    reservation_epoch: int
    reset_epoch: int
    handoff_epoch: int
    kind: str
    operation_id: str
    at_ms: int
    registration_id: str | None = None
    key_hex: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "state_version": self.state_version,
            "reservation_epoch": self.reservation_epoch,
            "reset_epoch": self.reset_epoch,
            "handoff_epoch": self.handoff_epoch,
            "kind": self.kind,
            "operation_id": self.operation_id,
            "at_ms": self.at_ms,
            "registration_id": self.registration_id,
            "key": self.key_hex,
            "details": self.details,
        }


@dataclass
class IORequest:
    io_id: str
    lun_id: str
    node_id: str
    path_id: str
    operation: str
    range: ByteRange
    payload: bytes = b""
    token: AuthorityToken | None = None
    path_generation: int = 1
    enqueued_at_ms: int = 0
    deadline_ms: int = 0
    scope_id: str = "default"

    def payload_digest(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()[:16]

    def as_dict(self) -> dict[str, Any]:
        return {
            "io_id": self.io_id,
            "lun_id": self.lun_id,
            "node_id": self.node_id,
            "path_id": self.path_id,
            "operation": self.operation,
            "range": self.range.as_list(),
            "payload_bytes": len(self.payload),
            "payload_digest": self.payload_digest(),
            "token": self.token.as_dict() if self.token else None,
            "path_generation": self.path_generation,
            "enqueued_at_ms": self.enqueued_at_ms,
            "deadline_ms": self.deadline_ms,
            "scope_id": self.scope_id,
        }


@dataclass
class IOCompletion:
    io_id: str
    success: bool
    state: str
    error_code: str | None = None
    message: str = ""
    committed_at_ms: int | None = None
    payload_digest: str | None = None
    range: list[int] | None = None
    node_id: str = ""
    registration_id: str | None = None
    reservation_epoch: int | None = None
    reset_epoch: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "io_id": self.io_id,
            "success": self.success,
            "state": self.state,
            "error_code": self.error_code,
            "message": self.message,
            "committed_at_ms": self.committed_at_ms,
            "payload_digest": self.payload_digest,
            "range": self.range,
            "node_id": self.node_id,
            "registration_id": self.registration_id,
            "reservation_epoch": self.reservation_epoch,
            "reset_epoch": self.reset_epoch,
        }


@dataclass(frozen=True)
class HandoffGrant:
    grant_id: str
    lun_id: str
    target_node_id: str
    key_hex: str
    epoch: int
    issued_at_ms: int
    quorum: int = 2
    voters: tuple[str, ...] = ("node-a", "node-b")

    def valid_for(
        self,
        *,
        lun_id: str,
        node_id: str,
        key: ReservationKey,
        current_handoff_epoch: int,
    ) -> bool:
        return (
            self.lun_id == lun_id
            and self.target_node_id == node_id
            and self.key_hex == key.hex
            and self.epoch > current_handoff_epoch
            and len(self.voters) >= self.quorum
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "lun_id": self.lun_id,
            "target_node_id": self.target_node_id,
            "key": self.key_hex,
            "epoch": self.epoch,
            "issued_at_ms": self.issued_at_ms,
            "quorum": self.quorum,
            "voters": list(self.voters),
        }


@dataclass
class ControlRequest:
    op_id: str
    kind: str
    lun_id: str
    params: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def fingerprint_value(self) -> str:
        if self.fingerprint:
            return self.fingerprint
        import json

        return hashlib.sha256(
            json.dumps(self.params, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:20]


@dataclass
class ControlResult:
    op_id: str
    action: str
    lun_id: str
    ok: bool
    outcome: str
    state_version_before: int = 0
    state_version_after: int = 0
    reservation_epoch_before: int = 0
    reservation_epoch_after: int = 0
    reset_epoch_before: int = 0
    reset_epoch_after: int = 0
    handoff_epoch_before: int = 0
    handoff_epoch_after: int = 0
    registration_id: str | None = None
    key_hex: str | None = None
    owner_registration_id: str | None = None
    aborted_io_ids: list[str] = field(default_factory=list)
    affected_path_ids: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    logical_elapsed_ms: int = 0
    error_code: str | None = None
    message: str = ""
    phases: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    request_fingerprint: str = ""

    @classmethod
    def committed(
        cls, request: ControlRequest, *, before: "LunVersion", after: "LunVersion",
        **kwargs: Any,
    ) -> "ControlResult":
        return cls(
            op_id=request.op_id,
            action=request.kind,
            lun_id=request.lun_id,
            ok=True,
            outcome=ControlOutcome.COMMITTED,
            state_version_before=before.state_version,
            state_version_after=after.state_version,
            reservation_epoch_before=before.reservation_epoch,
            reservation_epoch_after=after.reservation_epoch,
            reset_epoch_before=before.reset_epoch,
            reset_epoch_after=after.reset_epoch,
            handoff_epoch_before=before.handoff_epoch,
            handoff_epoch_after=after.handoff_epoch,
            request_fingerprint=request.fingerprint_value(),
            **kwargs,
        )

    @classmethod
    def idempotent(cls, cached: "ControlResult") -> "ControlResult":
        cached.outcome = ControlOutcome.IDEMPOTENT
        return cached

    @classmethod
    def failed(
        cls,
        request: ControlRequest,
        error: Exception,
        *,
        before: "LunVersion | None" = None,
        rolled_back: bool = False,
    ) -> "ControlResult":
        details = getattr(error, "details", {}) or {}
        return cls(
            op_id=request.op_id,
            action=request.kind,
            lun_id=request.lun_id,
            ok=False,
            outcome=ControlOutcome.ROLLED_BACK if rolled_back else ControlOutcome.REJECTED,
            state_version_before=before.state_version if before else 0,
            state_version_after=before.state_version if before else 0,
            reservation_epoch_before=before.reservation_epoch if before else 0,
            reservation_epoch_after=before.reservation_epoch if before else 0,
            reset_epoch_before=before.reset_epoch if before else 0,
            reset_epoch_after=before.reset_epoch if before else 0,
            handoff_epoch_before=before.handoff_epoch if before else 0,
            handoff_epoch_after=before.handoff_epoch if before else 0,
            error_code=getattr(error, "code", type(error).__name__),
            message=str(error),
            details=details,
            request_fingerprint=request.fingerprint_value(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "op_id": self.op_id,
            "action": self.action,
            "lun_id": self.lun_id,
            "ok": self.ok,
            "outcome": self.outcome,
            "state_version_before": self.state_version_before,
            "state_version_after": self.state_version_after,
            "reservation_epoch_before": self.reservation_epoch_before,
            "reservation_epoch_after": self.reservation_epoch_after,
            "reset_epoch_before": self.reset_epoch_before,
            "reset_epoch_after": self.reset_epoch_after,
            "handoff_epoch_before": self.handoff_epoch_before,
            "handoff_epoch_after": self.handoff_epoch_after,
            "registration_id": self.registration_id,
            "key": self.key_hex,
            "owner_registration_id": self.owner_registration_id,
            "aborted_io_ids": list(self.aborted_io_ids),
            "affected_path_ids": list(self.affected_path_ids),
            "duration_ms": round(self.duration_ms, 6),
            "logical_elapsed_ms": self.logical_elapsed_ms,
            "error_code": self.error_code,
            "message": self.message,
            "phases": list(self.phases),
            "details": dict(self.details),
            "request_fingerprint": self.request_fingerprint,
        }


@dataclass(frozen=True)
class LunVersion:
    state_version: int
    reservation_epoch: int
    reset_epoch: int
    handoff_epoch: int
