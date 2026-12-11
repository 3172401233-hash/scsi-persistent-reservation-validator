"""Authoritative in-memory SCSI persistent-reservation plane.

The plane is the single linearization point for registrations, reservations,
preemption, release, deregistration, LUN reset and I/O commit decisions.  It
is a behavior-level model rather than a Linux SCSI target implementation: the
same checks map to PR OUT/IN, target task-management and multipath fencing in
a real deployment.
"""

from __future__ import annotations

import copy
import hashlib
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .bounded import BoundedMap, BoundedQueue, BoundedRing
from .clock import LogicalClock
from .errors import (
    CapacityExceeded,
    KeyIdentityMismatch,
    NoActiveReservation,
    QueueFull,
    ReservationConflict,
    HandoffAuthorizationRequired,
    IdempotencyConflict,
    InvalidRange,
    OperationConflict,
    ScsiPrError,
    StaleGeneration,
    StaleHandoffEpoch,
    UnknownLun,
    UnknownPath,
)
from .limits import MemoryLimits
from .models import (
    AuthorityToken,
    ByteRange,
    ControlOutcome,
    ControlRequest,
    ControlResult,
    GenerationRecord,
    HandoffGrant,
    IOCompletion,
    IOState,
    IORequest,
    PathEndpoint,
    PathState,
    Registration,
    RegistrationState,
    ReservationKey,
    ReservationOwnership,
    LunVersion,
)


@dataclass
class ReservationScope:
    scope_id: str
    range: ByteRange
    ownership: ReservationOwnership | None = None


@dataclass
class LunState:
    lun_id: str
    size_bytes: int
    block_size: int
    limits: MemoryLimits
    backing: bytearray = field(default_factory=bytearray)
    scopes: BoundedMap[str, ReservationScope] = field(init=False)
    registrations: BoundedMap[str, Registration] = field(init=False)
    key_index: dict[int, str] = field(default_factory=dict)
    tombstones: BoundedMap[str, Registration] = field(init=False)
    paths: BoundedMap[str, PathEndpoint] = field(init=False)
    waiting: BoundedQueue[IORequest] = field(init=False)
    waiting_payload_bytes: int = 0
    inflight: dict[str, IORequest] = field(default_factory=dict)
    generation_log: BoundedRing[GenerationRecord] = field(init=False)
    state_version: int = 0
    reservation_epoch: int = 0
    reset_epoch: int = 0
    handoff_epoch: int = 0
    registration_seq: int = 0
    write_count: int = 0
    rejected_write_count: int = 0
    committed_bytes: int = 0

    def __post_init__(self) -> None:
        if self.size_bytes <= 0:
            raise ValueError("LUN size must be positive")
        if self.block_size <= 0:
            raise ValueError("block size must be positive")
        if not self.backing:
            self.backing = bytearray(self.size_bytes)
        self.scopes = BoundedMap(self.limits.max_scopes_per_lun, f"scopes:{self.lun_id}")
        self.scopes.put(
            "default",
            ReservationScope("default", ByteRange(0, self.size_bytes)),
        )
        self.registrations = BoundedMap(
            self.limits.max_registrations_per_lun, f"registrations:{self.lun_id}"
        )
        self.tombstones = BoundedMap(
            self.limits.max_tombstones_per_lun, f"tombstones:{self.lun_id}"
        )
        self.paths = BoundedMap(
            self.limits.max_paths_per_lun, f"paths:{self.lun_id}"
        )
        self.waiting = BoundedQueue(
            self.limits.max_waiting_io_per_lun, f"waiting-io:{self.lun_id}"
        )
        self.generation_log = BoundedRing(
            self.limits.max_generation_records_per_lun, f"generations:{self.lun_id}"
        )

    def version(self) -> LunVersion:
        return LunVersion(
            self.state_version,
            self.reservation_epoch,
            self.reset_epoch,
            self.handoff_epoch,
        )

    def memory_usage(self) -> dict[str, int]:
        return {
            "backing_bytes": self.size_bytes,
            "scope_count": len(self.scopes),
            "registration_count": len(self.registrations),
            "key_index_count": len(self.key_index),
            "tombstone_count": len(self.tombstones),
            "path_count": len(self.paths),
            "waiting_io_count": len(self.waiting),
            "waiting_payload_bytes": self.waiting_payload_bytes,
            "inflight_io_count": len(self.inflight),
            "generation_record_count": len(self.generation_log),
        }


@dataclass
class StateSnapshot:
    lun_id: str
    state_version: int
    reservation_epoch: int
    reset_epoch: int
    handoff_epoch: int
    checksum: str
    owner: dict[str, Any] | None
    scopes: list[dict[str, Any]]
    registrations: list[dict[str, Any]]
    key_index: dict[str, str]
    paths: list[dict[str, Any]]
    queue_depth: int
    queued_payload_bytes: int
    generation_records: list[dict[str, Any]]
    counts: dict[str, int]

    def as_dict(self) -> dict[str, Any]:
        return {
            "lun_id": self.lun_id,
            "state_version": self.state_version,
            "reservation_epoch": self.reservation_epoch,
            "reset_epoch": self.reset_epoch,
            "handoff_epoch": self.handoff_epoch,
            "checksum": self.checksum,
            "owner": self.owner,
            "scopes": self.scopes,
            "registrations": self.registrations,
            "key_index": self.key_index,
            "paths": self.paths,
            "queue_depth": self.queue_depth,
            "queued_payload_bytes": self.queued_payload_bytes,
            "generation_records": self.generation_records,
            "counts": self.counts,
        }


def register_request(
    op_id: str, lun_id: str, **params: Any
) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="REGISTER", lun_id=lun_id, params=params)


def reserve_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="RESERVE", lun_id=lun_id, params=params)


def preempt_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="PREEMPT", lun_id=lun_id, params=params)


def release_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="RELEASE", lun_id=lun_id, params=params)


def deregister_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(
        op_id=op_id, kind="DEREGISTER", lun_id=lun_id, params=params
    )


def clear_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="CLEAR", lun_id=lun_id, params=params)


def reset_request(op_id: str, lun_id: str, **params: Any) -> ControlRequest:
    return ControlRequest(op_id=op_id, kind="RESET", lun_id=lun_id, params=params)


class PersistentReservationPlane:
    """Thread-safe authoritative plane for one validation fleet."""

    def __init__(
        self,
        limits: MemoryLimits | None = None,
        clock: LogicalClock | None = None,
        *,
        record_events: bool = True,
    ) -> None:
        self.limits = limits or MemoryLimits()
        self.limits.validate()
        self.clock = clock or LogicalClock()
        self.record_events = record_events
        self._lock = threading.RLock()
        self.luns = BoundedMap[str, LunState](self.limits.max_luns, "luns")
        self.operations = BoundedMap[str, ControlResult](
            self.limits.max_operation_records, "operation-results"
        )
        self.events = BoundedRing[dict[str, Any]](
            self.limits.max_event_records, "plane-events"
        )
        self.completions = BoundedRing[IOCompletion](
            self.limits.max_event_records, "io-completions"
        )
        self._event_seq = 0

    # ------------------------------------------------------------------ setup

    def create_lun(
        self,
        lun_id: str,
        size_bytes: int = 1024 * 1024,
        block_size: int = 512,
    ) -> LunState:
        with self._lock:
            if lun_id in self.luns:
                raise OperationConflict(f"LUN already exists: {lun_id}")
            lun = LunState(lun_id, size_bytes, block_size, self.limits)
            self.luns.put(lun_id, lun)
            self._event("LUN_CREATED", lun_id, size_bytes=size_bytes, block_size=block_size)
            return lun

    def get_lun(self, lun_id: str) -> LunState:
        with self._lock:
            return self._get_lun_locked(lun_id)

    def _get_lun_locked(self, lun_id: str) -> LunState:
        lun = self.luns.get(lun_id)
        if lun is None:
            raise UnknownLun(f"unknown LUN: {lun_id}")
        return lun

    def add_path(
        self,
        *,
        lun_id: str,
        path_id: str,
        node_id: str,
        initiator_port: str | None = None,
        target_port: str = "target:3260",
        state: str = PathState.ACTIVE,
        path_generation: int = 1,
    ) -> PathEndpoint:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            if path_id in lun.paths:
                raise OperationConflict(f"path already exists: {path_id}")
            path = PathEndpoint(
                path_id=path_id,
                lun_id=lun_id,
                node_id=node_id,
                initiator_port=initiator_port or f"iqn.{node_id}:initiator",
                target_port=target_port,
                state=state,
                path_generation=path_generation,
                created_at_ms=self.clock.now,
            )
            lun.paths.put(path_id, path)
            self._event("PATH_ADDED", lun_id, path=path.as_dict())
            return path

    def recover_path(self, lun_id: str, path_id: str) -> PathEndpoint:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            path = lun.paths.get(path_id)
            if path is None:
                raise UnknownPath(f"unknown path: {path_id}")
            path.state = PathState.RECOVERING
            path.path_generation += 1
            self._event("PATH_RECOVERING", lun_id, path=path.as_dict())
            return path

    def activate_path(self, lun_id: str, path_id: str) -> PathEndpoint:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            path = lun.paths.get(path_id)
            if path is None:
                raise UnknownPath(f"unknown path: {path_id}")
            path.state = PathState.ACTIVE
            self._event("PATH_ACTIVE", lun_id, path=path.as_dict())
            return path

    def fence_path(self, lun_id: str, path_id: str) -> PathEndpoint:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            path = lun.paths.get(path_id)
            if path is None:
                raise UnknownPath(f"unknown path: {path_id}")
            path.state = PathState.FENCED
            path.fenced_epoch = lun.state_version
            self._event("PATH_FENCED", lun_id, path=path.as_dict())
            return path

    # ------------------------------------------------------------- operations

    def execute(self, request: ControlRequest) -> ControlResult:
        with self._lock:
            cached = self.operations.get(request.op_id)
            if cached is not None:
                if cached.request_fingerprint != request.fingerprint_value():
                    raise IdempotencyConflict(
                        f"op_id {request.op_id} reused with different parameters",
                        details={"op_id": request.op_id},
                    )
                return ControlResult.idempotent(cached)

            lun = self.luns.get(request.lun_id)
            before = lun.version() if lun is not None else None
            backup = copy.deepcopy(lun) if lun is not None else None
            started = time.perf_counter()
            handler: Callable[[ControlRequest, LunState, LunVersion], ControlResult] | None
            handler = getattr(self, f"_op_{request.kind.lower()}", None)
            if handler is None or lun is None:
                error: ScsiPrError
                if lun is None:
                    error = UnknownLun(f"unknown LUN: {request.lun_id}")
                else:
                    error = OperationConflict(f"unknown control action: {request.kind}")
                result = ControlResult.failed(request, error, before=before)
                self._store_result(result)
                self._append_result_event(result)
                return result

            try:
                result = handler(request, lun, before)
            except ScsiPrError as exc:
                if backup is not None:
                    self.luns.put(request.lun_id, backup)
                result = ControlResult.failed(
                    request, exc, before=before, rolled_back=backup is not None
                )
                self._store_result(result)
                self._append_result_event(result)
                return result
            except Exception as exc:  # defensive fail-closed transaction boundary
                if backup is not None:
                    self.luns.put(request.lun_id, backup)
                wrapped = ScsiPrError(str(exc), code="CONTROL_TRANSACTION_FAILED")
                result = ControlResult.failed(
                    request, wrapped, before=before, rolled_back=backup is not None
                )
                self._store_result(result)
                self._append_result_event(result)
                return result

            result.duration_ms = (time.perf_counter() - started) * 1000.0
            result.request_fingerprint = request.fingerprint_value()
            self._store_result(result)
            self._append_result_event(result)
            return result

    def _store_result(self, result: ControlResult) -> None:
        self.operations.put(result.op_id, result, evict_oldest=True)

    def _append_result_event(self, result: ControlResult) -> None:
        if self.record_events:
            self.events.append(
                {
                    "type": "CONTROL_RESULT",
                    "at_ms": self.clock.now,
                    **result.to_dict(),
                }
            )

    def _event(self, kind: str, lun_id: str, **details: Any) -> None:
        if not self.record_events:
            return
        self._event_seq += 1
        self.events.append(
            {
                "type": kind,
                "seq": self._event_seq,
                "at_ms": self.clock.now,
                "lun_id": lun_id,
                **details,
            }
        )

    def _add_generation(
        self,
        lun: LunState,
        kind: str,
        operation_id: str,
        *,
        registration: Registration | None = None,
        details: dict[str, Any] | None = None,
    ) -> GenerationRecord:
        record = GenerationRecord(
            state_version=lun.state_version,
            reservation_epoch=lun.reservation_epoch,
            reset_epoch=lun.reset_epoch,
            handoff_epoch=lun.handoff_epoch,
            kind=kind,
            operation_id=operation_id,
            at_ms=self.clock.now,
            registration_id=registration.registration_id if registration else None,
            key_hex=registration.key.hex if registration else None,
            details=details or {},
        )
        lun.generation_log.append(record)
        return record

    def _ensure_scope(
        self, lun: LunState, scope_id: str, range_value: Any = None
    ) -> ReservationScope:
        scope = lun.scopes.get(scope_id)
        if scope is not None:
            if range_value is not None:
                requested = ByteRange(*range_value)
                if requested != scope.range:
                    raise OperationConflict(
                        f"scope {scope_id} already has range {scope.range.as_list()}"
                    )
            return scope
        if range_value is None:
            range_obj = ByteRange(0, lun.size_bytes)
        else:
            range_obj = ByteRange(*range_value)
        if range_obj.end > lun.size_bytes:
            raise InvalidRange(
                f"range {range_obj.as_list()} exceeds LUN size {lun.size_bytes}"
            )
        scope = ReservationScope(scope_id, range_obj)
        lun.scopes.put(scope_id, scope)
        return scope

    def _resolve_registration(
        self, lun: LunState, params: dict[str, Any]
    ) -> Registration:
        registration_id = params.get("registration_id")
        if registration_id:
            registration = lun.registrations.get(str(registration_id))
            if registration is None:
                tombstone = lun.tombstones.get(str(registration_id))
                if tombstone is not None:
                    raise ScsiPrError(
                        f"registration {registration_id} is {tombstone.state}",
                        code="REGISTRATION_FENCED",
                        details={"registration_id": registration_id},
                    )
                raise ScsiPrError(
                    f"unknown registration: {registration_id}",
                    code="UNKNOWN_REGISTRATION",
                )
            if not registration.is_active():
                raise ScsiPrError(
                    f"registration {registration_id} is {registration.state}",
                    code="REGISTRATION_NOT_ACTIVE",
                )
            key = ReservationKey.parse(params.get("key", registration.key.hex))
            if key.value != registration.key.value:
                raise KeyIdentityMismatch(
                    "registration id and key do not match",
                    details={"registration_id": registration_id, "key": key.hex},
                )
            return registration

        key = ReservationKey.parse(params.get("key", ReservationKey.DEREGISTER_KEY_VALUE))
        registration_id = lun.key_index.get(key.value)
        if registration_id is None:
            raise ScsiPrError(
                f"no active registration for key {key.hex}",
                code="UNKNOWN_REGISTRATION",
                details={"key": key.hex},
            )
        registration = lun.registrations.get(registration_id)
        if registration is None or not registration.is_active():
            raise ScsiPrError(
                f"key {key.hex} is not bound to an active registration",
                code="REGISTRATION_FENCED",
                details={"key": key.hex},
            )
        return registration

    def _validate_grant(
        self,
        grant: Any,
        *,
        lun: LunState,
        node_id: str,
        key: ReservationKey,
    ) -> HandoffGrant:
        if grant is None:
            raise HandoffAuthorizationRequired(
                "reusing a registered key on another node requires a newer "
                "monotonic failover grant"
            )
        if not isinstance(grant, HandoffGrant):
            raise HandoffAuthorizationRequired("invalid handoff grant object")
        if not grant.valid_for(
            lun_id=lun.lun_id,
            node_id=node_id,
            key=key,
            current_handoff_epoch=lun.handoff_epoch,
        ):
            raise StaleHandoffEpoch(
                "handoff grant is stale, replayed, or bound to another LUN/node/key",
                details={
                    "grant_epoch": grant.epoch,
                    "current_epoch": lun.handoff_epoch,
                    "grant": grant.as_dict(),
                },
            )
        return grant

    def _abort_queue_locked(
        self,
        lun: LunState,
        *,
        scope_id: str | None = None,
        node_id: str | None = None,
        registration_id: str | None = None,
        code: str,
        message: str,
    ) -> list[IOCompletion]:
        def matches(io: IORequest) -> bool:
            if scope_id is not None and io.scope_id != scope_id:
                return False
            if node_id is not None and io.node_id != node_id:
                return False
            if registration_id is not None and (
                io.token is None or io.token.registration_id != registration_id
            ):
                return False
            return True

        removed = lun.waiting.remove_where(matches)
        completions: list[IOCompletion] = []
        for io in removed:
            lun.waiting_payload_bytes = max(0, lun.waiting_payload_bytes - len(io.payload))
            completion = IOCompletion(
                io_id=io.io_id,
                success=False,
                state=IOState.ABORTED,
                error_code=code,
                message=message,
                committed_at_ms=self.clock.now,
                payload_digest=io.payload_digest(),
                range=io.range.as_list(),
                node_id=io.node_id,
                registration_id=io.token.registration_id if io.token else None,
                reservation_epoch=io.token.reservation_epoch if io.token else None,
                reset_epoch=io.token.reset_epoch if io.token else None,
            )
            completions.append(completion)
            self.completions.append(completion)
            self._event("IO_ABORTED", lun.lun_id, completion=completion.as_dict())
        return completions

    # ----------------------------------------------------------- control ops

    def _op_register(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        key = ReservationKey.parse(params.get("key", 0))
        if key.is_deregister():
            raise InvalidRange("REGISTER with key zero is DEREGISTER; use DEREGISTER")
        node_id = str(params["node_id"])
        path_id = str(params["path_id"])
        path = lun.paths.get(path_id)
        if path is None:
            raise UnknownPath(f"unknown path: {path_id}")
        if path.node_id != node_id:
            raise KeyIdentityMismatch(
                "path belongs to a different node",
                details={"path_id": path_id, "path_node": path.node_id, "node": node_id},
            )
        scope = self._ensure_scope(lun, str(params.get("scope_id", "default")), params.get("range"))
        host_incarnation = int(params.get("host_incarnation", 1))
        existing_id = lun.key_index.get(key.value)
        existing = lun.registrations.get(existing_id) if existing_id else None
        if existing is not None and not existing.is_active():
            lun.key_index.pop(key.value, None)
            existing = None

        grant: HandoffGrant | None = None
        if existing is not None and (
            existing.node_id != node_id or existing.host_incarnation != host_incarnation
        ):
            grant = self._validate_grant(
                params.get("handoff_grant"), lun=lun, node_id=node_id, key=key
            )

        superseded_id: str | None = None
        reuse_count = 0
        registration_generation = 1
        aborted_completions: list[IOCompletion] = []
        affected_paths: list[str] = []

        if existing is not None:
            superseded_id = existing.registration_id
            registration_generation = existing.registration_generation + 1
            reuse_count = existing.key_reuse_count + 1
            existing.state = RegistrationState.SUPERSEDED
            existing.fence_epoch = lun.state_version + 1
            lun.tombstones.put(existing.registration_id, existing, evict_oldest=True)
            lun.registrations.pop(existing.registration_id)
            for endpoint in lun.paths.values():
                if endpoint.node_id == existing.node_id:
                    endpoint.state = PathState.FENCED
                    endpoint.fenced_epoch = lun.state_version + 1
                    affected_paths.append(endpoint.path_id)
            aborted_completions = self._abort_queue_locked(
                lun,
                node_id=existing.node_id,
                code="REGISTRATION_SUPERSEDED",
                message="old registration key was reused under a new generation",
            )
        else:
            if len(lun.registrations) >= self.limits.max_registrations_per_lun:
                raise CapacityExceeded(
                    "registration limit reached",
                    details={
                        "limit": self.limits.max_registrations_per_lun,
                        "size": len(lun.registrations),
                    },
                )
            for tombstone in lun.tombstones.values():
                if tombstone.key.value == key.value:
                    registration_generation = tombstone.registration_generation + 1
                    reuse_count = tombstone.key_reuse_count + 1
                    break
            if params.get("registration_generation") is not None:
                registration_generation = int(params["registration_generation"])
            if params.get("handoff_grant") is not None:
                grant = self._validate_grant(
                    params.get("handoff_grant"), lun=lun, node_id=node_id, key=key
                )

        requested_id = params.get("registration_id")
        registration_id = str(requested_id or f"reg-{lun.lun_id}-{lun.registration_seq + 1:04d}")
        if registration_id in lun.registrations or registration_id in lun.tombstones:
            raise OperationConflict(f"registration id already exists: {registration_id}")
        lun.registration_seq += 1
        if existing is not None:
            path_ids = list(dict.fromkeys([*existing.path_ids, path_id]))
        else:
            path_ids = [path_id]
        registration = Registration(
            registration_id=registration_id,
            key=key,
            node_id=node_id,
            host_incarnation=host_incarnation,
            path_ids=path_ids,
            registration_generation=registration_generation,
            created_at_ms=self.clock.now,
            state=RegistrationState.ACTIVE,
            supersedes_id=superseded_id,
            key_reuse_count=reuse_count,
        )
        lun.registrations.put(registration_id, registration)
        lun.key_index[key.value] = registration_id
        if grant is not None:
            lun.handoff_epoch = max(lun.handoff_epoch, grant.epoch)
        lun.state_version += 1
        self._add_generation(
            lun,
            "REGISTER",
            request.op_id,
            registration=registration,
            details={
                "supersedes": superseded_id,
                "key_reuse_count": reuse_count,
                "grant_epoch": grant.epoch if grant else None,
                "scope_id": scope.scope_id,
            },
        )
        self._event(
            "REGISTRATION_COMMITTED",
            lun.lun_id,
            registration=registration.as_dict(),
            aborted_io_ids=[item.io_id for item in aborted_completions],
        )
        owner = scope.ownership
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=registration.registration_id,
            key_hex=key.hex,
            owner_registration_id=owner.owner_registration_id if owner else None,
            aborted_io_ids=[item.io_id for item in aborted_completions],
            affected_path_ids=affected_paths,
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={
                "registration_generation": registration_generation,
                "key_reuse_count": reuse_count,
                "supersedes_id": superseded_id,
                "aborted_completions": [item.as_dict() for item in aborted_completions],
            },
        )

    def _op_reserve(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        registration = self._resolve_registration(lun, params)
        scope = self._ensure_scope(lun, str(params.get("scope_id", "default")), params.get("range"))
        expected_epoch = params.get("expected_epoch")
        if expected_epoch is not None and int(expected_epoch) != lun.reservation_epoch:
            raise StaleGeneration(
                "reserve CAS epoch mismatch",
                details={"expected": expected_epoch, "current": lun.reservation_epoch},
            )
        if scope.ownership is not None:
            if scope.ownership.owner_registration_id == registration.registration_id:
                return ControlResult.committed(
                    request,
                    before=before,
                    after=lun.version(),
                    registration_id=registration.registration_id,
                    key_hex=registration.key.hex,
                    owner_registration_id=registration.registration_id,
                    logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
                    details={"already_owner": True},
                )
            raise ReservationConflict(
                "scope already has an exclusive owner",
                details={"owner": scope.ownership.owner_registration_id},
            )
        lun.reservation_epoch += 1
        lun.state_version += 1
        ownership = ReservationOwnership(
            scope_id=scope.scope_id,
            range=scope.range,
            owner_registration_id=registration.registration_id,
            key=registration.key,
            reservation_epoch=lun.reservation_epoch,
            reset_epoch=lun.reset_epoch,
            state_version=lun.state_version,
            mode=str(params.get("mode", "EXCLUSIVE")),
            acquired_at_ms=self.clock.now,
            operation_id=request.op_id,
        )
        scope.ownership = ownership
        self._add_generation(lun, "RESERVE", request.op_id, registration=registration)
        self._event("RESERVATION_COMMITTED", lun.lun_id, ownership=ownership.as_dict())
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=registration.registration_id,
            key_hex=registration.key.hex,
            owner_registration_id=registration.registration_id,
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={"reservation_epoch": lun.reservation_epoch},
        )

    def _op_preempt(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        preemptor = self._resolve_registration(lun, params)
        scope = self._ensure_scope(lun, str(params.get("scope_id", "default")))
        expected_epoch = params.get("expected_epoch")
        if expected_epoch is not None and int(expected_epoch) != lun.reservation_epoch:
            raise StaleGeneration(
                "preempt CAS epoch mismatch",
                details={"expected": expected_epoch, "current": lun.reservation_epoch},
            )
        abort_io = bool(params.get("abort_io", True))
        old_ownership = scope.ownership
        victim_id = params.get("target_registration_id")
        if victim_id is None and old_ownership is not None:
            victim_id = old_ownership.owner_registration_id
        victim = lun.registrations.get(str(victim_id)) if victim_id else None
        if victim is None and victim_id:
            victim = lun.tombstones.get(str(victim_id))
        victim_node_id = params.get("victim_node_id") or (
            victim.node_id if victim is not None else None
        )
        aborted_completions: list[IOCompletion] = []
        affected_paths: list[str] = []

        if old_ownership is not None and old_ownership.owner_registration_id == preemptor.registration_id:
            lun.state_version += 1
            self._add_generation(lun, "PREEMPT", request.op_id, registration=preemptor)
            return ControlResult.committed(
                request,
                before=before,
                after=lun.version(),
                registration_id=preemptor.registration_id,
                key_hex=preemptor.key.hex,
                owner_registration_id=preemptor.registration_id,
                details={"already_owner": True},
            )

        if victim is not None and victim.is_active():
            victim.state = RegistrationState.PREEMPTED
            victim.fence_epoch = lun.state_version + 1
            lun.tombstones.put(victim.registration_id, victim, evict_oldest=True)
            lun.registrations.pop(victim.registration_id)
            if lun.key_index.get(victim.key.value) == victim.registration_id:
                lun.key_index.pop(victim.key.value, None)
            for endpoint in lun.paths.values():
                if endpoint.node_id == victim.node_id:
                    endpoint.state = PathState.FENCED
                    endpoint.fenced_epoch = lun.state_version + 1
                    affected_paths.append(endpoint.path_id)
        elif victim is not None:
            for endpoint in lun.paths.values():
                if endpoint.node_id == victim.node_id:
                    endpoint.state = PathState.FENCED
                    affected_paths.append(endpoint.path_id)

        if abort_io:
            aborted_completions = self._abort_queue_locked(
                lun,
                node_id=victim_node_id if isinstance(victim_node_id, str) else None,
                registration_id=str(victim_id) if victim_id else None,
                code="PREEMPTED_AND_ABORTED",
                message="preemption fences the old owner and aborts its queued I/O",
            )

        lun.reservation_epoch += 1
        lun.state_version += 1
        ownership = ReservationOwnership(
            scope_id=scope.scope_id,
            range=scope.range,
            owner_registration_id=preemptor.registration_id,
            key=preemptor.key,
            reservation_epoch=lun.reservation_epoch,
            reset_epoch=lun.reset_epoch,
            state_version=lun.state_version,
            mode=str(params.get("mode", "EXCLUSIVE")),
            acquired_at_ms=self.clock.now,
            operation_id=request.op_id,
        )
        scope.ownership = ownership
        self._add_generation(lun, "PREEMPT", request.op_id, registration=preemptor,
                             details={"victim_registration_id": victim_id})
        self._event(
            "PREEMPT_COMMITTED",
            lun.lun_id,
            ownership=ownership.as_dict(),
            aborted_io_ids=[item.io_id for item in aborted_completions],
        )
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=preemptor.registration_id,
            key_hex=preemptor.key.hex,
            owner_registration_id=preemptor.registration_id,
            aborted_io_ids=[item.io_id for item in aborted_completions],
            affected_path_ids=affected_paths,
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={
                "victim_registration_id": victim_id,
                "victim_node_id": victim_node_id,
                "aborted_completions": [item.as_dict() for item in aborted_completions],
                "queue_remaining": len(lun.waiting),
            },
        )

    def _op_release(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        registration = self._resolve_registration(lun, params)
        scope = self._ensure_scope(lun, str(params.get("scope_id", "default")))
        if scope.ownership is None:
            raise NoActiveReservation("cannot release an unowned scope")
        if scope.ownership.owner_registration_id != registration.registration_id:
            raise ReservationConflict(
                "only the current owner may release the reservation",
                details={"owner": scope.ownership.owner_registration_id},
            )
        expected_epoch = params.get("expected_epoch")
        if expected_epoch is not None and int(expected_epoch) != lun.reservation_epoch:
            raise StaleGeneration("release CAS epoch mismatch")
        abort_io = bool(params.get("abort_queued", True))
        aborted = []
        if abort_io:
            aborted = self._abort_queue_locked(
                lun,
                scope_id=scope.scope_id,
                node_id=registration.node_id,
                registration_id=registration.registration_id,
                code="RESERVATION_RELEASED",
                message="reservation released; queued writes are explicitly failed",
            )
        scope.ownership = None
        lun.reservation_epoch += 1
        lun.state_version += 1
        self._add_generation(lun, "RELEASE", request.op_id, registration=registration)
        self._event("RELEASE_COMMITTED", lun.lun_id, registration_id=registration.registration_id)
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=registration.registration_id,
            key_hex=registration.key.hex,
            owner_registration_id=None,
            aborted_io_ids=[item.io_id for item in aborted],
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={"aborted_completions": [item.as_dict() for item in aborted]},
        )

    def _op_deregister(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        registration = self._resolve_registration(lun, params)
        scope_id = str(params.get("scope_id", "default"))
        scope = lun.scopes.get(scope_id)
        aborted = self._abort_queue_locked(
            lun,
            node_id=registration.node_id,
            registration_id=registration.registration_id,
            code="REGISTRATION_REMOVED",
            message="registration removed; queued I/O is fenced",
        ) if bool(params.get("abort_queued", True)) else []
        fence_paths = bool(params.get("fence_paths", True))
        ownership_cleared = False
        if scope is not None and scope.ownership is not None and scope.ownership.owner_registration_id == registration.registration_id:
            scope.ownership = None
            lun.reservation_epoch += 1
            ownership_cleared = True
        registration.state = RegistrationState.REMOVED
        registration.fence_epoch = lun.state_version + 1
        lun.tombstones.put(registration.registration_id, registration, evict_oldest=True)
        lun.registrations.pop(registration.registration_id)
        if lun.key_index.get(registration.key.value) == registration.registration_id:
            lun.key_index.pop(registration.key.value, None)
        affected_paths = []
        if fence_paths:
            for endpoint in lun.paths.values():
                if endpoint.node_id == registration.node_id:
                    endpoint.state = PathState.FENCED
                    endpoint.fenced_epoch = lun.state_version + 1
                    affected_paths.append(endpoint.path_id)
        lun.state_version += 1
        self._add_generation(lun, "DEREGISTER", request.op_id, registration=registration,
                             details={"ownership_cleared": ownership_cleared})
        self._event("DEREGISTER_COMMITTED", lun.lun_id, registration=registration.as_dict())
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=registration.registration_id,
            key_hex=registration.key.hex,
            owner_registration_id=None,
            aborted_io_ids=[item.io_id for item in aborted],
            affected_path_ids=affected_paths,
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={
                "ownership_cleared": ownership_cleared,
                "aborted_completions": [item.as_dict() for item in aborted],
            },
        )

    def _op_clear(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        caller = self._resolve_registration(lun, params)
        aborted = self._abort_queue_locked(
            lun, code="PR_CLEARED", message="CLEAR removed all persistent reservations"
        )
        removed = list(lun.registrations.values())
        for registration in removed:
            registration.state = RegistrationState.REMOVED
            lun.tombstones.put(registration.registration_id, registration, evict_oldest=True)
        lun.registrations.clear()
        lun.key_index.clear()
        for scope in lun.scopes.values():
            scope.ownership = None
        for endpoint in lun.paths.values():
            endpoint.state = PathState.FENCED
        lun.reservation_epoch += 1
        lun.state_version += 1
        self._add_generation(lun, "CLEAR", request.op_id, registration=caller,
                             details={"removed_registrations": len(removed)})
        self._event("CLEAR_COMMITTED", lun.lun_id, removed=len(removed))
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            registration_id=caller.registration_id,
            key_hex=caller.key.hex,
            owner_registration_id=None,
            aborted_io_ids=[item.io_id for item in aborted],
            details={"removed_registrations": len(removed)},
        )

    def _op_reset(
        self, request: ControlRequest, lun: LunState, before: LunVersion
    ) -> ControlResult:
        params = request.params
        expected_reset_epoch = params.get("expected_reset_epoch")
        if expected_reset_epoch is not None and int(expected_reset_epoch) != lun.reset_epoch:
            raise StaleGeneration(
                "LUN reset CAS epoch mismatch",
                details={"expected": expected_reset_epoch, "current": lun.reset_epoch},
            )
        abort_all = bool(params.get("abort_all_io", True))
        preserve_reservations = bool(params.get("preserve_reservations", True))
        aborted = self._abort_queue_locked(
            lun,
            code="LUN_RESET_ABORTED",
            message="logical unit reset aborted outstanding queued I/O",
        ) if abort_all else []
        lun.reset_epoch += 1
        if preserve_reservations:
            for scope in lun.scopes.values():
                if scope.ownership is not None:
                    scope.ownership.reset_epoch = lun.reset_epoch
                    scope.ownership.state_version = lun.state_version + 1
        else:
            for scope in lun.scopes.values():
                scope.ownership = None
            lun.reservation_epoch += 1
        lun.state_version += 1
        self._add_generation(
            lun,
            "LUN_RESET",
            request.op_id,
            details={
                "reason": params.get("reason", "failover"),
                "preserve_reservations": preserve_reservations,
            },
        )
        self._event("LUN_RESET_COMMITTED", lun.lun_id, reset_epoch=lun.reset_epoch)
        owner = next(
            (scope.ownership for scope in lun.scopes.values() if scope.ownership),
            None,
        )
        return ControlResult.committed(
            request,
            before=before,
            after=lun.version(),
            owner_registration_id=owner.owner_registration_id if owner else None,
            aborted_io_ids=[item.io_id for item in aborted],
            logical_elapsed_ms=int(params.get("logical_elapsed_ms", 0)),
            details={
                "reset_epoch": lun.reset_epoch,
                "preserve_reservations": preserve_reservations,
                "aborted_completions": [item.as_dict() for item in aborted],
            },
        )

    # ------------------------------------------------------------------- I/O

    def submit_io(self, io: IORequest) -> IORequest:
        with self._lock:
            lun = self._get_lun_locked(io.lun_id)
            if io.operation not in {"WRITE", "READ", "FLUSH"}:
                raise ScsiPrError(f"unsupported I/O operation: {io.operation}")
            if io.range.end > lun.size_bytes:
                raise InvalidRange("I/O range exceeds LUN")
            if len(io.payload) > self.limits.max_io_payload_bytes:
                raise CapacityExceeded("I/O payload exceeds hard limit")
            if io.operation == "WRITE" and len(io.payload) != io.range.length:
                raise InvalidRange(
                    "write payload length must equal range length",
                    details={"payload": len(io.payload), "range": io.range.length},
                )
            if lun.waiting_payload_bytes + len(io.payload) > (
                self.limits.max_waiting_payload_bytes_per_lun
            ):
                raise QueueFull(
                    "waiting I/O payload byte limit reached",
                    details={
                        "current_bytes": lun.waiting_payload_bytes,
                        "incoming_bytes": len(io.payload),
                        "limit": self.limits.max_waiting_payload_bytes_per_lun,
                    },
                )
            if io.enqueued_at_ms == 0:
                io.enqueued_at_ms = self.clock.now
            lun.waiting.enqueue(io)
            lun.waiting_payload_bytes += len(io.payload)
            self._event("IO_QUEUED", io.lun_id, io=io.as_dict())
            return io

    def _commit_io_locked(self, lun: LunState, io: IORequest) -> IOCompletion:
        path = lun.paths.get(io.path_id)
        if path is None:
            raise UnknownPath(f"unknown path for I/O: {io.path_id}")
        if path.node_id != io.node_id:
            raise KeyIdentityMismatch("I/O path and request node differ")
        if path.state == PathState.FENCED:
            raise ScsiPrError(
                f"path {io.path_id} is fenced",
                code="PATH_FENCED",
                details={"path_generation": path.path_generation},
            )
        if io.range.end > lun.size_bytes:
            raise InvalidRange("I/O range exceeds LUN")
        if io.token is None:
            raise ScsiPrError("I/O request lacks an authority token", code="NO_AUTHORITY_TOKEN")
        token = io.token
        registration = lun.registrations.get(token.registration_id)
        if registration is None:
            code = "REGISTRATION_REMOVED" if token.registration_id in lun.tombstones else "UNKNOWN_REGISTRATION"
            raise ScsiPrError(
                f"authority registration {token.registration_id} is not active",
                code=code,
                details={"registration_id": token.registration_id},
            )
        if not registration.is_active():
            raise ScsiPrError(
                f"registration {registration.registration_id} is {registration.state}",
                code="REGISTRATION_NOT_ACTIVE",
            )
        if registration.key.value != token.key.value:
            raise KeyIdentityMismatch("token key does not match active registration")
        if registration.node_id != io.node_id:
            raise KeyIdentityMismatch("I/O node does not match registration owner")
        scope = lun.scopes.get(io.scope_id)
        if scope is None:
            raise ScsiPrError(f"unknown reservation scope: {io.scope_id}", code="UNKNOWN_SCOPE")
        ownership = scope.ownership
        if ownership is None:
            raise ScsiPrError(
                "scope has no active reservation owner",
                code="RESERVATION_RELEASED",
                details={"scope_id": scope.scope_id},
            )
        if ownership.owner_registration_id != token.registration_id:
            raise ScsiPrError(
                "token is not the current reservation owner",
                code="NOT_RESERVATION_OWNER",
                details={
                    "token_owner": token.registration_id,
                    "current_owner": ownership.owner_registration_id,
                },
            )
        if token.reservation_epoch != ownership.reservation_epoch:
            lun.rejected_write_count += 1 if io.operation == "WRITE" else 0
            raise StaleGeneration(
                "stale reservation generation; old I/O is explicitly rejected",
                details={
                    "token_epoch": token.reservation_epoch,
                    "current_epoch": ownership.reservation_epoch,
                },
            )
        if token.reset_epoch != ownership.reset_epoch:
            lun.rejected_write_count += 1 if io.operation == "WRITE" else 0
            raise StaleGeneration(
                "stale LUN reset epoch; readback must establish a new barrier",
                code="STALE_RESET_EPOCH",
                details={
                    "token_reset_epoch": token.reset_epoch,
                    "current_reset_epoch": ownership.reset_epoch,
                },
            )
        if not ownership.range.contains(io.range):
            raise InvalidRange(
                "I/O range is outside the reserved scope",
                details={"io_range": io.range.as_list(), "scope_range": ownership.range.as_list()},
            )
        if io.operation == "WRITE":
            if len(io.payload) != io.range.length:
                raise InvalidRange("write payload length must equal range length")
            # This slice assignment is the linearization commit point.  The
            # authority checks above and this mutation run under the same lock.
            lun.backing[io.range.start : io.range.end] = io.payload
            lun.write_count += 1
            lun.committed_bytes += len(io.payload)
        completion = IOCompletion(
            io_id=io.io_id,
            success=True,
            state=IOState.COMPLETED,
            committed_at_ms=self.clock.now,
            payload_digest=io.payload_digest(),
            range=io.range.as_list(),
            node_id=io.node_id,
            registration_id=registration.registration_id,
            reservation_epoch=ownership.reservation_epoch,
            reset_epoch=ownership.reset_epoch,
        )
        self.completions.append(completion)
        self._event("IO_COMMITTED", lun.lun_id, io=io.as_dict(), completion=completion.as_dict())
        return completion

    def write_io(self, io: IORequest) -> IOCompletion:
        with self._lock:
            lun = self._get_lun_locked(io.lun_id)
            try:
                return self._commit_io_locked(lun, io)
            except ScsiPrError as exc:
                if io.operation == "WRITE":
                    lun.rejected_write_count += 1
                completion = IOCompletion(
                    io_id=io.io_id,
                    success=False,
                    state=IOState.FAILED,
                    error_code=exc.code,
                    message=str(exc),
                    committed_at_ms=self.clock.now,
                    payload_digest=io.payload_digest(),
                    range=io.range.as_list(),
                    node_id=io.node_id,
                    registration_id=io.token.registration_id if io.token else None,
                    reservation_epoch=io.token.reservation_epoch if io.token else None,
                    reset_epoch=io.token.reset_epoch if io.token else None,
                )
                self.completions.append(completion)
                self._event("IO_REJECTED", io.lun_id, io=io.as_dict(), completion=completion.as_dict())
                raise

    def drain_io(self, lun_id: str) -> list[IOCompletion]:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            completions: list[IOCompletion] = []
            while len(lun.waiting):
                io = lun.waiting.dequeue()
                lun.waiting_payload_bytes = max(
                    0, lun.waiting_payload_bytes - len(io.payload)
                )
                try:
                    completion = self._commit_io_locked(lun, io)
                except ScsiPrError as exc:
                    if io.operation == "WRITE":
                        lun.rejected_write_count += 1
                    completion = IOCompletion(
                        io_id=io.io_id,
                        success=False,
                        state=IOState.FAILED,
                        error_code=exc.code,
                        message=str(exc),
                        committed_at_ms=self.clock.now,
                        payload_digest=io.payload_digest(),
                        range=io.range.as_list(),
                        node_id=io.node_id,
                        registration_id=io.token.registration_id if io.token else None,
                        reservation_epoch=io.token.reservation_epoch if io.token else None,
                        reset_epoch=io.token.reset_epoch if io.token else None,
                    )
                    self.completions.append(completion)
                    self._event("IO_REJECTED", lun_id, io=io.as_dict(), completion=completion.as_dict())
                completions.append(completion)
            return completions

    def read_bytes(self, io: IORequest) -> bytes:
        with self._lock:
            lun = self._get_lun_locked(io.lun_id)
            self._commit_io_locked(lun, io)  # READ authority and range checks
            return bytes(lun.backing[io.range.start : io.range.end])

    def read_backing(self, lun_id: str, start: int, end: int) -> bytes:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            return bytes(lun.backing[start:end])

    def mint_token(self, lun_id: str, registration_id: str, scope_id: str = "default") -> AuthorityToken:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            scope = lun.scopes.get(scope_id)
            if scope is None or scope.ownership is None:
                raise NoActiveReservation("cannot mint token without owner")
            ownership = scope.ownership
            if ownership.owner_registration_id != registration_id:
                raise ScsiPrError("registration is not current owner", code="NOT_RESERVATION_OWNER")
            registration = lun.registrations.get(registration_id)
            if registration is None:
                raise UnknownRegistration(registration_id)
            path_generation = 1
            for path in lun.paths.values():
                if path.node_id == registration.node_id:
                    path_generation = max(path_generation, path.path_generation)
            return AuthorityToken(
                registration_id=registration.registration_id,
                key=registration.key,
                reservation_epoch=ownership.reservation_epoch,
                reset_epoch=ownership.reset_epoch,
                scope_id=scope_id,
                path_generation=path_generation,
            )

    def snapshot(self, lun_id: str) -> StateSnapshot:
        with self._lock:
            lun = self._get_lun_locked(lun_id)
            owner = None
            for scope in lun.scopes.values():
                if scope.ownership is not None:
                    owner = scope.ownership.as_dict()
                    break
            key_index = {str(key): rid for key, rid in lun.key_index.items()}
            canonical = {
                "v": lun.state_version,
                "r": lun.reservation_epoch,
                "z": lun.reset_epoch,
                "h": lun.handoff_epoch,
                "owner": owner,
                "keys": key_index,
                "regs": sorted(rid for rid, reg in lun.registrations.items() if reg.is_active()),
                "paths": sorted((p.path_id, p.path_generation, p.state) for p in lun.paths.values()),
                "q": len(lun.waiting),
            }
            checksum = hashlib.sha256(
                repr(sorted(canonical.items(), key=lambda item: str(item[0]))).encode("utf-8")
            ).hexdigest()[:24]
            return StateSnapshot(
                lun_id=lun.lun_id,
                state_version=lun.state_version,
                reservation_epoch=lun.reservation_epoch,
                reset_epoch=lun.reset_epoch,
                handoff_epoch=lun.handoff_epoch,
                checksum=checksum,
                owner=owner,
                scopes=[
                    {"scope_id": scope.scope_id, "range": scope.range.as_list(),
                     "ownership": scope.ownership.as_dict() if scope.ownership else None}
                    for scope in lun.scopes.values()
                ],
                registrations=[reg.as_dict() for reg in lun.registrations.values()],
                key_index=key_index,
                paths=[path.as_dict() for path in lun.paths.values()],
                queue_depth=len(lun.waiting),
                queued_payload_bytes=lun.waiting_payload_bytes,
                generation_records=[record.as_dict() for record in lun.generation_log.to_list()],
                counts=lun.memory_usage(),
            )

    def fleet_memory_usage(self) -> dict[str, int]:
        with self._lock:
            totals = {
                "luns": len(self.luns),
                "operation_records": len(self.operations),
                "event_records": len(self.events),
                "completion_records": len(self.completions),
                "backing_bytes": 0,
                "registrations": 0,
                "paths": 0,
                "waiting_io": 0,
                "generation_records": 0,
                "tombstones": 0,
            }
            usage_keys = {
                "backing_bytes": "backing_bytes",
                "registration_count": "registrations",
                "path_count": "paths",
                "waiting_io_count": "waiting_io",
                "generation_record_count": "generation_records",
                "tombstone_count": "tombstones",
            }
            for lun in self.luns.values():
                usage = lun.memory_usage()
                for source_key, target_key in usage_keys.items():
                    totals[target_key] += usage[source_key]
            return totals
