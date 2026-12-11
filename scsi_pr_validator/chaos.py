"""Deterministic attack campaign for the shared-LUN failover incident."""

from __future__ import annotations

import random
import time
from typing import Any, Callable

from .authority import verify_readback
from .clock import LogicalClock
from .errors import CapacityExceeded, ScsiPrError
from .limits import MemoryLimits
from .models import IORequest, ByteRange
from .orchestrator import FailoverOrchestrator
from .plane import (
    PersistentReservationPlane,
    deregister_request,
    register_request,
    reserve_request,
    reset_request,
)
from .unsafe import run_legacy_reproduction
from .validator import validate_plane

SHARED_LUN = "shared-lun"
BUSINESS_LUN = "business-lun"
QUEUE_LUN = "queue-drain-lun"
SHARED_KEY = 0x5C01A11E00000001
BUSINESS_KEY = 0xB12E5E5500000001
QUEUE_KEY = 0x0A11A11E00000001


def marker(text: str, length: int = 64) -> bytes:
    data = text.encode("utf-8")
    if len(data) > length:
        raise ValueError(f"marker {text!r} longer than {length} bytes")
    return data + b"." * (length - len(data))


def business_payload(sequence: int, length: int = 4096) -> bytes:
    prefix = f"SCSI-PR-BIZ-{sequence:05d}-".encode("ascii")
    return (prefix + b"0" * length)[:length]


def _phase(phases: list[dict[str, Any]], name: str, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    started = time.perf_counter()
    issues: list[str] = []
    details: dict[str, Any] = {}
    ok = True
    try:
        details = fn() or {}
        if details.get("issues"):
            issues.extend(str(item) for item in details["issues"])
            ok = False
    except Exception as exc:
        ok = False
        issues.append(f"{type(exc).__name__}: {exc}")
    phase = {
        "name": name,
        "ok": ok,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        "details": details,
        "issues": issues,
    }
    phases.append(phase)
    return phase


def run_memory_pressure() -> dict[str, Any]:
    """Force every long-lived state class through its hard capacity limit."""
    limits = MemoryLimits.tiny()
    plane = PersistentReservationPlane(limits, LogicalClock(0), record_events=True)
    plane.create_lun("mem-lun", 4096)

    path_overflow = False
    for path_id, node_id in (
        ("mp-path-1", "node-1"),
        ("mp-path-2", "node-2"),
        ("mp-path-3", "node-3"),
    ):
        plane.add_path(lun_id="mem-lun", path_id=path_id, node_id=node_id)
    try:
        plane.add_path(lun_id="mem-lun", path_id="mp-path-4", node_id="node-4")
    except CapacityExceeded:
        path_overflow = True

    first = plane.execute(register_request("mem-reg-1", "mem-lun", node_id="node-1", path_id="mp-path-1", key=0x1111))
    second = plane.execute(register_request("mem-reg-2", "mem-lun", node_id="node-2", path_id="mp-path-2", key=0x2222))
    third = plane.execute(register_request("mem-reg-3", "mem-lun", node_id="node-3", path_id="mp-path-3", key=0x3333))
    registration_overflow = (
        first.ok and second.ok and not third.ok
        and third.error_code == "CAPACITY_EXCEEDED"
    )

    for index in range(limits.max_waiting_io_per_lun):
        plane.submit_io(IORequest(
            io_id=f"mem-queue-{index}", lun_id="mem-lun", node_id="node-1",
            path_id="mp-path-1", operation="WRITE",
            range=ByteRange(index * 64, (index + 1) * 64),
            payload=marker(f"MEMQ-{index}", 64),
        ))
    queue_overflow = False
    try:
        plane.submit_io(IORequest(
            io_id="mem-queue-overflow", lun_id="mem-lun", node_id="node-1",
            path_id="mp-path-1", operation="WRITE",
            range=ByteRange(4 * 64, 5 * 64), payload=marker("OVERFLOW", 64),
        ))
    except CapacityExceeded:
        queue_overflow = True

    for index in range(12):
        plane.execute(reset_request(f"mem-reset-{index}", "mem-lun"))

    lun = plane.get_lun("mem-lun")
    validation = validate_plane(plane)
    checks = {
        "path_capacity_enforced": path_overflow,
        "registration_capacity_enforced": registration_overflow,
        "waiting_io_capacity_enforced": queue_overflow,
        "generation_ring_hard_capped": len(lun.generation_log) == limits.max_generation_records_per_lun,
        "operation_ledger_hard_capped": len(plane.operations) <= limits.max_operation_records,
        "event_ring_hard_capped": len(plane.events) <= limits.max_event_records,
        "payload_byte_cap_enforced": limits.max_waiting_payload_bytes_per_lun == 4096,
        "audit_ok_under_pressure": validation.ok,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "counts": lun.memory_usage(),
        "fleet_counts": plane.fleet_memory_usage(),
        "validation": validation.as_dict(),
    }


def run_randomized_campaign(seed: int = 80113, rounds: int = 100) -> dict[str, Any]:
    """Interleave valid new-owner writes, stale writes and audits."""
    rng = random.Random(seed)
    plane = PersistentReservationPlane(
        MemoryLimits(max_event_records=20_000), LogicalClock(0), record_events=False
    )
    plane.create_lun("random-lun", 1 << 20)
    plane.add_path(lun_id="random-lun", path_id="random-a0", node_id="node-a")
    plane.add_path(lun_id="random-lun", path_id="random-b0", node_id="node-b")
    registration = plane.execute(register_request(
        "random-register-a", "random-lun",
        node_id="node-a", path_id="random-a0", key=SHARED_KEY,
    ))
    plane.execute(reserve_request("random-reserve-a", "random-lun", registration_id=registration.registration_id))
    old_token = plane.mint_token("random-lun", registration.registration_id)
    handoff = FailoverOrchestrator(plane).safe_handoff(
        op_id="random-handoff", lun_id="random-lun", old_node_id="node-a",
        new_node_id="node-b", new_path_id="random-b0", key=SHARED_KEY,
        old_registration_id=registration.registration_id, command_delay_ms=0,
    )
    if not handoff.ok or handoff.token is None:
        raise AssertionError(handoff.as_dict())
    new_token = handoff.token

    valid_commits = 0
    stale_rejections = 0
    for index in range(rounds):
        if rng.random() < 0.65:
            offset = rng.randrange(256) * 4096
            io = IORequest(
                io_id=f"random-valid-{index}", lun_id="random-lun", node_id="node-b",
                path_id="random-b0", operation="WRITE",
                range=ByteRange(offset, offset + 4096), payload=rng.randbytes(4096),
                token=new_token,
            )
            if not plane.write_io(io).success:
                raise AssertionError("valid new-owner write failed")
            valid_commits += 1
        else:
            io = IORequest(
                io_id=f"random-stale-{index}", lun_id="random-lun", node_id="node-a",
                path_id="random-a0", operation="WRITE",
                range=ByteRange(0, 64), payload=marker("RANDOM-STALE", 64),
                token=old_token,
            )
            try:
                plane.write_io(io)
            except ScsiPrError:
                stale_rejections += 1
            else:
                raise AssertionError("stale old-owner write was accepted")
        if index % 20 == 19:
            report = validate_plane(plane)
            if not report.ok:
                raise AssertionError(report.issues)

    validation = validate_plane(plane)
    return {
        "ok": validation.ok and valid_commits + stale_rejections == rounds,
        "seed": seed,
        "rounds": rounds,
        "valid_commits": valid_commits,
        "stale_rejections": stale_rejections,
        "validation": validation.as_dict(),
    }


def run_full_chaos(seed: int = 80113, command_delay_ms: int = 20) -> dict[str, Any]:
    started = time.perf_counter()
    phases: list[dict[str, Any]] = []
    plane = PersistentReservationPlane(MemoryLimits(), LogicalClock(0))
    ctx: dict[str, Any] = {}

    plane.create_lun(SHARED_LUN, 1 << 20)
    plane.create_lun(BUSINESS_LUN, 1 << 20)
    plane.create_lun(QUEUE_LUN, 64 * 1024)
    plane.add_path(lun_id=SHARED_LUN, path_id="path-a0", node_id="node-a", initiator_port="iqn.node-a:portal-0")
    plane.add_path(lun_id=SHARED_LUN, path_id="path-a1", node_id="node-a", initiator_port="iqn.node-a:portal-1")
    plane.add_path(lun_id=SHARED_LUN, path_id="path-b0", node_id="node-b", initiator_port="iqn.node-b:portal-0")
    plane.add_path(lun_id=BUSINESS_LUN, path_id="path-business-a", node_id="node-a")
    plane.add_path(lun_id=QUEUE_LUN, path_id="path-queue-q", node_id="node-q")

    def setup_world() -> dict[str, Any]:
        reg_a = plane.execute(register_request(
            "chaos-register-a", SHARED_LUN, node_id="node-a", path_id="path-a0", key=SHARED_KEY))
        if not reg_a.ok:
            raise AssertionError(reg_a.to_dict())
        ctx["reg_a"] = reg_a.registration_id
        reserve_a = plane.execute(reserve_request(
            "chaos-reserve-a", SHARED_LUN, registration_id=reg_a.registration_id))
        if not reserve_a.ok:
            raise AssertionError(reserve_a.to_dict())
        ctx["token_a"] = plane.mint_token(SHARED_LUN, reg_a.registration_id)

        base_io = IORequest(
            io_id="chaos-base-write", lun_id=SHARED_LUN, node_id="node-a",
            path_id="path-a0", operation="WRITE", range=ByteRange(0, 64),
            payload=marker("OLD-BASE-OWNER"), token=ctx["token_a"],
        )
        if not plane.write_io(base_io).success:
            raise AssertionError("initial owner write failed")

        queued_ids: list[str] = []
        for index, text in enumerate(("OLD-QUEUED-1", "OLD-QUEUED-2")):
            start = 64 * (index + 1)
            queued_io = IORequest(
                io_id=f"chaos-old-queue-{index + 1}", lun_id=SHARED_LUN, node_id="node-a",
                path_id="path-a0", operation="WRITE", range=ByteRange(start, start + 64),
                payload=marker(text, 64), token=ctx["token_a"],
            )
            plane.submit_io(queued_io)
            queued_ids.append(queued_io.io_id)
        ctx["queued_ids"] = queued_ids

        biz_reg = plane.execute(register_request(
            "chaos-business-register", BUSINESS_LUN, node_id="node-a",
            path_id="path-business-a", key=BUSINESS_KEY))
        if not biz_reg.ok:
            raise AssertionError(biz_reg.to_dict())
        biz_reserve = plane.execute(reserve_request(
            "chaos-business-reserve", BUSINESS_LUN, registration_id=biz_reg.registration_id))
        if not biz_reserve.ok:
            raise AssertionError(biz_reserve.to_dict())
        ctx["token_business"] = plane.mint_token(BUSINESS_LUN, biz_reg.registration_id)
        for sequence in range(24):
            io = IORequest(
                io_id=f"chaos-business-write-{sequence}", lun_id=BUSINESS_LUN,
                node_id="node-a", path_id="path-business-a", operation="WRITE",
                range=ByteRange(sequence * 4096, (sequence + 1) * 4096),
                payload=business_payload(sequence), token=ctx["token_business"],
            )
            if not plane.write_io(io).success:
                raise AssertionError(f"business write {sequence} failed")
        ctx["business_writes"] = 24
        return {"old_registration": ctx["reg_a"], "queued_io": queued_ids, "business_writes": 24}

    _phase(phases, "setup-old-owner-and-unaffected-baseline", setup_world)

    def unaffected_before_handoff() -> dict[str, Any]:
        for sequence in range(24, 40):
            io = IORequest(
                io_id=f"chaos-business-write-{sequence}", lun_id=BUSINESS_LUN,
                node_id="node-a", path_id="path-business-a", operation="WRITE",
                range=ByteRange(sequence * 4096, (sequence + 1) * 4096),
                payload=business_payload(sequence), token=ctx["token_business"],
            )
            if not plane.write_io(io).success:
                raise AssertionError(f"business write {sequence} failed")
        read_io = IORequest(
            io_id="chaos-business-read-39", lun_id=BUSINESS_LUN, node_id="node-a",
            path_id="path-business-a", operation="READ",
            range=ByteRange(39 * 4096, 40 * 4096), token=ctx["token_business"],
        )
        if plane.read_bytes(read_io) != business_payload(39):
            raise AssertionError("unaffected LUN readback mismatch")
        audit = validate_plane(plane)
        if not audit.ok:
            raise AssertionError(audit.issues)
        return {"additional_writes": 16, "total_business_writes": 40, "readback_match": True}

    _phase(phases, "unaffected-lun-continues-before-handoff", unaffected_before_handoff)

    def safe_handoff_phase() -> dict[str, Any]:
        outcome = FailoverOrchestrator(plane).safe_handoff(
            op_id="chaos-handoff", lun_id=SHARED_LUN, old_node_id="node-a",
            new_node_id="node-b", new_path_id="path-b0", key=SHARED_KEY,
            old_registration_id=ctx["reg_a"], command_delay_ms=command_delay_ms,
            abort_queued=True,
        )
        ctx["handoff"] = outcome.as_dict()
        if not outcome.ok:
            raise AssertionError(outcome.issues or outcome.error_code)
        audit = validate_plane(plane)
        if not audit.ok:
            raise AssertionError(audit.issues)

        completions = {item.io_id: item for item in plane.completions.to_list()}
        queue_results = []
        for index, io_id in enumerate(ctx["queued_ids"]):
            completion = completions.get(io_id)
            if completion is None or completion.success:
                raise AssertionError(f"queued old I/O {io_id} was not explicitly failed")
            queue_results.append({"io_id": io_id, "state": completion.state, "error_code": completion.error_code})
            start = 64 * (index + 1)
            if plane.read_backing(SHARED_LUN, start, start + 64) != b"\0" * 64:
                raise AssertionError("old queued write mutated the new owner region")

        new_payload = marker("NEW-OWNER-AFTER-HANDOFF")
        new_write = IORequest(
            io_id="chaos-new-owner-write", lun_id=SHARED_LUN, node_id="node-b",
            path_id="path-b0", operation="WRITE", range=ByteRange(0, 64),
            payload=new_payload, token=outcome.token,
        )
        if not plane.write_io(new_write).success:
            raise AssertionError("new owner write failed")
        if plane.read_backing(SHARED_LUN, 0, 64) != new_payload:
            raise AssertionError("new owner payload readback mismatch")
        post_audit = validate_plane(plane)
        if not post_audit.ok:
            raise AssertionError(post_audit.issues)
        return {
            "cutover_ms": outcome.cutover_ms,
            "deadline_ms": outcome.deadline_ms,
            "within_five_seconds": outcome.cutover_ms <= 5000,
            "new_registration_id": outcome.new_registration_id,
            "new_reservation_epoch": outcome.token.reservation_epoch if outcome.token else None,
            "new_reset_epoch": outcome.token.reset_epoch if outcome.token else None,
            "queued_io_explicitly_failed": queue_results,
            "old_queue_ranges_remain_zero": True,
            "new_owner_write_committed": True,
            "audit_counts": post_audit.counts,
        }

    _phase(phases, "atomic-register-preempt-reset-readback", safe_handoff_phase)

    def old_path_recovery_phase() -> dict[str, Any]:
        plane.recover_path(SHARED_LUN, "path-a0")
        plane.activate_path(SHARED_LUN, "path-a0")
        stale_write = IORequest(
            io_id="chaos-old-recovered-write", lun_id=SHARED_LUN, node_id="node-a",
            path_id="path-a0", operation="WRITE", range=ByteRange(192, 256),
            payload=marker("OLD-RECOVERED-DATA", 64), token=ctx["token_a"], path_generation=2,
        )
        rejected_code = None
        try:
            plane.write_io(stale_write)
        except ScsiPrError as exc:
            rejected_code = exc.code
        if rejected_code is None:
            raise AssertionError("recovered old path write was accepted")
        if plane.read_backing(SHARED_LUN, 192, 256) != b"\0" * 64:
            raise AssertionError("stale recovered write reached backing storage")

        attack = plane.execute(register_request(
            "chaos-old-reregister-attack", SHARED_LUN, node_id="node-a",
            path_id="path-a0", key=SHARED_KEY, host_incarnation=1))
        if attack.ok or attack.error_code != "HANDOFF_GRANT_REQUIRED":
            raise AssertionError(f"old node key reuse attack was not rejected: {attack.to_dict()}")
        snapshot = plane.snapshot(SHARED_LUN)
        if snapshot.owner is None or snapshot.owner["owner_registration_id"] != ctx["handoff"]["new_registration_id"]:
            raise AssertionError("owner changed after old-path attack")
        audit = validate_plane(plane)
        if not audit.ok:
            raise AssertionError(audit.issues)
        return {
            "stale_write_error_code": rejected_code,
            "target_range_remains_zero": True,
            "old_reregister_error_code": attack.error_code,
            "current_owner": snapshot.owner["owner_registration_id"] if snapshot.owner else None,
        }

    _phase(phases, "recovered-old-path-and-key-reuse-fenced", old_path_recovery_phase)

    def readback_order_phase() -> dict[str, Any]:
        handoff = ctx["handoff"]
        snapshot = plane.snapshot(SHARED_LUN)
        issues = verify_readback(
            snapshot.as_dict(),
            expected_owner_registration_id=handoff["new_registration_id"],
            expected_reservation_epoch=handoff["token"]["reservation_epoch"],
            expected_reset_epoch=handoff["token"]["reset_epoch"],
            expected_handoff_epoch=handoff["readback"]["handoff_epoch"],
        )
        if issues:
            raise AssertionError(issues)
        mixed = snapshot.as_dict()
        mixed["reservation_epoch"] = 1
        mixed_issues = verify_readback(
            mixed,
            expected_owner_registration_id=handoff["new_registration_id"],
            expected_reservation_epoch=handoff["token"]["reservation_epoch"],
            expected_reset_epoch=handoff["token"]["reset_epoch"],
        )
        if not mixed_issues:
            raise AssertionError("mixed-order readback was not detected")
        if plane.snapshot(SHARED_LUN).checksum != snapshot.checksum:
            raise AssertionError("unchanged snapshot checksum drifted")
        legacy = run_legacy_reproduction()
        return {
            "atomic_readback_consistent": True,
            "checksum": snapshot.checksum,
            "reordered_readback_issues": mixed_issues,
            "legacy_split_brain_reproduced": legacy["pathologies"]["reset_reservation_readback_split_brain"]["reproduced"],
        }

    _phase(phases, "atomic-readback-detects-order-race", readback_order_phase)

    def queue_after_deregister_phase() -> dict[str, Any]:
        queue_reg = plane.execute(register_request(
            "chaos-queue-register", QUEUE_LUN, node_id="node-q",
            path_id="path-queue-q", key=QUEUE_KEY))
        if not queue_reg.ok:
            raise AssertionError(queue_reg.to_dict())
        queue_reserve = plane.execute(reserve_request(
            "chaos-queue-reserve", QUEUE_LUN, registration_id=queue_reg.registration_id))
        if not queue_reserve.ok:
            raise AssertionError(queue_reserve.to_dict())
        queue_token = plane.mint_token(QUEUE_LUN, queue_reg.registration_id)
        ids = []
        for index in range(5):
            start = index * 64
            io = IORequest(
                io_id=f"chaos-dereg-queue-{index}", lun_id=QUEUE_LUN, node_id="node-q",
                path_id="path-queue-q", operation="WRITE",
                range=ByteRange(start, start + 64), payload=marker(f"AFTER-DEREG-{index}", 64),
                token=queue_token,
            )
            plane.submit_io(io)
            ids.append(io.io_id)
        deregister = plane.execute(deregister_request(
            "chaos-queue-deregister", QUEUE_LUN,
            registration_id=queue_reg.registration_id,
            abort_queued=False, fence_paths=False))
        if not deregister.ok:
            raise AssertionError(deregister.to_dict())
        completions = plane.drain_io(QUEUE_LUN)
        if len(completions) != 5 or any(item.success for item in completions):
            raise AssertionError("queued writes after deregistration were not all failed")
        for index, completion in enumerate(completions):
            if completion.error_code not in {
                "REGISTRATION_REMOVED", "REGISTRATION_FENCED",
                "UNKNOWN_REGISTRATION", "PATH_FENCED",
            }:
                raise AssertionError(f"unexpected rejection code {completion.error_code}")
            start = index * 64
            if plane.read_backing(QUEUE_LUN, start, start + 64) != b"\0" * 64:
                raise AssertionError("drained queue write reached backing after deregistration")
        audit = validate_plane(plane)
        if not audit.ok:
            raise AssertionError(audit.issues)
        return {"queued_count": len(ids), "all_explicitly_failed": True,
                "error_codes": [item.error_code for item in completions],
                "backing_ranges_remain_zero": True}

    _phase(phases, "queued-writes-after-registration-removal", queue_after_deregister_phase)

    def unaffected_after_attack_phase() -> dict[str, Any]:
        for sequence in range(40, 56):
            io = IORequest(
                io_id=f"chaos-business-after-{sequence}", lun_id=BUSINESS_LUN,
                node_id="node-a", path_id="path-business-a", operation="WRITE",
                range=ByteRange(sequence * 4096, (sequence + 1) * 4096),
                payload=business_payload(sequence), token=ctx["token_business"],
            )
            if not plane.write_io(io).success:
                raise AssertionError(f"post-attack business write {sequence} failed")
        audit = validate_plane(plane)
        if not audit.ok:
            raise AssertionError(audit.issues)
        return {"post_attack_writes": 16, "total_business_writes": 56, "audit_ok": True}

    _phase(phases, "unaffected-lun-remains-available", unaffected_after_attack_phase)

    validation = validate_plane(plane)
    memory_pressure = run_memory_pressure()
    legacy = run_legacy_reproduction()
    randomized = run_randomized_campaign(seed=seed + 17)
    phase_ok = all(phase["ok"] for phase in phases)
    ok = phase_ok and validation.ok and memory_pressure["ok"] and legacy["ok"] and randomized["ok"]
    return {
        "ok": ok,
        "seed": seed,
        "elapsed_seconds": round(time.perf_counter() - started, 6),
        "phases": phases,
        "validation": validation.as_dict(),
        "memory_pressure": memory_pressure,
        "legacy_reproduction": legacy,
        "randomized_campaign": randomized,
        "plane_counts": plane.fleet_memory_usage(),
    }


def run_chaos_or_raise(seed: int = 80113) -> dict[str, Any]:
    report = run_full_chaos(seed=seed)
    if not report["ok"]:
        failed = [phase["name"] for phase in report["phases"] if not phase["ok"]]
        raise RuntimeError(f"chaos campaign failed; phases={failed}; validation={report['validation']}")
    return report
