"""Throughput, P99 and failover-deadline benchmark for the validator plane."""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass
from typing import Any

from .limits import MemoryLimits
from .models import IORequest, ByteRange
from .orchestrator import FailoverOrchestrator
from .plane import PersistentReservationPlane, register_request, reserve_request


@dataclass(frozen=True)
class SLOThresholds:
    min_throughput_ratio: float = 0.75
    max_p99_ratio: float = 1.20
    failover_deadline_ms: float = 5_000.0


class LatencyMetrics:
    def __init__(self) -> None:
        self._samples_ms: list[float] = []
        self._lock = threading.Lock()

    def record(self, latency_seconds: float) -> None:
        with self._lock:
            self._samples_ms.append(latency_seconds * 1000.0)

    def samples(self) -> list[float]:
        with self._lock:
            return list(self._samples_ms)

    @staticmethod
    def _percentile(sorted_values: list[float], percentile: float) -> float:
        if not sorted_values:
            return 0.0
        index = min(
            len(sorted_values) - 1,
            int(round((percentile / 100.0) * (len(sorted_values) - 1))),
        )
        return sorted_values[index]

    def summary(self) -> dict[str, float | int]:
        return self.summarize(self.samples())

    @staticmethod
    def summarize(values: list[float]) -> dict[str, float | int]:
        ordered = sorted(values)
        if not ordered:
            return {"count": 0, "p50_ms": 0.0, "p99_ms": 0.0, "p999_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
        return {
            "count": len(ordered),
            "p50_ms": round(LatencyMetrics._percentile(ordered, 50), 6),
            "p99_ms": round(LatencyMetrics._percentile(ordered, 99), 6),
            "p999_ms": round(LatencyMetrics._percentile(ordered, 99.9), 6),
            "max_ms": round(ordered[-1], 6),
            "mean_ms": round(sum(ordered) / len(ordered), 6),
        }


def _bench_limits() -> MemoryLimits:
    return MemoryLimits(
        max_luns=10_000,
        max_registrations_per_lun=8,
        max_paths_per_lun=8,
        max_waiting_io_per_lun=4_096,
        max_waiting_payload_bytes_per_lun=64 * 1024 * 1024,
        max_operation_records=100_000,
        max_event_records=100_000,
        max_handoff_grants=10_000,
    )


def _run_workload(
    *,
    requests_per_thread: int,
    threads: int,
    protected: bool,
    chaos_cycles: int,
) -> dict[str, Any]:
    plane = PersistentReservationPlane(_bench_limits(), record_events=False)
    plane.create_lun("slo-data-lun", 1 << 20)
    plane.add_path(lun_id="slo-data-lun", path_id="slo-data-path", node_id="slo-worker-node")
    registration = plane.execute(
        register_request(
            "slo-data-register", "slo-data-lun",
            node_id="slo-worker-node", path_id="slo-data-path", key=0x510A000000000001,
        )
    )
    if not registration.ok:
        raise RuntimeError(registration.to_dict())
    reserve = plane.execute(
        reserve_request("slo-data-reserve", "slo-data-lun", registration_id=registration.registration_id)
    )
    if not reserve.ok:
        raise RuntimeError(reserve.to_dict())
    token = plane.mint_token("slo-data-lun", registration.registration_id)
    payload = b"P" * 4096
    warmup_io = IORequest(
        io_id="slo-warmup-write",
        lun_id="slo-data-lun",
        node_id="slo-worker-node",
        path_id="slo-data-path",
        operation="WRITE",
        range=ByteRange(0, 4096),
        payload=payload,
        token=token,
    )
    for _ in range(64):
        plane.write_io(warmup_io)

    latency = LatencyMetrics()
    counts = [0] * threads
    errors: list[BaseException] = []
    error_lock = threading.Lock()
    barrier = threading.Barrier(threads + 1)
    stop_chaos = threading.Event()
    cycle_samples_ms: list[float] = []
    cycle_count = 0
    cycle_lock = threading.Lock()

    def chaos_loop() -> None:
        nonlocal cycle_count
        orchestrator = FailoverOrchestrator(plane)
        cycle = 0
        while not stop_chaos.is_set() and cycle < chaos_cycles:
            lun_id = f"slo-failover-lun-{cycle}"
            started = time.perf_counter()
            try:
                plane.create_lun(lun_id, 64 * 1024)
                plane.add_path(lun_id=lun_id, path_id="slo-chaos-a", node_id="node-a")
                plane.add_path(lun_id=lun_id, path_id="slo-chaos-b", node_id="node-b")
                key = 0x5C01000000000000 | (cycle + 1)
                old = plane.execute(register_request(
                    f"slo-chaos-reg-a-{cycle}", lun_id,
                    node_id="node-a", path_id="slo-chaos-a", key=key))
                if not old.ok:
                    raise RuntimeError(old.to_dict())
                plane.execute(reserve_request(
                    f"slo-chaos-res-a-{cycle}", lun_id, registration_id=old.registration_id))
                outcome = orchestrator.safe_handoff(
                    op_id=f"slo-chaos-handoff-{cycle}",
                    lun_id=lun_id,
                    old_node_id="node-a",
                    new_node_id="node-b",
                    new_path_id="slo-chaos-b",
                    key=key,
                    old_registration_id=old.registration_id,
                    command_delay_ms=0,
                    abort_queued=False,
                )
                if not outcome.ok:
                    raise RuntimeError(outcome.as_dict())
                cycle_samples_ms.append((time.perf_counter() - started) * 1000.0)
                with cycle_lock:
                    cycle_count += 1
            except BaseException as exc:  # propagated to benchmark caller
                with error_lock:
                    errors.append(exc)
                stop_chaos.set()
                return
            cycle += 1
            stop_chaos.wait(0.001)

    chaos_thread: threading.Thread | None = None
    if protected:
        chaos_thread = threading.Thread(target=chaos_loop, name="slo-failover", daemon=True)
        chaos_thread.start()

    def worker(thread_id: int) -> None:
        barrier.wait()
        try:
            for iteration in range(requests_per_thread):
                io = IORequest(
                    io_id=f"slo-write-{thread_id}-{iteration}",
                    lun_id="slo-data-lun",
                    node_id="slo-worker-node",
                    path_id="slo-data-path",
                    operation="WRITE",
                    range=ByteRange(0, 4096),
                    payload=payload,
                    token=token,
                )
                started = time.perf_counter()
                completion = plane.write_io(io)
                latency.record(time.perf_counter() - started)
                if not completion.success:
                    raise RuntimeError(completion.as_dict())
                counts[thread_id] += 1
        except BaseException as exc:
            with error_lock:
                errors.append(exc)

    workers = [threading.Thread(target=worker, args=(index,), name=f"slo-worker-{index}", daemon=True)
               for index in range(threads)]
    for worker_thread in workers:
        worker_thread.start()
    barrier.wait()
    wall_started = time.perf_counter()
    for worker_thread in workers:
        worker_thread.join()
    elapsed = time.perf_counter() - wall_started
    stop_chaos.set()
    if chaos_thread is not None:
        chaos_thread.join(timeout=10.0)
    if errors:
        raise RuntimeError(f"SLO workload failed: {errors[0]!r}") from errors[0]

    completed = sum(counts)
    sorted_cycles = sorted(cycle_samples_ms)
    cycle_p99 = LatencyMetrics._percentile(sorted_cycles, 99)
    return {
        "completed_writes": completed,
        "elapsed_seconds": round(elapsed, 6),
        "throughput_writes_per_second": round(completed / elapsed if elapsed else 0.0, 2),
        "latency": latency.summary(),
        "latency_samples_ms": latency.samples(),
        "failover_cycles": cycle_count,
        "failover_cycle_max_ms": round(max(cycle_samples_ms, default=0.0), 6),
        "failover_cycle_p99_ms": round(cycle_p99, 6),
        "plane_counts": plane.fleet_memory_usage(),
    }


def run_slo_benchmark(
    *,
    total_requests: int = 6_000,
    threads: int = 4,
    chaos_cycles: int = 12,
    rounds: int = 1,
    thresholds: SLOThresholds | None = None,
) -> dict[str, Any]:
    if total_requests < threads:
        raise ValueError("total_requests must be at least threads")
    if rounds < 1:
        raise ValueError("rounds must be positive")
    threshold = thresholds or SLOThresholds()
    per_thread = total_requests // threads
    effective_total = per_thread * threads

    round_reports: list[dict[str, Any]] = []
    baseline_runs: list[dict[str, Any]] = []
    protected_runs: list[dict[str, Any]] = []
    for round_index in range(rounds):
        baseline = _run_workload(
            requests_per_thread=per_thread,
            threads=threads,
            protected=False,
            chaos_cycles=0,
        )
        protected = _run_workload(
            requests_per_thread=per_thread,
            threads=threads,
            protected=True,
            chaos_cycles=chaos_cycles,
        )
        baseline_runs.append(baseline)
        protected_runs.append(protected)
        round_throughput_ratio = (
            protected["throughput_writes_per_second"]
            / baseline["throughput_writes_per_second"]
            if baseline["throughput_writes_per_second"] else 0.0
        )
        round_p99_ratio = (
            float(protected["latency"]["p99_ms"]) / float(baseline["latency"]["p99_ms"])
            if float(baseline["latency"]["p99_ms"]) > 0 else 0.0
        )
        round_reports.append({
            "round": round_index + 1,
            "baseline_throughput_writes_per_second": baseline["throughput_writes_per_second"],
            "protected_throughput_writes_per_second": protected["throughput_writes_per_second"],
            "baseline_p99_ms": baseline["latency"]["p99_ms"],
            "protected_p99_ms": protected["latency"]["p99_ms"],
            "throughput_ratio": round(round_throughput_ratio, 4),
            "p99_ratio": round(round_p99_ratio, 4),
            "failover_cycle_max_ms": protected["failover_cycle_max_ms"],
        })

    baseline = _aggregate_workload_runs(baseline_runs)
    protected = _aggregate_workload_runs(protected_runs)
    throughput_ratio = (
        protected["throughput_writes_per_second"] / baseline["throughput_writes_per_second"]
        if baseline["throughput_writes_per_second"] else 0.0
    )
    baseline_p99 = float(baseline["latency"]["p99_ms"])
    protected_p99 = float(protected["latency"]["p99_ms"])
    p99_ratio = protected_p99 / baseline_p99 if baseline_p99 > 0 else 0.0
    failover_ok = protected["failover_cycle_max_ms"] <= threshold.failover_deadline_ms
    all_cycles_completed = all(run["failover_cycles"] == chaos_cycles for run in protected_runs)
    ok = (
        throughput_ratio >= threshold.min_throughput_ratio
        and p99_ratio <= threshold.max_p99_ratio
        and failover_ok
        and all_cycles_completed
    )
    return {
        "ok": ok,
        "parameters": {
            "requested_total_requests": total_requests,
            "effective_total_requests": effective_total,
            "requests_per_thread": per_thread,
            "threads": threads,
            "chaos_cycles": chaos_cycles,
            "rounds": rounds,
        },
        "thresholds": asdict(threshold),
        "baseline": baseline,
        "protected_with_failover": protected,
        "rounds": round_reports,
        "ratios": {
            "throughput_protected_over_baseline": round(throughput_ratio, 4),
            "p99_protected_over_baseline": round(p99_ratio, 4),
        },
        "gates": {
            "throughput_at_least_75_percent": throughput_ratio >= threshold.min_throughput_ratio,
            "p99_increase_at_most_20_percent": p99_ratio <= threshold.max_p99_ratio,
            "failover_within_5_seconds": failover_ok,
            "all_failover_cycles_completed": all_cycles_completed,
        },
    }


def _aggregate_workload_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    samples: list[float] = []
    completed = 0
    elapsed = 0.0
    cycle_samples: list[float] = []
    cycle_count = 0
    plane_counts: dict[str, int] = {}
    for run in runs:
        samples.extend(run.get("latency_samples_ms", []))
        completed += int(run["completed_writes"])
        elapsed += float(run["elapsed_seconds"])
        cycle_samples.append(float(run["failover_cycle_max_ms"]))
        cycle_count += int(run["failover_cycles"])
        for key, value in run.get("plane_counts", {}).items():
            plane_counts[key] = plane_counts.get(key, 0) + int(value)
    return {
        "completed_writes": completed,
        "elapsed_seconds": round(elapsed, 6),
        "throughput_writes_per_second": round(completed / elapsed if elapsed else 0.0, 2),
        "latency": LatencyMetrics.summarize(samples),
        "failover_cycles": cycle_count,
        "failover_cycle_max_ms": round(max(cycle_samples, default=0.0), 6),
        "failover_cycle_p99_ms": 0.0,
        "plane_counts": plane_counts,
        "round_count": len(runs),
    }
