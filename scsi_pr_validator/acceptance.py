"""Top-level requirement acceptance report."""

from __future__ import annotations

from typing import Any

from .chaos import run_full_chaos
from .slo import run_slo_benchmark


def _check(
    checks: list[dict[str, Any]],
    check_id: str,
    label: str,
    ok: bool,
    evidence: Any,
) -> None:
    checks.append({"id": check_id, "label": label, "ok": bool(ok), "evidence": evidence})


def run_acceptance(profile: str = "standard") -> dict[str, Any]:
    if profile not in {"quick", "standard"}:
        raise ValueError(f"unknown profile: {profile}")
    if profile == "quick":
        requests = 3_600
        threads = 4
        cycles = 8
        delay_ms = 10
        slo_rounds = 1
    else:
        requests = 6_000
        threads = 4
        cycles = 12
        delay_ms = 20
        slo_rounds = 2

    chaos = run_full_chaos(command_delay_ms=delay_ms)
    slo = run_slo_benchmark(
        total_requests=requests,
        threads=threads,
        chaos_cycles=cycles,
        rounds=slo_rounds,
    )
    phases = {phase["name"]: phase for phase in chaos["phases"]}
    handoff_phase = phases["atomic-register-preempt-reset-readback"]
    handoff_details = handoff_phase["details"]
    old_path_phase = phases["recovered-old-path-and-key-reuse-fenced"]
    queue_phase = phases["queued-writes-after-registration-removal"]
    readback_phase = phases["atomic-readback-detects-order-race"]
    unaffected_before = phases["unaffected-lun-continues-before-handoff"]
    unaffected_after = phases["unaffected-lun-remains-available"]
    memory = chaos["memory_pressure"]
    legacy = chaos["legacy_reproduction"]
    randomized = chaos["randomized_campaign"]
    validation = chaos["validation"]

    checks: list[dict[str, Any]] = []
    _check(
        checks,
        "single-effective-owner",
        "同一 LUN/范围在每个稳定点只有一个有效所有者",
        validation["ok"]
        and validation["counts"]["effective_owner_scopes"] == 2
        and handoff_phase["ok"],
        {"validation_issues": validation["issues"], "counts": validation["counts"]},
    )
    _check(
        checks,
        "reused-key-does-not-restore-old-node",
        "旧键复用和旧路径恢复不能恢复旧节点权限",
        old_path_phase["ok"]
        and old_path_phase["details"]["stale_write_error_code"]
        in {
            "REGISTRATION_REMOVED",
            "REGISTRATION_FENCED",
            "STALE_RESERVATION_GENERATION",
            "PATH_FENCED",
        }
        and old_path_phase["details"]["old_reregister_error_code"]
        == "HANDOFF_GRANT_REQUIRED",
        old_path_phase["details"],
    )
    _check(
        checks,
        "preempted-io-explicitly-fails",
        "被抢占/注销节点的旧 I/O 全部明确失败且不写入新数据",
        bool(handoff_details["queued_io_explicitly_failed"])
        and all(item["error_code"] for item in handoff_details["queued_io_explicitly_failed"])
        and handoff_details["old_queue_ranges_remain_zero"]
        and queue_phase["ok"]
        and all(
            code == "REGISTRATION_REMOVED"
            for code in queue_phase["details"]["error_codes"]
        ),
        {
            "handoff_queue": handoff_details["queued_io_explicitly_failed"],
            "deregister_queue_codes": queue_phase["details"]["error_codes"],
        },
    )
    _check(
        checks,
        "atomic-control-single-result",
        "注册/抢占/释放/复位均为原子单一结果，失败回滚且无半状态",
        handoff_phase["ok"] and memory["checks"]["audit_ok_under_pressure"] and chaos["ok"],
        {
            "handoff_cutover_ms": handoff_details["cutover_ms"],
            "memory_checks": memory["checks"],
        },
    )
    _check(
        checks,
        "ordered-readback-fences-race",
        "原子读回和代次校验检测重置/预留读回顺序差异",
        readback_phase["ok"]
        and readback_phase["details"]["atomic_readback_consistent"]
        and bool(readback_phase["details"]["reordered_readback_issues"])
        and readback_phase["details"]["legacy_split_brain_reproduced"],
        readback_phase["details"],
    )
    _check(
        checks,
        "failover-within-5-seconds",
        "故障切换逻辑预算不超过 5 秒",
        handoff_details["within_five_seconds"]
        and handoff_details["cutover_ms"] <= 5000
        and slo["gates"]["failover_within_5_seconds"],
        {
            "logical_cutover_ms": handoff_details["cutover_ms"],
            "benchmark_cycle_max_ms": slo["protected_with_failover"]["failover_cycle_max_ms"],
        },
    )
    _check(
        checks,
        "throughput-at-least-75-percent",
        "受保护正常 I/O 吞吐不低于基线 75%",
        slo["gates"]["throughput_at_least_75_percent"],
        slo["ratios"],
    )
    _check(
        checks,
        "p99-increase-at-most-20-percent",
        "P99 延迟增幅不超过 20%",
        slo["gates"]["p99_increase_at_most_20_percent"],
        slo["ratios"],
    )
    _check(
        checks,
        "real-memory-caps",
        "注册者、路径、等待 I/O、代次记录和台账均有真实硬上限",
        memory["ok"] and all(memory["checks"].values()),
        memory["checks"],
    )
    _check(
        checks,
        "unaffected-lun-accessible",
        "未受影响 LUN 在切换前后持续正常访问",
        unaffected_before["ok"]
        and unaffected_after["ok"]
        and unaffected_before["details"]["readback_match"]
        and unaffected_after["details"]["audit_ok"],
        {
            "before": unaffected_before["details"],
            "after": unaffected_after["details"],
        },
    )
    _check(
        checks,
        "negative-control-reproduces-incident",
        "故意不安全的 key-only 对照复现全部事故病理",
        legacy["ok"] and legacy["pathology_count"] == 3,
        legacy["pathologies"],
    )
    _check(
        checks,
        "randomized-interleavings-safe",
        "随机交错下有效写成功、旧写全部拒绝且审计持续通过",
        randomized["ok"],
        {
            key: randomized[key]
            for key in ("rounds", "valid_commits", "stale_rejections")
        },
    )

    ok = chaos["ok"] and slo["ok"] and all(check["ok"] for check in checks)
    return {
        "ok": ok,
        "profile": profile,
        "checks": checks,
        "check_count": len(checks),
        "passed_check_count": sum(1 for check in checks if check["ok"]),
        "chaos": chaos,
        "slo": slo,
    }
