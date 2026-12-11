"""Command-line interface for the SCSI PR validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .acceptance import run_acceptance
from .chaos import run_full_chaos, run_memory_pressure
from .slo import run_slo_benchmark
from .unsafe import run_legacy_reproduction


def _write_json(path: str | None, report: dict[str, Any]) -> None:
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        print(f"wrote {output}")
    else:
        print(text, end="")


def _print_chaos_summary(report: dict[str, Any]) -> None:
    print("SCSI Persistent Reservation Validator")
    print(f"chaos ok: {report['ok']}  elapsed: {report['elapsed_seconds']}s")
    for phase in report["phases"]:
        status = "PASS" if phase["ok"] else "FAIL"
        print(f"  [{status}] {phase['name']} ({phase['elapsed_ms']}ms)")
        for issue in phase["issues"]:
            print(f"         - {issue}")
    handoff = next(
        phase["details"]
        for phase in report["phases"]
        if phase["name"] == "atomic-register-preempt-reset-readback"
    )
    print(
        f"  cutover logical: {handoff['cutover_ms']}ms "
        f"(deadline {handoff['deadline_ms']}ms); "
        f"owner={handoff['new_registration_id']} "
        f"reservation_epoch={handoff['new_reservation_epoch']} "
        f"reset_epoch={handoff['new_reset_epoch']}"
    )
    print(f"  validation issues: {len(report['validation']['issues'])}")
    print(f"  memory pressure: {report['memory_pressure']['ok']}")
    print(
        f"  randomized: {report['randomized_campaign']['valid_commits']} valid writes, "
        f"{report['randomized_campaign']['stale_rejections']} stale rejections"
    )
    print(
        "  legacy negative control reproduced: "
        f"{report['legacy_reproduction']['pathology_count']}/3"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scsi-pr-validator",
        description="Deterministic SCSI persistent-reservation failover validator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="run the canonical incident and print a summary")

    chaos_parser = subparsers.add_parser("chaos", help="run deterministic chaos campaign")
    chaos_parser.add_argument("--seed", type=int, default=80113)
    chaos_parser.add_argument("--delay-ms", type=int, default=20)
    chaos_parser.add_argument("--json", action="store_true")
    chaos_parser.add_argument("--output", help="write JSON report to this path")

    acceptance_parser = subparsers.add_parser("acceptance", help="run all requirement gates")
    acceptance_parser.add_argument("--profile", choices=("quick", "standard"), default="standard")
    acceptance_parser.add_argument("--strict", action="store_true")
    acceptance_parser.add_argument("--output", help="write JSON report to this path")

    benchmark_parser = subparsers.add_parser("benchmark", help="run throughput/P99 SLO benchmark")
    benchmark_parser.add_argument("--requests", type=int, default=6000)
    benchmark_parser.add_argument("--threads", type=int, default=4)
    benchmark_parser.add_argument("--cycles", type=int, default=12)
    benchmark_parser.add_argument("--rounds", type=int, default=3, help="paired benchmark rounds; pool P99 samples")
    benchmark_parser.add_argument("--json", action="store_true")
    benchmark_parser.add_argument("--output", help="write JSON report to this path")

    pressure_parser = subparsers.add_parser("pressure", help="run memory capacity pressure")
    pressure_parser.add_argument("--json", action="store_true")
    pressure_parser.add_argument("--output", help="write JSON report to this path")

    legacy_parser = subparsers.add_parser("legacy", help="run unsafe key-only negative control")
    legacy_parser.add_argument("--json", action="store_true")
    legacy_parser.add_argument("--output", help="write JSON report to this path")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        report = run_full_chaos()
        _print_chaos_summary(report)
        return 0 if report["ok"] else 1

    if args.command == "chaos":
        report = run_full_chaos(seed=args.seed, command_delay_ms=args.delay_ms)
        if args.json or args.output:
            _write_json(args.output, report)
        else:
            _print_chaos_summary(report)
        return 0 if report["ok"] else 1

    if args.command == "acceptance":
        report = run_acceptance(profile=args.profile)
        if args.output or not sys.stdout.isatty():
            _write_json(args.output, report)
        else:
            print(f"acceptance ok: {report['ok']} ({report['passed_check_count']}/{report['check_count']} checks)")
            for check in report["checks"]:
                print(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['id']}: {check['label']}")
            print(f"throughput ratio={report['slo']['ratios']['throughput_protected_over_baseline']}")
            print(f"P99 ratio={report['slo']['ratios']['p99_protected_over_baseline']}")
        if args.strict and not report["ok"]:
            return 1
        return 0

    if args.command == "benchmark":
        report = run_slo_benchmark(
            total_requests=args.requests,
            threads=args.threads,
            chaos_cycles=args.cycles,
            rounds=args.rounds,
        )
        if args.json or args.output:
            _write_json(args.output, report)
        else:
            print(json.dumps(report["ratios"], ensure_ascii=False, indent=2))
            print(json.dumps(report["gates"], ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    if args.command == "pressure":
        report = run_memory_pressure()
        if args.json or args.output:
            _write_json(args.output, report)
        else:
            print(json.dumps(report["checks"], ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    if args.command == "legacy":
        report = run_legacy_reproduction()
        if args.json or args.output:
            _write_json(args.output, report)
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
