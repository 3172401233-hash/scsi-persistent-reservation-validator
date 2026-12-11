#!/usr/bin/env python3
"""Root entry point for the SCSI persistent-reservation validator."""

from __future__ import annotations

import json
import sys

from scsi_pr_validator.acceptance import run_acceptance


def main() -> int:
    report = run_acceptance(profile="standard")
    summary = {
        "ok": report["ok"],
        "profile": report["profile"],
        "passed_check_count": report["passed_check_count"],
        "check_count": report["check_count"],
        "checks": [
            {"id": check["id"], "ok": check["ok"], "label": check["label"]}
            for check in report["checks"]
        ],
        "slo_ratios": report["slo"]["ratios"],
        "slo_gates": report["slo"]["gates"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
