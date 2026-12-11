#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON:-python3}"

echo "== compile =="
"$PYTHON_BIN" -m compileall -q scsi_pr_validator tests validate.py

echo "== unit tests =="
"$PYTHON_BIN" -m unittest discover -s tests -p 'test_*.py'

mkdir -p artifacts

echo "== deterministic chaos campaign =="
"$PYTHON_BIN" -m scsi_pr_validator chaos --json --output artifacts/chaos-report.json

echo "== memory capacity pressure =="
"$PYTHON_BIN" -m scsi_pr_validator pressure --json --output artifacts/memory-pressure-report.json

echo "== SLO benchmark =="
"$PYTHON_BIN" -m scsi_pr_validator benchmark \
  --requests 6000 --threads 4 --cycles 12 --rounds 3 \
  --json --output artifacts/slo-report.json

echo "== strict acceptance =="
"$PYTHON_BIN" -m scsi_pr_validator acceptance \
  --strict --profile standard \
  --output artifacts/scsi-pr-acceptance-report.json

echo "ALL CHECKS PASSED"
