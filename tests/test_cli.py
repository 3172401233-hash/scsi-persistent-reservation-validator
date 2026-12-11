import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scsi_pr_validator.cli import main

ROOT = Path(__file__).resolve().parents[1]


class CLITests(unittest.TestCase):
    def test_pressure_json_subprocess(self) -> None:
        process = subprocess.run(
            [sys.executable, "-m", "scsi_pr_validator", "pressure", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertTrue(report["ok"])

    def test_chaos_main_writes_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "chaos.json"
            return_code = main(["chaos", "--json", "--output", str(output)])
            self.assertEqual(return_code, 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertEqual(len(report["phases"]), 7)

    def test_help_exits_zero(self) -> None:
        with self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
