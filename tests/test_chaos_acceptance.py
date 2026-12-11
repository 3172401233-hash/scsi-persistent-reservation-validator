import unittest

from scsi_pr_validator.acceptance import run_acceptance
from scsi_pr_validator.chaos import run_full_chaos


class ChaosAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_full_chaos()

    def test_full_campaign_passes(self) -> None:
        self.assertTrue(self.report["ok"], self.report["phases"])
        self.assertEqual(len(self.report["phases"]), 7)
        self.assertTrue(all(phase["ok"] for phase in self.report["phases"]))

    def test_invariant_audit_is_clean(self) -> None:
        self.assertTrue(self.report["validation"]["ok"])
        self.assertEqual(self.report["validation"]["issues"], [])
        self.assertGreaterEqual(
            self.report["validation"]["counts"]["effective_owner_scopes"], 2
        )

    def test_cutover_is_well_below_five_seconds(self) -> None:
        handoff = next(
            phase["details"]
            for phase in self.report["phases"]
            if phase["name"] == "atomic-register-preempt-reset-readback"
        )
        self.assertTrue(handoff["within_five_seconds"])
        self.assertLessEqual(handoff["cutover_ms"], 5_000)
        self.assertEqual(handoff["new_reservation_epoch"], 2)
        self.assertEqual(handoff["new_reset_epoch"], 1)

    def test_negative_control_and_random_campaign(self) -> None:
        legacy = self.report["legacy_reproduction"]
        self.assertTrue(legacy["ok"])
        self.assertEqual(legacy["pathology_count"], 3)
        randomized = self.report["randomized_campaign"]
        self.assertTrue(randomized["ok"])
        self.assertEqual(
            randomized["valid_commits"] + randomized["stale_rejections"],
            randomized["rounds"],
        )

    def test_acceptance_report_has_all_gates(self) -> None:
        report = run_acceptance(profile="standard")
        self.assertTrue(report["ok"], [check for check in report["checks"] if not check["ok"]])
        self.assertEqual(report["passed_check_count"], report["check_count"])
        self.assertGreaterEqual(report["check_count"], 12)


if __name__ == "__main__":
    unittest.main()
