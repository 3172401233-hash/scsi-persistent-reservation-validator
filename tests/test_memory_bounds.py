import unittest

from scsi_pr_validator.chaos import run_memory_pressure
from scsi_pr_validator.clock import LogicalClock
from scsi_pr_validator.errors import CapacityExceeded
from scsi_pr_validator.limits import MemoryLimits
from scsi_pr_validator.plane import PersistentReservationPlane, register_request


class MemoryBoundTests(unittest.TestCase):
    def test_memory_pressure_report_enforces_all_caps(self) -> None:
        report = run_memory_pressure()
        self.assertTrue(report["ok"], report)
        for check, passed in report["checks"].items():
            self.assertTrue(passed, check)
        counts = report["counts"]
        self.assertLessEqual(counts["registration_count"], MemoryLimits.tiny().max_registrations_per_lun)
        self.assertLessEqual(counts["path_count"], MemoryLimits.tiny().max_paths_per_lun)
        self.assertLessEqual(counts["generation_record_count"], MemoryLimits.tiny().max_generation_records_per_lun)

    def test_registration_cap_fails_closed(self) -> None:
        limits = MemoryLimits.tiny()
        plane = PersistentReservationPlane(limits, LogicalClock(0))
        plane.create_lun("cap-lun", 4096)
        plane.add_path(lun_id="cap-lun", path_id="p1", node_id="n1")
        plane.add_path(lun_id="cap-lun", path_id="p2", node_id="n2")
        plane.add_path(lun_id="cap-lun", path_id="p3", node_id="n3")
        first = plane.execute(register_request("cap-r1", "cap-lun", node_id="n1", path_id="p1", key=1))
        second = plane.execute(register_request("cap-r2", "cap-lun", node_id="n2", path_id="p2", key=2))
        third = plane.execute(register_request("cap-r3", "cap-lun", node_id="n3", path_id="p3", key=3))
        self.assertTrue(first.ok and second.ok)
        self.assertFalse(third.ok)
        self.assertEqual(third.error_code, "CAPACITY_EXCEEDED")

    def test_path_cap_raises_directly(self) -> None:
        limits = MemoryLimits.tiny()
        plane = PersistentReservationPlane(limits, LogicalClock(0))
        plane.create_lun("path-cap", 4096)
        for index in range(limits.max_paths_per_lun):
            plane.add_path(
                lun_id="path-cap",
                path_id=f"p-{index}",
                node_id=f"n-{index}",
            )
        with self.assertRaises(CapacityExceeded):
            plane.add_path(lun_id="path-cap", path_id="p-over", node_id="n-over")


if __name__ == "__main__":
    unittest.main()
