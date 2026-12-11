import threading
import unittest

from scsi_pr_validator.limits import MemoryLimits
from scsi_pr_validator.models import IORequest, ByteRange
from scsi_pr_validator.plane import PersistentReservationPlane, register_request, reserve_request
from scsi_pr_validator.slo import run_slo_benchmark
from scsi_pr_validator.validator import validate_plane


class ConcurrencyAndSLOTests(unittest.TestCase):
    def test_concurrent_writes_are_serialized_and_audited(self) -> None:
        plane = PersistentReservationPlane(MemoryLimits(), record_events=False)
        plane.create_lun("concurrent-lun", 4 * 1024 * 1024)
        plane.add_path(lun_id="concurrent-lun", path_id="concurrent-path", node_id="worker-node")
        registration = plane.execute(register_request(
            "concurrent-register", "concurrent-lun",
            node_id="worker-node", path_id="concurrent-path", key=0xC04C000000000001,
        ))
        self.assertTrue(registration.ok)
        plane.execute(reserve_request(
            "concurrent-reserve", "concurrent-lun", registration_id=registration.registration_id))
        token = plane.mint_token("concurrent-lun", registration.registration_id)

        errors: list[BaseException] = []
        error_lock = threading.Lock()

        def worker(thread_id: int) -> None:
            try:
                for index in range(100):
                    start = (thread_id * 1000 + index) * 64
                    payload = bytes([(thread_id + index) % 256]) * 64
                    io = IORequest(
                        io_id=f"concurrent-{thread_id}-{index}",
                        lun_id="concurrent-lun",
                        node_id="worker-node",
                        path_id="concurrent-path",
                        operation="WRITE",
                        range=ByteRange(start, start + 64),
                        payload=payload,
                        token=token,
                    )
                    completion = plane.write_io(io)
                    if not completion.success:
                        raise RuntimeError(completion.as_dict())
            except BaseException as exc:  # reported by the test thread
                with error_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(thread_id,), daemon=True) for thread_id in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(plane.get_lun("concurrent-lun").write_count, 800)
        report = validate_plane(plane)
        self.assertTrue(report.ok, report.issues)

    def test_slo_benchmark_meets_throughput_and_p99_gates(self) -> None:
        report = run_slo_benchmark(
            total_requests=6_000,
            threads=4,
            chaos_cycles=12,
            rounds=3,
        )
        self.assertTrue(report["ok"], report)
        self.assertGreaterEqual(report["ratios"]["throughput_protected_over_baseline"], 0.75)
        self.assertLessEqual(report["ratios"]["p99_protected_over_baseline"], 1.20)
        self.assertLessEqual(
            report["protected_with_failover"]["failover_cycle_max_ms"],
            5_000,
        )


if __name__ == "__main__":
    unittest.main()
