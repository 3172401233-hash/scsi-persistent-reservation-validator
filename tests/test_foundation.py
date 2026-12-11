import unittest

from scsi_pr_validator.authority import HandoffAuthority, verify_readback
from scsi_pr_validator.bounded import BoundedMap, BoundedQueue, BoundedRing
from scsi_pr_validator.clock import LogicalClock
from scsi_pr_validator.errors import CapacityExceeded, InvalidKey, InvalidRange
from scsi_pr_validator.limits import MemoryLimits
from scsi_pr_validator.models import ByteRange, HandoffGrant, ReservationKey


class KeyAndRangeTests(unittest.TestCase):
    def test_reservation_key_parses_hex_int_and_bytes_like_text(self) -> None:
        self.assertEqual(ReservationKey.parse("0x0000000000000001").value, 1)
        self.assertEqual(ReservationKey.parse("5c01a11e00000001").hex, "5c01a11e00000001")
        self.assertEqual(ReservationKey.parse(0x1234).value, 0x1234)
        self.assertEqual(ReservationKey.parse("").value, 0)

    def test_reservation_key_rejects_overflow(self) -> None:
        with self.assertRaises(InvalidKey):
            ReservationKey(1 << 64)
        with self.assertRaises(InvalidKey):
            ReservationKey.parse("0x10000000000000000")

    def test_byte_range_is_half_open_and_checks_containment(self) -> None:
        outer = ByteRange(0, 4096)
        inner = ByteRange(64, 128)
        self.assertEqual(outer.length, 4096)
        self.assertTrue(outer.contains(inner))
        self.assertTrue(inner.overlaps(outer))
        self.assertFalse(ByteRange(0, 64).contains(ByteRange(64, 128)))
        with self.assertRaises(InvalidRange):
            ByteRange(128, 64)
        with self.assertRaises(InvalidRange):
            ByteRange(10, 10)


class BoundedContainerTests(unittest.TestCase):
    def test_bounded_map_fails_closed_for_active_objects(self) -> None:
        mapping = BoundedMap[str, int](2, "test-map")
        mapping.put("a", 1)
        mapping.put("b", 2)
        with self.assertRaises(CapacityExceeded):
            mapping.put("c", 3)
        mapping.put("a", 10)
        self.assertEqual(mapping["a"], 10)

    def test_bounded_map_ledger_can_evict_oldest(self) -> None:
        mapping = BoundedMap[str, int](2, "ledger")
        mapping.put("a", 1, evict_oldest=True)
        mapping.put("b", 2, evict_oldest=True)
        mapping.put("c", 3, evict_oldest=True)
        self.assertNotIn("a", mapping)
        self.assertEqual(set(mapping), {"b", "c"})

    def test_bounded_queue_rejects_overflow(self) -> None:
        queue = BoundedQueue[int](2, "test-queue")
        queue.enqueue(1)
        queue.enqueue(2)
        with self.assertRaises(CapacityExceeded):
            queue.enqueue(3)
        self.assertEqual(queue.remove_where(lambda item: item == 2), [2])
        self.assertEqual(queue.to_list(), [1])

    def test_bounded_ring_keeps_only_latest_records(self) -> None:
        ring = BoundedRing[int](3, "test-ring")
        for value in range(5):
            ring.append(value)
        self.assertEqual(ring.to_list(), [2, 3, 4])


class AuthorityAndReadbackTests(unittest.TestCase):
    def test_grant_is_scoped_and_monotonic(self) -> None:
        authority = HandoffAuthority(MemoryLimits(), LogicalClock(10))
        grant = authority.issue(
            lun_id="lun", target_node_id="node-b",
            key_hex="0123456789abcdef", epoch=1,
        )
        self.assertIsInstance(grant, HandoffGrant)
        self.assertEqual(grant.issued_at_ms, 10)
        self.assertTrue(
            grant.valid_for(
                lun_id="lun", node_id="node-b",
                key=ReservationKey.parse("0x0123456789abcdef"),
                current_handoff_epoch=0,
            )
        )
        self.assertFalse(
            grant.valid_for(
                lun_id="lun", node_id="node-a",
                key=ReservationKey.parse("0x0123456789abcdef"),
                current_handoff_epoch=0,
            )
        )
        self.assertFalse(
            grant.valid_for(
                lun_id="lun", node_id="node-b",
                key=ReservationKey.parse("0x0123456789abcdef"),
                current_handoff_epoch=1,
            )
        )

    def test_readback_verifier_reports_every_mismatch(self) -> None:
        snapshot = {
            "owner": {"owner_registration_id": "reg-new"},
            "reservation_epoch": 2,
            "reset_epoch": 1,
            "handoff_epoch": 1,
            "checksum": "abc",
        }
        self.assertEqual(
            verify_readback(
                snapshot,
                expected_owner_registration_id="reg-new",
                expected_reservation_epoch=2,
                expected_reset_epoch=1,
                expected_handoff_epoch=1,
            ),
            [],
        )
        mixed = dict(snapshot, reservation_epoch=1, reset_epoch=0, checksum="")
        issues = verify_readback(
            mixed,
            expected_owner_registration_id="reg-new",
            expected_reservation_epoch=2,
            expected_reset_epoch=1,
            expected_handoff_epoch=1,
        )
        self.assertGreaterEqual(len(issues), 3)


if __name__ == "__main__":
    unittest.main()
