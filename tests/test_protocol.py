import unittest

from scsi_pr_validator.authority import HandoffAuthority
from scsi_pr_validator.clock import LogicalClock
from scsi_pr_validator.errors import IdempotencyConflict, ScsiPrError
from scsi_pr_validator.limits import MemoryLimits
from scsi_pr_validator.models import IORequest, ByteRange, ReservationKey
from scsi_pr_validator.orchestrator import FailoverOrchestrator
from scsi_pr_validator.plane import (
    PersistentReservationPlane,
    deregister_request,
    preempt_request,
    register_request,
    release_request,
    reserve_request,
    reset_request,
)
from scsi_pr_validator.validator import validate_plane


SHARED_KEY = 0x5C01A11E00000001
NEW_KEY = 0x5C02A11E00000002


class ProtocolTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.plane = PersistentReservationPlane(MemoryLimits(), LogicalClock(0))
        self.plane.create_lun("shared", 1 << 20)
        self.plane.add_path(lun_id="shared", path_id="path-a", node_id="node-a")
        self.plane.add_path(lun_id="shared", path_id="path-a-2", node_id="node-a")
        self.plane.add_path(lun_id="shared", path_id="path-b", node_id="node-b")

    def register(
        self,
        op_id: str,
        *,
        node_id: str = "node-a",
        path_id: str = "path-a",
        key: int = SHARED_KEY,
        host_incarnation: int = 1,
        grant=None,
    ):
        params = {
            "node_id": node_id,
            "path_id": path_id,
            "key": key,
            "host_incarnation": host_incarnation,
        }
        if grant is not None:
            params["handoff_grant"] = grant
        result = self.plane.execute(register_request(op_id, "shared", **params))
        self.assertTrue(result.ok, result.to_dict())
        return result

    def reserve(self, registration_id: str, op_id: str = "reserve-1"):
        result = self.plane.execute(
            reserve_request(op_id, "shared", registration_id=registration_id)
        )
        self.assertTrue(result.ok, result.to_dict())
        return result

    def token(self, registration_id: str):
        return self.plane.mint_token("shared", registration_id)

    def write(
        self,
        io_id: str,
        token,
        *,
        node_id: str = "node-a",
        path_id: str = "path-a",
        start: int = 0,
        length: int = 64,
        payload: bytes | None = None,
    ):
        data = payload if payload is not None else b"w" * length
        self.assertEqual(len(data), length)
        io = IORequest(
            io_id=io_id,
            lun_id="shared",
            node_id=node_id,
            path_id=path_id,
            operation="WRITE",
            range=ByteRange(start, start + length),
            payload=data,
            token=token,
        )
        return self.plane.write_io(io)

    def submit_queue_write(self, io_id: str, token, *, start: int, node_id="node-a", path_id="path-a"):
        io = IORequest(
            io_id=io_id,
            lun_id="shared",
            node_id=node_id,
            path_id=path_id,
            operation="WRITE",
            range=ByteRange(start, start + 64),
            payload=b"q" * 64,
            token=token,
        )
        self.plane.submit_io(io)
        return io


class RegistrationOwnershipTests(ProtocolTestCase):
    def test_register_reserve_and_owner_write_commit(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        token = self.token(registration.registration_id)
        completion = self.write("write-ok", token, payload=b"OLD-OWNER-DATA".ljust(64, b"."))
        self.assertTrue(completion.success)
        self.assertEqual(
            self.plane.read_backing("shared", 0, 14), b"OLD-OWNER-DATA"
        )
        report = validate_plane(self.plane)
        self.assertTrue(report.ok, report.issues)

    def test_key_reuse_by_new_node_without_grant_is_rejected(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        attack = self.plane.execute(
            register_request(
                "attack-key-reuse", "shared",
                node_id="node-b", path_id="path-b", key=SHARED_KEY, host_incarnation=2,
            )
        )
        self.assertFalse(attack.ok)
        self.assertEqual(attack.error_code, "HANDOFF_GRANT_REQUIRED")
        snapshot = self.plane.snapshot("shared")
        self.assertEqual(snapshot.owner["owner_registration_id"], old.registration_id)
        self.assertEqual(len(snapshot.registrations), 1)
        self.assertTrue(validate_plane(self.plane).ok)

    def test_authorized_key_reuse_changes_generation_and_fences_old_token(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        old_token = self.token(old.registration_id)

        authority = HandoffAuthority(self.plane.limits, self.plane.clock)
        grant = authority.issue(
            lun_id="shared",
            target_node_id="node-b",
            key_hex=ReservationKey(SHARED_KEY).hex,
            epoch=1,
        )
        new = self.register(
            "register-b", node_id="node-b", path_id="path-b",
            host_incarnation=2, grant=grant,
        )
        preempt = self.plane.execute(
            preempt_request(
                "preempt-b", "shared",
                registration_id=new.registration_id,
                key=SHARED_KEY,
                target_registration_id=old.registration_id,
                victim_node_id="node-a",
                abort_io=False,
            )
        )
        self.assertTrue(preempt.ok, preempt.to_dict())
        new_token = self.token(new.registration_id)

        self.plane.recover_path("shared", "path-a")
        self.plane.activate_path("shared", "path-a")
        with self.assertRaises(ScsiPrError) as caught:
            self.write("stale-after-recovery", old_token, start=192)
        self.assertEqual(caught.exception.code, "REGISTRATION_REMOVED")
        self.assertEqual(self.plane.read_backing("shared", 192, 256), b"\0" * 64)

        completion = self.write(
            "new-owner-write", new_token, node_id="node-b", path_id="path-b",
            start=0, payload=b"NEW-OWNER".ljust(64, b"."),
        )
        self.assertTrue(completion.success)
        self.assertTrue(validate_plane(self.plane).ok)
        snapshot = self.plane.snapshot("shared")
        self.assertEqual(snapshot.owner["owner_registration_id"], new.registration_id)
        self.assertEqual(snapshot.reservation_epoch, 2)

    def test_replayed_handoff_grant_is_stale(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        authority = HandoffAuthority(self.plane.limits, self.plane.clock)
        grant = authority.issue(
            lun_id="shared", target_node_id="node-b",
            key_hex=ReservationKey(SHARED_KEY).hex, epoch=1,
        )
        first = self.register(
            "register-b", node_id="node-b", path_id="path-b",
            host_incarnation=2, grant=grant,
        )
        self.assertTrue(first.ok)
        replay = self.plane.execute(
            register_request(
                "register-old-replay", "shared",
                node_id="node-a", path_id="path-a", key=SHARED_KEY,
                host_incarnation=1, handoff_grant=grant,
            )
        )
        self.assertFalse(replay.ok)
        self.assertEqual(replay.error_code, "STALE_HANDOFF_EPOCH")


class PreemptionQueueTests(ProtocolTestCase):
    def test_queued_old_writes_fail_at_drain_after_preempt(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        old_token = self.token(old.registration_id)
        self.submit_queue_write("queue-1", old_token, start=64)
        self.submit_queue_write("queue-2", old_token, start=128)

        new = self.register("register-b", node_id="node-b", path_id="path-b", key=NEW_KEY)
        preempt = self.plane.execute(
            preempt_request(
                "preempt-new", "shared",
                registration_id=new.registration_id,
                key=NEW_KEY,
                target_registration_id=old.registration_id,
                victim_node_id="node-a",
                abort_io=False,
            )
        )
        self.assertTrue(preempt.ok, preempt.to_dict())
        self.plane.recover_path("shared", "path-a")
        self.plane.activate_path("shared", "path-a")
        completions = self.plane.drain_io("shared")
        self.assertEqual(len(completions), 2)
        self.assertTrue(all(not item.success for item in completions))
        self.assertTrue(all(item.error_code == "REGISTRATION_REMOVED" for item in completions))
        self.assertEqual(self.plane.read_backing("shared", 64, 192), b"\0" * 128)

        new_token = self.token(new.registration_id)
        self.assertTrue(self.write("new-after-preempt", new_token, node_id="node-b", path_id="path-b").success)
        self.assertTrue(validate_plane(self.plane).ok)

    def test_preempt_and_abort_marks_queue_explicitly_failed(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        old_token = self.token(old.registration_id)
        self.submit_queue_write("queue-abort-1", old_token, start=64)
        self.submit_queue_write("queue-abort-2", old_token, start=128)
        new = self.register("register-b", node_id="node-b", path_id="path-b", key=NEW_KEY)
        result = self.plane.execute(
            preempt_request(
                "preempt-abort", "shared",
                registration_id=new.registration_id, key=NEW_KEY,
                target_registration_id=old.registration_id,
                victim_node_id="node-a", abort_io=True,
            )
        )
        self.assertTrue(result.ok)
        self.assertEqual(set(result.aborted_io_ids), {"queue-abort-1", "queue-abort-2"})
        self.assertEqual(len(self.plane.get_lun("shared").waiting), 0)
        codes = {item.io_id: item.error_code for item in self.plane.completions.to_list()}
        self.assertEqual(codes["queue-abort-1"], "PREEMPTED_AND_ABORTED")
        self.assertEqual(codes["queue-abort-2"], "PREEMPTED_AND_ABORTED")

    def test_cas_mismatch_leaves_owner_and_data_path_unchanged(self) -> None:
        old = self.register("register-a")
        reserve = self.reserve(old.registration_id)
        old_token = self.token(old.registration_id)
        new = self.register("register-b", node_id="node-b", path_id="path-b", key=NEW_KEY)
        result = self.plane.execute(
            preempt_request(
                "preempt-cas-bad", "shared",
                registration_id=new.registration_id, key=NEW_KEY,
                expected_epoch=reserve.reservation_epoch_after + 99,
            )
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "STALE_RESERVATION_GENERATION")
        snapshot = self.plane.snapshot("shared")
        self.assertEqual(snapshot.owner["owner_registration_id"], old.registration_id)
        completion = self.write("old-still-owner", old_token, start=64)
        self.assertTrue(completion.success)


class ReleaseDeregisterResetTests(ProtocolTestCase):
    def test_release_clears_owner_and_rejects_old_token(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        token = self.token(registration.registration_id)
        result = self.plane.execute(
            release_request("release-1", "shared", registration_id=registration.registration_id)
        )
        self.assertTrue(result.ok, result.to_dict())
        self.assertIsNone(self.plane.snapshot("shared").owner)
        with self.assertRaises(ScsiPrError) as caught:
            self.write("after-release", token, start=64)
        self.assertEqual(caught.exception.code, "RESERVATION_RELEASED")

    def test_non_owner_cannot_release(self) -> None:
        owner = self.register("register-a")
        self.reserve(owner.registration_id)
        other = self.register("register-b", node_id="node-b", path_id="path-b", key=NEW_KEY)
        result = self.plane.execute(
            release_request("release-by-other", "shared", registration_id=other.registration_id)
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "RESERVATION_CONFLICT")
        self.assertIsNotNone(self.plane.snapshot("shared").owner)

    def test_deregister_then_drain_queue_revalidates_registration(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        token = self.token(registration.registration_id)
        for index in range(3):
            self.submit_queue_write(f"dereg-queue-{index}", token, start=index * 64)
        result = self.plane.execute(
            deregister_request(
                "deregister-1", "shared",
                registration_id=registration.registration_id,
                abort_queued=False,
                fence_paths=False,
            )
        )
        self.assertTrue(result.ok, result.to_dict())
        completions = self.plane.drain_io("shared")
        self.assertEqual(len(completions), 3)
        self.assertTrue(all(item.error_code == "REGISTRATION_REMOVED" for item in completions))
        self.assertEqual(self.plane.read_backing("shared", 0, 192), b"\0" * 192)

    def test_lun_reset_bumps_reset_epoch_and_requires_new_readback_token(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        old_token = self.token(registration.registration_id)
        reset = self.plane.execute(reset_request("reset-1", "shared", reason="test"))
        self.assertTrue(reset.ok, reset.to_dict())
        self.assertEqual(reset.reset_epoch_after, 1)
        with self.assertRaises(ScsiPrError) as caught:
            self.write("old-reset-token", old_token, start=64)
        self.assertEqual(caught.exception.code, "STALE_RESET_EPOCH")
        new_token = self.token(registration.registration_id)
        completion = self.write("new-reset-token", new_token, start=64)
        self.assertTrue(completion.success)
        self.assertEqual(completion.reset_epoch, 1)

    def test_reset_can_clear_persistent_ownership(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        token = self.token(registration.registration_id)
        result = self.plane.execute(
            reset_request("reset-clear", "shared", preserve_reservations=False)
        )
        self.assertTrue(result.ok)
        self.assertIsNone(self.plane.snapshot("shared").owner)
        with self.assertRaises(ScsiPrError):
            self.write("after-clear-reset", token, start=64)


class OperationResultTests(ProtocolTestCase):
    def test_same_operation_id_is_idempotent(self) -> None:
        request = register_request(
            "idem-register", "shared",
            node_id="node-a", path_id="path-a", key=0xABCD,
        )
        first = self.plane.execute(request)
        second = self.plane.execute(request)
        self.assertTrue(first.ok)
        self.assertEqual(second.outcome, "IDEMPOTENT")
        self.assertEqual(first.registration_id, second.registration_id)

    def test_same_operation_id_with_different_params_conflicts(self) -> None:
        self.plane.execute(register_request(
            "conflicting-op", "shared", node_id="node-a", path_id="path-a", key=0xAAAA))
        different = register_request(
            "conflicting-op", "shared", node_id="node-a", path_id="path-a", key=0xBBBB)
        with self.assertRaises(IdempotencyConflict):
            self.plane.execute(different)

    def test_failed_operation_restores_state(self) -> None:
        before = self.plane.snapshot("shared")
        result = self.plane.execute(register_request(
            "bad-path-register", "shared",
            node_id="node-a", path_id="missing-path", key=SHARED_KEY))
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, "UNKNOWN_PATH")
        after = self.plane.snapshot("shared")
        self.assertEqual(after.state_version, before.state_version)
        self.assertEqual(len(after.registrations), 0)

    def test_write_payload_length_must_match_range(self) -> None:
        registration = self.register("register-a")
        self.reserve(registration.registration_id)
        token = self.token(registration.registration_id)
        io = IORequest(
            io_id="bad-length", lun_id="shared", node_id="node-a", path_id="path-a",
            operation="WRITE", range=ByteRange(0, 64), payload=b"short", token=token,
        )
        with self.assertRaises(ScsiPrError) as caught:
            self.plane.write_io(io)
        self.assertEqual(caught.exception.code, "INVALID_RANGE")


class HandoffCompensationTests(ProtocolTestCase):
    def test_failed_preempt_compensates_to_clear_lun(self) -> None:
        old = self.register("register-a")
        self.reserve(old.registration_id)
        orchestrator = FailoverOrchestrator(self.plane)

        outcome = orchestrator.safe_handoff(
            op_id="bad-handoff",
            lun_id="shared",
            old_node_id="node-a",
            new_node_id="node-b",
            new_path_id="path-b",
            key=SHARED_KEY,
            old_registration_id=old.registration_id,
            command_delay_ms=0,
            expected_old_epoch=999,
        )

        self.assertFalse(outcome.ok)
        self.assertGreaterEqual(len(outcome.compensation), 1)
        self.assertTrue(outcome.compensation[-1]["ok"])
        snapshot = self.plane.snapshot("shared")
        self.assertIsNone(snapshot.owner)
        self.assertEqual(snapshot.registrations, [])
        self.assertEqual(snapshot.key_index, {})
        report = validate_plane(self.plane)
        self.assertTrue(report.ok, report.issues)


if __name__ == "__main__":
    unittest.main()
