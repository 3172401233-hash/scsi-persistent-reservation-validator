"""Deliberately unsafe key-only controller used as a negative control.

This model reproduces the incident class in the task statement without the
generation, path incarnation, queue revalidation and atomic readback guards.
It is not used by the safe plane; the chaos report asserts that it reproduces
the dangerous interleavings while the reference plane rejects them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class LegacyWrite:
    io_id: str
    lun_id: str
    node_id: str
    key_hex: str
    range: list[int]
    payload: str
    authorized_at_enqueue: bool = True


@dataclass
class LegacyReservationWorld:
    registrations: dict[str, str] = field(default_factory=dict)
    owners: dict[str, str] = field(default_factory=dict)
    queue: list[LegacyWrite] = field(default_factory=list)
    committed: list[LegacyWrite] = field(default_factory=list)
    beliefs: list[dict[str, Any]] = field(default_factory=list)

    def register(self, node_id: str, key_hex: str) -> None:
        # Key value is the only identity.  Reusing it on a new host overwrites
        # the key binding but the old node still proves possession of the same
        # bytes when its path returns.
        self.registrations[key_hex] = node_id

    def reserve(self, lun_id: str, node_id: str, key_hex: str) -> None:
        self.owners[lun_id] = key_hex
        self.beliefs.append({"lun_id": lun_id, "node_id": node_id, "owner": True, "epoch": 1})

    def enqueue_write(self, write: LegacyWrite) -> None:
        self.queue.append(write)

    def remove_registration(self, key_hex: str) -> None:
        self.registrations.pop(key_hex, None)

    def drain_queue_unsafe(self) -> list[LegacyWrite]:
        # The old implementation snapshots authorization at enqueue and does
        # not recheck registration/ownership at the commit point.
        completed = list(self.queue)
        self.committed.extend(completed)
        self.queue.clear()
        return completed

    def write_over_recovered_path(self, write: LegacyWrite) -> bool:
        # The key is still accepted as a standalone credential.  Even after a
        # different node reused it and became owner, the old path can write.
        if write.key_hex in self.registrations:
            self.committed.append(write)
            return True
        return False

    def racy_readback(self, lun_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        old_view = {
            "lun_id": lun_id,
            "node_id": "node-a",
            "owner": True,
            "reservation_epoch": 1,
            "reset_epoch": 0,
            "read_order": "reservation-before-reset",
        }
        new_view = {
            "lun_id": lun_id,
            "node_id": "node-b",
            "owner": True,
            "reservation_epoch": 2,
            "reset_epoch": 1,
            "read_order": "reset-after-reservation",
        }
        self.beliefs.extend([old_view, new_view])
        return old_view, new_view


def run_legacy_reproduction() -> dict[str, Any]:
    world = LegacyReservationWorld()
    key = "0x5c01a11e00000001"

    world.register("node-a", key)
    world.reserve("shared-lun", "node-a", key)
    queued = [
        LegacyWrite("legacy-queue-1", "shared-lun", "node-a", key, [64, 128], "OLD-QUEUED-1"),
        LegacyWrite("legacy-queue-2", "shared-lun", "node-a", key, [128, 192], "OLD-QUEUED-2"),
    ]
    for item in queued:
        world.enqueue_write(item)

    # A node removes its registration while writes remain in its queue.
    world.remove_registration(key)
    drained = world.drain_queue_unsafe()

    # New host deliberately reuses the same key during failover.
    world.register("node-b", key)
    world.reserve("shared-lun", "node-b", key)
    recovered_write = LegacyWrite(
        "legacy-old-recovered-write",
        "shared-lun",
        "node-a",
        key,
        [192, 256],
        "OLD-RECOVERED-DATA",
    )
    recovered_committed = world.write_over_recovered_path(recovered_write)
    old_view, new_view = world.racy_readback("shared-lun")

    queued_reproduced = all(item in world.committed for item in queued)
    key_reuse_reproduced = recovered_committed and recovered_write in world.committed
    split_brain_reproduced = old_view["owner"] and new_view["owner"]
    pathology_count = sum(
        [queued_reproduced, key_reuse_reproduced, split_brain_reproduced]
    )

    return {
        "model": "key-only-unsafe-controller",
        "ok": pathology_count == 3,
        "pathology_count": pathology_count,
        "pathologies": {
            "queued_write_after_registration_removed": {
                "reproduced": queued_reproduced,
                "committed_io_ids": [item.io_id for item in drained],
                "written_ranges": [item.range for item in drained],
            },
            "reused_key_restores_old_node": {
                "reproduced": key_reuse_reproduced,
                "committed_io_id": recovered_write.io_id,
                "range": recovered_write.range,
                "payload": recovered_write.payload,
            },
            "reset_reservation_readback_split_brain": {
                "reproduced": split_brain_reproduced,
                "old_node_view": old_view,
                "new_node_view": new_view,
            },
        },
        "divergent_write_count": len(world.committed),
        "committed_io_ids": [item.io_id for item in world.committed],
    }
