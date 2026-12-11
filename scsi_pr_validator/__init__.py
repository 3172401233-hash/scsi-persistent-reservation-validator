"""Deterministic SCSI persistent-reservation failover validator."""

from .acceptance import run_acceptance
from .authority import HandoffAuthority, verify_readback
from .chaos import run_full_chaos, run_memory_pressure, run_randomized_campaign
from .clock import LogicalClock
from .limits import MemoryLimits
from .models import (
    AuthorityToken,
    ByteRange,
    ControlRequest,
    ControlResult,
    HandoffGrant,
    IORequest,
    ReservationKey,
)
from .orchestrator import FailoverOrchestrator, HandoffOutcome
from .plane import PersistentReservationPlane
from .slo import run_slo_benchmark
from .unsafe import run_legacy_reproduction
from .validator import ValidationReport, validate_plane

__version__ = "1.0.0"

__all__ = [
    "AuthorityToken",
    "ByteRange",
    "ControlRequest",
    "ControlResult",
    "FailoverOrchestrator",
    "HandoffAuthority",
    "HandoffGrant",
    "HandoffOutcome",
    "IORequest",
    "LogicalClock",
    "MemoryLimits",
    "PersistentReservationPlane",
    "ReservationKey",
    "ValidationReport",
    "run_acceptance",
    "run_full_chaos",
    "run_legacy_reproduction",
    "run_memory_pressure",
    "run_randomized_campaign",
    "run_slo_benchmark",
    "validate_plane",
    "verify_readback",
]
