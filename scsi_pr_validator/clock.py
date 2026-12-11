"""Deterministic logical clock for failover budgets."""

from __future__ import annotations


class LogicalClock:
    def __init__(self, now_ms: int = 0) -> None:
        self.now_ms = int(now_ms)

    def advance(self, milliseconds: int) -> int:
        if milliseconds < 0:
            raise ValueError("clock cannot move backwards")
        self.now_ms += int(milliseconds)
        return self.now_ms

    def set(self, milliseconds: int) -> int:
        self.now_ms = int(milliseconds)
        return self.now_ms

    @property
    def now(self) -> int:
        return self.now_ms
