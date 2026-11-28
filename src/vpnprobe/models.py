"""Persistence-independent probe result types."""

from __future__ import annotations

import enum
from dataclasses import dataclass

from vpnprobe.errors import ProxyCheckError


class Outcome(enum.StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"
    INTERRUPTED = "interrupted"


@dataclass(frozen=True, slots=True)
class ProxyDcTest:
    dc_id: int
    seconds: float | None
    error: str = ""


@dataclass(frozen=True, slots=True)
class ProxyTestResult:
    tests: tuple[ProxyDcTest, ...]

    @property
    def successful_dc_ids(self) -> tuple[int, ...]:
        return tuple(test.dc_id for test in self.tests if test.seconds is not None)

    @property
    def failed_dc_ids(self) -> tuple[int, ...]:
        return tuple(test.dc_id for test in self.tests if test.seconds is None)

    @property
    def fastest_seconds(self) -> float:
        successful = [test.seconds for test in self.tests if test.seconds is not None]
        if not successful:
            raise ProxyCheckError("Telegram proxy check returned no successful DC")
        return min(successful)
