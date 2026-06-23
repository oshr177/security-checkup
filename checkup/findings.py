"""Shared result types used by every check.

Each check returns a list of `Finding` objects. The report layer doesn't care
which check produced a finding, so adding new checks never means touching the
report code.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    OK = "OK"
    INFO = "INFO"


# Lower number = shown higher in the report (more urgent first).
_ORDER = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
    Severity.OK: 4,
}


@dataclass
class Finding:
    check: str          # which check produced this, e.g. "Email authentication"
    title: str          # short summary, e.g. "SPF record is missing"
    severity: Severity
    whats_wrong: str     # the risk, in plain English (empty for OK results)
    how_to_fix: str      # concrete, mostly-free fix steps (empty for OK results)

    @property
    def order(self) -> int:
        return _ORDER[self.severity]
