"""Turn raw findings into a plain-English, prioritised report."""
from __future__ import annotations

from checkup.findings import Finding, Severity

_LABEL = {
    Severity.HIGH: "[HIGH]  ",
    Severity.MEDIUM: "[MEDIUM]",
    Severity.LOW: "[LOW]   ",
    Severity.INFO: "[INFO]  ",
    Severity.OK: "[OK]    ",
}


def _grade(highs: int, meds: int) -> str:
    if highs == 0 and meds == 0:
        return "A"
    if highs == 0:
        return "B"
    if highs <= 2:
        return "C"
    return "D"


def summarize(findings: list[Finding]) -> tuple[str, int, int, int]:
    """Return (grade, high_count, medium_count, low_count) for a set of findings."""
    highs = sum(1 for f in findings if f.severity is Severity.HIGH)
    meds = sum(1 for f in findings if f.severity is Severity.MEDIUM)
    lows = sum(1 for f in findings if f.severity is Severity.LOW)
    return _grade(highs, meds), highs, meds, lows


def render(domain: str, findings: list[Finding]) -> str:
    findings = sorted(findings, key=lambda f: (f.order, f.check))
    grade, highs, meds, lows = summarize(findings)

    out = [
        "=" * 66,
        f"  Security checkup for: {domain}",
        f"  Overall grade: {grade}    "
        f"({highs} high, {meds} medium, {lows} low priority)",
        "=" * 66,
        "",
    ]

    for f in findings:
        out.append(f"{_LABEL[f.severity]} {f.check} - {f.title}")
        if f.whats_wrong:
            out.append(f"         What it means: {f.whats_wrong}")
        if f.how_to_fix:
            out.append(f"         How to fix:    {f.how_to_fix}")
        out.append("")

    out.append("-" * 66)
    out.append("These are passive checks of public information. Only run active")
    out.append("checks (added in future versions) on domains you own or may test.")
    return "\n".join(out)
