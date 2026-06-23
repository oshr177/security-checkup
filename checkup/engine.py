"""Run every check against a domain and collect the findings.

To add a new check, import its module and add it to `_CHECKS`. Nothing else in
the project needs to change.
"""
from __future__ import annotations

from checkup.checks import email_auth, http_headers, ssl_tls
from checkup.findings import Finding, Severity

_CHECKS = [email_auth, ssl_tls, http_headers]


def run_checkup(domain: str) -> list[Finding]:
    findings: list[Finding] = []
    for module in _CHECKS:
        try:
            findings.extend(module.check(domain))
        except Exception as exc:  # one broken check shouldn't kill the report
            findings.append(Finding(
                getattr(module, "CHECK_NAME", module.__name__),
                "Check could not be completed", Severity.INFO,
                f"This check hit an unexpected error: {exc}",
                "This is usually a temporary network issue — try again shortly.",
            ))
    return findings
