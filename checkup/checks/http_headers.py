"""Check for common protective HTTP security headers.

Makes a single normal GET request and reads the response headers — nothing more
than loading the page once.
"""
from __future__ import annotations

import requests

from checkup.findings import Finding, Severity

CHECK_NAME = "Security headers"

# header (lowercase) -> (severity if missing, what it does, how to add it)
_HEADERS = {
    "strict-transport-security": (
        Severity.MEDIUM,
        "Without HSTS, a visitor's browser can be downgraded to insecure HTTP, "
        "exposing them to interception on untrusted networks.",
        "Add the response header "
        "`Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    ),
    "content-security-policy": (
        Severity.MEDIUM,
        "Without a Content-Security-Policy, the site is more exposed to "
        "cross-site scripting (XSS), where injected code can hijack visitor "
        "sessions or steal data.",
        "Add a `Content-Security-Policy` header. Start in report-only mode so "
        "you don't break the site, then tighten it.",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Without this, your site can be loaded invisibly inside another site "
        "(clickjacking), tricking users into clicking things they didn't intend.",
        "Add `X-Frame-Options: SAMEORIGIN` (or a CSP `frame-ancestors` rule).",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Without this, browsers may guess a file's type and handle it in "
        "unintended ways, which can enable some attacks.",
        "Add `X-Content-Type-Options: nosniff`.",
    ),
    "referrer-policy": (
        Severity.LOW,
        "Without a referrer policy, your site may leak the full address of the "
        "page a user came from to third parties.",
        "Add `Referrer-Policy: strict-origin-when-cross-origin`.",
    ),
}


def check(domain: str) -> list[Finding]:
    try:
        resp = requests.get(
            f"https://{domain}",
            timeout=8,
            headers={"User-Agent": "SecurityCheckup/0.1"},
            allow_redirects=True,
        )
    except requests.RequestException:
        return [Finding(
            CHECK_NAME, "Couldn't load the site to check headers", Severity.INFO,
            "We couldn't fetch the site over HTTPS, so security headers weren't "
            "checked. (If HTTPS itself is failing, see the SSL result above.)",
            "Make sure the site loads over https:// and try again.",
        )]

    present = {k.lower() for k in resp.headers}
    missing = [
        Finding(CHECK_NAME, f"Missing header: {header}", sev, wrong, fix)
        for header, (sev, wrong, fix) in _HEADERS.items()
        if header not in present
    ]
    if missing:
        return missing
    return [Finding(
        CHECK_NAME, "All key security headers are present", Severity.OK, "", "",
    )]
