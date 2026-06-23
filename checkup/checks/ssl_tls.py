"""Check that HTTPS works and the TLS certificate is valid and not expiring.

This opens a normal HTTPS connection to read the public certificate — exactly
what a browser does when it visits the site.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from checkup.findings import Finding, Severity

CHECK_NAME = "HTTPS / SSL certificate"


def check(domain: str) -> list[Finding]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return [Finding(
            CHECK_NAME, "HTTPS certificate is invalid", Severity.HIGH,
            "The site is reachable over HTTPS but its certificate failed "
            f"validation ({exc.verify_message}). Visitors get alarming browser "
            "warnings and may be exposed to interception.",
            "Install a valid certificate. Free, auto-renewing certificates are "
            "available from Let's Encrypt, and most hosts offer one-click HTTPS.",
        )]
    except (socket.timeout, ConnectionRefusedError, OSError):
        return [Finding(
            CHECK_NAME, "HTTPS is not available", Severity.HIGH,
            "We couldn't make a secure HTTPS connection on port 443. If the site "
            "only runs over plain HTTP, everything visitors send (logins, form "
            "data) travels unencrypted and can be read or changed in transit.",
            "Enable HTTPS with a free Let's Encrypt certificate, then redirect "
            "all HTTP traffic to HTTPS. Most hosts offer this at no cost.",
        )]

    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return [Finding(
            CHECK_NAME, "HTTPS is working", Severity.OK, "", "",
        )]

    try:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return [Finding(CHECK_NAME, "HTTPS is working", Severity.OK, "", "")]

    days_left = (expires - datetime.now(timezone.utc)).days
    if days_left < 0:
        return [Finding(
            CHECK_NAME, "HTTPS certificate has expired", Severity.HIGH,
            "The certificate has expired, so visitors see security warnings and "
            "lose trust in the site.",
            "Renew it immediately. Let's Encrypt certificates renew automatically "
            "once set up — switch to one to avoid this happening again.",
        )]
    if days_left < 21:
        return [Finding(
            CHECK_NAME, f"HTTPS certificate expires soon ({days_left} days)",
            Severity.MEDIUM,
            "The certificate is still valid but expires shortly. If it lapses, "
            "the site will start showing security warnings.",
            "Renew now and set up auto-renewal (e.g. Let's Encrypt) so it never "
            "expires unexpectedly.",
        )]
    return [Finding(
        CHECK_NAME, f"HTTPS is working (cert valid for {days_left} more days)",
        Severity.OK, "", "",
    )]
