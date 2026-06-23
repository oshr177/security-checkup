"""Check SPF, DMARC and DKIM by reading the domain's public DNS records.

These are all read-only lookups of public information — nothing intrusive.
"""
from __future__ import annotations

import dns.resolver

from checkup.findings import Finding, Severity

CHECK_NAME = "Email authentication"

# DKIM keys live at "<selector>._domainkey.<domain>", but the selector name is
# chosen by whoever set it up, so there is no universal way to discover it.
# We probe the selectors used by the most common providers.
_COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "mandrill", "sendgrid", "zoho",
]


def _txt(name: str) -> list[str]:
    """Return TXT records for a name, or [] if there are none / lookup fails."""
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    except Exception:
        return []
    records = []
    for rdata in answers:
        # A single TXT record can be split into multiple quoted strings.
        parts = [s.decode() if isinstance(s, bytes) else s for s in rdata.strings]
        records.append("".join(parts))
    return records


def check(domain: str) -> list[Finding]:
    findings: list[Finding] = []

    # ---- SPF ----
    spf = next((t for t in _txt(domain) if t.lower().startswith("v=spf1")), None)
    if spf is None:
        findings.append(Finding(
            CHECK_NAME, "SPF record is missing", Severity.HIGH,
            "Without an SPF record, anyone can send emails that appear to come "
            "from your domain. This is a favourite trick in phishing and "
            "invoice-fraud scams aimed at your customers and staff.",
            "Add a TXT record to your DNS listing the servers allowed to send "
            "your mail. Your email provider gives you the exact value — for "
            "example Google Workspace uses `v=spf1 include:_spf.google.com ~all`.",
        ))
    elif "+all" in spf or "?all" in spf:
        findings.append(Finding(
            CHECK_NAME, "SPF record is too permissive", Severity.MEDIUM,
            "An SPF record exists, but it effectively lets any server send mail "
            "as your domain, which defeats most of its purpose.",
            "End your SPF record with `~all` (soft fail) or `-all` (hard fail) so "
            "only your approved servers are trusted.",
        ))
    else:
        findings.append(Finding(
            CHECK_NAME, "SPF record found", Severity.OK, "", "",
        ))

    # ---- DMARC ----
    dmarc = next((t for t in _txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")), None)
    if dmarc is None:
        findings.append(Finding(
            CHECK_NAME, "DMARC record is missing", Severity.HIGH,
            "DMARC tells receiving mail servers what to do with emails that fake "
            "your domain. Without it, spoofed messages pretending to be you can "
            "reach inboxes unchallenged.",
            "Add a TXT record at `_dmarc.yourdomain` starting with "
            "`v=DMARC1; p=none;` to begin monitoring. Once you've confirmed your "
            "real mail passes, tighten it to `p=quarantine` or `p=reject`.",
        ))
    else:
        policy = "none"
        for part in dmarc.split(";"):
            part = part.strip().lower()
            if part.startswith("p="):
                policy = part[2:].strip()
        if policy == "none":
            findings.append(Finding(
                CHECK_NAME, "DMARC is in monitoring-only mode", Severity.MEDIUM,
                "Your DMARC policy is `p=none`, so fake emails are reported but "
                "not actually blocked yet.",
                "After reviewing your DMARC reports and confirming real mail "
                "passes, change `p=none` to `p=quarantine` or `p=reject`.",
            ))
        else:
            findings.append(Finding(
                CHECK_NAME, f"DMARC is enforcing (p={policy})", Severity.OK, "", "",
            ))

    # ---- DKIM ----
    found = []
    for sel in _COMMON_DKIM_SELECTORS:
        recs = _txt(f"{sel}._domainkey.{domain}")
        if any(("v=dkim1" in r.lower()) or ("p=" in r.lower() and "k=" in r.lower()) for r in recs):
            found.append(sel)
    if found:
        findings.append(Finding(
            CHECK_NAME, f"DKIM key found (selector: {', '.join(found)})",
            Severity.OK, "", "",
        ))
    else:
        findings.append(Finding(
            CHECK_NAME, "DKIM could not be detected automatically", Severity.INFO,
            "We couldn't find DKIM at the common selector names. It may still be "
            "configured under a custom selector — automatic detection just can't "
            "be certain without knowing the selector your provider uses.",
            "Confirm in your email provider's dashboard that DKIM signing is on. "
            "If it isn't, enable it — providers usually make this a one-click "
            "setting.",
        ))

    return findings
