"""Web interface for the security checkup.

Run it with:
    streamlit run app.py

Then open the URL it prints (usually http://localhost:8501).
"""
import os
import sys

# Make sure the project root (this file's folder) is importable, so `checkup`
# resolves no matter where streamlit is launched from (local run or cloud deploy).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import streamlit as st

from checkup.engine import run_checkup
from checkup.findings import Severity
from checkup.report import summarize

st.set_page_config(page_title="Security Checkup", page_icon="🛡️", layout="centered")

# Severity -> (emoji, the Streamlit box function that gives the right colour)
_STYLE = {
    Severity.HIGH:   ("🔴", st.error),
    Severity.MEDIUM: ("🟠", st.warning),
    Severity.LOW:    ("🟡", st.warning),
    Severity.INFO:   ("ℹ️", st.info),
    Severity.OK:     ("✅", st.success),
}
_GRADE_COLOR = {"A": "green", "B": "blue", "C": "orange", "D": "red"}


def _clean_domain(raw: str) -> str:
    d = raw.strip().lower()
    return d.replace("https://", "").replace("http://", "").split("/")[0]


st.title("🛡️ Security Checkup")
st.write(
    "Check whether your website and domain are exposed — explained in plain "
    "English, with free fixes. No account, no jargon."
)

domain_input = st.text_input("Your website or domain", placeholder="example.com")

if st.button("Run checkup", type="primary"):
    domain = _clean_domain(domain_input)
    if not domain:
        st.warning("Please enter a domain, e.g. example.com")
        st.stop()

    with st.spinner(f"Checking {domain} … this takes a few seconds"):
        findings = run_checkup(domain)

    grade, highs, meds, lows = summarize(findings)

    st.markdown(f"### Result for `{domain}`")
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(f"**Grade**\n\n# :{_GRADE_COLOR[grade]}[{grade}]")
    c2.metric("High priority", highs)
    c3.metric("Medium", meds)
    c4.metric("Low", lows)
    st.divider()

    findings = sorted(findings, key=lambda f: (f.order, f.check))
    issues = [f for f in findings if f.severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)]
    notes = [f for f in findings if f.severity is Severity.INFO]
    good = [f for f in findings if f.severity is Severity.OK]

    if issues:
        st.subheader("Things to fix")
        for f in issues:
            icon, box = _STYLE[f.severity]
            box(
                f"{icon} **{f.title}**  ·  _{f.check}_\n\n"
                f"**What it means:** {f.whats_wrong}\n\n"
                f"**How to fix:** {f.how_to_fix}"
            )
    else:
        st.success("✅ No high, medium or low priority issues found. Nice.")

    if notes:
        st.subheader("Worth a look")
        for f in notes:
            icon, box = _STYLE[f.severity]
            box(f"{icon} **{f.title}**\n\n{f.whats_wrong}\n\n**Tip:** {f.how_to_fix}")

    if good:
        st.subheader("Already looking good")
        for f in good:
            st.success(f"✅ {f.title}")

st.divider()
st.caption(
    "These are passive checks of public information (DNS records, the public "
    "certificate, one page load) — the same things any browser does. Only run "
    "active scans on domains you own or are authorised to test."
)
