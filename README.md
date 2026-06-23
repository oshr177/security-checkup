# Security Checkup

A friendly, **plain-English security checkup** for small websites and domains —
built for the small businesses and individuals who can't afford a security
consultant.

It runs a few **non-intrusive, read-only checks** of public information and
returns a prioritised report that explains each issue in normal words, with
concrete (mostly free) steps to fix it.

## What it checks (v1)

1. **Email authentication (SPF / DKIM / DMARC)** — whether scammers can send
   email pretending to be your domain.
2. **HTTPS / SSL certificate** — whether the site is encrypted, and whether the
   certificate is valid and not about to expire.
3. **Security headers** — common protective HTTP headers that defend visitors
   from attacks like clickjacking and cross-site scripting.

## Install

```bash
pip install -r requirements.txt
```

## Use

```bash
python main.py example.com
```

You get a graded report: each issue, what it means, and how to fix it.

## Project layout

```
main.py                 # command-line entry point
checkup/
  findings.py           # the Finding type shared by every check
  engine.py             # runs each check and collects the findings
  report.py             # turns findings into the plain-English report
  checks/
    email_auth.py       # SPF / DKIM / DMARC
    ssl_tls.py          # HTTPS + certificate
    http_headers.py     # security headers
```

**Adding a new check** = drop a module in `checks/` that exposes a
`check(domain)` function returning a list of `Finding`s, then add it to `_CHECKS`
in `checkup/engine.py`. That's the whole extension model.

## Ethics & scope

Every current check is **passive** — it only reads public information (DNS
records, the public certificate, a single page load), the same things any
browser or free online checker does. That's why they're safe to run on any
domain.

When future versions add **active** checks (port scanning, vulnerability
probing), only run those against assets **you own or are authorised to test**.

## Roadmap ideas (v2+)

- Open-port check (gated behind ownership verification)
- Breach-exposure lookup
- A simple web interface (e.g. Streamlit) so non-technical people can use it
- Continuous monitoring + alerts
