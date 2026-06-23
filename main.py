"""Command-line entry point for the security checkup.

Usage:
    python main.py example.com
"""
import sys

from checkup.engine import run_checkup
from checkup.report import render


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python main.py <domain>")
        print("Example: python main.py example.com")
        sys.exit(1)

    # Accept a bare domain or a full URL the user pasted.
    domain = sys.argv[1].strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]

    print(f"Running security checkup for {domain} ...\n")
    findings = run_checkup(domain)
    print(render(domain, findings))


if __name__ == "__main__":
    main()
