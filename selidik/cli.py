from __future__ import annotations

import argparse
import os
import sys

from . import __version__, report
from .models import SEVERITIES
from .scanner import run_scan
from .scope import ScopeError

ANSI = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
        "low": "\033[36m", "info": "\033[90m"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="selidik",
        description="Safe, scope-locked web vulnerability scanner for sites you own.")
    ap.add_argument("--version", action="version", version=f"selidik {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan one website")
    sc.add_argument("target", help="start URL, for example http://127.0.0.1:5000/")
    sc.add_argument("--confirm-authorized", action="store_true",
                    help="state that you own the target or have written permission")
    sc.add_argument("--token", help="ownership token served at /.well-known/selidik.txt (public targets)")
    sc.add_argument("--rate", type=float, default=10, help="max requests per second (default 10)")
    sc.add_argument("--max-requests", type=int, default=1500, help="hard request limit (default 1500)")
    sc.add_argument("--max-pages", type=int, default=60, help="crawl limit (default 60)")
    sc.add_argument("--passive-only", action="store_true", help="only read normal pages, send no test values")
    sc.add_argument("--default-creds", action="store_true",
                    help="also try five well known logins on login forms")
    sc.add_argument("--out", default="reports", help="report folder (default reports)")
    sc.add_argument("--name", default="scan", help="report file name without extension")
    sc.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if a finding at or above this level exists")
    args = ap.parse_args(argv)

    color = sys.stdout.isatty()
    try:
        meta, findings = run_scan(args.target, args.confirm_authorized, args.token, args.rate,
                                  args.max_requests, args.max_pages, args.passive_only,
                                  args.default_creds, log=print)
    except ScopeError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 3
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    os.makedirs(args.out, exist_ok=True)
    base = os.path.join(args.out, args.name)
    for ext, render in (("json", report.to_json), ("md", report.to_markdown), ("html", report.to_html)):
        with open(f"{base}.{ext}", "w", encoding="utf-8") as fh:
            fh.write(render(meta, findings))

    summary = report.summarize(findings)
    print(f"\nDone in {meta['duration']}s with {meta['requests']} requests. "
          f"Risk score {summary['risk_score']}/100 (grade {summary['grade']})")
    for sev in reversed(SEVERITIES):
        n = summary["counts"][sev]
        label = f"{ANSI[sev]}{sev:9}\033[0m" if color else f"{sev:9}"
        print(f"  {label} {n}")
    print(f"Reports: {base}.html, {base}.md, {base}.json")

    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) >= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
