"""Scan orchestration: authorize, crawl, run checks, return findings."""
from __future__ import annotations

import time
from datetime import datetime

from . import checks
from .client import BudgetExceeded, Client
from .crawler import crawl
from .scope import Scope, authorize


def run_scan(target: str, confirmed: bool, token: str | None = None, rate: float = 10.0,
             max_requests: int = 1500, max_pages: int = 60, passive_only: bool = False,
             default_creds: bool = False, log=None):
    """Return (meta, findings). Raises ScopeError when the scan is not allowed."""
    log = log or (lambda msg: None)
    scope = Scope(target)

    def proof_fetch(url):
        probe = Client(scope, rate=rate, max_requests=1)
        resp = probe.get(url)
        return resp.text if resp is not None and resp.status_code == 200 else None

    reason = authorize(scope, confirmed, token, proof_fetch)
    log(f"Authorized: {reason}")

    client = Client(scope, rate=rate, max_requests=max_requests)
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t0 = time.monotonic()
    pages, points = [], []
    ctx = None
    stopped = ""
    try:
        log("Crawling...")
        pages, points = crawl(client, target, max_pages=max_pages)
        if not pages:
            raise RuntimeError(f"target did not answer: {target}")
        log(f"  {len(pages)} pages, {sum(len(p.params) for p in points)} parameters")
        ctx = checks.Context(client, pages, points, target, default_creds, log)
        todo = list(checks.PASSIVE)
        if not passive_only:
            todo += checks.ACTIVE
            if default_creds:
                todo.append(checks.check_default_credentials)
        log("Running checks...")
        for check in todo:
            check(ctx)
    except BudgetExceeded as exc:
        stopped = str(exc)
        log(f"Stopped early: {exc}")

    meta = {
        "target": target,
        "started": started,
        "duration": round(time.monotonic() - t0, 1),
        "authorization": reason,
        "pages": len(pages),
        "parameters": sum(len(p.params) for p in points),
        "requests": client.count,
        "max_requests": max_requests,
        "rate": rate,
        "mode": "passive only" if passive_only else "passive and safe active checks",
        "stopped_early": stopped,
    }
    return meta, list(ctx.findings.values()) if ctx else []
