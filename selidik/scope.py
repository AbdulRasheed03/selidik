"""Authorization and scope rules. The scanner refuses to run without these passing.

Rule 1: the operator must pass --confirm-authorized.
Rule 2: the target must be either
          a) a local lab (every resolved address is loopback or private), or
          b) a site that proves ownership by serving
             /.well-known/selidik.txt containing  selidik-authorization=<token>
             where <token> matches the --token value given on the command line.
Rule 3: every request must stay on the exact scheme, host and port of the target.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

PROOF_PATH = "/.well-known/selidik.txt"


class ScopeError(Exception):
    pass


def origin_of(url: str) -> tuple:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScopeError(f"not an http(s) URL: {url}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return (parts.scheme, parts.hostname.lower(), port)


def resolve(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve {host}: {exc}") from exc
    return sorted({ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos}, key=str)


def is_local_lab(host: str) -> bool:
    addrs = resolve(host)
    return bool(addrs) and all(a.is_loopback or a.is_private for a in addrs)


class Scope:
    def __init__(self, target: str):
        self.origin = origin_of(target)
        scheme, host, port = self.origin
        default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        self.base = f"{scheme}://{host}" + ("" if default else f":{port}")

    def in_scope(self, url: str) -> bool:
        try:
            return origin_of(url) == self.origin
        except ScopeError:
            return False

    def check(self, url: str) -> None:
        if not self.in_scope(url):
            raise ScopeError(f"out of scope, request blocked: {url}")


def authorize(scope: Scope, confirmed: bool, token: str | None, fetch) -> str:
    """Return a short reason string when allowed, raise ScopeError when not.

    fetch(url) must return the response body text or None.
    """
    if not confirmed:
        raise ScopeError("refusing to scan: pass --confirm-authorized to state that you "
                         "own this target or have written permission to test it")
    host = scope.origin[1]
    if is_local_lab(host):
        return "local lab target (loopback or private address)"
    if not token:
        raise ScopeError(
            f"refusing to scan {host}: it is a public address. Prove ownership by serving "
            f"{PROOF_PATH} with the line selidik-authorization=<token> and pass --token <token>")
    body = fetch(scope.base + PROOF_PATH) or ""
    wanted = f"selidik-authorization={token}"
    if wanted not in [line.strip() for line in body.splitlines()]:
        raise ScopeError(f"refusing to scan {host}: ownership proof not found at {PROOF_PATH}")
    return f"ownership proof verified at {PROOF_PATH}"
