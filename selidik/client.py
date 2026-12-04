"""HTTP client with the safety limits built in: scope lock, rate limit, request budget."""
from __future__ import annotations

import time

import requests

from .scope import Scope

USER_AGENT = "Selidik/1.0 (authorized security scan)"


class BudgetExceeded(Exception):
    pass


class Client:
    def __init__(self, scope: Scope, rate: float = 10.0, max_requests: int = 1500,
                 timeout: float = 8.0):
        self.scope = scope
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.max_requests = max_requests
        self.timeout = timeout
        self.count = 0
        self._last = 0.0
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["User-Agent"] = USER_AGENT

    def request(self, method: str, url: str, **kwargs) -> requests.Response | None:
        """Send one in-scope request. Redirects are never followed automatically."""
        if method not in ("GET", "POST", "OPTIONS"):
            raise ValueError(f"method not allowed by the scanner: {method}")
        self.scope.check(url)
        if self.count >= self.max_requests:
            raise BudgetExceeded(f"request budget of {self.max_requests} used up")
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.count += 1
        try:
            return self.session.request(method, url, timeout=self.timeout,
                                        allow_redirects=False, **kwargs)
        except requests.RequestException:
            return None

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)
