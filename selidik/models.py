from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    url: str
    param: str = ""
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp: str = ""

    def key(self) -> tuple:
        return (self.check, self.url.split("?")[0], self.param)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Form:
    page_url: str
    action: str
    method: str
    inputs: dict = field(default_factory=dict)   # name -> default value
    types: dict = field(default_factory=dict)    # name -> input type


@dataclass
class Page:
    url: str
    status: int
    headers: dict
    set_cookies: list
    body: str
    forms: list


@dataclass
class InjectionPoint:
    """One request shape the scanner may change a single parameter of."""
    url: str        # without query string
    method: str     # GET or POST
    params: dict

    def key(self) -> tuple:
        return (self.method, self.url, tuple(sorted(self.params)))
