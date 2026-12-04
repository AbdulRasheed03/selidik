"""Same-origin crawler: collects pages, forms and parameters to test."""
from __future__ import annotations

import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from .client import Client
from .models import Form, InjectionPoint, Page

SKIP = re.compile(r"logout|signout|sign-out|delete|remove|unsubscribe", re.I)


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list = []
        self.forms: list = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get"),
                          "inputs": {}, "types": {}}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            kind = (a.get("type") or "text").lower() if tag == "input" else tag
            if kind in ("submit", "button", "image", "file", "reset"):
                return
            self._form["inputs"][a["name"]] = a.get("value") or ""
            self._form["types"][a["name"]] = kind

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def set_cookie_headers(resp) -> list:
    try:
        return list(resp.raw.headers.getlist("Set-Cookie"))
    except Exception:
        value = resp.headers.get("Set-Cookie")
        return [value] if value else []


def crawl(client: Client, start: str, max_pages: int = 60, max_depth: int = 4):
    scope = client.scope
    queue = deque([(start, 0)])
    seen = {start}
    per_path: dict = {}
    pages: list = []
    points: dict = {}

    def add_point(url: str, method: str, params: dict):
        if params:
            point = InjectionPoint(url.split("?")[0], method, dict(params))
            points.setdefault(point.key(), point)

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        resp = client.get(url)
        if resp is None:
            continue
        ctype = resp.headers.get("Content-Type", "")
        body = resp.text if ("html" in ctype or "text" in ctype) else ""
        parser = _Parser()
        if "html" in ctype:
            try:
                parser.feed(body)
            except Exception:
                pass
        forms = []
        for f in parser.forms:
            action = urldefrag(urljoin(url, f["action"] or url))[0]
            if not scope.in_scope(action) or SKIP.search(action):
                continue
            method = "POST" if f["method"].lower() == "post" else "GET"
            forms.append(Form(url, action, method, f["inputs"], f["types"]))
            add_point(action, method, {k: (v or "test") for k, v in f["inputs"].items()})
        pages.append(Page(url, resp.status_code, dict(resp.headers), set_cookie_headers(resp),
                          body, forms))
        add_point(url, "GET", dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)))

        links = list(parser.links)
        if resp.is_redirect and resp.headers.get("Location"):
            links.append(resp.headers["Location"])
        if depth >= max_depth:
            continue
        for href in links:
            nxt = urldefrag(urljoin(url, href))[0]
            if nxt in seen or not scope.in_scope(nxt) or SKIP.search(nxt):
                continue
            path = urlsplit(nxt).path
            per_path[path] = per_path.get(path, 0) + 1
            if per_path[path] > 4:      # a few examples of each page type is enough
                continue
            seen.add(nxt)
            queue.append((nxt, depth + 1))
    return pages, list(points.values())
