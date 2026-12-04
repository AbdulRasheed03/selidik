"""Security checks.

Design rule: detect, never damage. Every check sends harmless marker values and
only reads the response. Nothing is deleted, changed, dumped or taken over.
"""
from __future__ import annotations

import html
import re
import secrets
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlsplit

from .crawler import _Parser
from .models import Finding, InjectionPoint

TOKEN_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity", re.I)
SQL_ERRORS = re.compile(
    r"sqlite3\.\w*Error|SQL syntax.*MySQL|unrecognized token|near \".*\": syntax error|"
    r"unterminated quoted string|ORA-\d{5}|PostgreSQL.*ERROR|psycopg2\.|ODBC SQL Server Driver|"
    r"Unclosed quotation mark|mysql_fetch|SQLSTATE\[", re.I | re.S)
REDIRECT_NAME = re.compile(r"^(next|url|redirect|redirect_uri|return|returnto|return_url|dest|"
                           r"destination|goto|continue|target|to|out|link)$", re.I)
FILE_NAME = re.compile(r"^(file|filename|path|doc|document|page|template|name|download|f|load)$", re.I)
LISTING = re.compile(r"<title>\s*Index of /|Directory listing for /", re.I)

REDIRECT_PROBE = "https://selidik-redirect-test.invalid/"
CORS_PROBE = "https://selidik-cors-test.invalid"
DEFAULT_CREDS = [("admin", "admin"), ("admin", "admin123"), ("admin", "password"),
                 ("root", "root"), ("test", "test")]

SENSITIVE = [  # path, content signature, what it is
    (".env", re.compile(r"^[A-Z0-9_]*(PASSWORD|SECRET|KEY|TOKEN)[A-Z0-9_]*\s*=", re.M), "environment file"),
    (".git/config", re.compile(r"\[core\]"), "Git repository config"),
    ("backup.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "database backup"),
    ("dump.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "database backup"),
    ("db.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "database backup"),
    ("config.php.bak", re.compile(r"<\?php"), "source code backup"),
    ("phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version"), "PHP info page"),
    ("server-status", re.compile(r"Apache Server Status"), "server status page"),
]
COMMON_DIRS = ["backup/", "backups/", "uploads/", "files/", "admin/", "old/", "tmp/"]


class Context:
    def __init__(self, client, pages, points, start, default_creds=False, log=None):
        self.client = client
        self.pages = pages
        self.points = points
        self.start = start
        self.default_creds = default_creds
        self.findings: dict = {}
        self.log = log or (lambda msg: None)

    def add(self, finding: Finding) -> None:
        if finding.key() not in self.findings:
            self.findings[finding.key()] = finding
            self.log(f"  [{finding.severity.upper():8}] {finding.title}"
                     + (f" ({finding.param})" if finding.param else ""))

    def send(self, point: InjectionPoint, name: str | None = None, value: str | None = None):
        params = dict(point.params)
        if name is not None:
            params[name] = value
        if point.method == "POST":
            return self.client.request("POST", point.url, data=params)
        return self.client.request("GET", point.url, params=params)


def _clip(text: str, limit: int = 220) -> str:
    text = html.unescape(re.sub(r"<[^>]*>|^[^<]*>|<[^>]*$", " ", text))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a[:6000], b[:6000]).quick_ratio()


def _testable(point: InjectionPoint):
    return [n for n in point.params if not TOKEN_NAME.search(n)]


# ---------------------------------------------------------------- passive checks

def check_headers(ctx: Context) -> None:
    page = ctx.pages[0]
    h = {k.lower(): v for k, v in page.headers.items()}
    https = page.url.startswith("https://")
    csp = h.get("content-security-policy", "")
    wanted = [
        ("content-security-policy", not csp, "low", "Content-Security-Policy header missing",
         "Without a CSP the browser has no second line of defence against script injection.",
         "Send a Content-Security-Policy that limits scripts to your own origin.", "CWE-693"),
        ("x-frame-options", "x-frame-options" not in h and "frame-ancestors" not in csp, "low",
         "Clickjacking protection missing",
         "The site can be loaded inside a frame on another website.",
         "Send X-Frame-Options: DENY or a CSP frame-ancestors rule.", "CWE-1021"),
        ("x-content-type-options", h.get("x-content-type-options", "").lower() != "nosniff", "low",
         "X-Content-Type-Options header missing",
         "Browsers may guess content types and treat uploads as scripts.",
         "Send X-Content-Type-Options: nosniff.", "CWE-693"),
        ("referrer-policy", "referrer-policy" not in h, "info", "Referrer-Policy header missing",
         "Full page addresses may leak to other sites through the Referer header.",
         "Send Referrer-Policy: same-origin or strict-origin-when-cross-origin.", "CWE-200"),
        ("strict-transport-security", https and "strict-transport-security" not in h, "low",
         "HSTS header missing", "Browsers are not told to always use HTTPS for this site.",
         "Send Strict-Transport-Security with a long max-age.", "CWE-319"),
    ]
    for name, missing, sev, title, desc, fix, cwe in wanted:
        if missing:
            ctx.add(Finding(f"header-{name}", title, sev, page.url, evidence=f"{name}: (not set)",
                            description=desc, remediation=fix, cwe=cwe,
                            owasp="A05 Security Misconfiguration"))
    for name in ("server", "x-powered-by"):
        value = h.get(name, "")
        if re.search(r"\d+\.\d+", value):
            ctx.add(Finding("version-disclosure", "Software version shown in response headers", "low",
                            page.url, param=name, evidence=f"{name}: {value}",
                            description="Exact versions help an attacker look up known weaknesses.",
                            remediation="Remove or shorten the header so it shows no version.",
                            cwe="CWE-200", owasp="A05 Security Misconfiguration"))


def check_cookies(ctx: Context) -> None:
    seen = set()
    for page in ctx.pages:
        for raw in page.set_cookies:
            name = raw.split("=", 1)[0].strip()
            if name in seen:
                continue
            seen.add(name)
            attrs = [part.strip().lower() for part in raw.split(";")[1:]]
            missing = []
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if not any(a.startswith("samesite") for a in attrs):
                missing.append("SameSite")
            if page.url.startswith("https://") and "secure" not in attrs:
                missing.append("Secure")
            if not missing:
                continue
            sessionish = bool(re.search(r"sess|auth|token|sid", name, re.I))
            ctx.add(Finding("cookie-flags", f"Cookie '{name}' set without {', '.join(missing)}",
                            "medium" if sessionish and "HttpOnly" in missing else "low",
                            page.url, param=name, evidence=_clip("Set-Cookie: " + re.sub(r"=[^;]*", "=<value>", raw, count=1)),
                            description="Missing flags make the cookie easier to steal with script "
                                        "injection or to send from another site.",
                            remediation="Set HttpOnly, SameSite=Lax (or Strict) and Secure on session cookies.",
                            cwe="CWE-1004", owasp="A05 Security Misconfiguration"))


def check_csrf(ctx: Context) -> None:
    for page in ctx.pages:
        for form in page.forms:
            if form.method != "POST":
                continue
            if any(TOKEN_NAME.search(n) for n in form.inputs):
                continue
            ctx.add(Finding("csrf-token", "Form accepts POST without an anti-CSRF token", "medium",
                            form.action, evidence=f"form on {page.url} has fields: {', '.join(form.inputs) or '(none)'}",
                            description="Another website could submit this form on behalf of a logged in visitor.",
                            remediation="Add a random per-session token to every state changing form and check it on the server.",
                            cwe="CWE-352", owasp="A01 Broken Access Control"))


def check_cors(ctx: Context) -> None:
    resp = ctx.client.get(ctx.start, headers={"Origin": CORS_PROBE})
    if resp is None:
        return
    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    creds = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == CORS_PROBE:
        ctx.add(Finding("cors", "CORS policy trusts any website" + (" with credentials" if creds else ""),
                        "medium" if creds else "low", ctx.start,
                        evidence=f"Access-Control-Allow-Origin: {acao}; Allow-Credentials: {str(creds).lower()}",
                        description="The server copies any Origin into its CORS headers, so other "
                                    "sites can read responses" + (" using the visitor's cookies." if creds else "."),
                        remediation="Only allow a fixed list of trusted origins.",
                        cwe="CWE-942", owasp="A05 Security Misconfiguration"))


# ----------------------------------------------------------------- active checks

def check_xss(ctx: Context) -> None:
    for point in ctx.points:
        for name in _testable(point):
            marker = "sldk" + secrets.token_hex(4)
            probe = f'{marker}<i x="1">'       # harmless tag, no script
            resp = ctx.send(point, name, probe)
            if resp is None or "html" not in resp.headers.get("Content-Type", ""):
                continue
            idx = resp.text.find(probe)
            if idx >= 0:
                ctx.add(Finding("xss-reflected", "Reflected cross-site scripting (XSS)", "high",
                                point.url, param=name,
                                evidence=f"{point.method} {name}={probe} came back unescaped: "
                                         + _clip(resp.text[max(0, idx - 40): idx + len(probe) + 20]),
                                description="Input is placed into the page without escaping, so an "
                                            "attacker's link could run script in a visitor's browser.",
                                remediation="Escape output for its HTML context (use the template "
                                            "engine's auto-escaping) and add a Content-Security-Policy.",
                                cwe="CWE-79", owasp="A03 Injection"))


def check_sqli(ctx: Context) -> None:
    for point in ctx.points:
        base = ctx.send(point)
        if base is None:
            continue
        for name in _testable(point):
            original = str(point.params[name])
            resp = ctx.send(point, name, original + "'")
            if resp is not None and not SQL_ERRORS.search(base.text):
                hit = SQL_ERRORS.search(resp.text)
                if hit:
                    ctx.add(Finding("sqli", "SQL injection (database error triggered)", "critical",
                                    point.url, param=name,
                                    evidence=f"{point.method} {name}={original}' returned HTTP {resp.status_code}: "
                                             + _clip(resp.text[max(0, hit.start() - 20): hit.start() + 160]),
                                    description="A single quote in this field breaks the SQL query, which "
                                                "means input is being joined into the query text.",
                                    remediation="Use parameterized queries (placeholders) everywhere. Never "
                                                "build SQL with string formatting.",
                                    cwe="CWE-89", owasp="A03 Injection"))
                    ctx.add(Finding("verbose-errors", "Detailed error messages shown to visitors", "low",
                                    point.url, evidence=_clip(resp.text[hit.start(): hit.start() + 120]),
                                    description="Internal error text helps an attacker understand the backend.",
                                    remediation="Show a generic error page and keep details in server logs.",
                                    cwe="CWE-209", owasp="A05 Security Misconfiguration"))
                    continue
            # boolean test: a true condition should match the normal page, a false one should not
            if original.isdigit():
                true_v, false_v = f"{original} AND 1=1", f"{original} AND 1=2"
            else:
                true_v, false_v = f"{original}' AND '1'='1' -- ", f"{original}' AND '1'='2' -- "
            rt = ctx.send(point, name, true_v)
            rf = ctx.send(point, name, false_v)
            if rt is None or rf is None:
                continue
            same_as_base = rt.status_code == base.status_code and _similar(rt.text, base.text) > 0.97
            differs = rf.status_code != rt.status_code or _similar(rf.text, rt.text) < 0.90
            if same_as_base and differs:
                ctx.add(Finding("sqli", "SQL injection (true/false conditions change the page)", "critical",
                                point.url, param=name,
                                evidence=f"{name}={true_v} gave HTTP {rt.status_code} like the normal page, "
                                         f"{name}={false_v} gave HTTP {rf.status_code} with different content",
                                description="The page reacts to SQL logic placed in this field, so input "
                                            "is being joined into the query text.",
                                remediation="Use parameterized queries (placeholders) and validate that "
                                            "numeric fields really are numbers.",
                                cwe="CWE-89", owasp="A03 Injection"))


def check_open_redirect(ctx: Context) -> None:
    for point in ctx.points:
        for name in _testable(point):
            value = str(point.params[name])
            if not (REDIRECT_NAME.match(name) or value.startswith(("http://", "https://", "/"))):
                continue
            resp = ctx.send(point, name, REDIRECT_PROBE)
            if resp is None:
                continue
            location = resp.headers.get("Location", "")
            if resp.is_redirect and location.startswith(REDIRECT_PROBE):
                ctx.add(Finding("open-redirect", "Open redirect", "medium", point.url, param=name,
                                evidence=f"{name}={REDIRECT_PROBE} returned HTTP {resp.status_code} Location: {location}",
                                description="A link on this site can send visitors to any other website, "
                                            "which is useful for phishing.",
                                remediation="Only redirect to relative paths on your own site or to a fixed allow list.",
                                cwe="CWE-601", owasp="A01 Broken Access Control"))


def check_path_traversal(ctx: Context) -> None:
    probes = [("../" * 8 + "etc/passwd", re.compile(r"root:[^:]*:0:0:")),
              ("..\\" * 8 + "windows\\win.ini", re.compile(r"\[fonts\]|\[extensions\]", re.I))]
    for point in ctx.points:
        for name in _testable(point):
            value = str(point.params[name])
            if not (FILE_NAME.match(name) or re.search(r"\.\w{2,4}$", value)):
                continue
            for payload, signature in probes:
                resp = ctx.send(point, name, payload)
                if resp is not None and signature.search(resp.text):
                    ctx.add(Finding("path-traversal", "Path traversal (files outside the web folder can be read)",
                                    "high", point.url, param=name,
                                    evidence=f"{name}={payload} returned a system file "
                                             "(content not stored in this report)",
                                    description="The file name is used without checks, so ../ sequences "
                                                "reach files anywhere the server can read.",
                                    remediation="Resolve the path and confirm it stays inside the allowed "
                                                "folder, or map ids to files instead of taking names.",
                                    cwe="CWE-22", owasp="A01 Broken Access Control"))
                    break


def check_exposed_files(ctx: Context) -> None:
    root = ctx.client.scope.base + "/"
    missing = ctx.client.get(root + "selidik-" + secrets.token_hex(6))
    soft_404 = missing.text if missing is not None and missing.status_code == 200 else None

    def fetch(url):
        resp = ctx.client.get(url)
        if resp is None or resp.status_code != 200:
            return None
        if soft_404 is not None and _similar(resp.text, soft_404) > 0.95:
            return None
        return resp

    def sensitive(url, text, what=None):
        for path, signature, label in SENSITIVE:
            if (what == label or what is None) and signature.search(text):
                ctx.add(Finding("exposed-file", f"Sensitive file reachable from the web ({label})", "high",
                                url, evidence=f"HTTP 200, content matches a {label} "
                                              "(content not stored in this report)",
                                description="Files like this often hold passwords, keys or user data.",
                                remediation="Remove the file from the web folder and block dot files and "
                                            "backups in the web server config. Rotate any secrets it held.",
                                cwe="CWE-538", owasp="A05 Security Misconfiguration"))
                return True
        return False

    for path, _sig, label in SENSITIVE:
        resp = fetch(root + path)
        if resp is not None:
            sensitive(root + path, resp.text, label)

    dirs = set(COMMON_DIRS)
    robots = fetch(root + "robots.txt")
    if robots is not None:
        for line in robots.text.splitlines():
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip().lstrip("/")
                if path and "*" not in path:
                    dirs.add(path if path.endswith("/") else path + "/")
    for page in ctx.pages:
        path = urlsplit(page.url).path
        if path.count("/") > 1:
            dirs.add(path.rsplit("/", 1)[0].lstrip("/") + "/")
    for d in sorted(dirs)[:25]:
        resp = fetch(root + d)
        if resp is None or not LISTING.search(resp.text):
            continue
        ctx.add(Finding("dir-listing", "Directory listing enabled", "medium", root + d,
                        evidence=_clip(re.sub(r"<[^>]+>", " ", resp.text), 120),
                        description="Anyone can browse the files in this folder.",
                        remediation="Turn off directory listing and move private files out of the web folder.",
                        cwe="CWE-548", owasp="A05 Security Misconfiguration"))
        parser = _Parser()
        parser.feed(resp.text)
        for href in parser.links[:5]:
            target = urljoin(root + d, href)
            if ctx.client.scope.in_scope(target) and not target.endswith("/"):
                item = fetch(target)
                if item is not None:
                    sensitive(target, item.text)


def check_default_credentials(ctx: Context) -> None:
    """Opt in. Tries five well known username and password pairs, then stops."""
    done = set()
    for page in list(ctx.pages):
        for form in page.forms:
            pw = [n for n, t in form.types.items() if t == "password"]
            users = [n for n, t in form.types.items() if t in ("text", "email")]
            if form.method != "POST" or len(pw) != 1 or not users or form.action in done:
                continue
            done.add(form.action)

            def attempt(username, password):
                fresh = ctx.client.get(form.page_url)     # new page load picks up a fresh CSRF token
                data = dict(form.inputs)
                if fresh is not None:
                    parser = _Parser()
                    parser.feed(fresh.text)
                    for f in parser.forms:
                        if urljoin(form.page_url, f["action"] or form.page_url) == form.action:
                            data = dict(f["inputs"])
                data[users[0]], data[pw[0]] = username, password
                resp = ctx.client.request("POST", form.action, data=data)
                return None if resp is None else (resp.status_code, resp.headers.get("Location", ""))

            bad = attempt("selidik-" + secrets.token_hex(3), secrets.token_hex(8))
            if bad is None:
                continue
            for username, password in DEFAULT_CREDS:
                got = attempt(username, password)
                if got is None or got == bad:
                    continue
                status, location = got
                if status in (301, 302, 303, 307) and "login" not in location.lower():
                    ctx.add(Finding("default-credentials", "Login accepts a well known default password", "high",
                                    form.action, param=users[0],
                                    evidence=f"username '{username}' with a common default password was "
                                             f"accepted (HTTP {status} to {location})",
                                    description="Default or very common passwords are the first thing an attacker tries.",
                                    remediation="Change the password, enforce a password policy and add login rate limiting.",
                                    cwe="CWE-1392", owasp="A07 Identification and Authentication Failures"))
                    ctx.client.session.cookies.clear()
                    break


PASSIVE = [check_headers, check_cookies, check_csrf, check_cors]
ACTIVE = [check_xss, check_sqli, check_open_redirect, check_path_traversal, check_exposed_files]
