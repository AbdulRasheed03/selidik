import threading

import pytest

from lab.app import make_lab_server
from selidik import report
from selidik.cli import main
from selidik.client import BudgetExceeded, Client
from selidik.scanner import run_scan
from selidik.scope import Scope, ScopeError, authorize


def _serve(secure):
    server, _app = make_lab_server(secure=secure, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}/"


@pytest.fixture(scope="module")
def vulnerable():
    server, url = _serve(False)
    yield url
    server.shutdown()


@pytest.fixture(scope="module")
def hardened():
    server, url = _serve(True)
    yield url
    server.shutdown()


@pytest.fixture(scope="module")
def vuln_scan(vulnerable):
    return run_scan(vulnerable, confirmed=True, rate=0, default_creds=True)


def checks_found(findings):
    return {f.check for f in findings}


def test_vulnerable_site_findings(vuln_scan):
    _meta, findings = vuln_scan
    expected = {"sqli", "xss-reflected", "open-redirect", "path-traversal", "exposed-file",
                "dir-listing", "default-credentials", "csrf-token", "cors", "cookie-flags",
                "version-disclosure", "verbose-errors", "header-content-security-policy"}
    assert expected <= checks_found(findings)


def test_sqli_found_on_every_injectable_parameter(vuln_scan):
    _meta, findings = vuln_scan
    params = {f.param for f in findings if f.check == "sqli"}
    assert {"id", "q", "username", "password"} <= params


def test_report_never_stores_file_contents(vuln_scan):
    meta, findings = vuln_scan
    text = report.to_json(meta, findings) + report.to_html(meta, findings)
    assert "root:x:0:0" not in text
    assert "demo-not-a-real-password" not in text


def test_hardened_site_is_clean(hardened):
    _meta, findings = run_scan(hardened, confirmed=True, rate=0, default_creds=True)
    assert findings == []


def test_passive_only_sends_no_test_values(vulnerable):
    _meta, findings = run_scan(vulnerable, confirmed=True, rate=0, passive_only=True)
    found = checks_found(findings)
    assert "csrf-token" in found
    assert not found & {"sqli", "xss-reflected", "path-traversal", "open-redirect"}


def test_requires_confirmation(vulnerable):
    with pytest.raises(ScopeError):
        run_scan(vulnerable, confirmed=False)


def test_public_target_refused_without_proof():
    scope = Scope("http://8.8.8.8/")
    with pytest.raises(ScopeError):
        authorize(scope, True, None, lambda url: None)
    with pytest.raises(ScopeError):
        authorize(scope, True, "abc", lambda url: "selidik-authorization=wrong")
    assert "verified" in authorize(scope, True, "abc", lambda url: "selidik-authorization=abc\n")


def test_out_of_scope_requests_blocked(vulnerable):
    client = Client(Scope(vulnerable), rate=0)
    with pytest.raises(ScopeError):
        client.get("http://example.com/")
    with pytest.raises(ScopeError):
        client.get(vulnerable.replace("http://", "https://"))
    assert client.count == 0


def test_request_budget_enforced(vulnerable):
    client = Client(Scope(vulnerable), rate=0, max_requests=2)
    client.get(vulnerable)
    client.get(vulnerable)
    with pytest.raises(BudgetExceeded):
        client.get(vulnerable)


def test_destructive_methods_not_allowed(vulnerable):
    client = Client(Scope(vulnerable), rate=0)
    with pytest.raises(ValueError):
        client.request("DELETE", vulnerable)


def test_cli_writes_reports_and_fail_on(vulnerable, hardened, tmp_path):
    code = main(["scan", vulnerable, "--confirm-authorized", "--rate", "0",
                 "--out", str(tmp_path), "--fail-on", "high"])
    assert code == 2
    for ext in ("html", "md", "json"):
        assert (tmp_path / f"scan.{ext}").stat().st_size > 500
    assert main(["scan", hardened, "--confirm-authorized", "--rate", "0",
                 "--out", str(tmp_path), "--fail-on", "low"]) == 0
    assert main(["scan", vulnerable, "--out", str(tmp_path)]) == 3
