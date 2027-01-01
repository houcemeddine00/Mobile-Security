"""Results that prove nothing must not be PASS, and no request or secret may leave its place."""
from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import sample_api
from helpers import common, load, new_assessment, zap_message

zap_tests, cases = load("zap-tests"), load("stage-cases")


@pytest.fixture
def account(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in sample_api.CREDENTIALS.items():
        monkeypatch.setenv(name, value)


def run_profile(server: ThreadingHTTPServer, **changes: object) -> dict[str, dict[str, str]]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        profile = {**sample_api.PROFILE, **changes, "base_url": f"http://127.0.0.1:{server.server_port}"}
        return zap_tests.run_cases(zap_tests.Api(profile, None, delay=0), "test")
    finally:
        server.shutdown()
        server.server_close()


def passed(results: dict[str, dict[str, str]], *ids: str) -> set[str]:
    return {i for i in ids if results[i]["status"] == "PASS"}


# ---- test cases
def test_wrong_auth_header_does_not_pass_access_cases(account: None) -> None:
    """Every request gets 401 then, which looks like a refused token."""
    results = run_profile(sample_api.server(0, False), auth_header="X-Wrong: {token}")
    assert not passed(results, "HP-03", "HP-15", "NP-06", "NP-07", "NP-08", "NP-09", "NP-10"), results


def test_wrong_paths_do_not_pass_input_cases(account: None) -> None:
    missing = [{"method": "GET", "path": "/wrong", "auth": False, "query": {"page": "1", "limit": "10"}},
               {"method": "GET", "path": "/also/{id}", "auth": False, "path_params": {"id": 7}}]
    results = run_profile(sample_api.server(0, False), endpoints=missing)
    assert not passed(results, "HP-06", "HP-07", "HP-08", "HP-10", "NP-14", "NP-15", "NP-16", "EC-12", "EC-13", "EC-14", "EC-15", "EC-16",
                      "EC-17", "EC-18", "EC-19", "EC-20"), results


def test_rate_limited_answers_are_not_a_pass(account: None) -> None:
    class Limited(BaseHTTPRequestHandler):
        def answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_TRACE = answer

        def log_message(self, *_args: object) -> None:
            pass

    results = run_profile(ThreadingHTTPServer(("127.0.0.1", 0), Limited))
    assert {k for k, v in results.items() if v["status"] == "PASS"} == {"NP-20"}


def test_unknown_auth_is_not_tested(account: None) -> None:
    api = zap_tests.Api({**sample_api.PROFILE, "base_url": "http://127.0.0.1:1", "endpoints": [{"path": "/x", "auth": None}]}, None)
    with pytest.raises(zap_tests.Skip):
        api.reads()


def test_wrong_profile_entry_costs_only_its_own_cases(account: None) -> None:
    results = run_profile(sample_api.server(0, False), logout={"path": 5})
    assert results["HP-20"]["status"] == "NOT TESTED" and results["NP-04"]["status"] == "PASS"


@pytest.mark.parametrize("path", [".evil.test/x", "@evil.test/x", ":81/x", "x"])
def test_request_cannot_leave_the_approved_server(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    api = zap_tests.Api({"base_url": "http://127.0.0.1"}, None)
    monkeypatch.setattr(api.requests.Session, "send", lambda *_a, **_k: pytest.fail("sent"))
    with pytest.raises(common.StageError, match="nothing was sent"):
        api.send("GET", path)


def test_server_that_is_down_does_not_pass_the_tls_case() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        api = zap_tests.Api({"base_url": f"https://127.0.0.1:{probe.getsockname()[1]}"}, None)
    with pytest.raises(OSError):
        zap_tests.t_old_tls_refused(api)


def test_profile_keeps_to_the_base_path_and_drops_secret_paths() -> None:
    base = "https://h.example/api"
    messages = [zap_message(u) for u in ("https://h.example:443/api/a", "https://h.example/other", "https://h.example/apix", "http://h.example/api/b",
                                         "https://h.example/api/reset/eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl")]
    assert [e["path"] for e in zap_tests.build_profile(base, messages, {})["endpoints"]] == ["/a"]


def test_init_records_that_the_target_is_a_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assessment = new_assessment(tmp_path, "--target-url", "http://127.0.0.1:3000")
    plan = common.write_json(tmp_path / "plan.json", {"kind": "project", "endpoints": []})
    zap = load("zap-runner")
    monkeypatch.setattr(zap_tests, "import_module", lambda _: zap)
    monkeypatch.setattr(zap.Zap, "require", lambda _: None)
    monkeypatch.setattr(zap.Zap, "pages", lambda *_a, **_k: [])
    assert zap_tests.main(["init", str(assessment.root), "--plan", str(plan)]) == 0
    server = next(s for s in cases.resolve(common.Assessment(assessment.root)) if s["folder"] == "02-server")
    assert next(c for c in server["cases"] if c["id"] == "SV-14")["reason"].startswith("Needs a person")


# ---- traffic
def https_status(messages: list[dict], targets: list[str]) -> str:
    zap, result = load("zap-runner"), common.StageResult("zap", "OWASP ZAP")
    zap.evaluate(result, [zap.parse_message(m) for m in messages], [], common.load_config("zap-automation.yaml"), 0, targets)
    assert not [f for f in result.findings if f.key == "network:cleartext"]
    return next(c.status for c in result.checks if c.id == "NET-HTTPS")


def test_https_passes_only_with_traffic_to_the_server_in_scope() -> None:
    message = [zap_message("https://other.example.net/a")]
    assert https_status(message, ["https://api.example.org"]) == "NOT TESTED"
    assert https_status([*message, zap_message("https://api.example.org/a")], ["https://api.example.org"]) == "PASS"


def test_local_backend_without_tls_is_not_a_finding() -> None:
    assert https_status([zap_message("http://127.0.0.1:3000/a")], ["http://127.0.0.1:3000"]) == "NOT TESTED"


# ---- secrets
def test_every_form_of_a_credential_is_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MST_TEST_USERNAME", "amal")
    monkeypatch.setenv("MST_TEST_PASSWORD", 'amal"<Tail é&9')
    monkeypatch.setenv("MST_TEST2_PASSWORD", "Second-Account-7")
    from html import escape
    from urllib.parse import quote, quote_plus

    value = 'amal"<Tail é&9'
    for form in (value, json.dumps(value), json.dumps(value, ensure_ascii=False), escape(value), quote(value), quote_plus(value), "Second-Account-7"):
        assert not [part for part in ("Tail", "Second-Account") if part in common.redact(f"x {form} y")], form


def test_redacted_report_replaces_the_file(tmp_path: Path) -> None:
    path = tmp_path / "r.html"
    path.write_text("password=Hidden-Pass-1 é", encoding="utf-8")
    common.redact_file(path)
    assert "Hidden-Pass-1" not in path.read_text(encoding="utf-8") and "é" in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("text", [
    '{"password": "S3cret&pass,x"}', "&quot;password&quot;: &quot;S3cret&amp;pass&quot;", r'{\"password\": \"S3cret-pass\"}',
    "&#34;api_key&#34;:&#34;S3cret-pass&#34;", "password=S3cret-pass&page=2", "pwd: 'S3cret pass'"])
def test_passwords_are_removed_in_every_quoting(text: str) -> None:
    clean = common.redact(text)
    assert "S3cret" not in clean and "pass" not in clean.replace("password", "").replace("page", ""), clean
    assert common.redact(clean) == clean


def test_report_accepts_text_longer_than_a_page(tmp_path: Path) -> None:
    assessment = new_assessment(tmp_path)
    result = common.StageResult("zap-active", "OWASP ZAP (active)")
    result.findings.append(common.Finding("zap:40012:x:h", "XSS", "Backend", "High", "h", "d", "e", "ZAP", "r", "Encode the output. " * 400))
    assessment.save_stage(result)
    assert load("findings-processor").main([str(assessment.root)]) == 0
    assert load("pdf-generator").main([str(assessment.root)]) == 0
