"""Offline tests: fixtures and local fake servers only, no device, Docker or internet."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from helpers import FIXTURES, REPO, SCRIPTS, SKILL, common, fixture, load, new_assessment, zap_alert, zap_message
from pypdf import PdfReader

sys.path.insert(0, str(REPO / "examples"))
import make_sample_report  # noqa: E402

Status = dict[str, str]


@pytest.fixture
def assessment(tmp_path: Path) -> common.Assessment:
    return new_assessment(tmp_path)


def statuses(stage: dict) -> Status:
    return {c["id"]: c["status"] for c in stage["checks"]}


# ---- skill structure
def test_skill_frontmatter_and_links() -> None:
    text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    meta = yaml.safe_load(text.split("---")[1])
    assert meta["name"] == SKILL.name == "mobile-security-testing"
    assert meta["description"].startswith("Use when") and len(meta["description"]) <= 1024
    for path in re.findall(r"`((?:references|scripts|config|templates)/[\w./-]+\.\w+)`", text):
        assert (SKILL / path).is_file(), path


@pytest.mark.parametrize("path", sorted((SKILL / "config").glob("*.yaml")), ids=lambda p: p.name)
def test_yaml_is_valid(path: Path) -> None:
    assert common.load_config(path.name)


def test_check_ids_are_unique_and_used_ids_exist() -> None:
    ids = [c["id"] for c in common.load_config("security-checks.yaml")["checks"]]
    assert len(ids) == len(set(ids))
    used = {m for p in SCRIPTS.glob("*.py")
            for m in re.findall(r'"((?:STATIC|DEP|ADB|RT|NET)-[A-Z]+)"', p.read_text(encoding="utf-8"))}
    assert used <= set(ids)


@pytest.mark.parametrize("script", sorted(p.name for p in SCRIPTS.glob("*-*.py")))
def test_help_works(script: str) -> None:
    done = subprocess.run([sys.executable, str(SCRIPTS / script), "--help"], capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr


# ---- redaction
def test_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MST_TEST_PASSWORD", "Correct-Horse")
    text = common.redact('login Correct-Horse "password": "abc12345" Authorization: Bearer abcdefghijkl.mnop')
    assert not re.search("Correct-Horse|abc12345|abcdefghijkl", text)
    assert common.redact(text) == text
    assert common.redact("android:allowBackup=true, targetSdk=34") == "android:allowBackup=true, targetSdk=34"


def test_pass_needs_evidence() -> None:
    with pytest.raises(ValueError):
        common.Check("X", common.PASS, "looks fine")


# ---- APK analysis
def test_manifest_analysis(assessment: common.Assessment) -> None:
    apk = assessment.meta["apk"]
    assert (apk["package_name"], apk["version_name"], apk["min_sdk"], apk["target_sdk"]) == (
        "com.example.sampleshop", "1.2.0", 23, 34)
    assert apk["launcher_activity"] == "com.example.sampleshop.MainActivity"
    assert apk["libraries"]["androidx.core:core"] == "1.13.1"
    stage = assessment.load_stage("static")
    result = statuses(stage)
    assert result["STATIC-DEBUG"] == result["STATIC-CLEARTEXT"] == "FAIL"
    assert result["STATIC-BACKUP"] == result["STATIC-EXPORTED"] == "WARNING"
    exported = {f["component"] for f in stage["findings"] if f["key"].startswith("exported:")}
    assert exported == {"com.example.sampleshop.DeepLinkActivity", "com.example.sampleshop.OrdersProvider"}


def test_rejects_bad_input(tmp_path: Path) -> None:
    broken = tmp_path / "broken.apk"
    broken.write_text("not a zip")
    assert load("apk-analyzer").main([str(broken), "--output-dir", str(tmp_path)]) == common.EXIT_ERROR
    assert load("apk-analyzer").main([str(tmp_path / "none.apk")]) == common.EXIT_USAGE
    assert not list(tmp_path.rglob("assessment.json"))


# ---- MobSF
class FakeMobSF(BaseHTTPRequestHandler):
    """The part of the MobSF REST API that the runner uses, including delayed reports."""
    polls = 0

    def reply(self, code: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/login/":
            return self.reply(200, "Mob<strong>SF</strong>")
        if self.headers.get("X-Mobsf-Api-Key") != "good":
            return self.reply(401, {"error": "You are unauthorized to make this request."})
        if self.path == "/api/v1/upload":
            return self.reply(200, {"hash": "0" * 32}) if b'name="file"' in body else self.reply(422, {})
        if self.path == "/api/v1/report_json":
            FakeMobSF.polls += 1
            return self.reply(404, {"report": "Report not Found"}) if FakeMobSF.polls == 1 else self.reply(
                200, fixture("mobsf-report.sample.json"))
        return self.reply(200, {})

    do_GET = do_POST = handle_any

    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture
def mobsf_url(monkeypatch: pytest.MonkeyPatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMobSF)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    FakeMobSF.polls = 0
    config = common.load_config("mobsf-config.yaml")
    config["timeouts"]["poll_interval"] = 0
    monkeypatch.setattr(load("mobsf-runner"), "load_config", lambda *_: config)
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_mobsf_rest_flow(assessment: common.Assessment, mobsf_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOBSF_API_KEY", "good")
    assert load("mobsf-runner").main([str(assessment.root), "--url", mobsf_url]) == 0
    stage = assessment.load_stage("mobsf")
    result = statuses(stage)
    assert result["STATIC-CRYPTO"] == "FAIL" and result["STATIC-NETSEC"] == "PASS"
    assert result["STATIC-WEBVIEW"] == "NOT TESTED"  # silence is not a pass
    assert "SAMPLE-not-a-real-key" not in json.dumps(stage)
    assert FakeMobSF.polls == 2
    assert load("mobsf-runner").main([str(assessment.root), "--url", mobsf_url]) == 0
    assert FakeMobSF.polls == 2  # the second run reuses the report


def test_mobsf_bad_key_and_remote_upload_are_blocked(assessment: common.Assessment, mobsf_url: str,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOBSF_API_KEY", "bad")
    runner = load("mobsf-runner")
    assert runner.main([str(assessment.root), "--url", mobsf_url]) == common.EXIT_BLOCKED
    assert runner.main([str(assessment.root), "--url", "https://mobsf.example.com"]) == common.EXIT_BLOCKED
    stage = assessment.load_stage("mobsf")
    assert set(statuses(stage).values()) == {"BLOCKED"} and "--approve-remote-upload" in stage["limitations"][0]


def test_mobsf_report_of_another_apk_is_refused(assessment: common.Assessment, tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text(json.dumps({**fixture("mobsf-report.sample.json"), "sha256": "f" * 64}))
    assert load("mobsf-runner").main([str(assessment.root), "--report-json", str(other)]) == common.EXIT_ERROR


# ---- ADB
class FakeAdb:
    """Answers the shell commands of adb-inspector.py."""

    def __init__(self, sha256: str) -> None:
        self.serial, self.path, self.sha256 = "fake-1", Path("adb"), sha256
        self.commands: list[str] = []

    def __call__(self, *args: str, timeout: float = 30) -> common.CmdResult:
        self.commands.append(" ".join(args))
        return common.CmdResult(list(args), 0, self.answer(" ".join(args)), "")

    def shell(self, command: str, timeout: float = 30) -> str:
        return self("shell", command).out.strip()

    def answer(self, command: str) -> str:
        table = {"getprop ro.product.model": "Pixel", "pm path": "package:/data/app/x/base.apk", "sha256sum": self.sha256 + "  x",
                 "dumpsys package": "versionCode=7 minSdk=23\nversionName=1.2.0\n  flags=[ HAS_CODE ALLOW_BACKUP ]\n"
                                    "android.permission.INTERNET: granted=true",
                 "resolve-activity": "priority=0\ncom.example.sampleshop/.MainActivity", "am start": "Status: ok\nTotalTime: 300",
                 "pidof": "4242", "--pid=4242": "I/Api: password=SuperSecret99\nI/Api: ready"}
        return next((v for k, v in table.items() if k in command), "")


@pytest.fixture
def fake_adb(assessment: common.Assessment, monkeypatch: pytest.MonkeyPatch) -> FakeAdb:
    fake = FakeAdb(assessment.meta["apk"]["sha256"])
    monkeypatch.setattr(load("adb-inspector"), "select_device", lambda *_args: fake)
    return fake


def test_adb_is_read_only_without_approval(assessment: common.Assessment, fake_adb: FakeAdb) -> None:
    assert load("adb-inspector").main([str(assessment.root)]) == 0
    assert not [c for c in fake_adb.commands if re.search(r"install |am start|settings put|run-as", c)]
    result = statuses(assessment.load_stage("adb"))
    assert result["ADB-INSTALLED"] == "PASS" and result["ADB-LAUNCH"] == "NOT TESTED"


def test_adb_log_leak_is_found_and_redacted(assessment: common.Assessment, fake_adb: FakeAdb) -> None:
    assert load("adb-inspector").main([str(assessment.root), "--approve-launch", "--observe-seconds", "0"]) == 0
    stage = assessment.load_stage("adb")
    assert statuses(stage)["ADB-LOGS"] == "FAIL" and statuses(stage)["ADB-LAUNCH"] == "PASS"
    assert not [p for p in assessment.root.rglob("*") if p.is_file() and b"SuperSecret99" in p.read_bytes()]


def test_several_devices_need_a_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = load("adb-inspector")
    monkeypatch.setattr(adb, "find_adb", lambda: Path("adb"))
    monkeypatch.setattr(adb, "list_devices", lambda _: {"a": "device", "b": "device"})
    with pytest.raises(common.StageBlocked, match="--device"):
        adb.select_device(None)


# ---- Frida
def test_frida_needs_approval(assessment: common.Assessment, monkeypatch: pytest.MonkeyPatch) -> None:
    frida = load("frida-runner")
    monkeypatch.setattr(frida, "preflight", lambda *_: {"client": "17", "device": "x"})
    monkeypatch.setattr(frida, "observe", lambda *_: pytest.fail("instrumented without approval"))
    assert frida.main(["run", str(assessment.root)]) == common.EXIT_BLOCKED
    assert set(statuses(assessment.load_stage("frida")).values()) == {"BLOCKED"}


def test_frida_agent_only_observes() -> None:
    source = (SCRIPTS / "frida-agent" / "observer.js").read_text(encoding="utf-8")
    for body in re.findall(r"\.implementation = function \([^)]*\) \{(.*?)\n    \};", source, re.S):
        assert re.search(r"return (this\.\w+\(|\w+\.call\(this)", body), "hook must call the original"


def test_frida_unused_features_are_not_a_pass() -> None:
    result = common.StageResult("frida", "Frida")
    events = {"hooked": [{"area": a, "name": a} for a in ("storage", "crypto", "tls", "network", "webview", "logs")]}
    load("frida-runner").evaluate(result, events, "com.example", common.load_config("frida-config.yaml"))
    assert {c.status for c in result.checks} == {"NOT TESTED"} and not result.findings


# ---- ZAP
def zap_result(messages: list[dict], alerts: list[dict], targets: list[str]) -> common.StageResult:
    zap, result = load("zap-runner"), common.StageResult("zap", "OWASP ZAP")
    zap.evaluate(result, [zap.parse_message(m) for m in messages], alerts, common.load_config("zap-automation.yaml"), 0, targets)
    return result


def test_no_traffic_is_not_tested() -> None:
    result = zap_result([], [], [])
    assert {c.status for c in result.checks} == {"NOT TESTED"}


def test_system_traffic_is_not_blamed_on_the_app() -> None:
    result = zap_result([zap_message("http://connectivitycheck.gstatic.com/generate_204")], [], [])
    assert not result.findings and {c.status for c in result.checks} == {"NOT TESTED"}


def test_http_is_confirmed_only_for_hosts_in_scope() -> None:
    message = [zap_message("http://api.example.org/a")]
    assert zap_result(message, [], []).findings[0].verification == common.POTENTIAL
    assert zap_result(message, [], ["http://api.example.org"]).findings[0].verification == common.CONFIRMED


def test_alerts_outside_the_scope_are_not_findings() -> None:
    alerts = [zap_alert("10038", "CSP", "Medium", "https://third.example.net/"), zap_alert("10010", "Cookie", "Low", "https://a.example.org/")]
    result = zap_result([zap_message("https://a.example.org/")], alerts, ["https://a.example.org"])
    assert [f.component for f in result.findings] == ["a.example.org"]


def test_message_secrets_are_removed() -> None:
    parsed = json.dumps(load("zap-runner").parse_message(zap_message("https://u:pw123456@h.example/?token=abcd1234&page=2")))
    assert not re.search("pw123456|abcd1234|SAMPLE-token|sid=abc", parsed) and "page=2" in parsed


@pytest.mark.parametrize(("target", "environment", "approved", "message"), [
    ("https://staging.example.com/api", "staging", False, "explicit approval"),
    ("https://staging.example.com/api", "production", True, "staging or test"),
    ("https://staging.example.com.evil.test/api", "staging", True, "not within"),
    ("https://staging.example.com/apiother", "staging", True, "not within"),
    ("https://staging.example.com/api/../admin", "staging", True, "not within"),
    ("file:///etc/passwd", "staging", True, "Not a valid"),
])
def test_active_scan_is_refused(tmp_path: Path, target: str, environment: str, approved: bool, message: str) -> None:
    assessment = new_assessment(tmp_path, "--target-url", "https://staging.example.com/api", "--environment", "staging")
    with pytest.raises(common.StageBlocked, match=message):
        load("zap-runner").validate_active(assessment, target, environment, approved)


def test_active_scan_in_scope_is_accepted(tmp_path: Path) -> None:
    assessment = new_assessment(tmp_path, "--target-url", "https://staging.example.com/api", "--environment", "staging")
    assert load("zap-runner").validate_active(assessment, "https://staging.example.com/api/v1", "staging", True)


# ---- consolidation and report
def test_cvss_scores_match_published_values() -> None:
    cvss = load("findings-processor").cvss31
    assert cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


@pytest.mark.parametrize("entry", ["{key: unknown, rationale: x}", "{key: 'manifest:debuggable', severity: Low}",
                                   "{key: 'manifest:debuggable', severity: Bad, rationale: x}",
                                   "{key: 'manifest:debuggable', score: 9, rationale: x}"])
def test_invalid_triage_is_refused(assessment: common.Assessment, entry: str) -> None:
    path = assessment.root / "findings" / "triage.yaml"
    path.write_text(f"findings: [{entry}]", encoding="utf-8")
    assert load("findings-processor").main([str(assessment.root)]) == 1


def test_stages_not_run_are_reported(assessment: common.Assessment) -> None:
    assert load("findings-processor").main([str(assessment.root)]) == 0
    report = common.read_json(assessment.root / "final-report" / "findings.json")
    status = statuses(report)
    assert status["NET-HTTPS"] == status["STATIC-SECRETS"] == "NOT TESTED" and report["sample_data"] is False
    assert load("pdf-generator").main([str(assessment.root)]) == 0
    assert "SAMPLE DATA" not in "".join(p.extract_text() for p in PdfReader(assessment.root / "final-report" / "mobile-security-report.pdf").pages)


def test_sample_report_end_to_end(tmp_path: Path) -> None:
    root = make_sample_report.main(tmp_path)
    report = common.read_json(root / "final-report" / "findings.json")
    debuggable = [f for f in report["findings"] if f["key"] == "manifest:debuggable"]
    assert len(debuggable) == 1  # one finding, although four tools reported it
    assert {s["stage"] for s in debuggable[0]["sources"]} == {"static", "mobsf", "adb", "frida"}
    assert debuggable[0]["remediation"].startswith("Ship release builds")  # specific text, not the generic MobSF one
    assert report["false_positive_candidates"] == 1 and report["total"] == len(report["findings"]) - 1
    pages = [p.extract_text() for p in PdfReader(root / "final-report" / "mobile-security-report.pdf").pages]
    text = "\n".join(pages)
    for expected in ("Table of contents", "Executive summary", "Assessment scope", "Static analysis results", "Runtime analysis results",
                     "Network security results", "Detailed findings", "Final assessment", f"Page 2 of {len(pages)}"):
        assert expected in text
    assert all("SAMPLE DATA" in page for page in pages)
    assert (root / "final-report" / "assessment-summary.md").is_file()


def test_blocked_stages_never_look_executed_or_clean(assessment: common.Assessment, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_device(*_args: object) -> None:
        raise common.StageBlocked("No Android device or emulator is connected")

    monkeypatch.setattr(load("adb-inspector"), "select_device", no_device)
    assert load("adb-inspector").main([str(assessment.root)]) == common.EXIT_BLOCKED
    load("findings-processor").main([str(assessment.root)])
    load("pdf-generator").main([str(assessment.root)])
    text = " ".join(" ".join(p.extract_text() for p in PdfReader(assessment.root / "final-report" / "mobile-security-report.pdf").pages).split())
    assert "ADB inspection was blocked and gave no result" in text
    assert "No stage of this section gave a result, so no statement is possible" in text


def test_undeletable_zap_traffic_is_reported(assessment: common.Assessment, monkeypatch: pytest.MonkeyPatch,
                                             caplog: pytest.LogCaptureFixture) -> None:
    zap = load("zap-runner")
    session = zap.Zap(assessment, {})
    (session.dir / "home").mkdir()
    (session.dir / "home" / "db.log").write_text("traffic")
    with monkeypatch.context() as patch:
        patch.setattr(zap.shutil, "rmtree", lambda *_a, **_k: None)
        session.remove_home(seconds=0)
    assert "could not be deleted" in caplog.text
    session.remove_home()
    assert not (session.dir / "home").exists()
