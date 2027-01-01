"""Offline tests of discovery, project start, test cases and setup."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import pytest
import sample_api
from helpers import FIXTURES, REPO, SCRIPTS, SKILL, common, load, new_assessment, zap_message

zap_tests, cases = load("zap-tests"), load("stage-cases")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# ---- test case catalogue
def test_every_stage_has_twenty_valid_cases() -> None:
    stages = cases.load_stages()
    checks = {c["id"] for c in common.load_config("security-checks.yaml")["checks"]}
    assert len(stages) == 8
    ids = [c["id"] for s in stages.values() for c in s["cases"]]
    assert len(ids) == len(set(ids)) == 160
    used = set()
    for folder, stage in stages.items():
        assert len(stage["cases"]) == 20, folder
        for case in stage["cases"]:
            method, _, target = case["verify"].partition(":")
            assert method in ("check", "test", "rule", "manual"), case
            assert method != "check" or target in checks, case
            assert method != "rule" or target.isdigit(), case
            if method == "test":
                used.add(target)
    assert used == set(zap_tests.TESTS)  # no missing and no unused test


def test_stage_readmes_are_current() -> None:
    for folder, text in cases.docs().items():
        assert (SKILL / "test-cases" / folder / "README.md").read_text(encoding="utf-8") == text, "run stage-cases.py docs"


def test_manual_results_need_evidence(tmp_path: Path) -> None:
    root = str(new_assessment(tmp_path).root)
    assert cases.main(["record", root, "DV-06", "PASS", "--reason", "works"]) == 2
    assert cases.main(["record", root, "ST-01", "PASS", "--reason", "x", "--evidence", "y"]) == 2  # set by a tool
    assert cases.main(["record", root, "DV-06", "PASS", "--reason", "works", "--evidence", "login.png"]) == 0
    assert cases.main(["record", root, "DV-06", "NOT TESTED", "--reason", "later"]) == 0  # keeps the real result
    device = next(s for s in cases.resolve(common.Assessment(Path(root))) if s["folder"] == "03-device")
    assert device["counts"]["PASS"] == 1 and device["counts"]["NOT TESTED"] == 19


# ---- ZAP cases against a good and a bad server
def run_against(weak: bool, monkeypatch: pytest.MonkeyPatch, environment: str = "test") -> dict[str, dict[str, str]]:
    for name, value in sample_api.CREDENTIALS.items():
        monkeypatch.setenv(name, value)
    server = sample_api.server(0, weak)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        profile = {**sample_api.PROFILE, "base_url": f"http://127.0.0.1:{server.server_port}"}
        return zap_tests.run_cases(zap_tests.Api(profile, None, delay=0), environment)
    finally:
        server.shutdown()
        server.server_close()


def test_secure_server_has_no_failed_case(monkeypatch: pytest.MonkeyPatch) -> None:
    results = run_against(False, monkeypatch)
    assert {k: v for k, v in results.items() if v["status"] in ("FAIL", "WARNING")} == {}
    skipped = {k for k, v in results.items() if v["status"] == "NOT TESTED"}
    # TLS needs HTTPS and the sample uses no cookie.
    assert skipped == {"SV-02", "SV-03", "SV-04", "SV-05", "SV-06", "HP-02", "HP-16", "HP-18"}, {k: results[k] for k in skipped}


def test_weak_server_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    results = run_against(True, monkeypatch)
    failed = {k for k, v in results.items() if v["status"] == "FAIL"}
    assert {"SV-08", "HP-09", "HP-10", "HP-11", "HP-15", "HP-17", "HP-19", "NP-02", "NP-06", "NP-07", "NP-08", "NP-09", "NP-10", "NP-11",
            "NP-12", "NP-14", "NP-15", "NP-18", "NP-19", "EC-01", "EC-03", "EC-12", "EC-14"} <= failed
    assert results["NP-20"]["status"] == "WARNING"
    assert not any(secret in json.dumps(results) for secret in sample_api.USERS.values())
    stage = zap_tests.to_stage(results, "http://127.0.0.1:1")
    assert next(c for c in stage.checks if c.id == "NET-NEGATIVE").status == "FAIL"


def test_production_gets_only_harmless_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    results = run_against(False, monkeypatch, "production")
    allowed = {c["id"] for s in cases.load_stages().values() for c in s["cases"] if c.get("production")}
    assert {k for k, v in results.items() if v["reason"] == "Not sent to a production server"} == set(results) - allowed
    assert not {"NP-12", "NP-20", "EC-06", "HP-05"} & allowed


def test_missing_account_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sample_api, "CREDENTIALS", {})
    for name in ("MST_TEST_USERNAME", "MST_TEST_PASSWORD", "MST_TEST2_USERNAME", "MST_TEST2_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    results = run_against(False, monkeypatch)
    assert results["HP-01"]["status"] == results["NP-09"]["status"] == results["NP-06"]["status"] == "NOT TESTED"


def test_profile_never_stores_credentials() -> None:
    login = {**zap_message("http://127.0.0.1:3000/auth/login"), "requestBody": '{"email":"a@b.example","password":"Real-Secret-9"}',
             "responseBody": '{"data":{"accessToken":"abcdefghijklmnopqrstuvwxyz"}}'}
    login["requestHeader"] = login["requestHeader"].replace("GET", "POST", 1)
    own = {**zap_message("http://127.0.0.1:3000/from-test"), "requestHeader": "GET http://127.0.0.1:3000/from-test HTTP/1.1\r\nX-MST-Case: HP-01"}
    plan = {"endpoints": [{"method": "GET", "path": "/users/:id", "auth": None}]}
    profile = zap_tests.build_profile("http://127.0.0.1:3000", [login, own, zap_message("http://127.0.0.1:3000/orders?page=2"),
                                                               zap_message("http://other.example/x")], plan)
    assert profile["login"]["body"] == {"email": "${MST_TEST_USERNAME}", "password": "${MST_TEST_PASSWORD}"}
    assert profile["login"]["token_path"] == "data.accessToken"
    assert [(e["path"], e["auth"]) for e in profile["endpoints"]] == [("/orders", True), ("/users/{id}", None)]
    assert "Real-Secret-9" not in json.dumps(profile)


def test_zap_rule_results() -> None:
    zap = load("zap-runner")
    progress = ["http://h", {"HostProcess": [{"Plugin": ["SQL", "40018", "release", "Complete", "5", "12", "1", "0"]},
                                             {"Plugin": ["XSS", "40012", "release", "Complete", "5", "9", "0", "0"]},
                                             {"Plugin": ["Path", "6", "release", "Skipped, time", "5", "3", "0", "0"]},
                                             {"Plugin": ["RFI", "7", "release", "Complete", "5", "0", "0", "0"]}]}]
    results = zap.rule_cases(zap.rule_results(progress), "http://h")
    status = {c["verify"]: results[c["id"]]["status"] for c in cases.load_stages()["08-zap-active-scan"]["cases"]}
    assert (status["rule:40018"], status["rule:40012"]) == ("WARNING", "PASS")
    assert status["rule:6"] == status["rule:7"] == status["rule:40043"] == "NOT TESTED"


# ---- discovery
def test_apk_discovery_finds_own_hosts_only(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as files:
        files.writestr("classes.dex", b"\x00https://api.staging.shop.test/v1/login\x00http://schemas.android.com/apk\x00https://www.googleapis.com/x\x00")
        files.writestr("lib/arm64-v8a/libflutter.so", b"")
    plan = load("target-discovery").discover_apk(apk)
    assert plan["framework"] == "Flutter" and [h["base_url"] for h in plan["hosts"]] == ["https://api.staging.shop.test"]


def make_project(root: Path) -> None:
    files = {
        "server/package.json": json.dumps({"dependencies": {"express": "4"}, "scripts": {"dev": "node index.js"}}),
        "server/index.js": "app.get('/orders/:id', h); app.post('/auth/login', h); app.listen(process.env.PORT || 4100)",
        "server/.env": "DATABASE_URL=postgres://u:hidden-pass@db.company.test:5432/shop\n",
        "app/pubspec.yaml": "name: shop\nflutter:\n  uses-material-design: true\n", "app/android/build.gradle": "",
        "app/android/settings.gradle": "", "app/android/app/build.gradle": "id 'com.android.application'",
        "app/lib/api.dart": "const base = 'http://10.0.2.2:4100';"}
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def test_project_discovery(tmp_path: Path) -> None:
    make_project(tmp_path)
    plan = load("target-discovery").discover_project(tmp_path)
    assert [(b["framework"], b["port"], b["start"]) for b in plan["backends"]] == [("express", 4100, ["npm", "run", "dev"])]
    assert [f["framework"] for f in plan["frontends"]] == ["Flutter"]
    assert {(e["method"], e["path"]) for e in plan["endpoints"]} == {("GET", "/orders/:id"), ("POST", "/auth/login")}
    assert plan["backends"][0]["remote_services"][0]["host"] == "db.company.test"
    assert any("10.0.2.2" in w for w in plan["warnings"]) and "hidden-pass" not in json.dumps(plan)


def test_openapi_states_which_endpoint_needs_a_login(tmp_path: Path) -> None:
    (tmp_path / "openapi.yaml").write_text("openapi: 3.0.0\nsecurity: [{bearer: []}]\npaths:\n  /me:\n    get: {}\n  /health:\n    get: {security: []}\n")
    _, endpoints = load("target-discovery").api_files(tmp_path)
    assert {e["path"]: e["auth"] for e in endpoints} == {"/me": True, "/health": False}


# ---- project start
def project_plan(tmp_path: Path, **extra: object) -> Path:
    port = free_port()
    (tmp_path / "work").mkdir()
    path = tmp_path / "work" / "plan.json"
    common.write_json(path, {"backends": [{"dir": str(REPO / "tests"), "framework": "sample", "install": [], "port": port,
                                           "start": [sys.executable, "sample_api.py", str(port)], "base_url": f"http://127.0.0.1:{port}", **extra}],
                             "frontends": []})
    return path


def test_backend_is_started_and_stopped(tmp_path: Path) -> None:
    runner, plan = load("project-runner"), project_plan(tmp_path)
    port = common.read_json(plan)["backends"][0]["port"]
    try:
        assert runner.main(["start", str(plan), "--timeout", "30"]) == 0 and runner.port_open(port)
        assert runner.main(["start", str(plan)]) == common.EXIT_BLOCKED
    finally:
        assert runner.main(["stop", str(plan)]) == 0
    assert not runner.port_open(port) and runner.main(["stop", str(plan)]) == 0


def test_remote_database_blocks_the_start(tmp_path: Path) -> None:
    plan = project_plan(tmp_path, remote_services=[{"host": "db.company.test", "service": "postgres", "file": ".env"}])
    assert load("project-runner").main(["start", str(plan)]) == common.EXIT_BLOCKED
    assert not (plan.parent / "running.json").exists()


def test_failed_start_is_reported_and_cleaned(tmp_path: Path) -> None:
    plan = project_plan(tmp_path, start=[sys.executable, "-c", "raise SystemExit('no database')"])
    assert load("project-runner").main(["start", str(plan)]) == common.EXIT_ERROR
    assert not (plan.parent / "running.json").exists()


# ---- device and setup
def test_physical_skips_the_emulator(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = load("adb-inspector")
    monkeypatch.setattr(adb, "find_adb", lambda: Path("adb"))
    monkeypatch.setattr(adb, "list_devices", lambda _: {"emulator-5554": "device", "R58N1": "device"})
    assert adb.select_device(None, physical=True).serial == "R58N1"
    monkeypatch.setattr(adb, "list_devices", lambda _: {"emulator-5554": "device"})
    with pytest.raises(common.StageBlocked, match="No phone"):
        adb.select_device(None, physical=True)


def test_backend_port_is_forwarded_and_restored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zap, calls = load("zap-runner"), []
    monkeypatch.setattr(zap, "find_adb", lambda: Path("adb"))
    monkeypatch.setattr(zap, "run", lambda args, **_: calls.append([str(a) for a in args][3:]) or common.CmdResult([], 0, "null", ""))
    session = zap.Zap(new_assessment(tmp_path), {"runner": {"emulator_host": "10.0.2.2"}})
    session.state = {"port": 8090}
    zap.configure_device(session, "R58N1", [3000])
    assert calls == [["reverse", "tcp:3000", "tcp:8090"]]
    assert zap.restore_device(session.assessment, 8090)["restored"] and ["reverse", "--remove", "tcp:3000"] in calls
    assert not [c for c in calls if "settings" in c]


def test_setup_check_changes_nothing() -> None:
    done = subprocess.run([sys.executable, str(SCRIPTS / "setup-tools.py"), "--check"], capture_output=True, text=True, timeout=120)
    assert done.returncode in (0, 1) and set(json.loads(done.stdout)["parts"].values()) <= {"ready", "missing"}


def test_linux_setup_never_waits_for_a_password(monkeypatch: pytest.MonkeyPatch) -> None:
    setup = load("setup-tools")
    monkeypatch.setattr(setup, "IS_WINDOWS", False)
    monkeypatch.setattr(setup.sys, "platform", "linux")
    monkeypatch.setattr(setup.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(setup.shutil, "which", lambda name: f"/usr/bin/{name}" if name == "apt-get" else None)
    monkeypatch.setattr(setup, "run", lambda *_a, **_k: common.CmdResult([], 1, "", "a password is required"))
    with pytest.raises(setup.SetupError, match="sudo apt-get install -y openjdk-21-jdk"):
        setup.system_package("java")
