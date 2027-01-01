"""Offline tests of processes, tools and setup on the three systems. Other systems are simulated with monkeypatch."""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import common, load, new_assessment


def sleeper() -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)


def result(code: int = 0, text: str = "") -> common.CmdResult:
    return common.CmdResult([], code, text, "")


# ---- processes
def test_start_time_identifies_a_process() -> None:
    process = sleeper()
    try:
        started = common.process_started(process.pid)
        assert started and common.process_started(process.pid) == started
    finally:
        common.stop_tree(process.pid)
        process.wait(10)
    assert common.process_started(process.pid) is None


def test_stop_leaves_a_reused_process_number_alone(tmp_path: Path) -> None:
    runner, other = load("project-runner"), sleeper()
    try:
        item = {"pid": other.pid, "port": 1, "log": str(tmp_path / "none.log")}
        common.write_json(tmp_path / "running.json", [{**item, "process_started": "earlier"}])
        runner.stop(tmp_path)
        assert other.poll() is None and not (tmp_path / "running.json").exists()
        common.write_json(tmp_path / "running.json", [{**item, "process_started": common.process_started(other.pid)}])
        runner.stop(tmp_path)
        other.wait(10)
    finally:
        other.kill()


def test_backend_log_is_redacted_after_the_stop(tmp_path: Path) -> None:
    (tmp_path / "b.log").write_bytes(b"caf\xe9 password=Hidden-Pass-1")
    common.write_json(tmp_path / "running.json", [{"pid": 2 ** 22 + 1, "process_started": "x", "port": 1, "log": str(tmp_path / "b.log")}])
    load("project-runner").stop(tmp_path)
    assert b"Hidden-Pass-1" not in (tmp_path / "b.log").read_bytes()


@pytest.mark.parametrize("error", [ProcessLookupError, PermissionError])
def test_posix_stop_collects_the_child_and_ends(monkeypatch: pytest.MonkeyPatch, error: type[OSError]) -> None:
    """Linux keeps an uncollected child in the group; macOS answers EPERM for it."""
    calls: list[object] = []

    def killpg(_pid: int, number: int) -> None:
        calls.append(number)
        if "collected" in calls:
            raise error

    monkeypatch.setattr(common, "IS_WINDOWS", False)
    monkeypatch.setattr(common.time, "sleep", lambda _: None)
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(os, "WNOHANG", 1, raising=False)
    monkeypatch.setattr(os, "killpg", killpg, raising=False)
    monkeypatch.setattr(os, "waitpid", lambda *_: calls.append("collected"))
    common.stop_tree(4242)
    assert calls == [signal.SIGTERM, "collected", 0]


def test_program_for_another_processor_is_a_failure_not_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError(8, "Exec format error")
    monkeypatch.setattr(common.subprocess, "run", refuse)
    assert common.run(["adb"]).code == 126


# ---- project
def test_gradlew_without_its_executable_bit_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, wrapper = load("project-runner"), tmp_path / "gradlew"
    wrapper.write_text("#!/bin/sh\n")
    monkeypatch.setattr(runner, "IS_WINDOWS", False)
    monkeypatch.setattr(runner.os, "access", lambda *_: False)
    assert runner.command_line([str(wrapper), "assembleDebug"], tmp_path, tmp_path) == ["sh", str(wrapper), "assembleDebug"]


def test_virtual_environment_is_outside_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner, project, work = load("project-runner"), tmp_path / "project", tmp_path / "work"
    own = common.venv_executable(project / ".venv")
    own.parent.mkdir(parents=True)
    own.write_text("")

    def half_made(args: list, **_: object) -> common.CmdResult:
        common.venv_executable(Path(args[3])).parent.mkdir(parents=True)
        common.venv_executable(Path(args[3])).write_text("")
        return result(1, "ensurepip is not available")

    monkeypatch.setattr(runner, "run", half_made)
    with pytest.raises(common.StageError, match="python3-venv"):
        runner.command_line(["{python}", "-m", "pip"], project, work)
    assert not list(work.glob("venv-*"))  # otherwise the next run would take the broken one
    monkeypatch.setattr(runner, "run", lambda *_a, **_k: result())
    assert runner.command_line(["{python}", "x"], project, work)[0].startswith(str(work))


# ---- tools
def test_java_stub_and_old_java_are_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    answers = {"stub": result(1, "Unable to locate a Java Runtime."), "old": result(0, 'java version "1.8.0_402"'),
               "eleven": result(0, 'openjdk version "11.0.2"'), "new": result(0, 'openjdk version "21.0.4"')}
    for name in answers:
        (tmp_path / name).mkdir()
        (tmp_path / name / ("java.exe" if common.IS_WINDOWS else "java")).write_text("")
    monkeypatch.setattr(common, "java_folders", lambda: [tmp_path / n for n in answers])
    monkeypatch.setattr(common, "run", lambda args, **_: answers[Path(args[0]).parent.name])
    assert common.find_java().parent.name == "new" and common.find_java(11).parent.name == "eleven"
    monkeypatch.setattr(common, "java_folders", lambda: [tmp_path / "stub", tmp_path / "old"])
    assert common.find_java() is None


def test_path_keeps_its_order_and_gets_new_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    common.extend_path()
    first = os.environ["PATH"].split(os.pathsep)
    common.extend_path()
    assert first[0] == str(tmp_path) and os.environ["PATH"].split(os.pathsep) == first


# ---- setup
@pytest.fixture
def debian(monkeypatch: pytest.MonkeyPatch):
    setup = load("setup-tools")
    monkeypatch.setattr(setup, "IS_WINDOWS", False)
    monkeypatch.setattr(setup.sys, "platform", "linux")
    monkeypatch.setattr(setup.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(setup.shutil, "which", lambda name: f"/usr/bin/{name}" if name == "apt-get" else None)
    return setup


def test_linux_takes_the_java_that_the_distribution_has(debian, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def run(args: list, **_: object) -> common.CmdResult:
        calls.append(" ".join(map(str, args)))
        return result(100 if "openjdk-21-jdk" in args else 0)

    monkeypatch.setattr(debian, "run", run)
    debian.system_package("java")
    assert calls == ["apt-get update", "apt-get install -y openjdk-21-jdk", "apt-get install -y openjdk-17-jdk"]


def test_debian_gets_the_missing_venv_module(debian, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def run(args: list, **_: object) -> common.CmdResult:
        calls.append(" ".join(map(str, args)))
        return result(1 if "venv" in args and not any("python3-venv" in c for c in calls) else 0)

    monkeypatch.setattr(debian, "has_packages", lambda *_: False)
    monkeypatch.setattr(debian, "run", run)
    debian.packages("mst", ["uv"])
    assert "apt-get install -y python3-venv" in calls and calls[-1].endswith("pip install -q uv")


# ---- MobSF and ZAP
def test_backend_on_the_mobsf_port_is_not_taken_for_mobsf(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    mobsf, started = load("mobsf-runner"), []
    page = type("Page", (), {"status_code": 200, "text": "<title>Shop</title> Log in"})
    monkeypatch.setattr(requests, "get", lambda *_a, **_k: page)
    assert not mobsf.server_answers("http://127.0.0.1:8000")
    monkeypatch.setattr(mobsf.subprocess, "Popen", lambda args, **_: started.append(args[1]) or type("P", (), {"pid": 1}))
    monkeypatch.setattr(mobsf.atexit, "register", lambda *_: None)
    monkeypatch.setattr(mobsf.MobSF, "wait_ready", lambda *_: None)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        client = mobsf.start_native(Path("mobsf"), f"http://127.0.0.1:{port}", {"startup": 1})
    assert started[0] != f"127.0.0.1:{port}" and client.url == f"http://{started[0]}"


def zap_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, java: Path | None, jar: Path | None, *extra: str):
    zap = load("zap-runner")
    monkeypatch.setattr(zap, "find_java", lambda *_: java)
    monkeypatch.setattr(zap, "find_zap_jar", lambda: jar)
    return zap, zap.Zap(new_assessment(tmp_path, *extra), common.load_config("zap-automation.yaml"))


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_zap_in_docker_is_refused_for_a_backend_on_this_laptop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zap, session = zap_session(tmp_path, monkeypatch, None, None, "--target-url", "http://127.0.0.1:3000")
    monkeypatch.setattr(zap, "docker_ready", lambda: (True, "27"))
    monkeypatch.setattr(zap, "run", lambda *_a, **_k: pytest.fail("docker was used"))
    with pytest.raises(common.StageBlocked, match="cannot reach http://127.0.0.1:3000"):
        session.start("auto", free_port())


def test_zap_that_ends_at_once_is_reported_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Python does not know the options of Java, so this "Java" ends with an error.
    _, session = zap_session(tmp_path, monkeypatch, Path(sys.executable), tmp_path / "zap-1.jar")
    started = time.monotonic()
    with pytest.raises(common.StageError, match="ended at once"):
        session.start("auto", free_port())
    assert time.monotonic() - started < 30 and not session.state_path.exists()


def test_hanging_zap_is_ended_and_another_program_is_not(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, session = zap_session(tmp_path, monkeypatch, None, None)
    process = sleeper()
    try:
        session.state = {"pid": process.pid, "process_started": "earlier"}
        session.end_process(seconds=0)
        assert process.poll() is None
        session.state["process_started"] = common.process_started(process.pid)
        session.end_process(seconds=0)
        process.wait(10)
    finally:
        process.kill()


def test_second_device_needs_a_restore_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zap, session = zap_session(tmp_path, monkeypatch, None, None)
    calls: list[list[str]] = []
    monkeypatch.setattr(zap, "find_adb", lambda: Path("adb"))
    monkeypatch.setattr(zap, "run", lambda args, **_: calls.append([str(a) for a in args][3:]) or result(0, "null"))
    session.state = {"port": 8091}
    zap.configure_device(session, "phone-1", [])
    with pytest.raises(common.StageBlocked, match="phone-1"):
        zap.configure_device(session, "phone-2", [])
    zap.restore_device(session.assessment, 8090)  # ZAP was stopped first, so only the backup knows its port
    assert ["reverse", "--remove", "tcp:8091"] in calls


def test_physical_refuses_an_emulator_on_the_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    adb = load("adb-inspector")
    monkeypatch.setattr(adb, "select_device", lambda *_: type("Adb", (), {"serial": "192.168.56.101:5555"}))
    monkeypatch.setattr(adb, "device_info", lambda _: {"is_emulator": True})
    assert adb.main([str(new_assessment(tmp_path).root), "--physical"]) == common.EXIT_BLOCKED
