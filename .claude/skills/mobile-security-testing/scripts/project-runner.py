#!/usr/bin/env python3
"""Start the backend of a project, build its APK, and stop the backend again.

    start PLAN    install the dependencies and start each backend; waits until the port answers
    build PLAN    build the application and print the APK
    stop PLAN     stop what `start` started, and nothing else

PLAN is the file written by target-discovery.py. Logs and state are stored next to it.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from msec_common import (
    EXIT_BLOCKED, EXIT_ERROR, EXIT_OK, IS_WINDOWS, StageBlocked, StageError, emit, log, process_started, read_json, redact, redact_file, run,
    setup_logging, stop_tree, venv_executable, write_json,
)


def program(name: str) -> list[str]:
    """How to call a program. Windows starts npm and flutter only through the full path of their .cmd or .bat file."""
    path = Path(name)
    if path.is_absolute():
        if not path.is_file():
            raise StageBlocked(f"{path} is missing")
        if not IS_WINDOWS and not os.access(path, os.X_OK):
            return ["sh", str(path)]  # gradlew without its executable bit; changing it would change the project
        return [str(path)]
    found = shutil.which(name)
    if not found:
        raise StageBlocked(f"{name} is not installed; try setup-tools.py --only, or install it")
    return [found]


def command_line(parts: list[str], folder: Path, work: Path) -> list[str]:
    """Resolve {python} to a virtual environment outside the project, so that the project is not changed.

    The project's own environment is not used either: the install step would change it.
    """
    if parts[0] == "{python}":
        venv = work / f"venv-{folder.name}-{hashlib.sha256(str(folder).encode()).hexdigest()[:6]}"
        python = venv_executable(venv)
        if not python.is_file():
            created = run([sys.executable, "-m", "venv", venv], timeout=180)
            if not created.ok:
                shutil.rmtree(venv, ignore_errors=True)  # a half-made one has Python but no pip
                raise StageError(f"No virtual environment (Debian and Ubuntu need the package python3-venv): {created.text[-300:]}")
        return [str(python), *parts[1:]]
    return [*program(parts[0]), *parts[1:]]


def port_open(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def listening_everywhere(port: int) -> bool | None:
    """True if the backend also answers on the network address of this laptop."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # sends nothing; selects the outgoing address
            address = probe.getsockname()[0]
        with socket.socket() as probe:
            probe.settimeout(1)
            return probe.connect_ex((address, port)) == 0
    except OSError:
        return None


def log_step(command: list[str], folder: Path, env: dict[str, str], output: Path, timeout: float) -> None:
    log.info("Running in %s: %s", folder, redact(subprocess.list2cmdline(command)))
    result = run(command, timeout=timeout, cwd=folder, env=env)
    with output.open("a", encoding="utf-8") as handle:
        handle.write(redact(f"$ {subprocess.list2cmdline(command)}\n{result.text}\n"))
    if not result.ok:
        raise StageError(f"{Path(command[0]).name} ended with {result.code}; see {output}\n{redact(result.text[-800:])}")


def start(plan: dict[str, Any], work: Path, approved_remote: bool, timeout: float) -> list[dict[str, Any]]:
    if not plan.get("backends"):
        raise StageBlocked("The plan has no backend")
    remote = sorted({r["host"] for b in plan["backends"] for r in b.get("remote_services", [])})
    if remote and not approved_remote:
        raise StageBlocked(f"The backend uses {', '.join(remote)}. Tests would change data there. Use a local database, or pass "
                           "--approve-remote-services after the user confirmed that these are test systems")
    state_path, running = work / "running.json", []
    if state_path.is_file():
        raise StageBlocked("Backends of this plan are already running; use stop first")
    try:
        for number, backend in enumerate(plan["backends"], 1):
            folder, port = Path(backend["dir"]), int(backend["port"])
            if port_open(port):
                raise StageBlocked(f"Port {port} is in use by another program; stop it or change the port in the plan")
            env = {"PORT": str(port), "PYTHONDONTWRITEBYTECODE": "1", **{k: str(v) for k, v in backend.get("env", {}).items()}}
            output = work / f"backend-{number}.log"
            for step in backend.get("install", []):
                log_step(command_line(step, folder, work), folder, env, output, 1200)
            command = command_line(backend["start"], folder, work)
            log.info("Starting %s in %s", backend["framework"], folder)
            with output.open("ab") as handle:
                process = subprocess.Popen(command, cwd=folder, env={**os.environ, **env}, stdout=handle, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL, start_new_session=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            running.append({"pid": process.pid, "process_started": process_started(process.pid), "port": port, "base_url": backend["base_url"], "framework": backend["framework"], "log": str(output)})
            write_json(state_path, running)
            deadline = time.monotonic() + timeout
            while not port_open(port):
                if process.poll() is not None:
                    raise StageError(f"The backend ended with {process.returncode}; see {output}\n{redact(output.read_text(encoding='utf-8', errors='replace')[-800:])}")
                if time.monotonic() > deadline:
                    raise StageError(f"Port {port} did not answer within {timeout:.0f} s; see {output}. Is the port in the plan right?")
                time.sleep(0.5)
            running[-1]["reachable_from_network"] = listening_everywhere(port)
            write_json(state_path, running)
    except BaseException:
        stop(work)
        raise
    return running


def stop(work: Path) -> int:
    state_path = work / "running.json"
    if not state_path.is_file():
        return 0
    running = read_json(state_path)
    for item in running:
        pid, port, answers = item["pid"], item["port"], port_open(item["port"])
        recorded, current = item.get("process_started"), process_started(pid)
        if recorded and current and recorded != current:
            # After a restart of the laptop the number can belong to another program.
            log.warning("The backend on port %s has already ended; process %s is another program and was left alone", port, pid)
        elif current or answers:  # npm can end before the server it started, which then still answers
            stop_tree(pid)
        deadline = time.monotonic() + 5
        while (answers := port_open(port)) and time.monotonic() < deadline:
            time.sleep(0.25)
        if answers:
            log.warning("Port %s still answers. The program there was not started by this plan, or must be stopped by hand", port)
        elif Path(item["log"]).is_file():
            try:
                redact_file(Path(item["log"]))
            except OSError as exc:
                log.warning("%s was not redacted: %s", item["log"], exc)
    state_path.unlink()
    return len(running)


def build(plan: dict[str, Any], work: Path) -> list[str]:
    if not plan.get("frontends"):
        raise StageBlocked("The plan has no Android application")
    found = []
    for number, app in enumerate(plan["frontends"], 1):
        folder = Path(app["dir"])
        started, output = time.time(), work / f"build-{number}.log"
        for step in app["build"]:
            cwd = Path(step["dir"])
            log_step(command_line(step["command"], cwd, work), cwd, {k: str(v) for k, v in app.get("env", {}).items()}, output, 3000)
        files = sorted(folder.glob(app["apk"]), key=lambda p: p.stat().st_mtime)
        if not files:
            raise StageError(f"The build produced no {app['apk']} in {folder}. {app.get('note', '')}".strip())
        if files[-1].stat().st_mtime < started:
            log.warning("The APK is older than this build; nothing may have changed")
        found.append(str(files[-1]))
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("start", "build", "stop"))
    parser.add_argument("plan", type=Path)
    parser.add_argument("--timeout", type=float, default=180, help="seconds until the backend must answer")
    parser.add_argument("--approve-remote-services", action="store_true", help="the user confirmed that remote databases are test systems")
    args = parser.parse_args(argv)
    setup_logging()
    try:
        if not args.plan.is_file():
            raise StageError(f"Plan not found: {args.plan}")
        plan, work = read_json(args.plan), args.plan.resolve().parent
        if args.command == "start":
            emit({"running": start(plan, work, args.approve_remote_services, args.timeout)})
        elif args.command == "build":
            emit({"apks": build(plan, work)})
        else:
            emit({"stopped": stop(work)})
        return EXIT_OK
    except StageBlocked as exc:
        log.error("%s", exc)
        return EXIT_BLOCKED
    except (StageError, OSError, KeyError, ValueError) as exc:
        log.error("%s", exc)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
