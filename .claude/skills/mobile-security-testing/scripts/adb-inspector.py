#!/usr/bin/env python3
"""Inspect an Android device and the installed application with ADB.

Read-only by default. Installing or launching the application needs --approve-install or
--approve-launch. Private application data is never read.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path
from typing import Any

from msec_common import (
    CONFIRMED, EXIT_OK, FAIL, NOT_TESTED, PASS, POTENTIAL, WARNING, Assessment, CmdResult, Finding, StageBlocked,
    StageError, StageResult, emit, file_digest, find_adb, finish_blocked, log, redact, run, sensitive_matches,
    setup_logging, write_json,
)

STAGE, TOOL = "adb", "ADB"
PROPS = {"model": "ro.product.model", "manufacturer": "ro.product.manufacturer",
         "android_version": "ro.build.version.release", "sdk": "ro.build.version.sdk",
         "security_patch": "ro.build.version.security_patch", "abi": "ro.product.cpu.abi",
         "build_type": "ro.build.type", "qemu": "ro.kernel.qemu", "hardware": "ro.hardware"}


class Adb:
    """ADB bound to one device."""

    def __init__(self, path: Path, serial: str) -> None:
        self.path, self.serial = path, serial

    def __call__(self, *args: str, timeout: float = 30) -> CmdResult:
        return run([self.path, "-s", self.serial, *args], timeout=timeout)

    def shell(self, command: str, timeout: float = 30) -> str:
        return self("shell", command, timeout=timeout).out.strip()


def list_devices(adb: Path) -> dict[str, str]:
    result = run([adb, "devices"], timeout=30)
    if not result.ok:
        raise StageError(f"adb devices failed: {result.text[:200]}")
    return dict(line.split("\t")[:2] for line in result.out.splitlines()[1:] if "\t" in line)


def select_device(serial: str | None, physical: bool = False) -> Adb:
    """Pick the requested device, or the only one. Never guess between several."""
    path = find_adb()
    if not path:
        raise StageBlocked("ADB is not installed (run environment-check.py)")
    devices = list_devices(path)
    if not devices:
        raise StageBlocked("No Android device or emulator is connected")
    if physical:
        devices = {s: state for s, state in devices.items() if not s.startswith("emulator-")}
        if not devices:
            raise StageBlocked("No phone is connected, only an emulator. Connect it by USB and switch on USB debugging")
    if serial is None:
        online = [s for s, state in devices.items() if state == "device"]
        if len(online) > 1:
            raise StageBlocked(f"Several devices are connected; choose one with --device: {', '.join(online)}")
        serial = online[0] if online else next(iter(devices))
    state = devices.get(serial)
    if state is None:
        raise StageBlocked(f"Device {serial} is not connected; available: {', '.join(devices)}")
    if state != "device":
        hint = " (accept the USB debugging prompt on the device)" if state == "unauthorized" else ""
        raise StageBlocked(f"Device {serial} is {state}{hint}")
    return Adb(path, serial)


def device_info(adb: Adb) -> dict[str, Any]:
    info: dict[str, Any] = {name: adb.shell(f"getprop {prop}") for name, prop in PROPS.items()}
    info["serial"] = adb.serial
    info["is_emulator"] = info.pop("qemu") == "1" or info["hardware"] in ("ranchu", "goldfish", "vbox86")
    return info


def package_info(adb: Adb, package: str) -> dict[str, Any] | None:
    paths = [p.removeprefix("package:") for p in adb.shell(f"pm path {package}").splitlines() if p.startswith("package:")]
    if not paths:
        return None
    dump = adb.shell(f"dumpsys package {package}", timeout=60)

    def grab(pattern: str) -> str | None:
        match = re.search(pattern, dump)
        return match[1].strip() if match else None

    return {
        "paths": paths, "version_name": grab(r"versionName=(\S+)"), "version_code": grab(r"versionCode=(\d+)"),
        "first_install": grab(r"firstInstallTime=(.+)"), "last_update": grab(r"lastUpdateTime=(.+)"),
        "installer": grab(r"installerPackageName=(\S+)"), "flags": (grab(r"\bflags=\[ (.*?) \]") or "").split(),
        "granted_permissions": sorted(set(re.findall(r"([\w.]+): granted=true", dump))),
        "base_sha256": (adb.shell(f"sha256sum '{paths[0]}'", timeout=120).split() or [None])[0],
        "launcher": next((ln for ln in reversed(adb.shell(f"cmd package resolve-activity --brief "
                          f"-c android.intent.category.LAUNCHER {package}").splitlines()) if "/" in ln), None),
    }


def install(adb: Adb, assessment: Assessment, apk: Path) -> None:
    expected = assessment.meta["apk"]
    if not apk.is_file() or file_digest(apk) != expected["sha256"]:
        raise StageBlocked(f"The APK to install is missing or does not match the recorded SHA-256: {apk}")
    log.info("Installing %s on %s (approved)", apk.name, adb.serial)
    result = adb("install", str(apk), timeout=300)
    if "Success" not in result.text:
        raise StageError(f"Installation failed: {result.text[-400:]}")


def launch(adb: Adb, assessment: Assessment, package: str, launcher: str, seconds: int) -> dict[str, Any]:
    """Start the application, watch it and collect only the log lines of its own process."""
    since = adb.shell("date '+%m-%d %H:%M:%S.000'")
    start = adb("shell", f"am start -W -n '{launcher}'", timeout=60).text
    time.sleep(seconds)
    pids = adb.shell(f"pidof {package}").split()
    logs = "\n".join(adb("logcat", "-d", "-v", "threadtime", "-T", since, f"--pid={pid}").out for pid in pids)
    crash = adb("logcat", "-d", "-b", "crash", "-v", "threadtime", "-T", since).out
    crash = crash if package in crash else ""
    focus = adb.shell("dumpsys activity activities | grep -E 'ResumedActivity' | head -3")
    lines = logs.splitlines()
    leaks = [{"line": n, "patterns": found, "text": redact(ln)[:240]}
             for n, ln in enumerate(lines, 1) if (found := sensitive_matches(ln))]
    (assessment.dir("adb") / "logcat-app.txt").write_text(redact(logs), encoding="utf-8")
    if crash:
        (assessment.dir("adb") / "logcat-crash.txt").write_text(redact(crash), encoding="utf-8")
    shot = assessment.dir("screenshots") / "launch.png"
    remote = "/data/local/tmp/mst-launch.png"
    if adb("shell", f"screencap -p {remote}").ok:
        adb("pull", remote, str(shot))
        adb.shell(f"rm -f {remote}")
    total = re.search(r"TotalTime: (\d+)", start)
    return {"started": "Status: ok" in start, "total_time_ms": int(total[1]) if total else None,
            "running_after_wait": bool(pids), "in_foreground": package in focus, "crashed": bool(crash),
            "observed_seconds": seconds, "log_lines": len(lines), "sensitive_log_lines": leaks,
            "am_start_output": start[:600], "screenshot": shot.name if shot.is_file() else None}


def evaluate(result: StageResult, assessment: Assessment, device: dict[str, Any], package: dict[str, Any] | None,
             run_info: dict[str, Any] | None) -> None:
    apk = assessment.meta["apk"]
    name = apk["package_name"]
    result.check("ADB-DEVICE", PASS, "The device is connected and authorized",
                 f"{device['manufacturer']} {device['model']}, Android {device['android_version']} "
                 f"(API {device['sdk']}), patch {device['security_patch']}, {device['build_type']} build")
    if package is None:
        for check in ("ADB-INSTALLED", "ADB-FLAGS", "ADB-LAUNCH", "ADB-LOGS"):
            result.check(check, NOT_TESTED, f"{name} is not installed; installing needs approval (--approve-install)")
        result.limitations.append("The application was not installed on the device.")
        return
    versions = f"installed {package['version_name']} ({package['version_code']}), assessed {apk['version_name']} ({apk['version_code']})"
    if package["base_sha256"] == apk["sha256"]:
        result.check("ADB-INSTALLED", PASS, "The installed base APK is identical to the assessed file",
                     f"SHA-256 {package['base_sha256']}")
    else:
        result.check("ADB-INSTALLED", WARNING, "The installed build differs from the assessed APK, so runtime results "
                     "may not apply to it", versions)
        result.limitations.append(f"Installed build differs from the assessed APK: {versions}.")
    facts = f"flags: {' '.join(package['flags'])}; granted: {len(package['granted_permissions'])} permissions"
    if "DEBUGGABLE" in package["flags"]:
        result.check("ADB-FLAGS", FAIL, "The installed application is debuggable", facts)
        result.findings.append(Finding(
            "manifest:debuggable", "Application is debuggable", "Configuration", "High", name,
            "The installed package has the DEBUGGABLE flag.", f"dumpsys package {name}: {facts}", TOOL,
            "Anyone with ADB access can attach a debugger or use run-as to read private data.",
            "Ship release builds with debuggable disabled.", CONFIRMED, "ADB-FLAGS"))
    elif package["flags"]:
        result.check("ADB-FLAGS", PASS, "The installed application is not debuggable", facts)
    else:
        result.check("ADB-FLAGS", NOT_TESTED, "The package flags could not be read from dumpsys")
    if run_info is None:
        for check in ("ADB-LAUNCH", "ADB-LOGS"):
            result.check(check, NOT_TESTED, "Launching the application was not approved (--approve-launch)")
        return
    summary = (f"started={run_info['started']}, TotalTime={run_info['total_time_ms']} ms, running after "
               f"{run_info['observed_seconds']} s={run_info['running_after_wait']}, crash={run_info['crashed']}")
    if run_info["crashed"]:
        result.check("ADB-LAUNCH", FAIL, "The application crashed during startup", summary)
    elif run_info["started"] and run_info["running_after_wait"]:
        result.check("ADB-LAUNCH", PASS, "The application starts and keeps running", summary)
    else:
        result.check("ADB-LAUNCH", WARNING, "The application did not start normally", summary)
    leaks = run_info["sensitive_log_lines"]
    if leaks:
        sample = "; ".join(f"line {x['line']} ({', '.join(x['patterns'])}): {x['text']}" for x in leaks[:5])
        result.check("ADB-LOGS", FAIL, "Log lines match sensitive-data patterns", f"{len(leaks)} matching lines")
        result.findings.append(Finding(
            "runtime:sensitive-logs", "Possible sensitive data in application logs", "Sensitive data", "Medium", name,
            f"{len(leaks)} log line(s) of the application match credential or token patterns.", sample, TOOL,
            "Logs can be read through ADB, bug reports and privileged applications.",
            "Remove sensitive values from logging and strip debug logs from release builds.", POTENTIAL, "ADB-LOGS",
            references=["MASVS-STORAGE-2", "CWE-532"]))
    else:
        result.check("ADB-LOGS", NOT_TESTED, f"Only startup was observed ({run_info['log_lines']} log lines, no pattern "
                     "matched); login and other sensitive flows still need to be exercised")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--device", help="ADB serial")
    parser.add_argument("--physical", action="store_true", help="accept only a phone, not an emulator")
    parser.add_argument("--apk", type=Path, help="APK to install when it was not copied to input/")
    parser.add_argument("--approve-install", action="store_true", help="the user approved installing the APK")
    parser.add_argument("--approve-launch", action="store_true", help="the user approved launching the application")
    parser.add_argument("--observe-seconds", type=int, default=10)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "adb-inspector.log", args.verbose)
    except StageError as exc:
        log.error("%s", exc)
        return 2
    try:
        name = assessment.meta["apk"]["package_name"]
        if not re.fullmatch(r"[A-Za-z0-9_.]+", name):
            raise StageError(f"Refusing to use an invalid package name: {name!r}")
        adb = select_device(args.device or assessment.meta.get("device_serial"), args.physical)
        device = device_info(adb)
        if args.physical and device["is_emulator"]:  # one that is connected over the network has no emulator- serial
            raise StageBlocked(f"{adb.serial} is an emulator; connect a phone")
        log.info("Device: %s %s, Android %s", device["manufacturer"], device["model"], device["android_version"])
        package = package_info(adb, name)
        if package is None and args.approve_install:
            install(adb, assessment, args.apk or assessment.root / "input" / assessment.meta["apk"]["file_name"])
            package = package_info(adb, name)
        run_info = None
        if package and args.approve_launch:
            if not package["launcher"] or not re.fullmatch(r"[\w.]+/[\w.$]+", package["launcher"]):
                raise StageError("The device reports no launcher activity for the application")
            run_info = launch(adb, assessment, name, package["launcher"], args.observe_seconds)
        version = re.search(r"^Version (\S+)", run([adb.path, "version"]).out, re.M)
        result = StageResult(STAGE, TOOL, version[1] if version else "unknown")
        evaluate(result, assessment, device, package, run_info)
        result.data = {"device": device, "package": package, "launch": run_info}
        write_json(assessment.dir("adb") / "device.json", device)
        write_json(assessment.dir("adb") / "package.json", package)
        if run_info:
            write_json(assessment.dir("adb") / "launch.json", run_info)
        assessment.meta.update(device_serial=adb.serial, device=device)
        assessment.save_meta()
        if package is None or run_info is None:
            result.status = "partial"
        assessment.save_stage(result)
        emit({"device": device, "installed": bool(package), "launch": run_info,
              "checks": {c.id: c.status for c in result.checks}})
        return EXIT_OK
    except StageBlocked as exc:
        return finish_blocked(assessment, STAGE, TOOL, str(exc))
    except Exception as exc:
        log.debug("details", exc_info=True)
        return finish_blocked(assessment, STAGE, TOOL, str(exc), "failed")


if __name__ == "__main__":
    sys.exit(main())
