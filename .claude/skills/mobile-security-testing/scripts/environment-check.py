#!/usr/bin/env python3
"""Report which tools are available and how to install the missing ones.

Uses the standard library only and changes nothing on the machine or the device.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import platform
import re
import shutil
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

from msec_common import (
    docker_ready, emit, find_adb, find_build_tool, find_java, find_mobsf, find_zap_jar, log, now_iso, run, sdk_root, setup_logging,
    write_json,
)

READY, MISSING, PARTIAL = "READY", "MISSING", "PARTIAL"


@dataclass
class Tool:
    name: str
    purpose: str
    install: str
    docs: str
    needed_for: str
    status: str = MISSING
    version: str = ""
    detail: str = ""


def package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def http_status(url: str) -> int | None:
    try:
        with urllib.request.urlopen(url, timeout=4) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (OSError, ValueError):
        return None


def python_tool() -> Tool:
    tool = Tool("Python", "Runs every script of the skill", "winget install -e --id Python.Python.3.13, or the package manager of your system",
                "https://docs.python.org/3/using/", "all stages", version=platform.python_version(),
                detail=sys.executable)
    tool.status = READY if sys.version_info >= (3, 10) else PARTIAL
    if tool.status == PARTIAL:
        tool.detail += " (3.10 or newer is required)"
    return tool


def package_tools() -> list[Tool]:
    entries = [
        ("PyYAML", "Reads the YAML configuration", "requirements.txt", "https://pyyaml.org/wiki/PyYAMLDocumentation", "all stages"),
        ("requests", "Talks to MobSF, ZAP and OSV", "requirements.txt", "https://requests.readthedocs.io/", "MobSF, ZAP, dependencies"),
        ("reportlab", "Builds the PDF report", "requirements.txt", "https://docs.reportlab.com/", "PDF report"),
        ("Jinja2", "Renders the HTML report", "requirements.txt", "https://jinja.palletsprojects.com/", "HTML report"),
        ("frida", "Runtime instrumentation client", "requirements-frida.txt", "https://frida.re/docs/installation/", "Frida stage"),
        ("frida-tools", "Frida command line tools", "requirements-frida.txt", "https://frida.re/docs/installation/", "Frida diagnostics (optional)"),
    ]
    tools = []
    for name, purpose, req, docs, stage in entries:
        version = package_version(name)
        tools.append(Tool(f"Python package {name}", purpose, f"python -m pip install -r {req}", docs, stage,
                          READY if version else MISSING, version or ""))
    return tools


def java_tool() -> Tool:
    tool = Tool("Java", "Runs apksigner and a native ZAP (17 or newer)", "python setup-tools.py --only java",
                "https://adoptium.net/installation/", "signature check, native ZAP")
    if java := find_java():
        match = re.search(r'version "([^"]+)"', run([java, "-version"], timeout=20).text)
        tool.status, tool.version, tool.detail = READY, match[1] if match else "unknown", str(java)
    return tool


def docker_tools(mobsf_url: str) -> list[Tool]:
    usable, detail = docker_ready()
    docker = Tool("Docker", "Runs MobSF and ZAP in isolated containers",
                  "optional; on Windows: winget install -e --id Docker.DockerDesktop (needs WSL 2)",
                  "https://docs.docker.com/get-started/get-docker/", "MobSF, ZAP (docker mode)")
    if usable:
        docker.status, docker.version = READY, detail
    else:
        docker.status, docker.detail = PARTIAL if shutil.which("docker") else MISSING, detail

    mobsf = Tool("MobSF", "Static analysis of the APK",
                 "python setup-tools.py --only mobsf (native), or docker pull opensecurity/mobile-security-framework-mobsf:latest", "https://mobsf.github.io/docs/",
                 "MobSF stage")
    zap = Tool("OWASP ZAP", "Intercepting proxy, passive and active scanning",
               "python setup-tools.py --only zap java (native), or docker pull zaproxy/zap-stable",
               "https://www.zaproxy.org/docs/docker/about/", "ZAP stage")
    # /login/ is served by MobSF; a random server on the port would normally answer 404.
    if http_status(mobsf_url.rstrip("/") + "/login/") == 200:
        mobsf.status, mobsf.detail = READY, f"server answers at {mobsf_url}"
    elif native := find_mobsf():
        mobsf.status, mobsf.detail = READY, f"native installation: {native}"
    elif usable:
        image = run(["docker", "image", "inspect", "opensecurity/mobile-security-framework-mobsf:latest",
                     "--format", "{{.Id}}"], timeout=20)
        mobsf.status = READY if image.ok else PARTIAL
        mobsf.detail = "image present" if image.ok else "image is downloaded on first use"
    else:
        mobsf.detail = "no server is running and Docker is not usable"

    jar = find_zap_jar()
    if jar:
        zap.status = READY if find_java() else PARTIAL
        zap.version = jar.stem.removeprefix("zap-")
        zap.detail = f"native installation: {jar}"
    if usable:
        image = run(["docker", "image", "inspect", "zaproxy/zap-stable", "--format", "{{.Id}}"], timeout=20)
        zap.detail = "; ".join(filter(None, [zap.detail, "docker image " + ("present" if image.ok else "not pulled")]))
        zap.status = READY if image.ok or zap.status == READY else PARTIAL
    return [docker, mobsf, zap]


def android_tools() -> list[Tool]:
    install = "python setup-tools.py --only adb, or Android Studio > SDK Manager"
    adb = Tool("ADB (platform tools)", "Device and application inspection", install,
               "https://developer.android.com/tools/adb", "ADB, Frida and ZAP device setup")
    path = find_adb()
    if path:
        result = run([path, "version"], timeout=20)
        match = re.search(r"^Version (\S+)", result.out, re.M)
        adb.status, adb.version, adb.detail = READY if result.ok else PARTIAL, match[1] if match else "", str(path)
    build = Tool("Android SDK build-tools", "aapt2 (app label) and apksigner (signature)",
                 "Android Studio > SDK Manager > SDK Tools > Android SDK Build-Tools",
                 "https://developer.android.com/tools/releases/build-tools", "signature check")
    signer = find_build_tool("lib/apksigner.jar")
    if signer:
        build.status, build.version, build.detail = READY, signer.parent.parent.name, str(sdk_root())
    device = Tool("Android device or emulator", "Target of the dynamic stages",
                  "Android Studio > Device Manager; use a 'Google APIs' image (not 'Google Play') for Frida",
                  "https://developer.android.com/studio/run/managing-avds", "ADB, Frida, ZAP")
    if path:
        lines = [ln for ln in run([path, "devices", "-l"], timeout=30).out.splitlines()[1:] if ln.strip()]
        online = [ln for ln in lines if ln.split()[1] == "device"]
        device.status = READY if online else (PARTIAL if lines else MISSING)
        device.detail = "; ".join(lines) or "no device connected"
    else:
        device.detail = "cannot list devices without ADB"
    return [adb, build, device]


def stage_readiness(tools: dict[str, Tool]) -> dict[str, str]:
    def ok(*names: str) -> bool:
        return all(tools[n].status == READY for n in names)

    yaml_ok = ok("Python", "Python package PyYAML")
    http = yaml_ok and ok("Python package requests")
    adb = ok("ADB (platform tools)", "Android device or emulator")
    mobsf = tools["MobSF"].status == READY or tools["Docker"].status == READY
    zap = tools["OWASP ZAP"].status == READY or tools["Docker"].status == READY
    return {
        "Manifest analysis": "ready" if yaml_ok else "blocked: PyYAML",
        "MobSF static analysis": "ready" if http and mobsf else "blocked: MobSF server or Docker",
        "ADB inspection": "ready" if yaml_ok and adb else "blocked: ADB with a connected device",
        "Frida runtime analysis": "client ready; the server is checked by frida-runner.py preflight"
                                  if yaml_ok and adb and ok("Python package frida") else "blocked: frida package or device",
        "ZAP traffic analysis": ("ready" if adb else "proxy ready; needs a device") if http and zap
                                else "blocked: ZAP or Docker",
        "PDF report": "ready" if yaml_ok and ok("Python package reportlab") else "blocked: reportlab",
    }


def markdown(tools: list[Tool], stages: dict[str, str]) -> str:
    lines = ["# Environment readiness", "", f"Generated: {now_iso()} on {platform.platform()}", "",
             "| Tool | Status | Version | Needed for | Detail |", "|---|---|---|---|---|"]
    lines += [f"| {t.name} | {t.status} | {t.version or '-'} | {t.needed_for} | {t.detail or '-'} |" for t in tools]
    lines += ["", "## Stages", ""] + [f"- **{name}**: {state}" for name, state in stages.items()]
    gaps = [t for t in tools if t.status != READY]
    if gaps:
        lines += ["", "## How to complete the setup"]
        for t in gaps:
            lines += ["", f"### {t.name} ({t.status})", f"- What it does: {t.purpose}", f"- Install: `{t.install}`",
                      f"- Official documentation: {t.docs}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="directory for environment-report.md and .json")
    parser.add_argument("--mobsf-url", default="http://127.0.0.1:8000")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args(argv)
    setup_logging()
    tools = [python_tool(), *package_tools(), java_tool(), *docker_tools(args.mobsf_url), *android_tools()]
    stages = stage_readiness({t.name: t for t in tools})
    report = {"generated": now_iso(), "tools": [asdict(t) for t in tools], "stages": stages}
    text = markdown(tools, stages)
    if args.output:
        write_json(args.output / "environment-report.json", report)
        (args.output / "environment-report.md").write_text(text, encoding="utf-8")
        log.info("Environment report written to %s", args.output)
    if args.json:
        emit(report)
    else:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
