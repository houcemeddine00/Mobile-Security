#!/usr/bin/env python3
"""Install what the assessment needs and is missing, on Windows, Linux and macOS.

Standard library only, so it runs before anything else exists. Python packages go into two virtual
environments below ~/.venvs (mst, mobsf). Tools come from winget or Homebrew, or are downloaded to
~/.local/share/mst, which needs no administrator. Finished parts are skipped.

    python setup-tools.py                     the standard set
    python setup-tools.py --only java zap     some parts
    python setup-tools.py --check             show what is missing and change nothing
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

from msec_common import (
    IS_WINDOWS, SKILL_ROOT, TOOLS_ROOT, emit, extend_path, find_adb, find_java, find_mobsf, find_zap_jar, log, run, setup_logging, venv_python,
)

WINGET = {"java": "EclipseAdoptium.Temurin.21.JDK", "zap": "ZAP.ZAP", "node": "OpenJS.NodeJS.LTS", "git": "Git.Git",
          "dotnet": "Microsoft.DotNet.SDK.9", "go": "GoLang.Go"}
BREW = {"java": ["temurin@21", "--cask"], "zap": ["zap", "--cask"], "node": ["node"], "git": ["git"], "go": ["go"],
        "dotnet": ["dotnet-sdk", "--cask"], "php": ["php"]}
# "a|b": b is tried where the distribution has no a.
LINUX = {"apt-get": {"java": "openjdk-21-jdk|openjdk-17-jdk", "venv": "python3-venv", "node": "nodejs npm", "git": "git", "go": "golang-go", "php": "php-cli", "dotnet": "dotnet-sdk-9.0"},
         "dnf": {"java": "java-21-openjdk-devel|java-latest-openjdk-devel", "node": "nodejs npm", "git": "git", "go": "golang", "php": "php-cli", "dotnet": "dotnet-sdk-9.0"},
         "pacman": {"java": "jdk21-openjdk", "node": "nodejs npm", "git": "git", "go": "go", "php": "php", "dotnet": "dotnet-sdk"}}
PLATFORM_TOOLS = "https://dl.google.com/android/repository/platform-tools-latest-{}.zip"
ZAP_RELEASE = "https://api.github.com/repos/zaproxy/zaproxy/releases/latest"


class SetupError(RuntimeError):
    pass


def execute(command: list[str], timeout: float = 1800) -> None:
    log.info("Running: %s", subprocess.list2cmdline(command))
    result = run(command, timeout=timeout)
    if not result.ok:
        raise SetupError(f"{command[0]} ended with {result.code}: {result.text[-400:]}")


def download(url: str, target: Path, sha256: str | None = None) -> None:
    log.info("Downloading %s", url)
    request = urllib.request.Request(url, headers={"User-Agent": "mst-setup"})
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=60) as response, target.open("wb") as output:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            output.write(chunk)
    if sha256 and digest.hexdigest() != sha256:
        raise SetupError(f"The checksum of {url} is wrong; the file was not used")


def packages(venv: str, arguments: list[str], python: str | None = None) -> None:
    target = venv_python(venv)
    if not has_packages(venv, "pip"):
        create = [python or sys.executable, "-m", "venv", "--clear", str(target.parent.parent)]
        try:
            execute(create)
        except SetupError:
            # Debian and Ubuntu ship Python without this module. It fails late and leaves an environment without pip.
            if not (sys.platform.startswith("linux") and shutil.which("apt-get")):
                raise
            system_package("venv")
            execute(create)
    execute([str(target), "-m", "pip", "install", "-q", *arguments])


def install_mobsf() -> None:
    """MobSF supports only some Python versions, so uv brings a fitting one."""
    target = venv_python("mobsf")
    packages("mst", ["uv"])
    uv = [str(venv_python("mst")), "-m", "uv"]
    if not target.is_file():
        execute([*uv, "venv", "--seed", "--python", "3.12", str(target.parent.parent)])
    execute([*uv, "pip", "install", "--python", str(target), "mobsf"])


def install_adb() -> None:
    name = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "platform-tools.zip"
        download(PLATFORM_TOOLS.format(name), archive)
        TOOLS_ROOT.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as files:
            files.extractall(TOOLS_ROOT)
    if not IS_WINDOWS:
        for file in ("adb", "fastboot"):
            (TOOLS_ROOT / "platform-tools" / file).chmod(0o755)


def install_zap_linux() -> None:
    with urllib.request.urlopen(urllib.request.Request(ZAP_RELEASE, headers={"User-Agent": "mst-setup"}), timeout=60) as response:
        release = json.load(response)
    asset = next((a for a in release["assets"] if a["name"].endswith("_Linux.tar.gz")), None)
    checksum = (asset or {}).get("digest") or ""
    if not asset or not checksum.startswith("sha256:"):
        raise SetupError("The ZAP release has no Linux archive with a checksum; see https://www.zaproxy.org/download/")
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "zap.tar.gz"
        download(asset["browser_download_url"], archive, checksum.removeprefix("sha256:"))
        (TOOLS_ROOT / "zap").mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive) as files:
            files.extractall(TOOLS_ROOT / "zap", filter="data")


def system_package(name: str) -> None:
    """Install with the package manager of this system."""
    if IS_WINDOWS:
        if name not in WINGET:
            raise SetupError(f"{name} has no winget package here; install it yourself")
        execute(["winget", "install", "-e", "--id", WINGET[name], "--silent", "--accept-package-agreements", "--accept-source-agreements"])
    elif sys.platform == "darwin":
        if not shutil.which("brew"):
            raise SetupError("Homebrew is missing: https://brew.sh")
        execute(["brew", "install", *reversed(BREW[name])])
    else:
        manager = next((m for m in LINUX if shutil.which(m)), None)
        if not manager or name not in LINUX[manager]:
            raise SetupError(f"No supported package manager for {name}; install it yourself")
        commands = [[manager, *(["-S", "--noconfirm"] if manager == "pacman" else ["install", "-y"]), *option.split()]
                    for option in LINUX[manager][name].split("|")]
        sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
        if sudo:
            # -n never asks for a password: a prompt would hang a run without a terminal.
            if not run(["sudo", "-n", "true"]).ok:
                raise SetupError("Needs administrator rights. Run this yourself: sudo " + " ".join(commands[0]))
        if manager == "apt-get":
            run([*sudo, manager, "update"], timeout=600)  # a new system has no package list yet
        for command in commands[:-1]:
            try:
                return execute([*sudo, *command])
            except SetupError as exc:
                log.warning("%s", exc)
        execute([*sudo, *commands[-1]])


def has_packages(venv: str, *modules: str) -> bool:
    python = venv_python(venv)
    return python.is_file() and run([python, "-c", "import " + ", ".join(modules)], timeout=60).ok


def command(name: str) -> Callable[[], bool]:
    return lambda: shutil.which(name) is not None


Part = tuple[str, Callable[[], bool], Callable[[], None]]
PARTS: dict[str, Part] = {
    "python": ("Python packages of the skill", lambda: has_packages("mst", "yaml", "requests", "reportlab", "jinja2"),
               lambda: packages("mst", ["-r", str(SKILL_ROOT / "requirements.txt")])),
    "java": ("Java 17 or newer, for ZAP and Gradle", lambda: find_java() is not None, lambda: system_package("java")),
    "zap": ("OWASP ZAP", lambda: find_zap_jar() is not None,
            lambda: install_zap_linux() if sys.platform.startswith("linux") else system_package("zap")),
    "adb": ("ADB, for the phone", lambda: find_adb() is not None, install_adb),
    "mobsf": ("MobSF, for the code scan", lambda: find_mobsf() is not None, install_mobsf),
    "frida": ("Frida client, for the runtime stage", lambda: has_packages("mst", "frida"),
              lambda: packages("mst", ["-r", str(SKILL_ROOT / "requirements-frida.txt")])),
    # Only when the project needs them.
    "node": ("Node.js", command("npm"), lambda: system_package("node")),
    "git": ("Git", command("git"), lambda: system_package("git")),
    "go": ("Go", command("go"), lambda: system_package("go")),
    "php": ("PHP", command("php"), lambda: system_package("php")),
    "dotnet": (".NET SDK", command("dotnet"), lambda: system_package("dotnet")),
}
STANDARD = ("python", "java", "zap", "adb", "mobsf", "frida")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="+", choices=PARTS, default=STANDARD, metavar="PART", help=", ".join(PARTS))
    parser.add_argument("--check", action="store_true", help="change nothing")
    args = parser.parse_args(argv)
    setup_logging()
    if sys.version_info < (3, 10):  # macOS brings 3.9
        log.error("Python 3.10 or newer is needed, this is %s. Install it and start this script with it", sys.version.split()[0])
        return 2
    report: dict[str, str] = {}
    for name in args.only:
        title, present, install = PARTS[name]
        if present():
            report[name] = "ready"
        elif args.check:
            report[name] = "missing"
        else:
            log.info("Installing %s", title)
            try:
                install()
                extend_path()
                report[name] = "installed" if present() else "installed; open a new terminal so that it is found"
            except (SetupError, OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
                report[name] = f"failed: {exc}"
                log.error("%s: %s", title, exc)
    emit({"parts": report, "python": str(venv_python("mst"))})
    return 1 if any(v.startswith(("failed", "missing")) for v in report.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
