#!/usr/bin/env python3
"""Run MobSF static analysis through its REST API and normalise the report.

Uses a running MobSF server, or starts the native one that setup-tools.py installs, or the official Docker
image. Both listen on 127.0.0.1 only.
An existing report can be imported with --report-json.
"""
from __future__ import annotations

import argparse
import atexit
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from msec_common import (
    CONFIRMED, EXIT_OK, FAIL, NOT_TESTED, OBSERVATION, PASS, POTENTIAL, SEVERITIES, WARNING, Assessment, Finding,
    StageBlocked, StageError, StageResult, docker_ready, emit, exported_finding, file_digest, find_mobsf, finish_blocked,
    is_local, load_config, log, mask, read_json, run, setup_logging, stop_tree, write_json,
)

STAGE, TOOL = "mobsf", "MobSF"
# MobSF manifest rule -> (correlation key shared with the manifest analyzer, check).
MANIFEST_KEYS = {
    "app_is_debuggable": ("manifest:debuggable", "STATIC-DEBUG"),
    "app_allowbackup": ("manifest:allowbackup", "STATIC-BACKUP"),
    "allowbackup_not_set": ("manifest:allowbackup", "STATIC-BACKUP"),
    "clear_text_traffic": ("manifest:cleartext", "STATIC-CLEARTEXT"),
    "vulnerable_os_version": ("manifest:min-sdk", "STATIC-SDK"),
    "vulnerable_os_version2": ("manifest:min-sdk", "STATIC-SDK"),
}


# --------------------------------------------------------------------------- server access
class MobSF:
    def __init__(self, url: str, key: str, timeouts: dict[str, Any]) -> None:
        import requests

        self.url, self.timeouts = url.rstrip("/"), timeouts
        self.session = requests.Session()
        self.session.headers["X-Mobsf-Api-Key"] = key
        self.errors = requests.RequestException

    def call(self, method: str, endpoint: str, timeout: float, **kwargs: Any) -> Any:
        response = self.session.request(method, f"{self.url}/api/v1/{endpoint}", timeout=timeout,
                                        allow_redirects=False, **kwargs)
        if response.status_code == 401:
            raise StageBlocked("MobSF rejected the API key; set MOBSF_API_KEY to the key shown on its API page")
        return response

    def wait_ready(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while True:
            try:
                if self.call("GET", "scans", 10).status_code == 200:
                    return
            except self.errors as exc:
                log.debug("MobSF is not ready: %s", exc)
            if time.monotonic() > deadline:
                raise StageError(f"MobSF did not become ready within {seconds}s at {self.url}")
            time.sleep(3)

    def scan(self, apk: Path) -> dict[str, Any]:
        with apk.open("rb") as handle:
            response = self.call("POST", "upload", self.timeouts["upload"],
                                 files={"file": (apk.name, handle, "application/octet-stream")})
        if response.status_code != 200:
            raise StageError(f"Upload failed: HTTP {response.status_code} {response.text[:300]}")
        checksum = response.json()["hash"]
        log.info("Uploaded; static analysis started (this can take several minutes)")
        response = self.call("POST", "scan", self.timeouts["scan"], data={"hash": checksum})
        if response.status_code != 200:
            raise StageError(f"Scan failed: HTTP {response.status_code} {response.text[:300]}")
        # Servers with asynchronous analysis return before the report exists.
        deadline = time.monotonic() + self.timeouts["scan"]
        while True:
            response = self.call("POST", "report_json", self.timeouts["request"], data={"hash": checksum})
            if response.status_code == 200 and "package_name" in response.json():
                return response.json()
            if time.monotonic() > deadline:
                raise StageError("Timed out while waiting for the MobSF report")
            time.sleep(self.timeouts["poll_interval"])

    def save_pdf(self, checksum: str, target: Path) -> None:
        response = self.call("POST", "download_pdf", self.timeouts["upload"], data={"hash": checksum})
        if response.status_code == 200 and response.content.startswith(b"%PDF"):
            target.write_bytes(response.content)
        else:
            log.warning("The MobSF PDF is not available (HTTP %s)", response.status_code)


def server_answers(url: str) -> bool:
    import requests

    try:
        response = requests.get(url.rstrip("/") + "/login/", timeout=5)
        # Port 8000 is also the default of Django, FastAPI and Laravel, so a backend under test can answer here.
        return response.status_code == 200 and "mobsf" in re.sub("<[^>]+>", "", response.text).lower()
    except requests.RequestException:
        return False


def container_key(name: str) -> str | None:
    """API key of an existing managed container."""
    result = run(["docker", "inspect", name, "--format", "{{range .Config.Env}}{{println .}}{{end}}"], timeout=20)
    match = re.search(r"^MOBSF_API_KEY=(.+)$", result.out, re.M)
    return match[1].strip() if result.ok and match else None


def start_native(program: Path, url: str, timeouts: dict[str, Any]) -> MobSF:
    """Start the native server for this run; it ends with this script."""
    log.info("Starting the native MobSF (the first start takes longer)")
    key, port = secrets.token_hex(32), urlparse(url).port or 8000
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            with socket.socket() as other:
                other.bind(("127.0.0.1", 0))
                port = other.getsockname()[1]
            log.info("The MobSF port is in use by another program; using port %s", port)
    process = subprocess.Popen([str(program), f"127.0.0.1:{port}"], env={**os.environ, "MOBSF_API_KEY": key, "PYTHONUTF8": "1"},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                               start_new_session=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    atexit.register(stop_tree, process.pid)
    client = MobSF(f"http://127.0.0.1:{port}", key, timeouts)
    client.wait_ready(timeouts["startup"])
    return client


def connect(config: dict[str, Any], url: str) -> MobSF:
    docker, timeouts = config["docker"], config["timeouts"]
    key = os.environ.get("MOBSF_API_KEY")
    if server_answers(url):
        key = key or (container_key(docker["container"]) if docker_ready()[0] else None)
        if not key:
            raise StageBlocked(f"MobSF is running at {url}, but MOBSF_API_KEY is not set")
        client = MobSF(url, key, timeouts)
        client.wait_ready(30)
        return client
    if not is_local(url):
        raise StageBlocked(f"MobSF does not answer at {url}")
    if program := find_mobsf():
        return start_native(program, url, timeouts)
    usable, detail = docker_ready()
    if not usable:
        raise StageBlocked(f"No MobSF server at {url} and it cannot be started: {detail}")
    name, existing = docker["container"], container_key(docker["container"])
    if existing:
        log.info("Starting the existing container %s", name)
        result, key = run(["docker", "start", name], timeout=60), existing
    else:
        log.info("Pulling %s (first use downloads several GB)", docker["image"])
        pulled = run(["docker", "pull", docker["image"]], timeout=timeouts["pull"])
        if not pulled.ok:
            raise StageError(f"docker pull failed: {pulled.err[-300:]}")
        key = key or secrets.token_hex(32)
        # "-e NAME" without a value keeps the key off the command line.
        result = run(["docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{docker['port']}:8000",
                      "-e", "MOBSF_API_KEY", docker["image"]], timeout=120, env={"MOBSF_API_KEY": key})
    if not result.ok:
        raise StageError(f"The MobSF container did not start: {result.err[-300:]}")
    client = MobSF(f"http://127.0.0.1:{docker['port']}", key, timeouts)
    client.wait_ready(timeouts["startup"])
    return client


# --------------------------------------------------------------------------- report parsing
def clean(text: Any) -> str:
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", str(text or "")))).strip()


class Parser:
    """Turns a MobSF report into checks and findings."""

    def __init__(self, report: dict[str, Any], config: dict[str, Any], result: StageResult) -> None:
        self.report, self.config, self.result = report, config, result
        self.package = report.get("package_name") or "application"
        self.levels: dict[str, list[str]] = {}

    def section(self, name: str, kind: type) -> Any:
        value = self.report.get(name)
        if value and not isinstance(value, kind):
            message = f"MobSF section '{name}' has an unexpected format and was not parsed"
            log.warning(message)
            self.result.limitations.append(message)
        return value if isinstance(value, kind) else kind()

    def add(self, key: str, title: str, level: str, component: str, description: str, evidence: str, check: str,
            category: str, original: dict[str, Any], references: list[str] | None = None,
            verification: str | None = None, remediation: str = "") -> None:
        severity = self.config["severity_map"].get(level)
        self.levels.setdefault(check, []).append(level)
        if severity is None:
            return
        if verification is None:
            verification = OBSERVATION if severity == "Informational" else POTENTIAL
        self.result.findings.append(Finding(
            key, clean(title), category, severity, component, clean(description), evidence, TOOL,
            "Reported by static analysis; exploitability has not been verified. " + clean(description),
            remediation or "Review the affected location against the referenced standard and correct the "
            "configuration or code if the finding applies.", verification, check, references=references or [],
            original=original))

    def manifest(self) -> None:
        exported: dict[str, list[tuple[str, str]]] = {}
        for item in self.section("manifest_analysis", dict).get("manifest_findings", []):
            rule, component = item.get("rule", ""), ", ".join(map(str, item.get("component") or [])) or self.package
            title = clean(item.get("title"))
            if "exported" in rule and item.get("severity") != "info":
                kind = re.search(r"(?i)activity|service|broadcast receiver|content provider", title)
                exported.setdefault(kind[0].lower() if kind else "component", []).append(
                    (component, f"MobSF rule {rule}"))
                continue
            key, check = MANIFEST_KEYS.get(rule, (f"mobsf:{rule}:{component}", "STATIC-CODE"))
            # A manifest attribute is a fact, so these known rules are confirmed.
            known = rule in MANIFEST_KEYS and check in ("STATIC-DEBUG", "STATIC-CLEARTEXT", "STATIC-SDK")
            self.add(key, title, item.get("severity", "info"), component, item.get("description", title),
                     f"AndroidManifest.xml, MobSF rule {rule}: {title}", check, "Configuration", item,
                     verification=CONFIRMED if known else None)
        for kind, pairs in exported.items():
            self.levels.setdefault("STATIC-EXPORTED", []).append("warning")
            self.result.findings.append(exported_finding(kind, pairs, TOOL))

    def network(self) -> None:
        for index, item in enumerate(self.section("network_security", dict).get("network_findings", [])):
            description, scope = clean(item.get("description")), ", ".join(map(str, item.get("scope") or [])) or "*"
            self.add(f"mobsf:netsec:{scope}:{index}", "Network security configuration: " + description[:90],
                     item.get("severity", "info"), scope, description, f"Network security configuration, scope {scope}",
                     "STATIC-NETSEC", "Network", item, ["MASVS-NETWORK-1"])

    def certificate(self) -> None:
        for entry in self.section("certificate_analysis", dict).get("certificate_findings", []):
            if not isinstance(entry, (list, tuple)) or len(entry) < 2:
                continue
            level, description = str(entry[0]), clean(entry[1])
            title = clean(entry[2]) if len(entry) > 2 else description[:90]
            key = "signing:debug-certificate" if "debug cert" in f"{title} {description}".lower() else f"mobsf:cert:{title}"
            self.add(key, title, level, "Signing certificate", description, f"Certificate analysis: {description}",
                     "STATIC-SIGNATURE", "Code integrity", {"entry": list(entry)})

    def code(self) -> None:
        raw = self.section("code_analysis", dict)
        for rule, item in (raw.get("findings", raw) or {}).items():
            if not isinstance(item, dict) or "metadata" not in item:
                continue
            meta, files = item["metadata"], item.get("files") or {}
            description = clean(meta.get("description"))
            check, category = "STATIC-CODE", "Code quality"
            for entry in self.config["code_checks"]:
                if re.search(entry["match"], rule, re.I):
                    check, category = entry["check"], entry["category"]
                    break
            where = [f"{path} (lines {lines})" for path, lines in files.items()] if isinstance(files, dict) else []
            evidence = f"Rule {rule}: " + ("; ".join(where[:8]) or "no location given")
            if len(where) > 8:
                evidence += f"; and {len(where) - 8} more files"
            refs = [str(meta[k]) for k in ("cwe", "owasp-mobile", "masvs", "ref") if meta.get(k)]
            self.add(f"mobsf:code:{rule}", description[:110], meta.get("severity", "info"),
                     f"{len(where)} source file(s)", description, evidence, check, category,
                     {"rule": rule, "metadata": meta}, refs)

    def binary(self) -> None:
        weak: dict[str, list[str]] = {}
        for library in self.section("binary_analysis", list):
            for prop, detail in library.items() if isinstance(library, dict) else ():
                if isinstance(detail, dict) and detail.get("severity") == "high":
                    weak.setdefault(prop, []).append(str(library.get("name")))
                    self.levels.setdefault("STATIC-BINARY", []).append("high")
                elif isinstance(detail, dict) and detail.get("severity"):
                    self.levels.setdefault("STATIC-BINARY", []).append(detail["severity"])
        for prop, names in weak.items():
            # MobSF rates these high; a missing mitigation is hardening, not a vulnerability by itself.
            self.result.findings.append(Finding(
                f"mobsf:binary:{prop}", f"Native libraries lack hardening: {prop}", "Code quality", "Low",
                f"{len(names)} native library file(s)", f"MobSF reports the {prop} mitigation as missing.",
                "; ".join(names[:12]), TOOL, "A missing mitigation makes a memory-corruption bug easier to exploit. "
                "It is not a vulnerability by itself.", "Rebuild the libraries with the mitigation enabled, or update "
                "the third-party library.", POTENTIAL, "STATIC-BINARY", original={"mobsf_severity": "high"}))

    def secrets(self) -> None:
        values = [str(s) for s in self.section("secrets", list) if s]
        if values:
            shown = []
            for value in values[:20]:
                name, sep, secret = value.partition(":")
                shown.append(f"{name.strip().strip(chr(34))}: {mask(secret.strip())}" if sep else mask(value))
            self.result.findings.append(Finding(
                "mobsf:secrets", "Possible hardcoded secrets", "Sensitive data", "Medium", self.package,
                f"MobSF matched {len(values)} string(s) that look like secrets. Many matches of this rule are harmless "
                "resource names, so each value must be reviewed in the raw report.", "; ".join(shown), TOOL,
                "A real secret inside an APK can be extracted by anyone.", "Revoke confirmed secrets, move them to the "
                "backend and restrict public API keys to the application.", POTENTIAL, "STATIC-SECRETS",
                references=["MASVS-STORAGE-1", "CWE-798"]))
            self.levels.setdefault("STATIC-SECRETS", []).append("warning")
        for entry in self.section("firebase_urls", list):
            if isinstance(entry, dict):
                text = clean(entry.get("description") or entry)
                self.add(f"mobsf:firebase:{text[:60]}", clean(entry.get("title")) or "Firebase database",
                         entry.get("severity", "info"), "Firebase", text, text, "STATIC-SECRETS", "Sensitive data", {},
                         )

    def checks(self) -> None:
        """Checks come from what MobSF reported; silence is never a PASS."""
        for check in ("STATIC-DEBUG", "STATIC-BACKUP", "STATIC-CLEARTEXT", "STATIC-EXPORTED", "STATIC-SDK",
                      "STATIC-SIGNATURE", "STATIC-NETSEC", "STATIC-SECRETS", "STATIC-CRYPTO", "STATIC-STORAGE",
                      "STATIC-WEBVIEW", "STATIC-LOGGING", "STATIC-CODE", "STATIC-BINARY", "STATIC-RESILIENCE"):
            levels = self.levels.get(check, [])
            summary = ", ".join(f"{levels.count(v)} {v}" for v in dict.fromkeys(levels))
            if "high" in levels:
                self.result.check(check, FAIL, "MobSF reports high-severity results; verify them", summary)
            elif {"warning", "hotspot"} & set(levels):
                self.result.check(check, WARNING, "MobSF reports results that need review", summary)
            elif {"secure", "good"} & set(levels):
                self.result.check(check, PASS, "MobSF positively identified a secure configuration", summary)
            elif levels:
                self.result.check(check, WARNING, "Only informational results", summary)
            else:
                self.result.check(check, NOT_TESTED, "MobSF returned no result for this area, which does not prove "
                                  "that it is secure")

    def parse(self) -> None:
        for step in (self.manifest, self.network, self.certificate, self.code, self.binary, self.secrets, self.checks):
            step()
        sbom, trackers = self.section("sbom", dict), self.section("trackers", dict)
        permissions = self.section("permissions", dict)
        self.result.data = {
            "app": {k: self.report.get(k) for k in ("app_name", "package_name", "version_name", "min_sdk", "target_sdk",
                                                    "main_activity", "md5", "sha256")},
            "permissions": {name: (p.get("status") if isinstance(p, dict) else p) for name, p in permissions.items()},
            "exported_count": self.report.get("exported_count"),
            "sbom_versioned": sbom.get("sbom_versioned", []), "sbom_packages": len(sbom.get("sbom_packages", [])),
            "trackers": [t.get("name") for t in trackers.get("trackers", []) if isinstance(t, dict)],
            "domains": sorted(self.section("domains", dict))[:200],
            "severity_counts": {s: sum(f.severity == s for f in self.result.findings) for s in SEVERITIES},
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--apk", type=Path, help="APK path when it was not copied to input/")
    parser.add_argument("--url", help="MobSF server (default from the configuration)")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--report-json", type=Path, help="import an existing MobSF JSON report")
    parser.add_argument("--mock", action="store_true", help="mark the imported report as sample data")
    parser.add_argument("--approve-remote-upload", action="store_true",
                        help="allow uploading the APK to a MobSF server on another machine")
    parser.add_argument("--force", action="store_true", help="scan again even if a report exists")
    parser.add_argument("--stop", action="store_true", help="stop the managed container afterwards")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)
    if args.mock and not args.report_json:
        parser.error("--mock requires --report-json")
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "mobsf-runner.log", args.verbose)
        config = load_config("mobsf-config.yaml", args.config)
    except StageError as exc:
        log.error("%s", exc)
        return 2
    try:
        raw_path, apk_info, mode = assessment.dir("mobsf") / "report.json", assessment.meta["apk"], "live"
        if args.report_json:
            report, mode = read_json(args.report_json), "mock" if args.mock else "imported"
            write_json(raw_path, report)
        elif raw_path.is_file() and not args.force:
            report = read_json(raw_path)
            mode = (assessment.load_stage(STAGE) or {}).get("mode", "live")
            log.info("Reusing the existing MobSF report (use --force to scan again)")
        else:
            url = args.url or config["url"]
            if not is_local(url) and not args.approve_remote_upload:
                raise StageBlocked(f"{url} is on another machine; uploading the APK needs --approve-remote-upload")
            apk = args.apk or assessment.root / "input" / apk_info["file_name"]
            if not apk.is_file():
                raise StageBlocked(f"APK not found at {apk}; pass --apk")
            if file_digest(apk) != apk_info["sha256"]:
                raise StageError("The APK does not match the SHA-256 recorded for this assessment")
            client = connect(config, url)
            report = client.scan(apk)
            write_json(raw_path, report)
            client.save_pdf(report["md5"], raw_path.with_name("mobsf-report.pdf"))
        if report.get("sha256") and report["sha256"] != apk_info["sha256"]:
            raise StageError("The MobSF report belongs to a different APK (SHA-256 mismatch)")
        result = StageResult(STAGE, TOOL, clean(report.get("version")) or "unknown", mode=mode)
        Parser(report, config, result).parse()
        result.limitations.append("Static analysis does not prove exploitability; code results need manual review.")
        if any("unexpected format" in item for item in result.limitations):
            result.status = "partial"
        assessment.save_stage(result)
        if args.stop and docker_ready()[0]:
            run(["docker", "stop", config["docker"]["container"]], timeout=60)
        emit({"mode": mode, "findings": result.data["severity_counts"], "raw_report": str(raw_path)})
        return EXIT_OK
    except StageBlocked as exc:
        return finish_blocked(assessment, STAGE, TOOL, str(exc))
    except Exception as exc:  # any failure must be visible in the report
        log.debug("details", exc_info=True)
        return finish_blocked(assessment, STAGE, TOOL, str(exc), "failed")


if __name__ == "__main__":
    sys.exit(main())
