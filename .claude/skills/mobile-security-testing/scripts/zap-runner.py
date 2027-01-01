#!/usr/bin/env python3
"""Capture and analyse application traffic with OWASP ZAP and its Automation Framework.

    start             start ZAP (Docker, or a native installation) and export its CA certificate
    configure-device  route the device through ZAP (needs --approve-device-proxy)
    analyze           wait for passive scanning, generate reports, normalise the alerts
    active            actively scan an authorized staging/test backend (needs --approve-active-scan)
    restore-device    restore the previous proxy setting of the device
    stop              stop ZAP

ZAP listens on 127.0.0.1 only. Certificate pinning is never bypassed.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from importlib import import_module
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from msec_common import (
    CONFIRMED, EXIT_OK, FAIL, FALSE_POSITIVE, IS_WINDOWS, LOCAL_HOSTS, NOT_TESTED, OBSERVATION, PASS, POTENTIAL, WARNING,
    Assessment, Finding, StageBlocked, StageError, StageResult, docker_ready, emit, find_adb, find_java, find_zap_jar, finish_blocked,
    is_local, load_config, log, now_iso, process_started, read_json, redact, redact_file, redact_obj, run, sensitive_matches,
    setup_logging, stop_tree, write_json,
)

stage_cases = import_module("stage-cases")
TOOL = "OWASP ZAP"
RISK = {"High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Informational"}
SECRET_HEADERS = re.compile(r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$")
SECRET_PARAMS = re.compile(r"(?i)pass|token|secret|api_?key|session|otp|pin$|auth|jwt|cvv|card")


# --------------------------------------------------------------------------- ZAP session
class Zap:
    """A running ZAP daemon. The random API key lives in a state file that `stop` deletes."""

    def __init__(self, assessment: Assessment, config: dict[str, Any]) -> None:
        import requests

        self.assessment, self.config, self.dir = assessment, config, assessment.dir("zap")
        self.state_path = self.dir / ".session.json"
        self.state: dict[str, Any] = read_json(self.state_path) if self.state_path.is_file() else {}
        self.http, self.errors = requests.Session(), requests.RequestException
        self.http.trust_env = False  # never send API calls through a system proxy

    def api(self, path: str, timeout: float = 60, raw: bool = False, **params: Any) -> Any:
        response = self.http.get(f"http://127.0.0.1:{self.state['port']}/{path}", params=params, timeout=timeout,
                                 headers={"X-ZAP-API-Key": self.state["key"]})
        if response.status_code != 200:
            raise StageError(f"ZAP API {path}: HTTP {response.status_code} {response.text[:300]}")
        return response.content if raw else response.json()

    def running(self) -> bool:
        if not self.state:
            return False
        try:
            self.state["version"] = self.api("JSON/core/view/version/", 5)["version"]
            return True
        except (self.errors, StageError, ValueError):
            return False

    def require(self) -> None:
        if not self.running():
            raise StageBlocked("ZAP is not running for this assessment; use the start command first")

    def start(self, mode: str, port: int) -> None:
        if self.running():
            log.info("ZAP %s is already running on port %s", self.state["version"], self.state["port"])
            return
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                raise StageBlocked(f"Port {port} is in use by another program; choose another with --port")
        runner, jar, java, process = self.config["runner"], find_zap_jar(), find_java(), None
        if mode == "auto":  # native first: inside a container 127.0.0.1 is not this laptop
            mode = "native" if jar and java else "docker"
        self.state = {"mode": mode, "port": port, "key": secrets.token_hex(24), "started": now_iso()}
        options = ["-daemon", "-silent", "-port", str(port), "-config", f"api.key={self.state['key']}"]
        if mode == "docker":
            docker, detail = docker_ready()
            if not docker:
                raise StageBlocked(f"ZAP cannot start: no native ZAP with Java 17 or newer was found (run setup-tools.py), and {detail}")
            if local := [u for u in self.assessment.meta["scope"]["target_urls"] if is_local(u)]:
                raise StageBlocked(f"ZAP in Docker cannot reach {', '.join(local)} on this laptop; install the native ZAP with "
                                   "setup-tools.py --only java zap")
            if not IS_WINDOWS:
                self.dir.chmod(0o777)  # the container has its own user; the assessment folder above is closed to others
            pulled = run(["docker", "pull", runner["image"]], timeout=runner["timeouts"]["pull"])
            if not pulled.ok:
                raise StageError(f"docker pull failed: {pulled.err[-300:]}")
            # Inside the container ZAP must accept the Docker gateway; the port is published on loopback only.
            result = run(["docker", "run", "-d", "--name", runner["container"], "-p", f"127.0.0.1:{port}:{port}",
                          "-v", f"{self.dir}:/zap/wrk:rw", runner["image"], "zap.sh", *options, "-host", "0.0.0.0",
                          "-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true"], timeout=120)
            if not result.ok:
                raise StageError(f"The ZAP container did not start: {result.err[-300:]}")
        else:
            if not jar or not java:
                raise StageBlocked("No native ZAP with Java 17 or newer was found; run setup-tools.py --only java zap")
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            with (self.assessment.dir("logs") / "zap-daemon.log").open("wb") as output:
                process = subprocess.Popen(
                    [str(java), "-Xmx1g", "-jar", str(jar), *options, "-host", "127.0.0.1", "-dir", str(self.dir / "home")],
                    cwd=jar.parent, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    creationflags=flags, start_new_session=True)
            self.state.update(pid=process.pid, process_started=process_started(process.pid))
        write_json(self.state_path, self.state)
        deadline = time.monotonic() + runner["timeouts"]["startup"]
        while not self.running():
            ended = process is not None and process.poll() is not None
            if ended or time.monotonic() > deadline:
                self.stop()
                raise StageError(f"ZAP {'ended at once' if ended else 'did not become ready in time'}; see logs/zap-daemon.log")
            time.sleep(2)
        write_json(self.state_path, self.state)
        log.info("ZAP %s is ready (%s mode, 127.0.0.1:%s)", self.state["version"], mode, port)

    def stop(self) -> None:
        if not self.state:
            return
        if self.running():
            try:
                self.api("JSON/core/action/shutdown/")
            except (self.errors, StageError) as exc:
                log.warning("ZAP did not confirm the shutdown: %s", exc)
        if self.state["mode"] == "docker":
            name = self.config["runner"]["container"]
            (self.assessment.dir("logs") / "zap-daemon.log").write_text(
                redact(run(["docker", "logs", name], timeout=60).text), encoding="utf-8")
            run(["docker", "rm", "-f", name], timeout=60)
        else:
            deadline = time.monotonic() + 40
            while self.running() and time.monotonic() < deadline:
                time.sleep(1)
            self.end_process()
        self.remove_home()
        self.state_path.unlink(missing_ok=True)
        self.state = {}

    def end_process(self, seconds: float = 20) -> None:
        """Wait until the native ZAP has closed its database, then end it if it hangs or never became ready."""
        pid, started, deadline = self.state.get("pid"), self.state.get("process_started"), time.monotonic() + seconds
        while pid and started and process_started(pid) == started:  # another start time: the number belongs to another program
            if time.monotonic() > deadline:
                stop_tree(pid)
                return
            time.sleep(0.5)

    def remove_home(self, seconds: float = 45) -> None:
        """Delete ZAP's working directory: it holds unredacted traffic.

        ZAP closes its database after the API stops answering, and Windows locks the files until then.
        """
        home, deadline = self.dir / "home", time.monotonic() + seconds
        while home.exists():
            shutil.rmtree(home, ignore_errors=True)
            if home.exists():
                if time.monotonic() > deadline:
                    log.error("Unredacted ZAP traffic could not be deleted; remove this folder yourself: %s", home)
                    return
                time.sleep(1)

    def run_plan(self, name: str, targets: list[str], timeout: float) -> None:
        """Render a plan from the configuration and run it inside the daemon."""
        import yaml

        in_docker = self.state["mode"] == "docker"
        include = [re.escape(url.rstrip("/")) + "(/.*|\\?.*)?" for url in targets] or [".*"]
        # A context needs a URL; .invalid never resolves (RFC 2606) and nothing requests it.
        values = {"${TARGET_URLS}": targets or ["http://unscoped.invalid"], "${INCLUDE_PATHS}": include,
                  "${REPORT_DIR}": "/zap/wrk" if in_docker else self.dir.as_posix()}

        def fill(node: Any) -> Any:
            if isinstance(node, str):
                return values.get(node, node)
            if isinstance(node, dict):
                return {k: fill(v) for k, v in node.items()}
            return [fill(v) for v in node] if isinstance(node, list) else node

        path = self.dir / f"{name.replace('_', '-')}.yaml"
        # Through JSON first: PyYAML would write anchors for the shared context, which ZAP need not support.
        path.write_text(yaml.safe_dump(json.loads(json.dumps(fill(self.config[name]))), sort_keys=False), encoding="utf-8")
        plan = self.api("JSON/automation/action/runPlan/", filePath=f"/zap/wrk/{path.name}" if in_docker else str(path))
        deadline = time.monotonic() + timeout
        while True:
            progress = self.api("JSON/automation/view/planProgress/", planId=plan["planId"])
            if progress.get("finished"):
                break
            if time.monotonic() > deadline:
                self.api("JSON/automation/action/stopPlan/", planId=plan["planId"])
                raise StageError(f"The ZAP plan {name} did not finish within {timeout}s and was stopped")
            time.sleep(2)
        write_json(self.dir / f"{name.replace('_', '-')}-progress.json", progress)
        for warning in progress.get("warn", []):
            log.warning("ZAP plan %s: %s", name, warning)
        if progress.get("error"):
            raise StageError(f"The ZAP plan {name} reported errors: {progress['error']}")

    def pages(self, path: str, field: str, limit: int, **params: Any) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        while len(items) < limit:
            batch = self.api(path, start=len(items), count=min(500, limit - len(items)), **params)[field]
            items += batch
            if len(batch) < 500:
                break
        return items


# --------------------------------------------------------------------------- device proxy
def adb_shell(serial: str, *args: str) -> str:
    result = run([find_adb() or "adb", "-s", serial, *args], timeout=30)
    if not result.ok:
        raise StageError(f"adb {' '.join(args)}: {result.text[:200]}")
    return result.out.strip()


def pick_serial(assessment: Assessment, serial: str | None) -> str:
    serial = serial or assessment.meta.get("device_serial")
    if not find_adb():
        raise StageBlocked("ADB is not installed")
    if not serial:
        raise StageBlocked("No device selected; run adb-inspector.py first or pass --device")
    return serial


def configure_device(zap: Zap, serial: str, backend_ports: list[int]) -> dict[str, Any]:
    port = zap.state["port"]
    backup_path = zap.dir / "device-proxy-backup.json"
    if backup_path.is_file() and (other := read_json(backup_path)["serial"]) != serial:
        raise StageBlocked(f"{other} still uses the ZAP proxy; run restore-device before another device is configured")
    if backend_ports:
        # The application calls 127.0.0.1:<backend port> on the phone. That port leads to ZAP, and ZAP forwards the
        # request to the Host it names: the same address on this laptop. It works for applications that ignore the proxy.
        known = read_json(backup_path) if backup_path.is_file() else {"serial": serial, "saved": now_iso()}
        write_json(backup_path, {**known, "backend_ports": sorted({*known.get("backend_ports", []), *backend_ports})})
        for backend_port in backend_ports:
            adb_shell(serial, "reverse", f"tcp:{backend_port}", f"tcp:{port}")
        return {"serial": serial, "backend_ports": backend_ports, "through": f"ZAP on 127.0.0.1:{port}"}
    known = read_json(backup_path) if backup_path.is_file() else {}
    if "http_proxy" not in known:  # never overwrite the original value with our own
        previous = adb_shell(serial, "shell", "settings", "get", "global", "http_proxy")
        write_json(backup_path, {**known, "serial": serial, "http_proxy": previous, "port": port, "saved": now_iso()})
    emulator = adb_shell(serial, "shell", "getprop", "ro.hardware") in ("ranchu", "goldfish")
    if emulator:
        proxy = f"{zap.config['runner']['emulator_host']}:{port}"
    else:
        adb_shell(serial, "reverse", f"tcp:{port}", f"tcp:{port}")  # avoids exposing ZAP to the network
        proxy = f"127.0.0.1:{port}"
    adb_shell(serial, "shell", "settings", "put", "global", "http_proxy", proxy)
    return {"serial": serial, "proxy": proxy, "current": adb_shell(serial, "shell", "settings", "get", "global", "http_proxy")}


def restore_device(assessment: Assessment, port: int) -> dict[str, Any]:
    backup_path = assessment.dir("zap") / "device-proxy-backup.json"
    if not backup_path.is_file():
        return {"restored": False, "reason": "the skill did not change the proxy"}
    backup = read_json(backup_path)
    serial, previous = backup["serial"], backup.get("http_proxy")
    for backend_port in backup.get("backend_ports", []):
        run([find_adb() or "adb", "-s", serial, "reverse", "--remove", f"tcp:{backend_port}"], timeout=15)
    if previous is None:  # only ports were forwarded
        backup_path.unlink()
        return {"restored": True, "serial": serial}
    # ":0" switches the proxy off at once; deleting the setting alone needs a reboot.
    value = ":0" if previous in ("null", "", ":0") else previous
    adb_shell(serial, "shell", "settings", "put", "global", "http_proxy", value)
    run([find_adb() or "adb", "-s", serial, "reverse", "--remove", f"tcp:{backup.get('port', port)}"], timeout=15)
    backup_path.unlink()
    return {"restored": True, "serial": serial, "http_proxy": value}


# --------------------------------------------------------------------------- analysis
def safe_url(url: str) -> str:
    """Remove credentials and sensitive parameter values from a URL."""
    parts = urlsplit(url)
    query = "&".join(f"{k}=[REDACTED]" if SECRET_PARAMS.search(k) else f"{k}={v}"
                     for k, v in parse_qsl(parts.query, keep_blank_values=True))
    return redact(f"{parts.scheme}://{parts.netloc.split('@')[-1]}{parts.path}" + (f"?{query}" if query else ""))


def parse_message(message: dict[str, Any]) -> dict[str, Any]:
    """Reduce a ZAP message to facts that can be stored without secrets."""
    request, response = message.get("requestHeader", ""), message.get("responseHeader", "")
    first = request.split("\r\n", 1)[0].split(" ")
    method, url = first[0], first[1] if len(first) > 1 else ""
    status = re.match(r"HTTP/\S+ (\d+)", response)

    def headers(text: str) -> dict[str, str]:
        pairs = (ln.split(":", 1) for ln in text.split("\r\n")[1:] if ":" in ln)
        return {k.strip(): "[REDACTED]" if SECRET_HEADERS.match(k.strip()) else redact(v.strip()) for k, v in pairs}

    return {
        "id": message.get("id"), "method": method, "url": safe_url(url), "scheme": urlsplit(url).scheme,
        "host": urlsplit(url).hostname or "", "status": int(status[1]) if status else 0,
        "request_headers": headers(request), "response_headers": headers(response),
        "query_secrets": sorted(k for k, v in parse_qsl(urlsplit(url).query) if SECRET_PARAMS.search(k) and v),
        "request_patterns": sensitive_matches(message.get("requestBody", "")),
        "response_patterns": sensitive_matches(message.get("responseBody", "")),
        "authenticated": bool(re.search(r"(?im)^(authorization|cookie):", request)),
    }


def alert_check(alert: dict[str, Any], config: dict[str, Any]) -> str:
    plugin = int(alert.get("pluginId") or 0)
    rules = config["alert_checks"]
    by_id = next((r["check"] for r in rules if plugin in r["ids"]), None)
    return by_id or next((r["check"] for r in rules if re.search(r["match"], alert.get("alert", ""), re.I)), "NET-MISCONFIG")


def alert_findings(alerts: list[dict[str, Any]], config: dict[str, Any], active: bool) -> list[Finding]:
    """One finding per ZAP rule, alert name and host, with all affected URLs as evidence."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for alert in alerts:
        groups.setdefault((str(alert.get("pluginId")), alert.get("alert", "ZAP alert"),
                           urlsplit(alert.get("url", "")).hostname or "unknown"), []).append(alert)
    findings = []
    for (plugin, name, host), items in groups.items():
        first = items[0]
        severity = RISK.get(first.get("risk", ""), "Informational")
        confidence = first.get("confidence", "")
        verification = (FALSE_POSITIVE if confidence == "False Positive" else
                        OBSERVATION if severity == "Informational" else POTENTIAL)
        places = list(dict.fromkeys(f"{a.get('method', '')} {safe_url(a.get('url', ''))}".strip() for a in items))
        snippet = redact(str(first.get("evidence") or ""))[:160]
        evidence = f"ZAP rule {plugin}, confidence {confidence or 'n/a'}, {len(items)} instance(s): " + "; ".join(places[:6])
        if len(places) > 6:
            evidence += f"; and {len(places) - 6} more"
        param = first.get("param")
        evidence += (f" | parameter: {param}" if param else "") + (f" | matched: {snippet}" if snippet else "")
        cwe = str(first.get("cweid") or "")
        refs = [f"https://www.zaproxy.org/docs/alerts/{plugin}/"] + ([f"CWE-{cwe}"] if cwe not in ("", "-1", "0") else [])
        # Rule 10024 detects the same issue as the skill's own URL check.
        key = "network:secrets-in-url" if plugin == "10024" else f"zap:{plugin}:{name}:{host}"
        findings.append(Finding(
            key, name, "Backend", severity, host, first.get("description") or name, evidence,
            TOOL + (" (active)" if active else ""), "Reported by an automated rule and not yet verified manually. "
            + str(first.get("other") or "")[:300], first.get("solution") or "See the referenced ZAP rule.", verification,
            "NET-ACTIVE" if active else alert_check(first, config), "backend", refs,
            {"pluginId": plugin, "risk": first.get("risk"), "confidence": confidence, "instances": len(items)}))
    return findings


def evaluate(result: StageResult, messages: list[dict[str, Any]], alerts: list[dict[str, Any]],
             config: dict[str, Any], failures: int | None, targets: list[str]) -> None:
    system = re.compile(config["runner"]["system_hosts"])
    scope = {urlsplit(t).hostname for t in targets}
    skipped = [m for m in messages if system.search(m["host"])]
    messages = [m for m in messages if not system.search(m["host"])]
    if skipped:
        result.limitations.append(f"{len(skipped)} request(s) of the Android system were excluded.")
    alert_host = lambda a: urlsplit(a.get("url", "")).hostname or ""  # noqa: E731
    relevant = [a for a in alerts if (alert_host(a) in scope if scope else not system.search(alert_host(a)))]
    if len(relevant) < len(alerts):
        result.limitations.append(f"{len(alerts) - len(relevant)} ZAP alert(s) concern hosts outside the scope. They are "
                                  "kept in alerts-raw.json and are not reported as findings.")
    if not scope:
        result.limitations.append("No backend URL was put in scope, so the traffic could not be attributed with "
                                  "certainty to the application.")
    result.findings += alert_findings(relevant, config, active=False)
    local = [m for m in messages if m["scheme"] == "http" and m["host"] in LOCAL_HOSTS]
    plain = [m for m in messages if m["scheme"] == "http" and m["host"] not in LOCAL_HOSTS]
    secure = [m for m in messages if m["scheme"] == "https"]
    hosts = lambda items: ", ".join(sorted({m["host"] for m in items})[:20])  # noqa: E731
    counts = f"{len(secure)} HTTPS and {len(plain) + len(local)} HTTP requests"
    if failures:
        result.limitations.append(f"{failures} TLS connection(s) through the proxy were refused by the client, so their "
                                  "content was not inspected. The application or the system does not trust the ZAP "
                                  "certificate, or pins its own. ZAP does not record the host names.")
    elif failures is None:
        result.limitations.append("The ZAP log was not readable, so refused TLS connections are unknown.")
    result.data = {"requests": len(messages), "https": len(secure), "http": len(plain) + len(local), "alerts": len(alerts),
                   "refused_tls": failures, "messages_with_secret_patterns": 0, "hosts": {}}
    if not messages:
        reason = "No application traffic reached the proxy"
        for check in ("NET-HTTPS", "NET-TLS", "NET-HEADERS", "NET-COOKIES", "NET-SENSITIVE", "NET-AUTH",
                      "NET-DISCLOSURE", "NET-MISCONFIG"):
            result.check(check, NOT_TESTED, reason)
        result.status = "partial"
        result.limitations.append(reason + ". Possible causes: the application was not used, ignores the system proxy, "
                                  "does not trust the ZAP certificate, or pins its certificates.")
        return
    if plain:
        # The proxy sees the whole device; only traffic to a host in scope is certain to be the application's.
        owned = any(m["host"] in scope for m in plain)
        result.check("NET-HTTPS", FAIL if owned else WARNING, "Unencrypted HTTP requests were observed"
                     + ("" if owned else "; confirm that the application sent them"), f"{counts}; HTTP hosts: {hosts(plain)}")
        result.findings.append(Finding(
            "network:cleartext", "Unencrypted HTTP connections", "Network", "Medium", hosts(plain),
            f"{len(plain)} request(s) were sent without encryption.",
            "; ".join(dict.fromkeys(f"{m['method']} {m['url']}" for m in plain[:6])), TOOL,
            "Traffic can be read or modified by anyone on the network path."
            + ("" if owned else " The hosts are not in the declared scope, so another application may have sent them."),
            "Use HTTPS for every connection and block cleartext in the network security configuration.",
            CONFIRMED if owned else POTENTIAL, "NET-HTTPS", references=["MASVS-NETWORK-1", "CWE-319"]))
    elif local:
        result.check("NET-HTTPS", NOT_TESTED, "The backend ran on this laptop without TLS; check the deployed server")
    elif scope and not any(m["host"] in scope for m in secure):
        result.check("NET-HTTPS", NOT_TESTED, f"No request to a server in scope was observed, only to: {hosts(secure)}")
    else:
        result.check("NET-HTTPS", PASS, "All observed requests use HTTPS", f"{counts}; hosts: {hosts(secure)}")

    leaks = [m for m in messages if m["query_secrets"]]
    if leaks:
        result.findings.append(Finding(
            "network:secrets-in-url", "Sensitive parameters sent in the URL", "Sensitive data", "Medium", hosts(leaks),
            "Requests carry parameters with sensitive names in the query string.",
            "; ".join(dict.fromkeys(f"{m['method']} {m['url']}" for m in leaks[:6])), TOOL,
            "URLs are stored in server, proxy and analytics logs.", "Send sensitive values in the request body or in "
            "the Authorization header.", POTENTIAL, "NET-SENSITIVE", "backend", ["CWE-598"]))
    bodies = [m for m in messages if m["response_patterns"]]
    by_check: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_check.setdefault(finding.check_id, []).append(finding)
    applicable = {
        "NET-HEADERS": len(messages),
        "NET-COOKIES": sum(any(k.lower() == "set-cookie" for k in m["response_headers"]) for m in messages),
        "NET-SENSITIVE": len(messages), "NET-AUTH": sum(m["authenticated"] for m in messages),
        "NET-DISCLOSURE": len(messages), "NET-MISCONFIG": len(messages), "NET-TLS": len(secure),
    }
    nothing = {"NET-COOKIES": "No cookie was set", "NET-AUTH": "No authenticated request was observed; use a test account",
               "NET-TLS": "No HTTPS request was observed"}
    for check, amount in applicable.items():
        found = by_check.get(check, [])
        if found:
            serious = [f for f in found if f.severity in ("High", "Medium")]
            result.check(check, WARNING, f"{len(found)} alert(s) need review ({len(serious)} of medium or high risk)",
                         "; ".join(f.title for f in found[:6]))
        elif not amount:
            result.check(check, NOT_TESTED, nothing[check])
        elif check == "NET-TLS":
            result.check(check, NOT_TESTED, "A proxy terminates TLS, so protocol versions and ciphers of the server were "
                         "not measured; use a TLS scanner on the staging host")
        else:
            result.check(check, WARNING, "The passive rules raised no alert on the observed traffic, which is not proof "
                         "of security", f"{amount} applicable message(s)")
    result.limitations.append("Only traffic that passed through the proxy was analysed. Pinned, native or non-HTTP "
                              "connections are not visible.")
    result.data.update(messages_with_secret_patterns=len(bodies), hosts={
        h: sum(m["host"] == h for m in messages) for h in sorted({m["host"] for m in messages})})


def tls_failures(zap: Zap) -> int | None:
    """Number of TLS connections the client aborted, or None if the ZAP log is not readable.

    ZAP does not log the host name of these connections.
    """
    if zap.state["mode"] == "docker":
        result = run(["docker", "exec", zap.config["runner"]["container"], "cat", "/home/zap/.ZAP/zap.log"], timeout=60)
        text = result.out if result.ok else None
    else:
        path = zap.dir / "home" / "zap.log"
        text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
    if text is None:
        return None
    return len(re.findall(r"(?i)Failed while establishing secure connection", text))


def analyze(zap: Zap, assessment: Assessment) -> StageResult:
    runner = zap.config["runner"]
    zap.run_plan("analysis_plan", assessment.meta["scope"]["target_urls"], runner["timeouts"]["plan"])
    raw = zap.pages("JSON/core/view/messages/", "messages", runner["max_messages"])
    # Type 1 is proxied traffic and source 1 the active scanner: only the application's own traffic belongs here.
    raw_count, raw = len(raw), [m for m in raw if m.get("type") == "1" and "x-mst-case:" not in m.get("requestHeader", "").lower()]
    alerts = [a for a in zap.pages("JSON/core/view/alerts/", "alerts", 20000) if a.get("sourceid") != "1"]
    parsed = [parse_message(m) for m in raw]
    # A failed request has no response to analyse.
    messages = [m for m in parsed if m["status"]]
    write_json(zap.dir / "traffic-redacted.json", messages)
    write_json(zap.dir / "alerts-raw.json", redact_obj([{**a, "url": safe_url(a.get("url", ""))} for a in alerts]))
    for name in ("zap-report.html", "zap-report.json"):
        path = zap.dir / name
        if not path.is_file():
            raise StageError(f"ZAP did not write {name}")
        redact_file(path)
    result = StageResult("zap", TOOL, zap.state["version"])
    evaluate(result, messages, alerts, zap.config, tls_failures(zap), assessment.meta["scope"]["target_urls"])
    if raw_count >= runner["max_messages"]:
        result.limitations.append(f"The traffic summary stops at {runner['max_messages']} messages.")
    result.data.update(mode=zap.state["mode"], entries_without_response=len(parsed) - len(messages))
    return result


def validate_active(assessment: Assessment, target: str, environment: str, approved: bool) -> str:
    """Refuse an active scan unless target, environment and approval are all explicit."""
    if not approved:
        raise StageBlocked("Active scanning needs the user's explicit approval (--approve-active-scan)")
    if environment not in ("staging", "test"):
        raise StageBlocked("Active scanning is only allowed on a staging or test environment")
    if assessment.meta["scope"].get("environment") == "production":
        raise StageBlocked("The assessment scope declares a production environment")
    wanted = urlsplit(target)
    if wanted.scheme not in ("http", "https") or not wanted.hostname:
        raise StageBlocked(f"Not a valid target URL: {target}")
    for allowed in assessment.meta["scope"]["target_urls"]:
        scope = urlsplit(allowed)
        base = scope.path.rstrip("/")
        if (wanted.scheme, wanted.netloc) == (scope.scheme, scope.netloc) and (
                wanted.path.rstrip("/") == base or wanted.path.startswith(base + "/")) and ".." not in wanted.path:
            return target.rstrip("/")
    raise StageBlocked(f"{target} is not within the target URLs recorded for this assessment")


def rule_results(progress: list[Any]) -> dict[str, dict[str, Any]]:
    """State, requests and alerts of each active rule, from ZAP's scanProgress."""
    rules: dict[str, dict[str, Any]] = {}
    for host in progress:
        for entry in host.get("HostProcess", []) if isinstance(host, dict) else []:
            name, plugin, _quality, state, _ms, requests, alerts, *_ = entry["Plugin"]
            rule = rules.setdefault(str(plugin), {"name": name, "states": [], "requests": 0, "alerts": 0})
            rule["states"].append(state)
            rule["requests"] += int(requests)
            rule["alerts"] += int(alerts)
    return rules


def rule_cases(rules: dict[str, dict[str, Any]], target: str) -> dict[str, dict[str, str]]:
    """Results of the test cases that are verified by one active rule."""
    results = {}
    for stage in stage_cases.load_stages().values():
        for case in stage["cases"]:
            method, _, plugin = case["verify"].partition(":")
            if method != "rule":
                continue
            rule = rules.get(plugin)
            evidence = f"ZAP rule {plugin} on {target}: {rule['requests']} requests, {rule['alerts']} alerts" if rule else ""
            if rule and rule["alerts"]:
                status, reason = WARNING, f"{rule['alerts']} alert(s) of {rule['name']}; confirm them by hand"
            elif rule and set(rule["states"]) == {"Complete"} and rule["requests"]:
                status, reason = PASS, "The rule finished without an alert on the recorded calls"
            else:
                why = "sent no request" if rule and set(rule["states"]) == {"Complete"} else f"ended as: {', '.join(rule['states'])}" if rule else "is not installed or switched off"
                status, reason = NOT_TESTED, f"ZAP rule {plugin} {why}"
            results[case["id"]] = {"status": status, "reason": reason, "evidence": evidence}
    return results


def active(zap: Zap, target: str) -> StageResult:
    seen = zap.api("JSON/core/view/numberOfMessages/", baseurl=target)["numberOfMessages"]
    if int(seen) == 0:
        raise StageBlocked(f"No captured request for {target}; use the application through the proxy first")
    before = {a["id"] for a in zap.pages("JSON/core/view/alerts/", "alerts", 20000, baseurl=target)}
    scans = {s["id"] for s in zap.api("JSON/ascan/view/scans/")["scans"]}
    limit = max(j.get("parameters", {}).get("maxScanDurationInMins", 0) for j in zap.config["active_plan"]["jobs"]) or 60
    zap.run_plan("active_plan", [target], limit * 60 + zap.config["runner"]["timeouts"]["active_grace"])
    alerts = [a for a in zap.pages("JSON/core/view/alerts/", "alerts", 20000, baseurl=target) if a["id"] not in before]
    new = [s["id"] for s in zap.api("JSON/ascan/view/scans/")["scans"] if s["id"] not in scans]
    rules = rule_results([p for s in new for p in zap.api("JSON/ascan/view/scanProgress/", scanId=s)["scanProgress"]])
    write_json(zap.dir / "active-rules.json", rules)
    stage_cases.save_results(zap.assessment, rule_cases(rules, target))
    stage_cases.update(zap.assessment)
    write_json(zap.dir / "alerts-active.json", redact_obj([{**a, "url": safe_url(a.get("url", ""))} for a in alerts]))
    report = zap.dir / "zap-active-report.html"
    if report.is_file():
        redact_file(report)
    result = StageResult("zap-active", TOOL + " (active)", zap.state["version"])
    result.findings = alert_findings(alerts, zap.config, active=True)
    result.check("NET-ACTIVE", WARNING, f"{len(result.findings)} finding(s) from the active scan need manual verification"
                 if result.findings else "The limited active policy raised no alert, which is not proof of security",
                 f"Target {target}, {seen} captured requests, policy mobile-safe")
    result.limitations.append("The active scan used a reduced policy and skipped paths that may change data.")
    result.data = {"target": target, "captured_requests": int(seen), "alerts": len(alerts)}
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("start", "configure-device", "analyze", "active", "restore-device", "stop"))
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--mode", choices=("auto", "docker", "native"), default="auto")
    parser.add_argument("--port", type=int)
    parser.add_argument("--device", help="ADB serial")
    parser.add_argument("--approve-device-proxy", action="store_true", help="the user approved changing the device proxy")
    parser.add_argument("--backend-port", type=int, action="append", default=[],
                        help="configure-device: send this port of the phone to ZAP, for a backend on this laptop")
    parser.add_argument("--target", help="base URL for the active scan")
    parser.add_argument("--environment", choices=("staging", "test", "production"), help="environment of the active target")
    parser.add_argument("--approve-active-scan", action="store_true", help="the user approved actively scanning --target")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "zap-runner.log", args.verbose)
        config = load_config("zap-automation.yaml", args.config)
        zap = Zap(assessment, config)
    except (StageError, ImportError) as exc:
        log.error("%s", exc)
        return 2
    stage, port = "zap-active" if args.command == "active" else "zap", args.port or config["runner"]["port"]
    try:
        if args.command == "start":
            zap.start(args.mode, port)
            zap.run_plan("capture_plan", assessment.meta["scope"]["target_urls"], config["runner"]["timeouts"]["plan"])
            certificate = zap.dir / "zap-root-ca.cer"
            certificate.write_bytes(zap.api("OTHER/network/other/rootCaCert/", raw=True))
            emit({"proxy": f"127.0.0.1:{zap.state['port']}", "mode": zap.state["mode"], "version": zap.state["version"],
                  "ca_certificate": str(certificate)})
        elif args.command == "configure-device":
            zap.require()
            serial = pick_serial(assessment, args.device)
            if not args.approve_device_proxy:
                raise StageBlocked("Changing the device proxy needs the user's approval (--approve-device-proxy)")
            emit(configure_device(zap, serial, args.backend_port))
        elif args.command == "analyze":
            zap.require()
            result = analyze(zap, assessment)
            assessment.save_stage(result)
            emit({"traffic": result.data, "checks": {c.id: c.status for c in result.checks},
                  "findings": len(result.findings)})
        elif args.command == "active":
            target = validate_active(assessment, args.target or "", args.environment or "", args.approve_active_scan)
            zap.require()
            result = active(zap, target)
            assessment.save_stage(result)
            emit({"target": target, "findings": [f.title for f in result.findings]})
        elif args.command == "restore-device":
            emit(restore_device(assessment, zap.state.get("port", port)))
        else:
            zap.stop()
            emit({"stopped": True})
            if (zap.dir / "device-proxy-backup.json").is_file():
                log.warning("The device still uses the ZAP proxy: run restore-device, or it has no connectivity")
        return EXIT_OK
    except StageBlocked as exc:
        return finish_blocked(assessment, stage, TOOL, str(exc))
    except Exception as exc:
        log.debug("details", exc_info=True)
        return finish_blocked(assessment, stage, TOOL, str(exc), "failed")


if __name__ == "__main__":
    sys.exit(main())
