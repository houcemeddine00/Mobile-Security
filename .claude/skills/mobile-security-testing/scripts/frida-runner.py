#!/usr/bin/env python3
"""Observe an authorized application at runtime with Frida.

    preflight  check client, device, server and versions (changes nothing)
    run        start the application under the passive observer (needs --approve-instrumentation)

The skill never installs frida-server, bypasses pinning or root detection, or alters behaviour.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import re
import shutil
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from msec_common import (
    CONFIRMED, EXIT_OK, FAIL, NOT_TESTED, OBSERVATION, PASS, POTENTIAL, SKILL_ROOT, WARNING, Assessment, Finding,
    StageBlocked, StageError, StageResult, emit, find_adb, finish_blocked, load_config, log, now_iso, read_json, run,
    setup_logging, write_json,
)

STAGE, TOOL = "frida", "Frida"
AGENT_DIR = SKILL_ROOT / "scripts" / "frida-agent"
Events = dict[str, list[dict[str, Any]]]


def client_version() -> str:
    try:
        return importlib.metadata.version("frida")
    except importlib.metadata.PackageNotFoundError:
        raise StageBlocked("The frida package is not installed: python -m pip install -r requirements-frida.txt") from None


def preflight(serial: str | None, config: dict[str, Any], debuggable: bool) -> dict[str, Any]:
    """Check everything the run needs. Raises StageBlocked with the reason."""
    client = client_version()
    adb = find_adb()
    if not adb:
        raise StageBlocked("ADB is not installed")
    listed = [ln.split("\t") for ln in run([adb, "devices"]).out.splitlines()[1:] if "\tdevice" in ln]
    online = [parts[0] for parts in listed]
    if serial is None and len(online) == 1:
        serial = online[0]
    if not online:
        raise StageBlocked("No Android device or emulator is connected")
    if serial not in online:
        raise StageBlocked(f"Device {serial or '(none selected)'} is not online; available: {', '.join(online) or 'none'}")

    def shell(command: str) -> str:
        return run([adb, "-s", serial, "shell", command]).out.strip()

    info: dict[str, Any] = {"client": client, "device": serial, "abi": shell("getprop ro.product.cpu.abi"),
                            "build_type": shell("getprop ro.build.type"), "server": None}
    for path in config["server_paths"]:
        match = re.fullmatch(r"\d+\.\d+\.\d+\S*", shell(f"[ -x '{path}' ] && '{path}' --version 2>/dev/null"))
        if match:
            info.update(server=match[0], server_path=path)
            break
    if info["server"] and info["server"] != client:
        raise StageBlocked(f"Frida versions differ: client {client}, server {info['server']}. Install the same version")

    import frida

    try:
        device = frida.get_device(serial, timeout=config["timeouts"]["attach"])
        info["access"] = device.query_system_parameters().get("access", "unknown")
        info["processes_visible"] = len(device.enumerate_processes())
    except frida.InvalidArgumentError as exc:
        raise StageBlocked(f"Frida cannot see device {serial}: {exc}") from exc
    except (frida.ServerNotRunningError, frida.TransportError, frida.ProtocolError, frida.NotSupportedError) as exc:
        hint = ("this is a production ('user') build, so frida-server needs a rooted device; use a 'Google APIs' "
                "emulator image or a test build with Frida Gadget"
                if info["build_type"] == "user" else "start a matching frida-server on the test device")
        raise StageBlocked(f"frida-server is not reachable on {serial} ({exc}); {hint}") from exc
    # Without a server Frida still lists processes ("jailed" access) but can only start debuggable applications.
    if info["access"] != "full" and not debuggable:
        raise StageBlocked(f"No frida-server is running on {serial} and the application is not debuggable. Use a test "
                           "build that is debuggable or embeds Frida Gadget, or a rooted test device or 'Google APIs' "
                           f"emulator image with frida-server {client}")
    return info


def is_debuggable(assessment: Assessment) -> bool:
    """Whether the manifest analyzer or ADB saw the debuggable flag."""
    return any(f["key"] == "manifest:debuggable" and f["verification"] == CONFIRMED
               for name in ("static", "adb") for f in (assessment.load_stage(name) or {}).get("findings", []))


def build_agent(work: Path, bridge: str) -> str:
    """Compile the observer together with the Java bridge."""
    import frida

    work.mkdir(parents=True, exist_ok=True)
    for name in ("observer.js", "package.json"):
        shutil.copy2(AGENT_DIR / name, work / name)
    if not (work / "node_modules" / "frida-java-bridge").is_dir():
        log.info("Downloading %s from the npm registry", bridge)
        frida.PackageManager().install(project_root=str(work), specs=[bridge])
    problems: list[Any] = []
    compiler = frida.Compiler()
    compiler.on("diagnostics", problems.extend)
    try:
        return compiler.build("observer.js", project_root=str(work))
    except Exception as exc:
        raise StageError(f"The Frida agent did not compile: {exc}; {problems[:3]}") from exc


def observe(serial: str, package: str, source: str, options: dict[str, bool], seconds: int,
            attach_timeout: int) -> Events:
    """Spawn the application, collect events, then detach and leave it running."""
    import frida

    events: Events = defaultdict(list)

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        if message["type"] == "send":
            payload = message["payload"]
            events[payload["kind"]].append(payload["data"])
        else:
            events["agent-error"].append({"error": message.get("description", "unknown")})
            log.warning("Agent error: %s", message.get("description"))

    device = frida.get_device(serial, timeout=attach_timeout)
    pid = device.spawn([package])
    resumed = False
    try:
        session = device.attach(pid)
        session.on("detached", lambda reason, *_: events["detached"].append({"reason": str(reason)}))
        script = session.create_script(source)
        script.on("message", on_message)
        script.load()
        state = script.exports_sync.start(options)
        if not state.get("java"):
            raise StageError("The Java runtime is not available in the application process")
        device.resume(pid)
        resumed = True
        log.info("Observing %s for %ss; exercise login and the other sensitive flows now", package, seconds)
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and not events["detached"]:
            time.sleep(0.5)
        if not events["detached"]:
            script.unload()
            session.detach()
        else:
            events["ended-early"].append({"reason": events["detached"][0]["reason"]})
    finally:
        if not resumed:
            device.kill(pid)  # a suspended process would leave the application frozen
    return dict(events)


# --------------------------------------------------------------------------- evaluation
def evaluate(result: StageResult, events: Events, package: str, config: dict[str, Any]) -> None:
    hooked = {e["area"] for e in events.get("hooked", [])}
    failed = {e["area"]: e["error"] for e in events.get("hook-failed", [])}

    def unobserved(check: str, area: str, message: str) -> None:
        if area in hooked:
            result.check(check, NOT_TESTED, message + "; the related feature may not have been used")
        else:
            result.check(check, NOT_TESTED, f"The observer was not active: {failed.get(area, 'disabled')}")

    def add(key: str, title: str, severity: str, category: str, description: str, evidence: str, risk: str,
            fix: str, check: str, verification: str = POTENTIAL, refs: tuple[str, ...] = ()) -> None:
        result.findings.append(Finding(key, title, category, severity, package, description, evidence, TOOL, risk, fix,
                                       verification, check, references=list(refs)))

    names = re.compile(config["sensitive_names"])
    keys = sorted({e["key"] for e in events.get("preference", []) if names.search(e["key"])})
    shared = sorted({e["path"] for e in events.get("file-write", [])
                     if re.match(r"/(sdcard|storage)/", e["path"]) and f"/Android/data/{package}/" not in e["path"]})
    if keys:
        add("runtime:plain-preferences", "Sensitive-looking values written to SharedPreferences", "Medium",
            "Data storage", "The application stores values under names that suggest credentials or tokens. Whether the "
            "values are encrypted was not determined.", "Preference keys (values not recorded): " + ", ".join(keys[:20]),
            "Preferences are plain XML files, readable on a rooted device or through a backup.",
            "Keep tokens in storage encrypted with an Android Keystore key.", "RT-STORAGE",
            refs=("MASVS-STORAGE-1", "CWE-312"))
    if shared:
        add("runtime:shared-storage", "Files written to shared storage", "Low", "Data storage",
            "The application writes files outside its private storage.", "; ".join(shared[:15]),
            "Other applications with storage access may read the files.", "Use internal storage for sensitive files.",
            "RT-STORAGE", refs=("MASVS-STORAGE-1", "CWE-276"))
    if keys or shared:
        result.check("RT-STORAGE", WARNING, "Storage writes need review", f"{len(keys)} keys, {len(shared)} shared files")
    else:
        unobserved("RT-STORAGE", "storage", "No sensitive-looking write was observed")

    algorithms = sorted({e["algorithm"] for kind in ("cipher", "digest") for e in events.get(kind, [])})
    weak = {a: why for a in algorithms for pattern, why in config["weak_algorithms"].items() if re.search(pattern, a)}
    if weak:
        text = ", ".join(f"{a} ({why})" for a, why in weak.items())
        add("runtime:weak-crypto", "Weak cryptographic algorithms used at runtime", "Medium", "Cryptography",
            "The process requested weak algorithms. Libraries often use them for non-security purposes such as cache "
            "keys, so the call site must be reviewed.", text, "Data protected with a weak algorithm can be recovered or "
            "forged.", "Use AES-GCM and SHA-256 or stronger for security purposes.", "RT-CRYPTO",
            refs=("MASVS-CRYPTO-1", "CWE-327"))
        result.check("RT-CRYPTO", WARNING, "Weak algorithms were requested", text)
    elif algorithms:
        result.check("RT-CRYPTO", WARNING, "Only strong algorithms were seen; key management was not checked",
                     ", ".join(algorithms))
    else:
        unobserved("RT-CRYPTO", "crypto", "No cryptographic call was observed")

    platform = re.compile(r"^(com\.android\.|android\.|sun\.|javax\.|com\.google\.android\.gms\.)")
    custom = sorted({c for e in events.get("trust-managers", []) for c in e["classes"] if not platform.match(c)}
                    | {e["class"] for e in events.get("hostname-verifier", []) if not platform.match(e["class"])})
    pins = sorted({e["pattern"] for e in events.get("certificate-pin", [])})
    if custom:
        add("runtime:custom-trust", "Custom certificate or hostname validation", "Medium", "Network",
            "The application installs its own TrustManager or HostnameVerifier.", ", ".join(custom),
            "A custom implementation that accepts every certificate allows interception. The implementation was not "
            "tested here.", "Review the classes; prefer the platform validation with a network security "
            "configuration.", "RT-TLS", refs=("MASVS-NETWORK-1", "CWE-295"))
        result.check("RT-TLS", WARNING, "Custom validation classes need code review", ", ".join(custom))
    elif pins or events.get("trust-managers"):
        result.check("RT-TLS", WARNING, "Platform validation is used; rejection of invalid certificates was not tested",
                     f"pinned hosts: {', '.join(pins) or 'none seen'}")
    else:
        unobserved("RT-TLS", "tls", "No TLS setup was observed")

    clear = sorted({e["host"] for e in events.get("connection", []) if e["scheme"] == "http"})
    policy = next((e["permitted"] for e in events.get("cleartext-policy", [])), None)
    if clear:
        add("network:cleartext", "Unencrypted HTTP connections", "Medium", "Network", "The application opened HTTP "
            "connections.", "Hosts: " + ", ".join(clear), "Traffic can be read or modified on the network.",
            "Use HTTPS for every connection and block cleartext in the network security configuration.", "RT-NETWORK",
            CONFIRMED, ("MASVS-NETWORK-1", "CWE-319"))
        result.check("RT-NETWORK", FAIL, "HTTP connections were opened", ", ".join(clear))
    elif policy is False:
        result.check("RT-NETWORK", PASS, "The platform blocks cleartext traffic by default for this process",
                     "NetworkSecurityPolicy.isCleartextTrafficPermitted()=false")
    elif policy is True:
        result.check("RT-NETWORK", WARNING, "Cleartext traffic is permitted, but none was observed",
                     "NetworkSecurityPolicy.isCleartextTrafficPermitted()=true")
    else:
        unobserved("RT-NETWORK", "network", "The policy could not be read")

    loads, bridges = events.get("webview-load", []), events.get("webview-interface", [])
    debugging = any(e["enabled"] for e in events.get("webview-debugging", []))
    risks = [text for text, present in (
        ("remote debugging enabled", debugging),
        ("page loaded over HTTP", any(e["scheme"] == "http" for e in loads)),
        ("universal access from file URLs", any(e["universal_file_access"] for e in loads)),
        ("JavaScript bridge exposed: " + ", ".join(sorted({b["name"] for b in bridges})), bool(bridges)),
    ) if present]
    if risks:
        add("runtime:webview", "Risky WebView configuration", "Medium", "Platform interaction",
            "WebView settings that widen the attack surface were observed.", "; ".join(risks),
            "Untrusted web content may reach application functions or files.", "Disable unneeded settings and load only "
            "trusted HTTPS content.", "RT-WEBVIEW", refs=("MASVS-PLATFORM-2", "CWE-749"))
        result.check("RT-WEBVIEW", WARNING, "WebView settings need review", "; ".join(risks))
    elif loads:
        result.check("RT-WEBVIEW", WARNING, "No risky setting was observed on the pages loaded", f"{len(loads)} page loads")
    else:
        unobserved("RT-WEBVIEW", "webview", "No WebView was used")

    tags = sorted({e["tag"] for e in events.get("sensitive-log", [])})
    if tags:
        add("runtime:sensitive-logs", "Possible sensitive data in application logs", "Medium", "Sensitive data",
            "Log messages match credential or token patterns. The content was not recorded.", "Log tags: " + ", ".join(tags),
            "Logs can be read through ADB, bug reports and privileged applications.",
            "Remove sensitive values from logging and strip debug logs from release builds.", "ADB-LOGS",
            refs=("MASVS-STORAGE-2", "CWE-532"))
        result.check("ADB-LOGS", FAIL, "Log messages match sensitive-data patterns", ", ".join(tags))
    else:
        unobserved("ADB-LOGS", "logs", "No log message matched a sensitive-data pattern")

    app = next(iter(events.get("application", [])), None)
    if app is None:
        result.check("RT-DEBUG", NOT_TESTED, f"Application flags were not read: {failed.get('debug', 'no event')}")
    elif app["debuggable"]:
        result.check("RT-DEBUG", FAIL, "The running process is debuggable", str(app))
        add("manifest:debuggable", "Application is debuggable", "High", "Configuration", "The running process has the "
            "debuggable flag.", f"ApplicationInfo.flags: {app}", "Anyone with ADB access can attach a debugger.",
            "Ship release builds with debuggable disabled.", "RT-DEBUG", CONFIRMED)
    else:
        result.check("RT-DEBUG", PASS, "The running process is not debuggable", str(app))
    if pins:
        add("runtime:pinning", "Certificate pinning is configured", "Informational", "Network", "OkHttp certificate pins "
            "were registered.", "Pinned hosts: " + ", ".join(pins), "None; this is a protective control. It also "
            "prevents ZAP from inspecting this traffic.", "Keep a pin rotation plan.", "RT-TLS", OBSERVATION)

    if failed:
        result.status = "partial"
        result.limitations.append("Observers that could not be installed: " + ", ".join(sorted(failed)))
    if events.get("ended-early"):
        result.status = "partial"
        result.limitations.append(f"The process ended during observation: {events['ended-early'][0]['reason']}. "
                                  "Possible causes are a crash or anti-instrumentation protection.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("preflight", "run"))
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--device", help="ADB serial")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--seconds", type=int, help="observation time")
    parser.add_argument("--approve-instrumentation", action="store_true",
                        help="the user confirmed that this application and device may be instrumented")
    parser.add_argument("--events-json", type=Path, help="evaluate recorded events instead of running")
    parser.add_argument("--mock", action="store_true", help="mark the recorded events as sample data")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)
    if args.mock and not args.events_json:
        parser.error("--mock requires --events-json")
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "frida-runner.log", args.verbose)
        config = load_config("frida-config.yaml", args.config)
    except StageError as exc:
        log.error("%s", exc)
        return 2
    package = assessment.meta["apk"]["package_name"]
    seconds = args.seconds or config["observe_seconds"]
    try:
        if args.events_json:
            events, info = read_json(args.events_json), {"client": "recorded"}
            mode = "mock" if args.mock else "imported"
        else:
            info, mode = preflight(args.device or assessment.meta.get("device_serial"), config,
                                   is_debuggable(assessment)), "live"
            write_json(assessment.dir("frida") / "preflight.json", info)
            if args.command == "preflight":
                emit(info)
                return EXIT_OK
            if not args.approve_instrumentation:
                raise StageBlocked("Runtime instrumentation needs the user's approval (--approve-instrumentation)")
            source = build_agent(assessment.dir("frida") / "agent", config["java_bridge"])
            events = observe(info["device"], package, source, config["hooks"], seconds, config["timeouts"]["attach"])
        write_json(assessment.dir("frida") / "events.json", events)
        result = StageResult(STAGE, TOOL, info["client"], mode=mode)
        evaluate(result, events, package, config)
        result.limitations.append("Runtime results cover only the application flows used while observing.")
        result.data = {"preflight": info, "seconds": seconds, "finished": now_iso(),
                       "event_counts": {k: len(v) for k, v in events.items()}}
        assessment.save_stage(result)
        emit({"mode": mode, "events": result.data["event_counts"], "checks": {c.id: c.status for c in result.checks}})
        return EXIT_OK
    except StageBlocked as exc:
        return finish_blocked(assessment, STAGE, TOOL, str(exc))
    except Exception as exc:
        log.debug("details", exc_info=True)
        return finish_blocked(assessment, STAGE, TOOL, str(exc), "failed")


if __name__ == "__main__":
    sys.exit(main())
