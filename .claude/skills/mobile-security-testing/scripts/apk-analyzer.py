#!/usr/bin/env python3
"""Validate an APK, create the assessment directory and run SDK-independent static checks.

Example:
    python apk-analyzer.py C:/Apps/app.apk --output-dir security-reports
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from axml import ANDROID_NS, AxmlError, parse_axml
from msec_common import (
    BLOCKED, CONFIRMED, EXIT_ERROR, EXIT_OK, EXIT_USAGE, FAIL, NOT_TESTED, OBSERVATION, PASS, POTENTIAL,
    WARNING, Assessment, Finding, StageError, StageResult, emit, exported_finding, file_digest, find_build_tool, find_java, load_config, log,
    now_iso, run, setup_logging, write_json,
)

TOOL = "APK manifest analyzer"
COMPONENT_TAGS = {"activity": "activity", "activity-alias": "activity", "service": "service",
                  "receiver": "broadcast receiver", "provider": "content provider"}


def attr(element: ET.Element | None, name: str, default: str | None = None) -> str | None:
    return default if element is None else element.get(f"{{{ANDROID_NS}}}{name}", default)


def to_int(value: str | None) -> int | None:
    try:
        return int(value, 0) if value else None
    except ValueError:
        return None


def full_name(package: str, name: str | None) -> str:
    if not name:
        return "(unnamed)"
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def read_apk(path: Path) -> tuple[ET.Element, list[str], dict[str, str]]:
    """Return the decoded manifest, the entry names and the embedded library versions."""
    if not path.is_file():
        raise StageError(f"APK not found: {path}")
    if not zipfile.is_zipfile(path):
        raise StageError(f"Not a valid APK (ZIP) file: {path}")
    with zipfile.ZipFile(path) as apk:
        names = apk.namelist()
        if "AndroidManifest.xml" not in names:
            raise StageError("AndroidManifest.xml is missing. App bundles (.aab/.apks/.xapk) must be "
                             "converted to a universal APK first (bundletool build-apks --mode=universal).")
        try:
            manifest = parse_axml(apk.read("AndroidManifest.xml"))
        except AxmlError as exc:
            raise StageError(f"Cannot decode AndroidManifest.xml: {exc}") from exc
        # AndroidX and other Gradle libraries ship META-INF/<group>_<artifact>.version files.
        libraries: dict[str, str] = {}
        for name in names:
            match = re.fullmatch(r"META-INF/([\w.\-]+)_([\w.\-]+)\.version", name)
            if match and apk.getinfo(name).file_size < 200:
                version = apk.read(name).decode("utf-8", "replace").strip()
                if re.fullmatch(r"\d[\w.\-+]*", version):
                    libraries[f"{match[1]}:{match[2]}"] = version
    return manifest, names, libraries


def launcher_activity(app: ET.Element | None, package: str) -> str | None:
    for tag in ("activity", "activity-alias"):
        for node in app.iter(tag) if app is not None else ():
            for intent in node.iter("intent-filter"):
                actions = {attr(a, "name") for a in intent.iter("action")}
                categories = {attr(c, "name") for c in intent.iter("category")}
                if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                    return full_name(package, attr(node, "name"))
    return None


def components(app: ET.Element | None, package: str, target_sdk: int, min_sdk: int) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for node in app if app is not None else ():
        if node.tag not in COMPONENT_TAGS:
            continue
        filters = [{"actions": [attr(a, "name") for a in f.iter("action")],
                    "categories": [attr(c, "name") for c in f.iter("category")],
                    "data": [f"{attr(d, 'scheme') or '*'}://{attr(d, 'host') or '*'}" for d in f.iter("data")]}
                   for f in node.iter("intent-filter")]
        explicit = attr(node, "exported")
        if explicit in ("true", "false"):
            exported, how = explicit == "true", f"android:exported={explicit}"
        elif explicit:
            exported, how = False, f"android:exported={explicit} (unresolved resource reference)"
        elif node.tag == "provider":
            exported, how = min(target_sdk, min_sdk) <= 16, "android:exported not set (default depends on SDK <= 16)"
        else:
            exported, how = bool(filters), "android:exported not set (default follows intent-filter)"
        result.append({
            "type": COMPONENT_TAGS[node.tag], "name": full_name(package, attr(node, "name")),
            "exported": exported, "exported_reason": how, "enabled": attr(node, "enabled") != "false",
            "permission": attr(node, "permission") or attr(app, "permission"),
            "read_permission": attr(node, "readPermission"), "write_permission": attr(node, "writePermission"),
            "intent_filters": filters,
        })
    return result


def badging_label(apk: Path) -> str | None:
    """aapt2 resolves the localised label; without it the package name is used."""
    aapt2 = find_build_tool("aapt2")
    if not aapt2:
        log.info("aapt2 not found: the application label is not resolved")
        return None
    match = re.search(r"^application-label:'(.*)'$", run([aapt2, "dump", "badging", apk], timeout=90).out, re.M)
    return match[1] if match else None


def signature(apk: Path) -> dict[str, Any]:
    """Verify the APK signature with apksigner."""
    jar, java = find_build_tool("lib/apksigner.jar"), find_java(11)
    if not jar or not java:
        return {"available": False, "reason": "apksigner (Android build-tools) or Java is not available"}
    result = run([java, "-jar", jar, "verify", "--verbose", "--print-certs", apk], timeout=180)
    schemes = {m[1]: m[2] == "true"
               for m in re.finditer(r"Verified using (v[\d.]+) scheme.*?: (true|false)", result.out)}
    subject = re.search(r"certificate DN: (.+)", result.out)
    sha256 = re.search(r"certificate SHA-256 digest: (\w+)", result.out)
    return {"available": True, "verified": result.ok, "schemes": schemes, "subject": subject and subject[1].strip(),
            "certificate_sha256": sha256 and sha256[1], "detail": result.err.strip()[:600]}


def analyze_manifest(result: StageResult, info: dict[str, Any], app: ET.Element | None,
                     dangerous: dict[str, str]) -> None:
    """Turn manifest facts into checks and findings."""
    target, minimum = info["target_sdk"] or 1, info["min_sdk"] or 1

    def add(key: str, title: str, severity: str, component: str, description: str, evidence: str, risk: str,
            remediation: str, check_id: str, verification: str = CONFIRMED, category: str = "Configuration",
            references: list[str] | None = None) -> None:
        result.findings.append(Finding(key, title, category, severity, component, description, evidence, TOOL, risk,
                                       remediation, verification, check_id, references=references or []))

    def flag(name: str) -> str | None:
        return attr(app, name)

    debuggable = flag("debuggable")
    if debuggable == "true":
        result.check("STATIC-DEBUG", FAIL, "The application is debuggable", "android:debuggable=true")
        add("manifest:debuggable", "Application is debuggable", "High", info["package_name"],
            "The manifest marks this build as debuggable.", "AndroidManifest.xml: android:debuggable=true",
            "Anyone with ADB access can attach a debugger and read or change application memory and private data.",
            "Ship release builds with debuggable disabled. If this is a debug build, repeat the assessment on "
            "the release build.", "STATIC-DEBUG", references=["MASVS-RESILIENCE-4", "CWE-489"])
    elif debuggable in (None, "false"):
        result.check("STATIC-DEBUG", PASS, "The application is not debuggable",
                     f"android:debuggable={debuggable or 'absent (defaults to false)'}")
    else:
        result.check("STATIC-DEBUG", WARNING, "The value is a resource reference that was not resolved", debuggable)

    backup = flag("allowBackup")
    if backup == "false":
        result.check("STATIC-BACKUP", PASS, "Backup is disabled", "android:allowBackup=false")
    else:
        state = f"android:allowBackup={backup or 'absent (defaults to true)'}"
        result.check("STATIC-BACKUP", WARNING, "Application data may be included in backups", state)
        add("manifest:allowbackup", "Application data backup is allowed", "Low", info["package_name"],
            "The application does not opt out of Android backup.", f"AndroidManifest.xml: {state}",
            "Private data may be copied off the device through backup or device transfer. On Android 12+ with "
            "targetSdk 31+, adb backup excludes data of non-debuggable applications.",
            "Set android:allowBackup=false, or exclude sensitive files with dataExtractionRules and "
            "fullBackupContent.", "STATIC-BACKUP", POTENTIAL, "Data storage", ["MASVS-STORAGE-2", "CWE-530"])

    cleartext, nsc = flag("usesCleartextTraffic"), flag("networkSecurityConfig")
    default = "true" if target < 28 else "false"
    evidence = (f"usesCleartextTraffic={cleartext or 'absent'}, networkSecurityConfig={'set' if nsc else 'absent'}, "
                f"targetSdk={target} (platform default: {default})")
    if nsc:
        # With a config file the manifest flag is ignored on API 24+, so the file decides.
        result.check("STATIC-CLEARTEXT", NOT_TESTED,
                     "A network security configuration decides this; review the MobSF network security section",
                     evidence)
    elif (cleartext or default) == "true":
        result.check("STATIC-CLEARTEXT", FAIL, "Cleartext HTTP is permitted", evidence)
        add("manifest:cleartext", "Cleartext network traffic is permitted", "Medium", info["package_name"],
            "The configuration lets the application use unencrypted HTTP.", f"AndroidManifest.xml: {evidence}",
            "If the application makes HTTP requests, an attacker on the network can read or modify them. This "
            "proves that cleartext is allowed, not that it is used.",
            "Set android:usesCleartextTraffic=false and allow exceptions only per domain in a network security "
            "configuration.", "STATIC-CLEARTEXT", CONFIRMED, "Network", ["MASVS-NETWORK-1", "CWE-319"])
    else:
        result.check("STATIC-CLEARTEXT", PASS, "Cleartext HTTP is not permitted by the configuration", evidence)

    exported = [c for c in info["components"] if c["exported"]]
    unprotected = [c for c in exported if c["name"] != info["launcher_activity"]
                   and not (c["permission"] or (c["read_permission"] and c["write_permission"]))]
    open_ones = [c for c in unprotected if c["enabled"]]
    disabled = [c["name"] for c in unprotected if not c["enabled"]]
    for kind in dict.fromkeys(c["type"] for c in open_ones):
        pairs = []
        for item in (c for c in open_ones if c["type"] == kind):
            actions = sorted({a for f in item["intent_filters"] for a in f["actions"] if a})
            pairs.append((item["name"], item["exported_reason"] + (f", actions: {', '.join(actions)}" if actions else "")))
        result.findings.append(exported_finding(kind, pairs, TOOL))
    summary = f"{len(exported)} exported including the launcher; {len(open_ones)} others are enabled and unprotected"
    if disabled:
        summary += (f"; {len(disabled)} unprotected but disabled in the manifest (the application can enable them at "
                    f"runtime): {', '.join(disabled[:10])}")
    if open_ones or disabled:
        result.check("STATIC-EXPORTED", WARNING, "Unprotected exported components need manual review", summary)
    else:
        result.check("STATIC-EXPORTED", PASS, "No unprotected exported component besides the launcher", summary)

    risky = [p for p in info["permissions"] if p in dangerous]
    if risky:
        result.check("STATIC-PERMISSIONS", WARNING, "Dangerous permissions need a business justification",
                     ", ".join(p.removeprefix("android.permission.") for p in risky))
        add("manifest:dangerous-permissions", "Dangerous permissions requested", "Informational",
            info["package_name"], "The application requests permissions that protect personal data or device "
            "capabilities.", "; ".join(f"{p} ({dangerous[p]})" for p in risky),
            "Unneeded permissions increase the impact of a compromise and are a privacy concern.",
            "Confirm each permission is needed by a feature and remove the others.", "STATIC-PERMISSIONS",
            OBSERVATION, "Privacy", ["MASVS-PRIVACY-1"])
    else:
        result.check("STATIC-PERMISSIONS", PASS, "No dangerous permission is requested",
                     f"{len(info['permissions'])} permissions reviewed")

    evidence = f"minSdk={info['min_sdk']}, targetSdk={info['target_sdk']}"
    if minimum < 24:
        result.check("STATIC-SDK", WARNING, "Installs on Android versions without security updates", evidence)
        add("manifest:min-sdk", "Unsupported Android versions are allowed", "Low", info["package_name"],
            "minSdkVersion permits installation on Android releases that no longer receive security fixes.",
            f"AndroidManifest.xml: {evidence}",
            "Before Android 7.0 applications trust user-installed CAs by default, and platform vulnerabilities "
            "stay unpatched.", "Raise minSdkVersion to the oldest version the business really needs.",
            "STATIC-SDK", CONFIRMED, "Platform interaction", ["MASVS-CODE-1"])
    else:
        result.check("STATIC-SDK", PASS, "minSdk is at least 24 (Android 7.0)", evidence)


def analyze_signature(result: StageResult, info: dict[str, Any]) -> None:
    sig = info["signature"]
    if not sig["available"]:
        result.check("STATIC-SIGNATURE", BLOCKED, sig["reason"])
        return
    used = ", ".join(name for name, active in sig["schemes"].items() if active) or "none"
    evidence = f"Signature schemes: {used}; certificate: {sig['subject'] or 'not available'}"
    if not sig["verified"]:
        result.check("STATIC-SIGNATURE", FAIL, "Signature verification failed", sig["detail"] or evidence)
        result.findings.append(Finding(
            "signing:invalid", "APK signature does not verify", "Code integrity", "High", info["file_name"],
            "apksigner rejected the APK signature.", sig["detail"] or evidence, "apksigner",
            "The file may be altered, incomplete or unsigned.", "Obtain a correctly signed build and repeat the "
            "assessment.", CONFIRMED, "STATIC-SIGNATURE"))
    elif "Android Debug" in (sig["subject"] or ""):
        result.check("STATIC-SIGNATURE", FAIL, "Signed with the public Android debug certificate", evidence)
        result.findings.append(Finding(
            "signing:debug-certificate", "APK is signed with a debug certificate", "Code integrity", "Medium",
            info["file_name"], "The signing certificate is the Android SDK debug certificate.", evidence,
            "apksigner", "Debug keys are not protected, so the origin of updates cannot be trusted.",
            "Sign release builds with a protected release key. This is expected for a test build.", CONFIRMED,
            "STATIC-SIGNATURE", references=["MASVS-RESILIENCE-2"]))
    elif not any(sig["schemes"].get(v) for v in ("v2", "v3", "v3.1")):
        result.check("STATIC-SIGNATURE", WARNING, "Only the legacy v1 signature scheme is used", evidence)
    else:
        result.check("STATIC-SIGNATURE", PASS, "The signature verifies with scheme v2 or newer", evidence)


def analyze(apk: Path) -> tuple[dict[str, Any], StageResult]:
    manifest, entries, libraries = read_apk(apk)
    app, sdk = manifest.find("application"), manifest.find("uses-sdk")
    package = manifest.get("package") or "unknown"
    min_sdk = to_int(attr(sdk, "minSdkVersion")) or 1
    target_sdk = to_int(attr(sdk, "targetSdkVersion")) or min_sdk
    label = badging_label(apk) or attr(app, "label")
    info: dict[str, Any] = {
        "file_name": apk.name, "size_bytes": apk.stat().st_size, "sha256": file_digest(apk),
        "md5": file_digest(apk, "md5"), "package_name": package,
        "app_name": label if label and not label.startswith("@0x") else package,
        "version_name": attr(manifest, "versionName"), "version_code": attr(manifest, "versionCode"),
        "min_sdk": min_sdk, "target_sdk": target_sdk, "launcher_activity": launcher_activity(app, package),
        "permissions": sorted({attr(p, "name") or "" for tag in ("uses-permission", "uses-permission-sdk-23")
                               for p in manifest.iter(tag)} - {""}),
        "components": components(app, package, target_sdk, min_sdk),
        "native_abis": sorted({n.split("/")[1] for n in entries if re.match(r"lib/[^/]+/.+\.so$", n)}),
        "libraries": libraries, "signature": signature(apk),
    }
    result = StageResult(stage="static", tool=TOOL, tool_version="1.0")
    analyze_manifest(result, info, app, load_config("security-checks.yaml")["dangerous_permissions"])
    analyze_signature(result, info)
    result.data = {"exported_components": [c for c in info["components"] if c["exported"]],
                   "permissions": info["permissions"], "libraries": libraries, "signature": info["signature"]}
    result.limitations.append("The manifest analyzer reads configuration only; code, secrets and network security "
                              "files are analysed by MobSF.")
    return info, result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("security-reports"))
    parser.add_argument("--device", help="ADB serial of the device chosen for later stages")
    parser.add_argument("--target-url", action="append", default=[], help="authorized backend base URL (repeatable)")
    parser.add_argument("--environment", choices=("staging", "test", "production", "unknown"), default="unknown")
    parser.add_argument("--scope", default="", help="free-text scope statement shown in the report")
    parser.add_argument("--no-copy-apk", action="store_true", help="do not keep a copy of the APK in input/")
    parser.add_argument("--info-only", action="store_true", help="print APK information without creating a directory")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)
    try:
        apk = args.apk.expanduser().resolve()
        info, result = analyze(apk)
        if args.info_only:
            emit(info)
            return EXIT_OK
        assessment = Assessment.create(args.output_dir.expanduser(), info["app_name"], {
            "schema": 1, "created": now_iso(), "apk": info, "device_serial": args.device,
            "scope": {"statement": args.scope, "target_urls": args.target_url, "environment": args.environment},
        })
        setup_logging(assessment.root / "logs" / "apk-analyzer.log", args.verbose)
        write_json(assessment.root / "input" / "apk-info.json", info)
        if not args.no_copy_apk:
            shutil.copy2(apk, assessment.root / "input" / apk.name)
        assessment.save_stage(result)
        emit({"assessment_dir": str(assessment.root), "app_name": info["app_name"], "package": info["package_name"],
              "version": info["version_name"], "sha256": info["sha256"], "min_sdk": info["min_sdk"],
              "target_sdk": info["target_sdk"], "launcher": info["launcher_activity"],
              "checks": {c.id: c.status for c in result.checks}, "findings": len(result.findings)})
        return EXIT_OK
    except StageError as exc:
        log.error("%s", exc)
        return EXIT_USAGE if not args.apk.is_file() else EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
