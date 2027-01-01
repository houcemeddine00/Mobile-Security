#!/usr/bin/env python3
"""Look up exact library versions in the OSV vulnerability database.

A library is reported only when OSV lists an advisory that affects the exact version found.
Age alone is never reported as a vulnerability. The lookup sends library names and versions
(nothing else) to https://api.osv.dev, so it needs --approve-osv.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

from msec_common import (
    EXIT_OK, FAIL, NOT_TESTED, POTENTIAL, WARNING, Assessment, Finding, StageBlocked, StageError, StageResult, emit,
    finish_blocked, log, setup_logging, write_json,
)

STAGE, TOOL = "dependencies", "OSV.dev"
API = "https://api.osv.dev/v1"
SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}


def inventory(assessment: Assessment) -> dict[str, tuple[str, str]]:
    """Maven coordinates -> (version, where it was found)."""
    found: dict[str, tuple[str, str]] = {}
    static = assessment.load_stage("static") or {}
    for name, version in static.get("data", {}).get("libraries", {}).items():
        found[name] = (version, "META-INF version file")
    mobsf = assessment.load_stage("mobsf") or {}
    for entry in mobsf.get("data", {}).get("sbom_versioned", []):
        match = re.fullmatch(r"([\w.\-]+:[\w.\-]+)[:@]([\w.\-+]+)", str(entry))
        if match:
            found.setdefault(match[1], (match[2], "MobSF SBOM"))
    return found


def query(libraries: dict[str, tuple[str, str]], timeout: float) -> dict[str, list[dict[str, Any]]]:
    import requests

    names = sorted(libraries)
    hits: dict[str, list[dict[str, Any]]] = {}
    with requests.Session() as session:
        for start in range(0, len(names), 500):
            batch = names[start:start + 500]
            body = {"queries": [{"package": {"ecosystem": "Maven", "name": n}, "version": libraries[n][0]}
                                for n in batch]}
            response = session.post(f"{API}/querybatch", json=body, timeout=timeout)
            response.raise_for_status()
            for name, item in zip(batch, response.json()["results"], strict=True):
                for vuln in item.get("vulns", []):
                    detail = session.get(f"{API}/vulns/{vuln['id']}", timeout=timeout)
                    detail.raise_for_status()
                    hits.setdefault(name, []).append(detail.json())
    return hits


def to_finding(name: str, version: str, source: str, vuln: dict[str, Any]) -> Finding:
    aliases = [vuln["id"], *vuln.get("aliases", [])]
    fixed = sorted({event["fixed"] for affected in vuln.get("affected", [])
                    if affected.get("package", {}).get("name") == name
                    for span in affected.get("ranges", []) for event in span.get("events", []) if "fixed" in event})
    level = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    note = "" if level in SEVERITY else " The advisory has no severity rating; Medium is a placeholder to review."
    cve = next((a for a in aliases if a.startswith("CVE-")), vuln["id"])
    return Finding(
        key=f"dependency:{name}:{cve}", title=f"{name} {version} is affected by {cve}", category="Dependencies",
        severity=SEVERITY.get(level, "Medium"), component=f"{name}:{version}",
        description=(vuln.get("summary") or vuln.get("details", "")[:400] or "See the advisory.") + note,
        evidence=f"Version {version} found in {source}; OSV lists it as affected by {', '.join(aliases)}",
        source_tool=TOOL, risk="The library version has a published vulnerability. Whether the vulnerable code is "
        "reachable in this application has not been verified.",
        remediation=f"Upgrade {name} to a fixed version" + (f" ({', '.join(fixed)})." if fixed else "."),
        verification=POTENTIAL, check_id="DEP-VULN",
        references=[f"https://osv.dev/vulnerability/{vuln['id']}", *aliases[1:]],
        original={"cvss_vectors": [s.get("score") for s in vuln.get("severity", [])]})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--approve-osv", action="store_true", help="allow sending library names/versions to osv.dev")
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args(argv)
    setup_logging()
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "dependency-checker.log")
    except StageError as exc:
        log.error("%s", exc)
        return 2
    try:
        libraries = inventory(assessment)
        write_json(assessment.dir("findings") / "dependencies.json",
                   {name: {"version": v, "source": src} for name, (v, src) in libraries.items()})
        result = StageResult(STAGE, TOOL, "v1 API")
        result.data = {"libraries": len(libraries)}
        result.limitations.append("Only libraries that embed a version can be checked. Shaded, obfuscated, native and "
                                  "JavaScript libraries are not covered.")
        if not libraries:
            result.check("DEP-VULN", NOT_TESTED, "No library version could be identified in the APK")
        elif not args.approve_osv:
            raise StageBlocked(f"{len(libraries)} library versions found, but the user has not approved sending "
                               "them to osv.dev (--approve-osv)")
        else:
            hits = query(libraries, args.timeout)
            write_json(assessment.dir("findings") / "osv-response.json", hits)
            for name, vulns in hits.items():
                result.findings += [to_finding(name, *libraries[name], v) for v in vulns]
            summary = f"{len(libraries)} versions queried, {len(hits)} with advisories"
            if hits:
                result.check("DEP-VULN", FAIL, "Published advisories affect embedded library versions", summary)
            else:
                result.check("DEP-VULN", WARNING, "No advisory for the identified versions; libraries without version "
                             "information were not checked", summary)
        assessment.save_stage(result)
        emit({"libraries": len(libraries), "findings": [f.title for f in result.findings]})
        return EXIT_OK
    except StageBlocked as exc:
        return finish_blocked(assessment, STAGE, TOOL, str(exc))
    except Exception as exc:  # network and schema errors must end up in the report
        log.debug("details", exc_info=True)
        return finish_blocked(assessment, STAGE, TOOL, f"lookup failed: {exc}", "failed")


if __name__ == "__main__":
    sys.exit(main())
