#!/usr/bin/env python3
"""Merge the stage results into one deduplicated, triaged set of findings.

Writes findings/findings.json, final-report/findings.json and final-report/assessment-summary.md.
A triage file (see references/severity-classification.md) records analyst decisions; every
decision needs a rationale, and the original tool output is always preserved.
"""
from __future__ import annotations

import argparse
import math
import re
import sys
from importlib import import_module
from pathlib import Path
from typing import Any

stage_cases = import_module("stage-cases")

from msec_common import (  # noqa: E402
    BLOCKED, CONFIRMED, FAIL, FALSE_POSITIVE, NOT_TESTED, OBSERVATION, PASS, SEVERITIES, VERIFICATIONS, WARNING,
    Assessment, StageError, emit, load_config, log, now_iso, redact_obj, setup_logging, write_json,
)

# The strongest statement about a check wins when several stages answer it.
STATUS_ORDER = (FAIL, WARNING, PASS, BLOCKED, NOT_TESTED)
TRIAGE_FIELDS = {"key", "rationale", "severity", "verification", "title", "description", "risk", "remediation",
                 "cvss_vector"}
STAGE_NAMES = {"static": "Manifest analysis", "mobsf": "MobSF static analysis", "dependencies": "Dependency lookup",
               "adb": "ADB inspection", "frida": "Frida runtime analysis", "zap": "ZAP traffic analysis",
               "zap-tests": "ZAP happy, negative and edge tests",
               "zap-active": "ZAP active scan"}


def cvss31(vector: str) -> float:
    """CVSS v3.1 base score, so that a score is always derived from a documented vector."""
    parts = dict(p.split(":", 1) for p in vector.removeprefix("CVSS:3.1/").split("/") if ":" in p)
    try:
        changed = {"U": False, "C": True}[parts["S"]]
        impact = [{"N": 0.0, "L": 0.22, "H": 0.56}[parts[m]] for m in ("C", "I", "A")]
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        exploitability = (8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
                          * {"L": 0.77, "H": 0.44}[parts["AC"]] * privileges * {"N": 0.85, "R": 0.62}[parts["UI"]])
    except KeyError as exc:
        raise StageError(f"Invalid CVSS 3.1 vector {vector!r}: missing or wrong metric {exc}") from exc
    iss = 1 - math.prod(1 - value for value in impact)
    total = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if total <= 0:
        return 0.0
    score = min((1.08 if changed else 1.0) * (total + exploitability), 10)
    scaled = round(score * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10  # official "round up"


def cvss_severity(score: float) -> str:
    return next(name for limit, name in ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low"),
                                         (0.0, "Informational")) if score >= limit)


def merge(stages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Combine findings with the same key. Each tool's own report stays in `sources`."""
    merged: dict[str, dict[str, Any]] = {}
    for stage in stages:
        for item in stage["findings"]:
            source = {"tool": item["source_tool"], "stage": stage["stage"], "title": item["title"],
                      "severity": item["severity"], "evidence": item["evidence"], "original": item["original"]}
            known = merged.get(item["key"])
            if known is None:
                merged[item["key"]] = {
                    **{k: item[k] for k in ("key", "title", "category", "severity", "component", "description", "risk",
                                            "remediation", "verification", "check_id", "layer")},
                    "references": list(item["references"]), "sources": [source], "cvss": None, "triage": None}
                continue
            known["sources"].append(source)
            known["references"] = list(dict.fromkeys(known["references"] + item["references"]))
            if SEVERITIES.index(item["severity"]) < SEVERITIES.index(known["severity"]):
                known["severity"] = item["severity"]
            if item["verification"] == CONFIRMED:
                known["verification"] = CONFIRMED
    return list(merged.values())


def apply_triage(findings: list[dict[str, Any]], triage: dict[str, Any]) -> None:
    by_key = {f["key"]: f for f in findings}
    for entry in triage.get("findings") or []:
        key = entry.get("key")
        if key not in by_key:
            raise StageError(f"Triage refers to an unknown finding key: {key!r}")
        if unknown := set(entry) - TRIAGE_FIELDS:
            raise StageError(f"Triage of {key}: unknown fields {sorted(unknown)}")
        if not str(entry.get("rationale") or "").strip():
            raise StageError(f"Triage of {key}: a rationale is required")
        finding = by_key[key]
        before = {k: finding[k] for k in ("severity", "verification")}
        if entry.get("cvss_vector"):
            score = cvss31(entry["cvss_vector"])
            finding["cvss"] = {"vector": entry["cvss_vector"], "score": score}
            derived = cvss_severity(score)
            if entry.get("severity") not in (None, derived):
                raise StageError(f"Triage of {key}: severity {entry['severity']} contradicts CVSS {score} ({derived})")
            finding["severity"] = derived
        for name, allowed in (("severity", SEVERITIES), ("verification", VERIFICATIONS)):
            if entry.get(name):
                if entry[name] not in allowed:
                    raise StageError(f"Triage of {key}: {name} must be one of {', '.join(allowed)}")
                finding[name] = entry[name]
        for name in ("title", "description", "risk", "remediation"):
            finding[name] = entry.get(name) or finding[name]
        finding["triage"] = {"rationale": entry["rationale"], "before": before}


def check_matrix(stages: list[dict[str, Any]], definitions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    executed = {s["stage"] for s in stages}
    matrix = []
    for definition in definitions:
        results = [{**c, "stage": s["stage"]} for s in stages for c in s["checks"] if c["id"] == definition["id"]]
        row = {"id": definition["id"], "title": definition["title"], "category": definition["category"]}
        if results:
            best = min(results, key=lambda c: STATUS_ORDER.index(c["status"]))
            row.update(status=best["status"], reason=best["reason"], evidence=best["evidence"], tool=best["tool"],
                       results=results)
        else:
            missing = [STAGE_NAMES[s] for s in definition["stages"] if s not in executed]
            row.update(status=NOT_TESTED, evidence="", tool="", results=[],
                       reason=f"Stage not executed: {', '.join(missing)}" if missing else "The stage gave no result")
        matrix.append(row)
    return matrix


def consolidate(assessment: Assessment, triage: dict[str, Any]) -> dict[str, Any]:
    # The first source provides the wording of a merged finding; the manifest analyzer is the most specific.
    order = list(STAGE_NAMES)
    stages = sorted(assessment.stages(), key=lambda s: order.index(s["stage"]) if s["stage"] in order else len(order))
    if not stages:
        raise StageError("No stage result exists; run at least apk-analyzer.py first")
    findings = merge(stages)
    apply_triage(findings, triage)
    findings.sort(key=lambda f: (f["verification"] == FALSE_POSITIVE, SEVERITIES.index(f["severity"]),
                                 f["verification"] != CONFIRMED, f["key"]))
    for number, finding in enumerate(findings, 1):
        finding["id"] = f"MST-{number:03d}"
    # False-positive candidates stay visible, but they are not counted as security issues.
    counted = [f for f in findings if f["verification"] != FALSE_POSITIVE]
    checks = check_matrix(stages, load_config("security-checks.yaml")["checks"])
    return redact_obj({
        "schema": 1, "generated": now_iso(), "report_version": str(triage.get("report_version", "1.0")),
        "sample_data": any(s["mode"] == "mock" for s in stages), "assessment": assessment.meta,
        "executive_summary": triage.get("executive_summary", ""), "manual_tests": triage.get("manual_tests") or [],
        "counts": {s: sum(f["severity"] == s for f in counted) for s in SEVERITIES}, "total": len(counted),
        "false_positive_candidates": len(findings) - len(counted),
        "by_verification": {v: sum(f["verification"] == v for f in findings) for v in VERIFICATIONS},
        "status_counts": {s: sum(c["status"] == s for c in checks) for s in STATUS_ORDER},
        "findings": findings, "checks": checks, "test_stages": stage_cases.update(assessment),
        "stages": [{**{k: s[k] for k in ("stage", "tool", "tool_version", "status", "mode", "started", "finished",
                                         "limitations", "data")}, "name": STAGE_NAMES.get(s["stage"], s["stage"])}
                   for s in stages],
        "stages_not_run": [name for key, name in STAGE_NAMES.items() if key not in {s["stage"] for s in stages}],
        "limitations": list(dict.fromkeys(item for s in stages for item in s["limitations"])),
    })


def cell(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text)).replace("|", "\\|")


def summary_markdown(report: dict[str, Any]) -> str:
    apk = report["assessment"]["apk"]
    lines = [f"# Mobile security assessment: {apk['app_name']}", ""]
    if report["sample_data"]:
        lines += ["> **SAMPLE DATA.** Part of this report comes from mock tool output. It is not a real assessment.", ""]
    lines += [f"- Package: `{apk['package_name']}` {apk['version_name']} ({apk['version_code']})",
              f"- SHA-256: `{apk['sha256']}`", f"- Generated: {report['generated']}", "", "## Result", ""]
    if report["executive_summary"]:
        lines += [str(report["executive_summary"]).strip(), ""]
    lines += ["| Severity | Findings |", "|---|---|", *(f"| {s} | {n} |" for s, n in report["counts"].items()),
              f"| **Total** | **{report['total']}** |", "",
              f"{report['by_verification'][CONFIRMED]} confirmed; {report['false_positive_candidates']} false-positive "
              "candidate(s) are listed but not counted. No overall score is given.", "",
              "## Stages", "", "| Stage | Tool | Status | Source |", "|---|---|---|---|"]
    for s in report["stages"]:
        ran = s["status"] in ("completed", "partial")
        lines.append(f"| {s['name']} | {cell(s['tool'])}{' ' + cell(s['tool_version']) if ran else ''} | {s['status']} | "
                     f"{s['mode'] if ran else '-'} |")
    lines += [f"| {name} | - | not run | - |" for name in report["stages_not_run"]]
    lines += ["", "## Findings", "", "| ID | Severity | Title | Component | Verification | Tools |", "|---|---|---|---|---|---|"]
    lines += [f"| {f['id']} | {f['severity']} | {cell(f['title'])} | {cell(f['component'])} | {f['verification']} | "
              f"{', '.join(dict.fromkeys(s['tool'] for s in f['sources']))} |" for f in report["findings"]]
    lines += ["", "## Checks", "", "| Check | Status | Reason |", "|---|---|---|"]
    lines += [f"| {c['title']} | {c['status']} | {cell(c['reason'])} |" for c in report["checks"]]
    lines += ["", "## Top 20 test cases by stage", "", "| Stage | PASS | FAIL | WARNING | BLOCKED | NOT TESTED |", "|---|---|---|---|---|---|"]
    lines += [f"| {s['folder']} | " + " | ".join(str(s["counts"][k]) for k in (PASS, FAIL, WARNING, BLOCKED, NOT_TESTED)) + " |"
              for s in report["test_stages"]]
    lines += ["", "## Limitations", "", *(f"- {cell(item)}" for item in report["limitations"])]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--triage", type=Path, help="triage YAML (default: findings/triage.yaml if it exists)")
    args = parser.parse_args(argv)
    setup_logging()
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "findings-processor.log")
        path = args.triage or assessment.root / "findings" / "triage.yaml"
        triage = load_config(path.name, path.resolve()) if args.triage or path.is_file() else {}
        report = consolidate(assessment, triage)
    except StageError as exc:
        log.error("%s", exc)
        return 1
    write_json(assessment.root / "findings" / "findings.json", report)
    write_json(assessment.dir("final-report") / "findings.json", report)
    (assessment.root / "final-report" / "assessment-summary.md").write_text(summary_markdown(report), encoding="utf-8")
    emit({"total": report["total"], "counts": report["counts"], "checks": report["status_counts"],
          "triaged": sum(f["triage"] is not None for f in report["findings"]),
          "to_triage": [{"key": f["key"], "severity": f["severity"], "title": f["title"]} for f in report["findings"]
                        if f["triage"] is None and f["verification"] not in (CONFIRMED, OBSERVATION)]})
    return 0


if __name__ == "__main__":
    sys.exit(main())
