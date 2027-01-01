#!/usr/bin/env python3
"""Keep the results of the top 20 test cases of every stage.

    update   create test-cases/<stage>/results.md in the assessment from all stored results
    record   store the result of a manual case; PASS and FAIL need --evidence
    docs     rewrite test-cases/<stage>/README.md of the skill from top-20.yaml
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from msec_common import (
    BLOCKED, CHECK_STATUSES, FAIL, NOT_TESTED, PASS, SKILL_ROOT, WARNING, Assessment, StageError, emit, load_config,
    log, now_iso, read_json, redact, setup_logging, write_json,
)

CASES = SKILL_ROOT / "test-cases"


def load_stages() -> dict[str, dict[str, Any]]:
    return {p.parent.name: load_config(p.name, p) for p in sorted(CASES.glob("*/top-20.yaml"))}


def cell(text: Any) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def store(assessment: Assessment) -> Path:
    return assessment.dir("test-cases") / "results.json"


def save_results(assessment: Assessment, results: dict[str, dict[str, str]]) -> None:
    """Merge results into the store. A later run that could not test keeps an earlier real result."""
    path = store(assessment)
    known = read_json(path) if path.is_file() else {}
    for case, result in results.items():
        if result["status"] in (PASS, FAIL) and not result.get("evidence", "").strip():
            raise StageError(f"{case}: {result['status']} requires evidence")
        if case in known and result["status"] in (NOT_TESTED, BLOCKED) and known[case]["status"] in (PASS, FAIL, WARNING):
            continue
        known[case] = {**{k: redact(str(v)) for k, v in result.items()}, "recorded": now_iso()}
    write_json(path, known)


def resolve(assessment: Assessment) -> list[dict[str, Any]]:
    """Every stage with the current status of each case. Nothing is assumed: no result means NOT TESTED."""
    path = store(assessment)
    stored = read_json(path) if path.is_file() else {}
    order = (FAIL, WARNING, PASS, BLOCKED, NOT_TESTED)
    checks: dict[str, dict[str, Any]] = {}
    for stage in assessment.stages():
        for check in stage["checks"]:
            best = checks.get(check["id"])
            if best is None or order.index(check["status"]) < order.index(best["status"]):
                checks[check["id"]] = check
    kind = assessment.meta.get("input_kind", "apk")
    stages = []
    for folder, stage in load_stages().items():
        rows = []
        for case in stage["cases"]:
            method, _, target = case["verify"].partition(":")
            result = stored.get(case["id"]) or (checks.get(target) if method == "check" else None)
            if result is None:
                reason = ("Only for an assessment that starts from a project" if case.get("only", kind) != kind else
                          "Needs a person or the agent to do it" if method == "manual" else "The stage was not run")
                result = {"status": NOT_TESTED, "reason": reason, "evidence": ""}
            rows.append({**{k: case[k] for k in ("id", "title", "steps", "expected")}, "severity": case.get("severity", ""),
                         **{k: result.get(k, "") for k in ("status", "reason", "evidence")}})
        stages.append({"folder": folder, "title": stage["title"], "purpose": stage["purpose"], "cases": rows,
                       "counts": {s: sum(r["status"] == s for r in rows) for s in order}})
    return stages


def update(assessment: Assessment) -> list[dict[str, Any]]:
    stages = resolve(assessment)
    for stage in stages:
        lines = [f"# {stage['title']}", "", stage["purpose"], "",
                 " / ".join(f"{k}: {v}" for k, v in stage["counts"].items()), "",
                 "| ID | Test case | Expected | Result | Actual | Evidence |", "|---|---|---|---|---|---|"]
        lines += [f"| {c['id']} | {cell(c['title'])} | {cell(c['expected'])} | {c['status']} | {cell(c['reason'])} | "
                  f"{cell(c['evidence'])[:400] or '-'} |" for c in stage["cases"]]
        folder = assessment.dir("test-cases") / stage["folder"]
        folder.mkdir(exist_ok=True)
        (folder / "results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return stages


def docs() -> dict[str, str]:
    """README text of each stage folder."""
    how = {"check": "automatic, from check", "test": "automatic, sent through ZAP", "rule": "automatic, ZAP rule",
           "manual": "by hand, stored with stage-cases.py record"}
    pages = {}
    for folder, stage in load_stages().items():
        lines = [f"# {stage['title']}: top 20 test cases", "", stage["purpose"], "",
                 "Generated from `top-20.yaml` by `stage-cases.py docs`.", "",
                 "| ID | Test case | Steps | Expected | Verified |", "|---|---|---|---|---|"]
        for c in stage["cases"]:
            method, _, target = c["verify"].partition(":")
            detail = f" {target}" if method in ("check", "rule") else ""
            lines.append(f"| {c['id']} | {cell(c['title'])} | {cell(c['steps'])} | {cell(c['expected'])} | {how[method]}{detail} |")
        pages[folder] = "\n".join(lines) + "\n"
    return pages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("update").add_argument("assessment", type=Path)
    record = commands.add_parser("record")
    record.add_argument("assessment", type=Path)
    record.add_argument("case", help="case ID, for example DV-06")
    record.add_argument("status", choices=CHECK_STATUSES)
    record.add_argument("--reason", required=True, help="what happened")
    record.add_argument("--evidence", default="", help="screenshot path, command output or ZAP request")
    commands.add_parser("docs")
    args = parser.parse_args(argv)
    setup_logging()
    try:
        if args.command == "docs":
            for folder, text in docs().items():
                (CASES / folder / "README.md").write_text(text, encoding="utf-8")
            emit({"written": list(docs())})
            return 0
        assessment = Assessment(args.assessment)
        if args.command == "record":
            case = next((c for s in load_stages().values() for c in s["cases"] if c["id"] == args.case), None)
            if case is None:
                raise StageError(f"Unknown test case: {args.case}")
            if case["verify"] != "manual":
                raise StageError(f"{args.case} is verified by a tool ({case['verify']}) and cannot be set by hand")
            save_results(assessment, {args.case: {"status": args.status, "reason": args.reason, "evidence": args.evidence}})
        emit({s["folder"]: s["counts"] for s in update(assessment)})
        return 0
    except StageError as exc:
        log.error("%s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
