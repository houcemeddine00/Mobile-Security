"""Create the example report from mock tool output. No scan is executed.

    python examples/make_sample_report.py <empty output directory>
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
from helpers import FIXTURES, common, load, new_assessment, zap_alert, zap_message  # noqa: E402

API = "https://api.sampleshop.example"
TRIAGE = """\
report_version: "1.0 (sample)"
executive_summary: >-
  This example shows the report format for a fictional application. The APK is a small test fixture; the MobSF, ADB,
  Frida and ZAP results are mock data. The debuggable build is the most important issue in the sample.
manual_tests:
  - Check that the server rejects a session token after logout.
findings:
  - key: "zap:10038:Content Security Policy (CSP) Header Not Set:api.sampleshop.example"
    severity: Informational
    verification: False-positive candidate
    rationale: The endpoint returns JSON to a native client, so a browser policy has no effect.
"""


def mock_adb(assessment: common.Assessment) -> None:
    adb, apk = load("adb-inspector"), assessment.meta["apk"]
    device = {"model": "Sample Phone (mock)", "manufacturer": "Example", "android_version": "15", "sdk": "35",
              "security_patch": "2026-01-01", "abi": "x86_64", "build_type": "userdebug", "hardware": "mock",
              "serial": "mock-0001", "is_emulator": True}
    package = {"paths": [], "version_name": apk["version_name"], "version_code": apk["version_code"], "installer": None,
               "flags": ["DEBUGGABLE", "HAS_CODE"], "granted_permissions": ["android.permission.INTERNET"],
               "base_sha256": apk["sha256"], "launcher": "com.example.sampleshop/.MainActivity"}
    launch = {"started": True, "total_time_ms": 812, "running_after_wait": True, "in_foreground": True, "crashed": False,
              "observed_seconds": 10, "log_lines": 140, "sensitive_log_lines": [], "screenshot": None}
    result = common.StageResult("adb", "ADB", "mock", mode="mock")
    adb.evaluate(result, assessment, device, package, launch)
    result.data = {"device": device, "package": package, "launch": launch}
    assessment.meta["device"] = device
    assessment.save_meta()
    assessment.save_stage(result)


def mock_zap(assessment: common.Assessment) -> None:
    zap = load("zap-runner")
    messages = [zap.parse_message(zap_message(f"{API}/v1/orders?page=1")),
                zap.parse_message(zap_message("http://img.sampleshop.example/banner.png", headers="Accept: */*"))]
    alerts = [zap_alert("10036", "Server Leaks Version Information", "Low", f"{API}/v1/orders", evidence="nginx/1.18.0"),
              zap_alert("10038", "Content Security Policy (CSP) Header Not Set", "Medium", f"{API}/v1/orders"),
              zap_alert("10010", "Cookie No HttpOnly Flag", "Low", f"{API}/v1/orders", param="sid")]
    result = common.StageResult("zap", "OWASP ZAP", "mock", mode="mock")
    zap.evaluate(result, messages, alerts, common.load_config("zap-automation.yaml"), 3,
                 assessment.meta["scope"]["target_urls"])
    assessment.save_stage(result)


def main(output: Path) -> Path:
    assessment = new_assessment(output, "--target-url", API, "--target-url", "http://img.sampleshop.example",
                                "--environment", "test", "--scope", "Example only: fictional application, mock tool output")
    root = str(assessment.root)
    assert load("mobsf-runner").main([root, "--mock", "--report-json", str(FIXTURES / "mobsf-report.sample.json")]) == 0
    assert load("frida-runner").main(["run", root, "--mock", "--events-json", str(FIXTURES / "frida-events.sample.json")]) == 0
    mock_adb(assessment)
    mock_zap(assessment)
    (assessment.root / "findings" / "triage.yaml").write_text(TRIAGE, encoding="utf-8")
    assert load("findings-processor").main([root]) == 0
    assert load("pdf-generator").main([root, "--html"]) == 0
    return assessment.root


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(Path(sys.argv[1]))
