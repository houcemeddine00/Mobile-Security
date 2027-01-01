# Report contents

`pdf-generator.py` builds the PDF with ReportLab. `--html` also renders `templates/security-report-template.html` with the same
data. Both read `final-report/findings.json`, so correct the data (triage) and not the document.

| Section | Contents |
|---|---|
| Cover | Application, package, version, SHA-256, date, environment, report version |
| 1 Executive summary | `executive_summary` from the triage file, totals, severity and status overview |
| 2 Scope | APK, device, tools and versions, tests performed and not performed, limitations |
| 3 Static analysis | MobSF, manifest, permissions, exported components, dependencies |
| 4 Runtime analysis | ADB, Frida |
| 5 Network security | Observed traffic, active scan, TLS, backend findings, refused traffic |
| 6 Detailed findings | Description, component, evidence, risk, remediation, verification, CVSS, analyst review |
| 7 Final assessment | Major risks, priorities, manual tests, limitations |

Every page is marked SAMPLE DATA when a stage used `--mock`. No overall score is given.

## Files

```text
security-reports/<application>/<timestamp>/
  assessment.json      metadata and scope
  input/               APK copy and APK facts
  mobsf/ adb/ frida/ zap/   original tool output (may contain secrets)
  findings/            stage-*.json, triage.yaml, findings.json
  screenshots/ logs/
  final-report/        mobile-security-report.pdf, findings.json, assessment-summary.md
```

Generated reports and logs are redacted: known credentials and strings that look like tokens or keys are replaced. Redaction
works with patterns, so read the report before you send it. `mobsf/` keeps the original report with the values it found.
