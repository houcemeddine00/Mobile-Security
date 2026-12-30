---
name: mobile-security-testing
description: Use when the user wants an Android APK security tested, scanned, audited or pentested, or asks for a mobile security report - MobSF static analysis, ADB inspection, Frida runtime checks, OWASP ZAP mobile traffic capture, exported components, hardcoded secrets, cleartext traffic, vulnerable libraries. Triggers - "run mobile security testing on app.apk", "scan this APK", "mobile pentest report", MASVS or OWASP Mobile checks. Android only, not iOS.
---

# Mobile security testing (Android)

Assess an APK with MobSF, ADB, Frida and OWASP ZAP and produce an evidence-based PDF report.

**Core rule: a result is what a tool showed, not what you expect.** A check that did not run is `NOT TESTED` or
`BLOCKED`. No alert is not a `PASS`. The scripts enforce this; keep to it in everything you write as well.

`SKILL` below is the directory of this file. Every script has `--help`, prints JSON on stdout and logs on stderr.
Exit codes: 0 done, 1 failed, 2 wrong input, 3 blocked (the reason is recorded for the report; continue with the next stage).

## 1. Set up

1. Find a real Python 3.10+. On Windows `python` may be a Microsoft Store stub that prints "Python was not found"; then
   try `py -3`, `%LOCALAPPDATA%\Python\bin\python.exe` and `%LOCALAPPDATA%\Programs\Python\*\python.exe`.
2. Use a virtual environment outside the skill, and install `SKILL/requirements.txt` in it. Add `requirements-frida.txt`
   only for the Frida stage.
3. Run `python SKILL/scripts/environment-check.py`. Tell the user what is missing, what it is for and how to install it.
   Do not install system software (Docker, WSL, Android SDK) without asking. Continue with the stages that are ready.

## 2. Read the request

Take from the request: APK path, device, backend URL and its environment, test account, scope, output directory. Do not ask
for what is optional; a missing backend URL or device only limits the later stages. Test credentials go into the environment
variables `MST_TEST_USERNAME`, `MST_TEST_PASSWORD` and `MST_TEST_TOKEN`, never into arguments or files: the scripts then
redact these values everywhere.

## 3. Run the stages

`A` is the `assessment_dir` printed by the first command.

| # | Stage | Command (`python SKILL/scripts/...`) | Needs approval |
|---|---|---|---|
| 1 | APK and manifest | `apk-analyzer.py app.apk --output-dir security-reports [--target-url URL --environment staging --scope "..."]` | no |
| 2 | MobSF | `mobsf-runner.py A` | only for a remote MobSF server |
| 3 | Dependencies | `dependency-checker.py A --approve-osv` | yes: sends library names to osv.dev |
| 4 | ADB, read-only | `adb-inspector.py A [--device SERIAL]` | no |
| 5 | Install and launch | `adb-inspector.py A --approve-install --approve-launch` | yes |
| 6 | Frida | `frida-runner.py preflight A`, then `frida-runner.py run A --approve-instrumentation` | `run`: yes |
| 7 | ZAP capture | `zap-runner.py start A`, `configure-device A --approve-device-proxy`, use the app, `analyze A` | device proxy: yes |
| 8 | ZAP active scan | `zap-runner.py active A --target URL --environment staging --approve-active-scan` | yes, separately |
| 9 | Clean up | `zap-runner.py restore-device A`, then `zap-runner.py stop A` | no |
| 10 | Consolidate | `findings-processor.py A` | no |
| 11 | Report | `pdf-generator.py A --html` | no |

- Stages 2 and 4 are independent of each other; run them in parallel. Stage 3 reads the results of 1 and 2.
- MobSF can take many minutes, and its first image download is several GB. Run it in the background.
- Before stage 6 or 7, tell the user which flows to exercise on the device (login, payment, logout). Frida observes for
  `--seconds`; ZAP captures until `analyze`.
- Record a stage that cannot run: call its command anyway, without the `--approve-*` flag if approval is missing (for ZAP:
  `configure-device A`). It exits with 3 and stores the real reason. Without that the report only says "Stage not executed".
- The user mentions a device but none is listed: check `adb devices -l` once more, then ask them to start or reconnect it.
- Once `zap-runner.py start` has run, always do stage 9, also after a failure. A device left on a stopped proxy has no connectivity.
- Finished work is kept. MobSF reuses its report unless `--force` is given, and a later block never replaces a result.
- If a stage fails, read `A/logs/`, fix the cause if it is on this machine, and retry once. Otherwise report it as blocked.

## 4. Approval

An `--approve-*` flag states that **the user** agreed. Pass it only after the user approved that specific action on that
specific target in this conversation. "Test my app" covers stages 1, 2 (local), 4, 9-11, the Frida `preflight` and starting ZAP. It does not cover the others.
Ask once, for all the actions you need, naming the device, the application and the host. If the user cannot answer, treat it
as not approved, finish the other stages, and list the approvals that would complete the assessment.

Active scanning sends attack traffic. Ask for it on its own and state the target, the environment and that captured requests
will be replayed. Never run it against production, or against a host whose owner has not agreed.

Do not bypass certificate pinning, root detection or TLS validation, extract credentials, or read private application data,
even if that would complete a check. Record the check as blocked and explain what a test build would allow.

## 5. Triage before reporting

Scanner output is raw material. After the first `findings-processor.py` run, review each entry of `to_triage`:

Also review the confirmed High and Critical findings: is this a debug build, and does the rating fit this application?

1. Open the evidence (`A/mobsf/report.json`, `A/zap/alerts-raw.json`, `A/findings/stage-*.json`).
2. Decide whether it is real in this application, for example whether an exported activity accepts untrusted input, or
   whether a browser header matters for an API that only a native client calls.
3. Record the decision with its reason in `A/findings/triage.yaml`, then run stages 10 and 11 again.

```yaml
executive_summary: >-
  Two or three sentences for management. Only facts from this assessment.
manual_tests:
  - Check that a session token is rejected after logout.
findings:
  - key: "manifest:allowbackup"               # copied from to_triage
    verification: Potential vulnerability      # or: Confirmed vulnerability | Informational observation | False-positive candidate
    severity: Low
    rationale: Preferences hold only UI settings according to the MobSF file list.
```

`rationale` is required. Use `Confirmed vulnerability` only when the evidence shows the problem itself. Give a
`cvss_vector` only if every metric is supported by evidence; the score is calculated from it. Leave what you cannot
decide as `Potential vulnerability`. Details: `references/severity-classification.md`.

## 6. Deliver

Check the PDF before you hand it over (read it, or render some pages to images). Then tell the user: the main risks, what was not tested and why, what
needs manual validation, and the paths in `A/final-report/`. Say that `A` contains raw evidence that may hold secrets
(it is excluded from git) and must be shared with care. If any stage used `--mock`, say clearly that the report is a sample.

If the user asks for passed results that the evidence does not support, say that you did not do it and why, then give the real
coverage: "7 of 37 checks ran; MobSF was blocked because Docker is not installed."

## References

Read only what the current stage needs.

- `references/methodology.md` - stages, check statuses, MASVS mapping
- `references/mobsf-guide.md`, `references/adb-guide.md`, `references/frida-guide.md`, `references/zap-guide.md` - setup, options, troubleshooting
- `references/severity-classification.md` - severity, verification and triage rules
- `references/report-template.md` - report contents and result files
- `config/security-checks.yaml` - all checks; the other files in `config/` tune one tool each

## Common mistakes

| Mistake | Correct |
|---|---|
| Calling the application secure because few findings exist | State the coverage: how many checks ran, and which did not |
| Blaming the application for all proxied traffic | The proxy sees the whole device; put the backend URL in scope |
| Reporting an old library as vulnerable | Only with an advisory for that exact version |
| Installing the APK because a device is connected | Ask first; read-only inspection needs no installation |
| Results from a different build | Check `ADB-INSTALLED`: it compares the SHA-256 on the device |
