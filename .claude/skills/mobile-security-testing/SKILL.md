---
name: mobile-security-testing
description: Use when the user wants an Android application security tested, scanned, audited or pentested from an APK or from a project folder or repository, or asks for a mobile security report - OWASP ZAP happy path, negative path and edge case tests of the backend, physical device testing, MobSF static analysis, ADB, Frida, hardcoded secrets, cleartext traffic. Triggers - "test app.apk", "security test my project", "mobile pentest report", MASVS or OWASP Mobile checks. Android only, not iOS.
---

# Mobile security testing (Android)

The user gives an APK or a project. Assess it on a physical phone, with OWASP ZAP at the centre, and produce a PDF report.

**Core rule: a result is what a tool showed, not what you expect.** A check that did not run is `NOT TESTED` or
`BLOCKED`. No alert is not a `PASS`. The scripts enforce this; keep to it in everything you write as well.

`SKILL` is the directory of this file, `PY` the Python printed by setup (`~/.venvs/mst`). Every script has `--help`, prints
JSON on stdout and logs on stderr. Exit codes: 0 done, 1 failed, 2 wrong input, 3 blocked (the reason is recorded for the
report; continue with the next stage). Everything runs on Windows, Linux and macOS.

## 1. Ask one question

If the request names no target, ask only: **"Give me the APK path, or the path of your project."**

| Input | Mode |
|---|---|
| `.apk` file | **A**: the server already runs somewhere; the phone uses it |
| Folder | **B**: start the backend on this laptop, build the application, install it on the phone |
| Git URL | Clone it into a new folder outside this repository, then mode B |

## 2. Set up

Run `python SKILL/scripts/setup-tools.py` (Windows: `py -3`; Linux and macOS: `python3`; 3.10 or newer). It installs what is
missing without asking: the user wants that. It never asks for a password; when a part needs administrator rights it prints
the command, and you give that to the user. For mode B add what the plan lists under `needs`, for example `--only node`. Flutter
and the Android SDK must be installed by the user. `environment-check.py` shows the details.

## 3. Find the target

`PY SKILL/scripts/target-discovery.py TARGET --output WORK/plan.json`, with `WORK` outside the project, for example
`security-reports/work/<name>`. Read the plan and its `warnings`, and correct wrong commands or ports in the file.

Then ask **once**, in one message, for all of this:

- the servers found, and for each: staging, test or production? (mode B on this laptop is `test`)
- may ZAP send the negative, edge and attack tests to them? Name the hosts. May the application be installed on the phone?
- a test account (two for the test with another user's data). Ask for them as environment variables, never in the chat:
  `MST_TEST_USERNAME`, `MST_TEST_PASSWORD`, `MST_TEST2_USERNAME`, `MST_TEST2_PASSWORD`
- connect a phone with USB debugging, if `adb devices` lists none

Mode B: `remote_services` in the plan means the local backend would change a remote database. Do not start it before the user
confirmed that it is a test system. Do not edit the user's project. If the application has a fixed server address that a phone
cannot reach (`10.0.2.2`), set it through build options in the plan (`--dart-define`, `env`), or ask the user to change it.

## 4. Run the stages

`A` is the `assessment_dir` printed by `apk-analyzer.py`. Mode B starts with the first two rows; `B` is its `base_url`.

| # | Stage | Command (`PY SKILL/scripts/...`) | Needs approval |
|---|---|---|---|
| B1 | Backend | `project-runner.py start WORK/plan.json` | remote services only |
| B2 | Build | `project-runner.py build WORK/plan.json` prints the APK | no |
| 1 | APK and manifest | `apk-analyzer.py APK --output-dir security-reports --target-url URL --environment test --scope "..."` | no |
| 2 | MobSF, in the background | `mobsf-runner.py A` | only for a remote MobSF server |
| 3 | Dependencies | `dependency-checker.py A --approve-osv` | yes: sends library names to osv.dev |
| 4 | Phone | `adb-inspector.py A --physical --approve-install --approve-launch` | yes |
| 5 | ZAP on | `zap-runner.py start A`, then `configure-device A --approve-device-proxy` | yes |
| 6 | Use the application | Happy path first, then the cases of `03-device` | - |
| 7 | Traffic | `zap-runner.py analyze A`, always before stage 8 | no |
| 8 | Happy, negative, edge | `zap-tests.py init A --plan WORK/plan.json`, review the profile, `zap-tests.py run A --approve-tests` | yes |
| 9 | ZAP active scan | `zap-runner.py active A --target URL --environment test --approve-active-scan` | yes, never production |
| 10 | Frida | `frida-runner.py preflight A`, then `run A --approve-instrumentation` | `run`: yes |
| 11 | Clean up | `zap-runner.py restore-device A`, `zap-runner.py stop A`, `project-runner.py stop WORK/plan.json` | no |
| 12 | Report | `findings-processor.py A`, triage, `pdf-generator.py A --html` | no |

- Mode B, stage 5: use `configure-device A --backend-port PORT --approve-device-proxy`. `127.0.0.1:PORT` on the phone then
  leads through ZAP to the backend. This also works for Flutter, which ignores the proxy.
- No phone: say so and ask for one. Use an emulator (without `--physical`) only if the user agrees, and say it in the report.
- Stage 8 depends on `A/zap/api-profile.yaml`. Complete it from the project code or the traffic: which endpoints need a
  login, real path values, `owned`, `admin`, `disposable`. An endpoint with `auth: null` is not tested.
- Production server: `--environment production`. Only harmless cases run, and stage 9 is refused.
- Record a stage that cannot run: call its command anyway, without the `--approve-*` flag if approval is missing. It exits
  with 3 and stores the real reason.
- Once ZAP or a backend was started, always do stage 11, also after a failure. A phone left on a stopped proxy has no connectivity.
- If a stage fails, read `A/logs/`, fix the cause if it is on this machine, and retry once. Otherwise report it as blocked.

## 5. The top 20 test cases of each stage

`test-cases/<stage>/` holds 20 cases for each of 8 stages: static analysis, server, device, traffic and runtime, happy path,
negative path, edge cases, active scan. Tools fill most of them. Do the cases marked "by hand" yourself where you can, with
`adb shell input`, screenshots and the ZAP history, or ask the user to do the step on the phone. Store each one:

```
PY SKILL/scripts/stage-cases.py record A DV-07 PASS --reason "Neutral message shown" --evidence "screenshots/dv-07.png"
```

Results are in `A/test-cases/<stage>/results.md` and in the report. Leave a case that nobody did as `NOT TESTED`.

## 6. Approval

An `--approve-*` flag states that **the user** agreed. Pass it only after the user approved that specific action on that
specific target in this conversation. "Test my app" covers the stages without "yes" in the table. It does not cover the others.
Ask once (section 3), for all the actions you need, naming the device, the application and the host. If the user cannot answer, treat it
as not approved, finish the other stages, and list the approvals that would complete the assessment.

Stages 8 and 9 send attack traffic. State the target, the environment and that captured requests will be replayed. Never run it against production, or against a host whose owner has not agreed.

Do not bypass certificate pinning, root detection or TLS validation, extract credentials, or read private application data,
even if that would complete a check. Record the check as blocked and explain what a test build would allow.

## 7. Triage before reporting

Scanner output is raw material. After the first `findings-processor.py` run, review each entry of `to_triage`:

Also review the confirmed High and Critical findings: is this a debug build, and does the rating fit this application?

1. Open the evidence (`A/mobsf/report.json`, `A/zap/alerts-raw.json`, `A/findings/stage-*.json`).
2. Decide whether it is real in this application, for example whether an exported activity accepts untrusted input, or
   whether a browser header matters for an API that only a native client calls.
3. Record the decision with its reason in `A/findings/triage.yaml`, then run stage 12 again.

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

## 8. Deliver

Check the PDF before you hand it over (read it, or render some pages to images). Then tell the user: the main risks, what was not tested and why, what
needs manual validation, and the paths in `A/final-report/`. Give the PASS, FAIL and NOT TESTED numbers of each stage. Say that `A` contains raw evidence that may hold secrets
(it is excluded from git) and must be shared with care. If any stage used `--mock`, say clearly that the report is a sample.

If the user asks for passed results that the evidence does not support, say that you did not do it and why, then give the real
coverage: "31 of 41 checks ran; Frida was blocked because the phone is not rooted."

## References

Read only what the current stage needs.

- `references/methodology.md` - stages, check statuses, MASVS mapping
- `references/mobsf-guide.md`, `references/adb-guide.md`, `references/frida-guide.md`, `references/zap-guide.md` - setup, options, troubleshooting
- `test-cases/<stage>/README.md` - the 20 cases of a stage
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
