# Mobile-Security

Security testing for Android applications with Claude Code. Give it an **APK** or the **path of your project**; it runs the
assessment with OWASP ZAP on a physical phone and writes a PDF report with evidence. Runs on Windows, Linux and macOS.

## Start

```
git clone https://github.com/houcemeddine00/Mobile-Security.git
cd Mobile-Security
claude
```

Then write `test C:/Apps/my-app.apk` or `test /home/me/my-project`. The skill is part of this repository, so nothing has to be copied.

| You give | What happens |
|---|---|
| An APK | The server already runs. The APK is installed on the phone and its traffic goes through ZAP |
| A project path | The backend is started on your computer, the application is built and installed on the phone, and tested through ZAP |

You are asked once: which server is staging, test or production, whether it may be tested, and for a test account. Missing tools
are installed without questions. You need a phone with USB debugging. To build a project you also need its own SDK (Flutter, Android SDK).

## What is tested

Every stage has a folder with its **top 20 test cases**, 160 in total:

| Stage | Verified by |
|---|---|
| [01 Static analysis](.claude/skills/mobile-security-testing/test-cases/01-static-analysis/README.md) | Manifest analyzer, MobSF, OSV |
| [02 Server](.claude/skills/mobile-security-testing/test-cases/02-server/README.md) | ZAP, TLS checks, project start |
| [03 Device](.claude/skills/mobile-security-testing/test-cases/03-device/README.md) | ADB and steps on the phone |
| [04 Traffic and runtime](.claude/skills/mobile-security-testing/test-cases/04-traffic-and-runtime/README.md) | ZAP passive rules, Frida |
| [05 ZAP happy path](.claude/skills/mobile-security-testing/test-cases/05-zap-happy-path/README.md) | Requests through ZAP |
| [06 ZAP negative path](.claude/skills/mobile-security-testing/test-cases/06-zap-negative-path/README.md) | Requests through ZAP |
| [07 ZAP edge cases](.claude/skills/mobile-security-testing/test-cases/07-zap-edge-cases/README.md) | Requests through ZAP |
| [08 ZAP active scan](.claude/skills/mobile-security-testing/test-cases/08-zap-active-scan/README.md) | ZAP attack rules |

Results are `PASS`, `FAIL`, `WARNING`, `BLOCKED` or `NOT TESTED`. Nothing passes without evidence. On a production server only
harmless cases run and the active scan is refused.

## Recognised projects

- Backend: Express, NestJS, Fastify, Koa, Django, FastAPI, Flask, Spring Boot, ASP.NET Core, Laravel, Go
- Application: Flutter, React Native, Capacitor, native Android

Others work after a correction of the plan file, where the start and build commands are.

## Repository

- [`.claude/skills/mobile-security-testing/`](.claude/skills/mobile-security-testing/) - the skill, its scripts and test cases
- [`examples/`](examples/) - a [sample PDF report](examples/sample-mobile-security-report.pdf) made from **mock data**
- [`tests/`](tests/) - offline tests: `python -m pip install -r requirements-dev.txt`, then `python -m pytest -n 4 tests`

Test only applications and servers that you are authorized to test.
