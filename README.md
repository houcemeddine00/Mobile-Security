# Mobile-Security

Claude Code skill for authorized Android security assessments with MobSF, ADB, Frida and OWASP ZAP. It produces an
evidence-based PDF report.

- [`mobile-security-testing/`](mobile-security-testing/) - the skill. Start with its [README](mobile-security-testing/README.md)
- [`examples/`](examples/) - a [sample PDF report](examples/sample-mobile-security-report.pdf) made from **mock data**, and its generator
- [`tests/`](tests/) - offline tests

## Tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests
```

## What has been verified

Windows 11, Python 3.13, December 2026.

| Part | Verified with | Not verified |
|---|---|---|
| Manifest and signature analysis | Two real APKs | - |
| ADB 37 | Live emulator (Android 17), with an application that was already installed | Installing an APK, physical phones |
| OWASP ZAP 2.17 | Live native ZAP: capture, passive and active plan against a local test server, emulator proxy set and restored | Docker mode |
| MobSF | Fake server that follows the REST API of MobSF 4.7 | Real MobSF server and Docker start |
| Frida 17.32 | Agent compiled and loaded in a local process; preflight on an emulator | Hooks inside an Android application |
| OSV | Live lookup | - |
| PDF and HTML report | Real and mock results | - |

Test only applications and backends that you are authorized to test.
