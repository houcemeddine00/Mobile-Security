# mobile-security-testing

A Claude Code skill that assesses Android applications with MobSF, ADB, Frida and OWASP ZAP, and writes a consolidated PDF
report. Use it only for applications and backends that you are authorized to test.

## Install (Windows)

```powershell
git clone https://github.com/houcemeddine00/Mobile-Security.git
Copy-Item -Recurse Mobile-Security\mobile-security-testing "$HOME\.claude\skills\"

winget install -e --id Python.Python.3.13        # if Python is missing
py -3 -m venv "$HOME\.venvs\mst"
& "$HOME\.venvs\mst\Scripts\python.exe" -m pip install -r "$HOME\.claude\skills\mobile-security-testing\requirements.txt"
& "$HOME\.venvs\mst\Scripts\python.exe" "$HOME\.claude\skills\mobile-security-testing\scripts\environment-check.py"
```

The last command lists what is missing for each stage and how to install it. On macOS and Linux use `python3` and the
matching paths.

| Component | Needed for | Without it |
|---|---|---|
| Python 3.10+, `requirements.txt` | everything | nothing runs |
| Docker Desktop (WSL 2) | MobSF; ZAP in Docker | MobSF stage blocked; a native ZAP can be used |
| Android platform-tools, device or emulator | ADB, Frida, ZAP capture | these stages are blocked |
| Android build-tools, Java | signature check | that check is blocked |
| `requirements-frida.txt` and a suitable device | Frida | that stage is blocked |

## Use

In Claude Code:

> Run mobile security testing on C:/Apps/my-application.apk using my connected Android emulator and generate a PDF report.

Or directly:

```powershell
python scripts/apk-analyzer.py C:/Apps/my-application.apk --output-dir security-reports
python scripts/mobsf-runner.py <assessment_dir>
python scripts/adb-inspector.py <assessment_dir>
python scripts/findings-processor.py <assessment_dir>
python scripts/pdf-generator.py <assessment_dir> --html
```

Actions that change a device, instrument the application, send data to a third party or attack a backend need their own
`--approve-*` option. See `SKILL.md` for the workflow and `references/` for each tool.

## Differences from a plain tool chain

- `scripts/msec_common.py` (shared code) and `scripts/axml.py` (manifest decoder) support the runners.
- `scripts/dependency-checker.py` checks exact library versions against OSV.
- `scripts/frida-agent/` holds the passive observer.
