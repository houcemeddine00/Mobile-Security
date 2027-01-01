# mobile-security-testing

A Claude Code project skill that assesses Android applications from an APK or a project folder, with OWASP ZAP, MobSF, ADB and
Frida, on a physical phone. Use it only for applications and servers that you are authorized to test.

Open this repository in Claude Code and give the path of an APK or a project. `SKILL.md` has the whole workflow.

## Without Claude Code

Use `python3` on Linux and macOS, `py -3` on Windows. `PY` is the Python that the first command prints.

```
python3 scripts/setup-tools.py                                   # installs what is missing
PY scripts/target-discovery.py /home/me/project --output work/plan.json
PY scripts/project-runner.py start work/plan.json                # only for a project
PY scripts/project-runner.py build work/plan.json                # only for a project
PY scripts/apk-analyzer.py app.apk --target-url http://127.0.0.1:3000 --environment test
PY scripts/mobsf-runner.py ASSESSMENT
PY scripts/zap-runner.py start ASSESSMENT
PY scripts/zap-tests.py init ASSESSMENT --plan work/plan.json    # then review zap/api-profile.yaml
PY scripts/zap-tests.py run ASSESSMENT --approve-tests
PY scripts/zap-runner.py stop ASSESSMENT
PY scripts/project-runner.py stop work/plan.json
PY scripts/findings-processor.py ASSESSMENT
PY scripts/pdf-generator.py ASSESSMENT --html
```

Actions that change a phone, instrument the application, send data to a third party or test a server need their own
`--approve-*` option.

## What setup installs

| Part | Windows | Linux | macOS |
|---|---|---|---|
| Python packages, MobSF, Frida client | `~/.venvs/mst`, `~/.venvs/mobsf` | same | same |
| Java 17 or newer | winget | apt, dnf or pacman (needs sudo) | Homebrew |
| OWASP ZAP | winget | download to `~/.local/share/mst` | Homebrew |
| ADB | download to `~/.local/share/mst` | same | same |

Python 3.10 or newer must be there first; macOS itself brings 3.9. Docker is optional. On Linux a phone may also need a udev rule (`android-sdk-platform-tools-common` on Debian and Ubuntu).
