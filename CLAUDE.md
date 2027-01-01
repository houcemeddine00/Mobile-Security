# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

This project tests the security of Android applications. The product is the project skill
`.claude/skills/mobile-security-testing/`: `SKILL.md` is the workflow that Claude follows, and `scripts/` are the tools it calls.

## When the user wants an application tested

Use the `mobile-security-testing` skill. If no target was given, ask only for the APK path or the path of the project. Then follow
the skill: it installs missing tools, finds the servers, asks once for approval and a test account, and runs the stages.

- APK: the server already runs; test with the application on a physical phone.
- Project folder: start the backend, build the application, test it on a physical phone.

Rules during an assessment:

- Attack traffic only to hosts the user confirmed in this conversation. Never run the active scan on production.
- Never write credentials to files, arguments or the chat. Use the `MST_TEST_*` environment variables.
- Do not change the project under test. Plans, logs and virtual environments stay outside it.
- `security-reports/` holds raw evidence and is not committed.

## Commands

`python` is 3.10 or newer. `setup-tools.py` creates a suitable environment in `~/.venvs/mst`; on Windows plain `python` can be a
Microsoft Store stub.

```
python -m pip install -r requirements-dev.txt
python -m pytest -n 4 tests                                                     # all tests; offline, no phone, ZAP or Docker
python -m pytest tests/test_automation.py::test_weak_server_is_caught           # one test
python .claude/skills/mobile-security-testing/scripts/stage-cases.py docs       # after changing a top-20.yaml
python .claude/skills/mobile-security-testing/scripts/setup-tools.py --check    # which tools are missing
python tests/sample_api.py 4100 weak                                            # local target for a live ZAP run
```

There is no build step and no linter. GitHub Actions runs the tests on Linux, Windows and macOS.

## Architecture

**Independent stages, joined by files.** Each script is a command line program for one stage. `target-discovery.py` writes a plan,
which `project-runner.py` uses to start the backend and build the APK. `apk-analyzer.py` creates the assessment directory; every
later script takes that directory as its first argument. A stage writes `findings/stage-<name>.json`. `findings-processor.py`
merges all that exist, applies `findings/triage.yaml` and writes `findings.json`, the only input of `pdf-generator.py`. So stages
can be repeated or added later in any order.

**Result model** (`msec_common.py`): a `StageResult` holds `Check`s and `Finding`s.

- `Check` refuses `PASS` or `FAIL` without evidence. What did not run is `NOT TESTED` or `BLOCKED`, never `PASS`.
- Check IDs are defined in `config/security-checks.yaml`, with the stages that may answer them. A new stage must also be added to
  `STAGE_NAMES` in `findings-processor.py`.
- `Finding.key` joins reports of the same issue from several tools. Changing a key breaks that merge and existing triage files.
- A stage that cannot run raises `StageBlocked`. `finish_blocked` stores the reason and never replaces an earlier real result.
- All stored and logged text goes through `redact`.

**Test cases** are data: `test-cases/<stage>/top-20.yaml`, exactly 20 per stage. `verify` says where the result comes from:

| `verify` | Source |
|---|---|
| `check:ID` | a check of `security-checks.yaml` |
| `test:NAME` | function `t_NAME` in `zap-tests.py`, sent through ZAP |
| `rule:ID` | an active scan rule, read by `zap-runner.py` |
| `manual` | `stage-cases.py record`, with evidence |

Access and input cases use `api.answering()`, so that a wrong path or session in the profile cannot look like a `PASS`.
Only cases with `production: true` are sent to a production server. A new `test:` case must be proven against both the secure and
the weak mode of `tests/sample_api.py`.

**ZAP** runs as a daemon between commands; `zap/.session.json` in the assessment holds its port and API key. `zap-tests.py` marks
each request with the header `X-MST-Case`, which `analyze` uses to keep test traffic out of the application's results.

**Approval** is part of the code: actions that change a phone, attack a server or send data away need their `--approve-*` option.
Keep that for new actions.

## Conventions

- Scripts must work on Windows, Linux and macOS: use `pathlib`, `IS_WINDOWS` and `venv_executable` from `msec_common.py`, and no shell.
- Find tools with `find_java`, `find_adb`, `find_zap_jar` and `find_mobsf`: a program on PATH can be a stub or too old. Store
  `process_started` with every process number that a later command stops.
- `setup-tools.py`, `environment-check.py` and `msec_common.py` run before any package is installed, so they import only the
  standard library at module level.
- Script names have hyphens. Tests load them with `load("zap-tests")` from `tests/helpers.py`, scripts with `import_module`.
- `SKILL.md`, the README files and the script options describe the same workflow; change them together.
