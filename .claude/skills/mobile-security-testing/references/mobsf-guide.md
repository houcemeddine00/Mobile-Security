# MobSF guide

Official documentation: https://mobsf.github.io/docs/ - source: https://github.com/MobSF/Mobile-Security-Framework-MobSF

## How the runner connects

1. A server that answers at the configured URL is used. Set `MOBSF_API_KEY` to the key on its "API" page.
2. Otherwise the native server from `setup-tools.py` starts on 127.0.0.1 with a random API key. It ends with the script.
   If its port is taken, for example by a Django backend under test, it uses a free one.
3. Without it, the official Docker image starts as container `mst-mobsf`, published on 127.0.0.1 only, with a random API key.
   The container is kept, so earlier scans remain available. Remove it with `docker rm -f mst-mobsf`.

REST calls: `POST /api/v1/upload`, `/scan`, `/report_json`, `/download_pdf` with the header `X-Mobsf-Api-Key`.

## Options

| Option | Use |
|---|---|
| `--report-json FILE` | Import a report exported elsewhere; its SHA-256 must match the APK |
| `--url URL --approve-remote-upload` | Use a server on another machine. This uploads the whole APK: ask first |
| `--force` | Scan again |
| `--stop` | Stop the container afterwards |

## Reading the result

- MobSF levels: `high` becomes High, `warning` Medium, `info` and `hotspot` Informational; `secure` and `good` support a PASS.
  Change this in `config/mobsf-config.yaml`.
- Code rules are patterns. They also match library code: look at the file path before confirming.
- "Possible secrets" contains many harmless resource strings. The report shows only a masked form with a hash prefix; the
  values are in `mobsf/report.json`.
- Missing native hardening is rated Low here, because it is a mitigation and not a vulnerability.

## Problems

| Symptom | Cause |
|---|---|
| "engine is not running" | Start Docker Desktop. It needs WSL 2 on Windows |
| 401 | The key does not belong to this server |
| Not ready in time | First start is slow: raise `timeouts.startup` |
| Scan timeout | Large APK: raise `timeouts.scan` and give Docker at least 4 GB of memory |
| "unexpected format" limitation | The MobSF version changed its report; that section was not parsed and needs manual review |
