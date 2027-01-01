# OWASP ZAP guide

Official documentation: https://www.zaproxy.org/docs/docker/about/ and
https://www.zaproxy.org/docs/automate/automation-framework/

## How it works

`start` runs a native ZAP as a daemon, or ZAP in Docker (`zaproxy/zap-stable`) when there is no native one with Java 17 or newer
(`--mode docker|native` forces one). ZAP in Docker cannot reach a backend on this laptop, so it is refused for such a target. ZAP listens on 127.0.0.1 with a random API key. The Automation Framework plans come from
`config/zap-automation.yaml`; the rendered plans are saved in `zap/`.

1. `capture_plan` configures passive scanning before traffic arrives.
2. The tester uses the application through the proxy.
3. `analysis_plan` waits for the passive scanner and writes the HTML and JSON reports.
4. `active_plan` runs only in the separate `active` command.

Run `analyze` before `active`.

## Route the device

`configure-device` saves the current proxy, then sets `10.0.2.2:<port>` on an emulator, or `127.0.0.1:<port>` with
`adb reverse` on a phone. ZAP is therefore never exposed to the network. `restore-device` puts the old value back.

### Backend on this laptop

`configure-device A --backend-port 3000` runs `adb reverse tcp:3000 tcp:<zap port>`. The application on the phone calls
`127.0.0.1:3000`, reaches ZAP, and ZAP forwards the request to the host it names, which is the backend on the laptop. No proxy
setting is changed, so applications that ignore the proxy (Flutter) are recorded too. It works for plain HTTP backends.

## HTTPS

Android 7 and later: applications trust only system certificates by default. HTTPS can be inspected when the application is a
**test build** whose network security configuration trusts user certificates in debug builds:

```xml
<network-security-config>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>
```

Then install `zap/zap-root-ca.cer` on the test device (Settings > Security > Encryption and credentials > Install a
certificate > CA certificate) with the user's approval, and remove it after the test. Without this, connections are refused.
The report gives the number of refused connections; ZAP does not record their host names. Refused or pinned traffic is
documented and never bypassed.

## Attribution

The proxy carries the traffic of the whole device. Give the backend URLs to `apk-analyzer.py` with `--target-url`: alerts for
other hosts are then not reported as findings, and HTTP use is only confirmed for hosts in scope. Android's own requests are
filtered with `runner.system_hosts`.

ZAP findings have the layer `backend`: they concern the server, not the APK. Many header rules are meant for browsers; judge
whether they matter for an API.

## Test cases

`zap-tests.py` sends the cases of `02-server`, `05-zap-happy-path`, `06-zap-negative-path` and `07-zap-edge-cases` through ZAP.
Each request has the header `X-MST-Case` with the case ID, so search for the ID in the ZAP history. Run `analyze` first:
the passive alerts would otherwise include answers to the tests.

- `init` writes `zap/api-profile.yaml` from the recorded traffic and the plan. Credentials are never written to it.
- Negative logins use a user that does not exist, so the limit of a real account is not triggered. The exceptions are
  NP-01, NP-02 and EC-09, which send three wrong passwords for the test account.
- Paths that look like delete, payment, reset or SMS are never called. Writes run only with `disposable: true`.
- A refusal counts only on an endpoint that answers 2xx to a normal request. If the server answers 429, the case is `NOT TESTED`:
  wait for the limit to end, then run again.
- On production only cases with `production: true` in `top-20.yaml` run.
- The active scan fills `08-zap-active-scan` from the state of each ZAP rule. A rule that sent no request is `NOT TESTED`.

## Active scan rules

`active` refuses to run unless the target is within a recorded `--target-url`, the environment is `staging` or `test`, the
assessment is not marked as production, and `--approve-active-scan` is given. The policy uses low strength, two threads, a
delay, a time limit, and no rules that may crash a server or store data. Paths such as logout, delete, payment and SMS are
excluded. This lowers the risk but does not remove it, because captured POST requests are replayed. Use disposable test data
and extend `excludePaths` for the backend at hand.

## Problems

| Symptom | Cause |
|---|---|
| No traffic | The application ignores the system proxy (Flutter does; use `--backend-port`), or was not used |
| Only refused TLS | See "HTTPS" |
| Port in use | `start --port 8091` |
| "still uses the ZAP proxy" | Another phone was configured first: run `restore-device`, then `configure-device` |
| Device offline after the test | Run `restore-device`, or `adb shell settings put global http_proxy :0` |
| Container name in use | `docker rm -f mst-zap` if no other assessment is using it |
