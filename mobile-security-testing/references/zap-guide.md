# OWASP ZAP guide

Official documentation: https://www.zaproxy.org/docs/docker/about/ and
https://www.zaproxy.org/docs/automate/automation-framework/

## How it works

`start` runs ZAP as a daemon in Docker (`zaproxy/zap-stable`), or uses a native installation when Docker is not available
(`--mode docker|native` forces one). ZAP listens on 127.0.0.1 with a random API key. The Automation Framework plans come from
`config/zap-automation.yaml`; the rendered plans are saved in `zap/`.

1. `capture_plan` configures passive scanning before traffic arrives.
2. The tester uses the application through the proxy.
3. `analysis_plan` waits for the passive scanner and writes the HTML and JSON reports.
4. `active_plan` runs only in the separate `active` command.

Run `analyze` before `active`.

## Route the device

`configure-device` saves the current proxy, then sets `10.0.2.2:<port>` on an emulator, or `127.0.0.1:<port>` with
`adb reverse` on a phone. ZAP is therefore never exposed to the network. `restore-device` puts the old value back.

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

## Active scan rules

`active` refuses to run unless the target is within a recorded `--target-url`, the environment is `staging` or `test`, the
assessment is not marked as production, and `--approve-active-scan` is given. The policy uses low strength, two threads, a
delay, a time limit, and no rules that may crash a server or store data. Paths such as logout, delete, payment and SMS are
excluded. This lowers the risk but does not remove it, because captured POST requests are replayed. Use disposable test data
and extend `excludePaths` for the backend at hand.

## Problems

| Symptom | Cause |
|---|---|
| No traffic | The application ignores the system proxy (Flutter does), or was not used |
| Only refused TLS | See "HTTPS" |
| Port in use | `start --port 8091` |
| Device offline after the test | Run `restore-device`, or `adb shell settings put global http_proxy :0` |
| Container name in use | `docker rm -f mst-zap` if no other assessment is using it |
