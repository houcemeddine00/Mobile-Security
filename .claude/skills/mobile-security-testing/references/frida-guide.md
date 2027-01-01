# Frida guide

Official documentation: https://frida.re/docs/android/ - releases: https://github.com/frida/frida/releases

## Which setup works

| Device and application | Works? |
|---|---|
| Rooted test device or "Google APIs" emulator with frida-server | yes |
| Unrooted device, debuggable application | sometimes: Frida can inject its gadget, but may need a downloaded gadget file, and some devices refuse it |
| Unrooted device, release build | no: BLOCKED. Ask for a debuggable build or one that embeds Frida Gadget |

`preflight` finds out which case applies and changes nothing.

## Start frida-server (only with the user's approval, on a test device)

1. `adb shell getprop ro.product.cpu.abi` gives the architecture.
2. Download `frida-server-<version>-android-<arch>.xz` from the official releases. Use exactly the version of
   `python -m pip show frida`; the preflight refuses different versions.
3. Unpack it, then run `adb root`, `adb push frida-server /data/local/tmp/`, `adb shell chmod 755 /data/local/tmp/frida-server`
   and `adb shell "/data/local/tmp/frida-server &"`.
4. Afterwards stop it and delete the file from the device.

## The observer agent

`scripts/frida-agent/observer.js` hooks a few platform APIs, reports metadata and calls the original with unchanged arguments.
It never records preference values, log text or keys. Since Frida 17 the Java bridge is not part of the runtime, so the runner
compiles the agent with `frida-java-bridge` from the npm registry. This needs internet access on the first run of an assessment.

| Check | Observed |
|---|---|
| RT-STORAGE | Names of preference keys, paths of written files |
| RT-CRYPTO | Requested cipher and digest algorithms |
| RT-TLS | Classes of custom TrustManagers and HostnameVerifiers, OkHttp pins |
| RT-NETWORK | Cleartext policy, scheme and host of `URL.openConnection` |
| RT-WEBVIEW | Settings of loaded pages, JavaScript interfaces, remote debugging |
| ADB-LOGS | Tags of log messages that match credential patterns |
| RT-DEBUG | Debuggable flag of the process |

Not covered: native code (Flutter, NDK), renamed OkHttp classes, and whether a custom TrustManager really accepts invalid
certificates. Plan manual tests for these.

Review any third-party Frida script line by line before using it. Do not use scripts that disable pinning, root detection or
certificate validation.

## Problems

| Symptom | Action |
|---|---|
| The process ends at once | Possible anti-instrumentation or an unstable hook: switch groups off in `config/frida-config.yaml`. Do not hide Frida |
| "Java runtime is not available" | The process is native only, or the bridge does not support this Android version yet: update Frida |
| Versions differ | Install the same version on both sides |
