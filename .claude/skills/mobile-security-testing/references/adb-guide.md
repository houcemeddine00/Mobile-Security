# ADB guide

Official documentation: https://developer.android.com/tools/adb

## Prepare a device

- Emulator: Android Studio > Device Manager. For Frida choose a **Google APIs** image; "Google Play" images are production
  builds without root.
- Phone: enable developer options and USB debugging, connect it and accept the prompt. Use a test device without personal data.

## What is read

`getprop` (model, version, patch level), `pm path`, `dumpsys package`, `resolve-activity` and the SHA-256 of the installed base
APK. With `--approve-launch` also: start time, process state, log lines of the application's own process, the crash buffer and
one screenshot. The script never uses `run-as` or `adb root` and never reads `/data/data`.

The screenshot can show personal data if the application was already logged in. Check it before you share the report.

## Reading the result

- `ADB-INSTALLED` WARNING: the installed build is not the assessed file. Stores deliver split APKs that differ from a
  universal APK, so a different hash is not proof of tampering.
- `ADB-LOGS` NOT TESTED: only startup was observed. For a real check run it again with a longer `--observe-seconds` while the
  tester logs in, or use Frida.

## Problems

| Symptom | Cause |
|---|---|
| unauthorized | Accept the prompt on the device; otherwise revoke USB debugging authorizations and reconnect |
| offline | `adb kill-server`, then `adb start-server`. This also interrupts other tools that use ADB |
| INSTALL_FAILED_UPDATE_INCOMPATIBLE | Another signature is installed. Uninstalling deletes its data: ask the user |
| INSTALL_FAILED_NO_MATCHING_ABIS | The APK has no libraries for the CPU of the emulator |
