# Static analysis of the APK: top 20 test cases

What the package itself reveals or allows, before it runs.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| ST-01 | Release build is not debuggable | Read android:debuggable in the manifest | Absent or false | automatic, from check STATIC-DEBUG |
| ST-02 | Private data is excluded from backups | Read allowBackup and the backup rules | Backup disabled or sensitive files excluded | automatic, from check STATIC-BACKUP |
| ST-03 | Cleartext HTTP is not permitted | Read usesCleartextTraffic and targetSdk | Cleartext is blocked | automatic, from check STATIC-CLEARTEXT |
| ST-04 | No unprotected exported component | List exported components without a permission | Only the launcher | automatic, from check STATIC-EXPORTED |
| ST-05 | Only needed permissions are requested | Compare dangerous permissions with the features | Each one is justified | automatic, from check STATIC-PERMISSIONS |
| ST-06 | Old Android versions are not supported | Read minSdkVersion | 24 or higher | automatic, from check STATIC-SDK |
| ST-07 | APK is signed with a release key | Verify with apksigner | Scheme v2 or newer and no debug certificate | automatic, from check STATIC-SIGNATURE |
| ST-08 | Network security configuration is strict | Review trust anchors and domain rules with MobSF | No user CAs or cleartext domains in release | automatic, from check STATIC-NETSEC |
| ST-09 | No hardcoded secrets | Scan code and resources with MobSF | No key password or token | automatic, from check STATIC-SECRETS |
| ST-10 | Strong cryptography only | Scan for ECB MD5 SHA-1 and static keys | None used for security | automatic, from check STATIC-CRYPTO |
| ST-11 | No insecure storage code | Scan for external storage and world-readable files | No sensitive use | automatic, from check STATIC-STORAGE |
| ST-12 | WebViews are locked down | Scan for JavaScript interfaces file access and debugging | Disabled unless needed | automatic, from check STATIC-WEBVIEW |
| ST-13 | No sensitive logging in code | Scan logging calls | No personal data or tokens | automatic, from check STATIC-LOGGING |
| ST-14 | No other insecure code pattern | Review the remaining MobSF code rules | No relevant match | automatic, from check STATIC-CODE |
| ST-15 | Native libraries are hardened | Check NX, PIE, canary and RELRO | Enabled in every library | automatic, from check STATIC-BINARY |
| ST-16 | Root detection fits the risk | Look for root detection indicators | Present when the application is high risk | automatic, from check STATIC-RESILIENCE |
| ST-17 | No library with a known vulnerability | Look up exact versions in OSV | No advisory applies | automatic, from check DEP-VULN |
| ST-18 | Deep links validate their input | Read the handler of each deep link | Parameters are validated and no login is bypassed | by hand, stored with stage-cases.py record |
| ST-19 | No test server in a release build | Review the URLs reported by target-discovery.py | Only servers of the intended environment | by hand, stored with stage-cases.py record |
| ST-20 | Release code is obfuscated | Look at class names in the APK | Own classes are renamed in release | by hand, stored with stage-cases.py record |
