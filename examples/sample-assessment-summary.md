# Mobile security assessment: Sample Shop

> **SAMPLE DATA.** Part of this report comes from mock tool output. It is not a real assessment.

- Package: `com.example.sampleshop` 1.2.0 (7)
- SHA-256: `e240ed54a33f0beeedc070fbfa2f691c8a4164ffaf8c3badbda853a7f78249e4`
- Generated: 2027-01-01T20:14:07+03:00

## Result

This example shows the report format for a fictional application. The APK is a small test fixture; the MobSF, ADB, Frida and ZAP results are mock data. The debuggable build is the most important issue in the sample.

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 4 |
| Medium | 5 |
| Low | 5 |
| Informational | 3 |
| **Total** | **17** |

5 confirmed; 1 false-positive candidate(s) are listed but not counted. No overall score is given.

## Stages

| Stage | Tool | Status | Source |
|---|---|---|---|
| Manifest analysis | APK manifest analyzer 1.0 | completed | live |
| MobSF static analysis | MobSF v4.7.2 (SAMPLE DATA) | completed | mock |
| ADB inspection | ADB mock | completed | mock |
| Frida runtime analysis | Frida recorded | completed | mock |
| ZAP traffic analysis | OWASP ZAP mock | completed | mock |
| Dependency lookup | - | not run | - |
| ZAP happy, negative and edge tests | - | not run | - |
| ZAP active scan | - | not run | - |

## Findings

| ID | Severity | Title | Component | Verification | Tools |
|---|---|---|---|---|---|
| MST-001 | High | Cleartext network traffic is permitted | com.example.sampleshop | Confirmed vulnerability | APK manifest analyzer, MobSF |
| MST-002 | High | Application is debuggable | com.example.sampleshop | Confirmed vulnerability | APK manifest analyzer, MobSF, ADB, Frida |
| MST-003 | High | APK signature does not verify | sample-app.apk | Confirmed vulnerability | apksigner |
| MST-004 | High | The App uses ECB mode in Cryptographic encryption algorithm. | 1 source file(s) | Potential vulnerability | MobSF |
| MST-005 | Medium | Unencrypted HTTP connections | img.sampleshop.example | Confirmed vulnerability | OWASP ZAP |
| MST-006 | Medium | Exported content providers without permission protection | com.example.sampleshop.OrdersProvider | Potential vulnerability | APK manifest analyzer, MobSF |
| MST-007 | Medium | Possible hardcoded secrets | com.example.sampleshop | Potential vulnerability | MobSF |
| MST-008 | Medium | Sensitive-looking values written to SharedPreferences | com.example.sampleshop | Potential vulnerability | Frida |
| MST-009 | Medium | Weak cryptographic algorithms used at runtime | com.example.sampleshop | Potential vulnerability | Frida |
| MST-010 | Low | Unsupported Android versions are allowed | com.example.sampleshop | Confirmed vulnerability | APK manifest analyzer |
| MST-011 | Low | Exported activities without permission protection | com.example.sampleshop.DeepLinkActivity | Potential vulnerability | APK manifest analyzer |
| MST-012 | Low | Application data backup is allowed | com.example.sampleshop | Potential vulnerability | APK manifest analyzer |
| MST-013 | Low | Cookie No HttpOnly Flag | api.sampleshop.example | Potential vulnerability | OWASP ZAP |
| MST-014 | Low | Server Leaks Version Information | api.sampleshop.example | Potential vulnerability | OWASP ZAP |
| MST-015 | Informational | Dangerous permissions requested | com.example.sampleshop | Informational observation | APK manifest analyzer |
| MST-016 | Informational | The App logs information. Sensitive information should never be logged. | 1 source file(s) | Informational observation | MobSF |
| MST-017 | Informational | Certificate pinning is configured | com.example.sampleshop | Informational observation | Frida |
| MST-018 | Informational | Content Security Policy (CSP) Header Not Set | api.sampleshop.example | False-positive candidate | OWASP ZAP |

## Checks

| Check | Status | Reason |
|---|---|---|
| Debuggable build | FAIL | The application is debuggable |
| Backup configuration | WARNING | Application data may be included in backups |
| Cleartext traffic configuration | FAIL | Cleartext HTTP is permitted |
| Exported components and intent filters | WARNING | Unprotected exported components need manual review |
| Application permissions | WARNING | Dangerous permissions need a business justification |
| Android SDK compatibility | WARNING | Installs on Android versions without security updates |
| APK signature and certificate | FAIL | Signature verification failed |
| Network security configuration and certificate validation | PASS | MobSF positively identified a secure configuration |
| Hardcoded secrets and credentials | WARNING | MobSF reports results that need review |
| Cryptographic practices | FAIL | MobSF reports high-severity results; verify them |
| Insecure data storage indicators | NOT TESTED | MobSF returned no result for this area, which does not prove that it is secure |
| WebView configuration | NOT TESTED | MobSF returned no result for this area, which does not prove that it is secure |
| Logging and debugging in code | WARNING | Only informational results |
| Other insecure code patterns | NOT TESTED | MobSF returned no result for this area, which does not prove that it is secure |
| Native library hardening | NOT TESTED | MobSF returned no result for this area, which does not prove that it is secure |
| Root detection indicators | NOT TESTED | MobSF returned no result for this area, which does not prove that it is secure |
| Known vulnerable dependencies | NOT TESTED | Stage not executed: Dependency lookup |
| Device identification and connectivity | PASS | The device is connected and authorized |
| Installed build matches the assessed APK | PASS | The installed base APK is identical to the assessed file |
| Installed application flags and granted permissions | FAIL | The installed application is debuggable |
| Application launch behaviour | PASS | The application starts and keeps running |
| Sensitive data in application logs | NOT TESTED | Only startup was observed (140 log lines, no pattern matched); login and other sensitive flows still need to be exercised |
| Runtime local storage | WARNING | Storage writes need review |
| Runtime cryptography use | WARNING | Weak algorithms were requested |
| Runtime certificate validation behaviour | WARNING | Platform validation is used; rejection of invalid certificates was not tested |
| Runtime network security behaviour | WARNING | Cleartext traffic is permitted, but none was observed |
| Runtime WebView configuration | NOT TESTED | No WebView was used; the related feature may not have been used |
| Runtime debugging exposure | FAIL | The running process is debuggable |
| HTTPS usage by observed traffic | FAIL | Unencrypted HTTP requests were observed |
| TLS configuration indicators | NOT TESTED | A proxy terminates TLS, so protocol versions and ciphers of the server were not measured; use a TLS scanner on the staging host |
| Security headers | WARNING | 1 alert(s) need review (1 of medium or high risk) |
| Cookie security attributes | WARNING | 1 alert(s) need review (0 of medium or high risk) |
| Sensitive data in requests and responses | WARNING | The passive rules raised no alert on the observed traffic, which is not proof of security |
| Authentication and session management indicators | WARNING | The passive rules raised no alert on the observed traffic, which is not proof of security |
| Server information disclosure | WARNING | 1 alert(s) need review (0 of medium or high risk) |
| Other backend misconfigurations | WARNING | The passive rules raised no alert on the observed traffic, which is not proof of security |
| Server test cases | NOT TESTED | Stage not executed: ZAP happy, negative and edge tests |
| Happy path test cases | NOT TESTED | Stage not executed: ZAP happy, negative and edge tests |
| Negative path test cases | NOT TESTED | Stage not executed: ZAP happy, negative and edge tests |
| Edge case test cases | NOT TESTED | Stage not executed: ZAP happy, negative and edge tests |
| Active backend scan (explicit approval) | NOT TESTED | Stage not executed: ZAP active scan |

## Top 20 test cases by stage

| Stage | PASS | FAIL | WARNING | BLOCKED | NOT TESTED |
|---|---|---|---|---|---|
| 01-static-analysis | 1 | 4 | 6 | 0 | 9 |
| 02-server | 0 | 0 | 0 | 0 | 20 |
| 03-device | 3 | 1 | 0 | 0 | 16 |
| 04-traffic-and-runtime | 0 | 2 | 10 | 0 | 8 |
| 05-zap-happy-path | 0 | 0 | 0 | 0 | 20 |
| 06-zap-negative-path | 0 | 0 | 0 | 0 | 20 |
| 07-zap-edge-cases | 0 | 0 | 0 | 0 | 20 |
| 08-zap-active-scan | 0 | 0 | 0 | 0 | 20 |

## Limitations

- The manifest analyzer reads configuration only; code, secrets and network security files are analysed by MobSF.
- Static analysis does not prove exploitability; code results need manual review.
- Runtime results cover only the application flows used while observing.
- 3 TLS connection(s) through the proxy were refused by the client, so their content was not inspected. The application or the system does not trust the ZAP certificate, or pins its own. ZAP does not record the host names.
- Only traffic that passed through the proxy was analysed. Pinned, native or non-HTTP connections are not visible.
