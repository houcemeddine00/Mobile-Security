# Methodology

## Stages

| Stage | Answers | Changes something? |
|---|---|---|
| Manifest analysis | What does the APK declare? Works without Docker or the Android SDK | no |
| MobSF | What does the code contain? | no |
| Dependencies | Does an advisory name an embedded library version? | sends names and versions to osv.dev |
| ADB | Is this build installed, and does it start? | only with approval: install, launch |
| Frida | What does the application do at runtime? | starts and instruments the application |
| ZAP passive | What does it send, and how does the backend answer? | device proxy setting |
| ZAP test cases | Does the backend accept valid use and refuse invalid use? | sends test requests and wrong logins |
| ZAP active | How does the backend react to attacks? | sends attack traffic, may create data |

Stage results are stored as `findings/stage-<name>.json`. The findings processor merges all that exist, so a stage can be
repeated or added later without repeating the others.

## Check statuses

| Status | Meaning |
|---|---|
| PASS | Evidence shows the secure state, such as `allowBackup=false`. Never based on silence |
| FAIL | Evidence shows the insecure state, or a tool reports a high-severity result |
| WARNING | Something needs review, or the check ran with limited coverage |
| NOT TESTED | The check did not run, or the feature was not used |
| BLOCKED | A tool, device, approval or protection prevented the check |

If several stages answer the same check, the order is FAIL, WARNING, PASS, BLOCKED, NOT TESTED. All answers stay in
`findings.json` under `checks[].results`.

## Correlation

Findings with the same key are one finding with several sources. For example, `manifest:debuggable` can come from the
manifest analyzer, MobSF, ADB and Frida. The highest severity wins, and one confirmation confirms the finding. The rating of
each tool is kept in `sources`.

## Standards

Findings carry CWE and OWASP MASVS references where the mapping is clear. The skill covers parts of MASVS-STORAGE, CRYPTO,
NETWORK, PLATFORM, CODE, RESILIENCE and PRIVACY. MASVS-AUTH needs manual tests with test accounts. A finished run is not a
MASVS certification.

- MASVS: https://mas.owasp.org/MASVS/
- MASTG: https://mas.owasp.org/MASTG/
