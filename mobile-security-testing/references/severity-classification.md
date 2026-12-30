# Severity and verification

Severity is the possible impact. Verification is the certainty. Keep them apart: an unproven critical issue is
"Critical, Potential vulnerability", not "Medium".

## Severity

| Level | CVSS 3.1 | Typical examples |
|---|---|---|
| Critical | 9.0-10.0 | Valid backend admin credential in the APK; remote code execution |
| High | 7.0-8.9 | Debuggable release build; accepted invalid certificates; access to data of other users |
| Medium | 4.0-6.9 | Cleartext traffic allowed; unprotected provider; token in plain preferences |
| Low | 0.1-3.9 | Backup allowed; version disclosure; unprotected activity without known impact |
| Informational | 0.0 | Permission list, detected pinning |

CVSS: https://www.first.org/cvss/v3-1/specification-document. The skill never invents a score. Without a vector the report
says "Not scored". With `cvss_vector` in the triage file, the score is calculated and sets the severity.

## Verification

| Status | Use when |
|---|---|
| Confirmed vulnerability | The evidence shows the insecure state itself, or you reproduced it safely |
| Potential vulnerability | A tool matched a pattern; impact or reachability is unknown. Default for scanner results |
| Informational observation | A fact without direct risk |
| False-positive candidate | Your review shows that it probably does not apply. It stays in the report but is not counted |

## Triage file

`findings/triage.yaml`, or `--triage FILE`. Fields per entry: `key` and `rationale` (required), `severity`, `verification`,
`title`, `description`, `risk`, `remediation`, `cvss_vector`. Unknown keys and values are errors. The report shows the rationale
and the original tool rating.

Questions for the review:

1. Is the code the application's own, or that of a library that never runs this path?
2. Which data or function is affected, and who can reach it?
3. Is this a release build? Debug builds are debuggable and use a debug certificate by design.
4. Does another control reduce the risk?
5. Is the problem in the application or in the backend?

Lower a severity only for a reason found in the evidence, never because of a deadline or a wish for a clean report.
