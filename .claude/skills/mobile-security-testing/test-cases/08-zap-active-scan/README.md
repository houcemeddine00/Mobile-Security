# ZAP active scan: top 20 test cases

ZAP attacks the recorded calls with its own rules. Staging or test only, after approval.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| AS-01 | No SQL injection | Run ZAP rule 40018 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40018 |
| AS-02 | No reflected cross-site scripting | Run ZAP rule 40012 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40012 |
| AS-03 | No path traversal | Run ZAP rule 6 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 6 |
| AS-04 | No remote file inclusion | Run ZAP rule 7 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 7 |
| AS-05 | No operating system command injection | Run ZAP rule 90020 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 90020 |
| AS-06 | No server-side code injection | Run ZAP rule 90019 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 90019 |
| AS-07 | No server-side template injection | Run ZAP rule 90035 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 90035 |
| AS-08 | No XML external entity | Run ZAP rule 90023 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 90023 |
| AS-09 | No header injection | Run ZAP rule 40003 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40003 |
| AS-10 | No parameter tampering | Run ZAP rule 40008 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40008 |
| AS-11 | No server-side include | Run ZAP rule 40009 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40009 |
| AS-12 | No open redirect | Run ZAP rule 20019 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 20019 |
| AS-13 | No directory browsing | Run ZAP rule 0 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 0 |
| AS-14 | No readable .htaccess file | Run ZAP rule 40032 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40032 |
| AS-15 | No readable .env file | Run ZAP rule 40034 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40034 |
| AS-16 | No hidden file | Run ZAP rule 40035 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40035 |
| AS-17 | No open Spring actuator | Run ZAP rule 40042 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40042 |
| AS-18 | No Log4Shell | Run ZAP rule 40043 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 40043 |
| AS-19 | No reachable cloud metadata | Run ZAP rule 90034 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 90034 |
| AS-20 | No readable WEB-INF folder | Run ZAP rule 10045 on the recorded calls | The rule runs and raises no alert | automatic, ZAP rule 10045 |
