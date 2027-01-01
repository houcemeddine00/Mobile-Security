# Server and project start: top 20 test cases

The server is the right one, is reachable and exposes nothing by itself.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| SV-01 | Server answers through ZAP | GET the base URL | Any HTTP response | automatic, sent through ZAP |
| SV-02 | Certificate is valid | Connect with full certificate validation | Trusted chain and matching host name | automatic, sent through ZAP |
| SV-03 | Certificate does not expire soon | Read the end date | At least 30 days left | automatic, sent through ZAP |
| SV-04 | TLS 1.0 and 1.1 are refused | Offer only the old versions | Handshake fails | automatic, sent through ZAP |
| SV-05 | TLS 1.2 or newer is supported | Connect with a modern client | TLS 1.2 or 1.3 is negotiated | automatic, sent through ZAP |
| SV-06 | HTTP is redirected or closed | Request the host over port 80 | Redirect to HTTPS or no answer | automatic, sent through ZAP |
| SV-07 | Error page shows no internals | GET a path that does not exist | No stack trace or file path | automatic, sent through ZAP |
| SV-08 | .env file is not served | GET /.env | Not available | automatic, sent through ZAP |
| SV-09 | Git repository is not served | GET /.git/HEAD | Not available | automatic, sent through ZAP |
| SV-10 | API documentation is not public | GET the usual Swagger and OpenAPI paths | Not available without login | automatic, sent through ZAP |
| SV-11 | Management endpoints are not public | GET /actuator/env /metrics and /debug | Not available without login | automatic, sent through ZAP |
| SV-12 | No directory listing | GET the usual upload and static folders | No index of files | automatic, sent through ZAP |
| SV-13 | Environment is confirmed by the user | Ask whether the server is staging test or production | The answer is recorded | by hand, stored with stage-cases.py record |
| SV-14 | Backend dependencies install | project-runner.py start | No error | by hand, stored with stage-cases.py record |
| SV-15 | Backend starts from the project | project-runner.py start | The port answers | by hand, stored with stage-cases.py record |
| SV-16 | Backend uses a local or test database | Read remote_services of the plan | No production host | by hand, stored with stage-cases.py record |
| SV-17 | Secrets are not in version control | Read tracked_secret_files of the plan | Empty | by hand, stored with stage-cases.py record |
| SV-18 | Backend listens on this laptop only | Read listening address during the run | 127.0.0.1 | by hand, stored with stage-cases.py record |
| SV-19 | Application builds from the project | project-runner.py build | An APK is produced | by hand, stored with stage-cases.py record |
| SV-20 | Application uses the tested backend | Compare the hosts in ZAP with the plan | Same server | by hand, stored with stage-cases.py record |
