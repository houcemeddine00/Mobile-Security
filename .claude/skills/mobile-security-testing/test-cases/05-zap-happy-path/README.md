# ZAP happy path: top 20 test cases

Valid use works, and works securely. Every request is sent through ZAP.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| HP-01 | Valid login succeeds | Log in with the test account | 2xx and a session | automatic, sent through ZAP |
| HP-02 | Login is encrypted | Read the scheme of the login request | HTTPS | automatic, sent through ZAP |
| HP-03 | Private reads work with a session | GET each private endpoint with the session | 2xx | automatic, sent through ZAP |
| HP-04 | Public reads work | GET each public endpoint | 2xx | automatic, sent through ZAP |
| HP-05 | Allowed write succeeds | Send each write marked disposable | 2xx | automatic, sent through ZAP |
| HP-06 | JSON has the right content type | Compare body and Content-Type | application/json for JSON | automatic, sent through ZAP |
| HP-07 | Same request gives the same status | Send each private read twice | Equal status | automatic, sent through ZAP |
| HP-08 | Normal responses are fast | Time each read | Below 3 seconds | automatic, sent through ZAP |
| HP-09 | Password is not returned at login | Search the login response | Password absent | automatic, sent through ZAP |
| HP-10 | Reads return no secret field | Search JSON keys for password hash and secret | None | automatic, sent through ZAP |
| HP-11 | Session token expires | Read exp of the JWT | Present and at most 24 hours | automatic, sent through ZAP |
| HP-12 | Token is signed | Read alg of the JWT | Not none | automatic, sent through ZAP |
| HP-13 | Token holds no secret | Read the JWT claims | No password or card field | automatic, sent through ZAP |
| HP-14 | Each login gives a new session | Log in twice | Different tokens | automatic, sent through ZAP |
| HP-15 | Private responses are not cached | Read Cache-Control | no-store no-cache or private | automatic, sent through ZAP |
| HP-16 | Session cookies are protected | Read Set-Cookie of the login | HttpOnly and Secure | automatic, sent through ZAP |
| HP-17 | Server hides its version | Read Server and X-Powered-By | No product version | automatic, sent through ZAP |
| HP-18 | HSTS is set | Read Strict-Transport-Security | Present on HTTPS | automatic, sent through ZAP |
| HP-19 | Content sniffing is disabled | Read X-Content-Type-Options | nosniff | automatic, sent through ZAP |
| HP-20 | Logout succeeds | Log out with a fresh session | 2xx or redirect | automatic, sent through ZAP |
