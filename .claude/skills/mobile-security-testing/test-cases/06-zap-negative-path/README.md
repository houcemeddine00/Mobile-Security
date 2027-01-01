# ZAP negative path: top 20 test cases

Invalid, forbidden and hostile use is refused. Every request is sent through ZAP.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| NP-01 | Wrong password is refused | Log in with the right user and a wrong password | 4xx and no session | automatic, sent through ZAP |
| NP-02 | Unknown user looks like a wrong password | Compare both answers | Same status and message | automatic, sent through ZAP |
| NP-03 | Empty credentials are refused | Log in with empty values | 4xx | automatic, sent through ZAP |
| NP-04 | Private endpoint needs a session | GET each private endpoint without a session | 401 or 403 | automatic, sent through ZAP |
| NP-05 | Invalid token is refused | Send a random token | 401 or 403 | automatic, sent through ZAP |
| NP-06 | Altered token is refused | Change the JWT payload and keep the signature | 401 or 403 | automatic, sent through ZAP |
| NP-07 | Unsigned token is refused | Send the JWT with alg none | 401 or 403 | automatic, sent through ZAP |
| NP-08 | Token stops working after logout | Log out and use the old token | 401 or 403 | automatic, sent through ZAP |
| NP-09 | Data of another user is refused | Read an owned endpoint with the second account | 403 or 404 | automatic, sent through ZAP |
| NP-10 | Normal user cannot use admin endpoints | GET each admin endpoint with the test account | 403; a 404 needs a check of the path | automatic, sent through ZAP |
| NP-11 | TRACE method is refused | Send TRACE | 4xx or 501 | automatic, sent through ZAP |
| NP-12 | SQL injection does not log in | Log in with a SQL condition | 4xx without database error | automatic, sent through ZAP |
| NP-13 | NoSQL operator does not log in | Log in with an operator object | 4xx | automatic, sent through ZAP |
| NP-14 | SQL in a query parameter is harmless | Put a quote in each parameter | No 5xx or database error | automatic, sent through ZAP |
| NP-15 | Script input is not reflected | Put a script tag in each parameter | Not returned as HTML | automatic, sent through ZAP |
| NP-16 | Path traversal is refused | Put ../ sequences in each parameter | No system file content | automatic, sent through ZAP |
| NP-17 | Wrong content type is refused | Send the login as text/plain | 4xx | automatic, sent through ZAP |
| NP-18 | Broken JSON shows no internals | Send incomplete JSON | 4xx without stack trace | automatic, sent through ZAP |
| NP-19 | Foreign origin is not trusted | Send an unknown Origin | Not allowed with credentials | automatic, sent through ZAP |
| NP-20 | Repeated wrong logins are limited | Send 10 wrong logins for an unknown user | 429 423 or a growing delay | automatic, sent through ZAP |
