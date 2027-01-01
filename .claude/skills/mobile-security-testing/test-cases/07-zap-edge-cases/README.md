# ZAP edge cases: top 20 test cases

Unusual but possible input is handled without errors. Every request is sent through ZAP.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| EC-01 | Empty body | Send the login without a body | 4xx | automatic, sent through ZAP |
| EC-02 | Null values | Send null for each login field | 4xx | automatic, sent through ZAP |
| EC-03 | Missing field | Leave out each login field in turn | 4xx | automatic, sent through ZAP |
| EC-04 | Wrong data types | Send numbers and lists for text | 4xx | automatic, sent through ZAP |
| EC-05 | Very long value | Send a user name of 10000 characters | 4xx | automatic, sent through ZAP |
| EC-06 | Very large body | Send a login body of 2 MB | 4xx | automatic, sent through ZAP |
| EC-07 | Arabic text and emoji | Send an Arabic and emoji user name | 4xx and no server error | automatic, sent through ZAP |
| EC-08 | Null byte | Send a user name with a null byte | 4xx | automatic, sent through ZAP |
| EC-09 | Spaces around the password | Add a space to the right password | Refused | automatic, sent through ZAP |
| EC-10 | Deeply nested JSON | Send 500 nested objects | 4xx | automatic, sent through ZAP |
| EC-11 | Unknown extra fields | Add role admin to the login | Ignored or refused | automatic, sent through ZAP |
| EC-12 | Negative number | Set numeric parameters to -1 | No server error | automatic, sent through ZAP |
| EC-13 | Number above the integer limit | Set numeric parameters to 99999999999999999999 | No server error | automatic, sent through ZAP |
| EC-14 | Text instead of a number | Set numeric parameters to abc | No server error | automatic, sent through ZAP |
| EC-15 | Very large page size | Set limit to 100000 | Response below 1 MB and no server error | automatic, sent through ZAP |
| EC-16 | Identifier that does not exist | Use an unused identifier in the path | 4xx | automatic, sent through ZAP |
| EC-17 | Repeated parameter | Send each parameter twice | No server error | automatic, sent through ZAP |
| EC-18 | Path variants keep the access rule | Add slashes dots and capitals to private paths without a session | No access | automatic, sent through ZAP |
| EC-19 | Parallel requests | Send the same read 10 times at once | Equal status without server error | automatic, sent through ZAP |
| EC-20 | Server works after the tests | Repeat a normal read at the end | Same status as before | automatic, sent through ZAP |
