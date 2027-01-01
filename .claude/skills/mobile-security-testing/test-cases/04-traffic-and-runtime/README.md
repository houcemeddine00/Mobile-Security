# Recorded traffic and runtime behaviour: top 20 test cases

What the application really sends and stores while it is used.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| TR-01 | All traffic uses HTTPS | Review requests recorded by ZAP | No HTTP request | automatic, from check NET-HTTPS |
| TR-02 | No mixed or weak TLS use | Review ZAP TLS alerts | No alert | automatic, from check NET-TLS |
| TR-03 | Security headers are present | Review ZAP header alerts | Headers that matter for an API are set | automatic, from check NET-HEADERS |
| TR-04 | Cookies have security attributes | Review ZAP cookie alerts | Secure HttpOnly and SameSite | automatic, from check NET-COOKIES |
| TR-05 | No sensitive data in URLs or responses | Review ZAP disclosure alerts | No alert | automatic, from check NET-SENSITIVE |
| TR-06 | Session handling shows no weakness | Review ZAP session alerts | No alert | automatic, from check NET-AUTH |
| TR-07 | Server does not reveal its software | Review ZAP banner alerts | No product version | automatic, from check NET-DISCLOSURE |
| TR-08 | No other backend misconfiguration | Review the remaining ZAP alerts | No relevant alert | automatic, from check NET-MISCONFIG |
| TR-09 | Local storage holds no clear secret | Observe storage calls with Frida | Encrypted or absent | automatic, from check RT-STORAGE |
| TR-10 | Strong cryptography at runtime | Observe cipher calls with Frida | No weak algorithm | automatic, from check RT-CRYPTO |
| TR-11 | Certificates are validated at runtime | Observe trust managers with Frida | No accept-all code | automatic, from check RT-TLS |
| TR-12 | Runtime network policy is strict | Observe connections with Frida | No cleartext | automatic, from check RT-NETWORK |
| TR-13 | WebView settings are safe at runtime | Observe WebViews with Frida | No unsafe setting | automatic, from check RT-WEBVIEW |
| TR-14 | No debugging exposure at runtime | Observe debug flags with Frida | None | automatic, from check RT-DEBUG |
| TR-15 | Application refuses an untrusted proxy | Use ZAP without installing its certificate | HTTPS connections fail | by hand, stored with stage-cases.py record |
| TR-16 | Third parties receive no personal data | Review requests to other hosts in ZAP | No personal data | by hand, stored with stage-cases.py record |
| TR-17 | Only needed personal data is sent | Review request bodies in ZAP | No unneeded field | by hand, stored with stage-cases.py record |
| TR-18 | Responses hold only displayed data | Compare responses with the screens | No hidden sensitive field | by hand, stored with stage-cases.py record |
| TR-19 | Logout reaches the server | Log out and look in ZAP | A logout request is sent | by hand, stored with stage-cases.py record |
| TR-20 | No traffic before consent | Start a fresh installation and look in ZAP | No tracking before consent | by hand, stored with stage-cases.py record |
