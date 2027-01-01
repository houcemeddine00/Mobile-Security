# Physical device: top 20 test cases

Installation and behaviour of the application on a real phone.

Generated from `top-20.yaml` by `stage-cases.py docs`.

| ID | Test case | Steps | Expected | Verified |
|---|---|---|---|---|
| DV-01 | A phone is connected and authorized | adb-inspector.py --physical | Device state is device | automatic, from check ADB-DEVICE |
| DV-02 | The tested build is installed | Compare SHA-256 on the phone with the APK | Identical | automatic, from check ADB-INSTALLED |
| DV-03 | Installed application is not debuggable | Read the package flags | No DEBUGGABLE flag | automatic, from check ADB-FLAGS |
| DV-04 | Application starts without a crash | Launch and wait | It keeps running | automatic, from check ADB-LAUNCH |
| DV-05 | Logs hold no sensitive data | Read the log lines of the process | No token password or personal data | automatic, from check ADB-LOGS |
| DV-06 | Happy path works on the phone | Log in and use the main features through ZAP | Every screen loads | by hand, stored with stage-cases.py record |
| DV-07 | Wrong password is refused on the phone | Log in with a wrong password | Neutral message and no access | by hand, stored with stage-cases.py record |
| DV-08 | Screens stay closed after logout | Log out and press Back | No private screen returns | by hand, stored with stage-cases.py record |
| DV-09 | Session ends after inactivity | Leave the application idle | Login is asked again as specified | by hand, stored with stage-cases.py record |
| DV-10 | Recent-apps preview hides private data | Open the recent applications on a private screen | Content is hidden | by hand, stored with stage-cases.py record |
| DV-11 | Passwords cannot be copied | Long-press the password field | No copy and hidden characters | by hand, stored with stage-cases.py record |
| DV-12 | Keyboard does not learn secrets | Type a password and look for suggestions | None | by hand, stored with stage-cases.py record |
| DV-13 | Denied permission is handled | Refuse each permission | No crash and no bypass | by hand, stored with stage-cases.py record |
| DV-14 | Deep link needs login | Open a private deep link while logged out | Login screen | by hand, stored with stage-cases.py record |
| DV-15 | Loss of network is safe | Switch on airplane mode during a request | Clear error and no cached private data | by hand, stored with stage-cases.py record |
| DV-16 | Process death keeps the session safe | Stop the application and start it again | Correct session state | by hand, stored with stage-cases.py record |
| DV-17 | Double tap sends one request | Tap submit twice quickly and look in ZAP | One record is created | by hand, stored with stage-cases.py record |
| DV-18 | Wrong device time is handled | Move the clock one day forward | No access with an expired session | by hand, stored with stage-cases.py record |
| DV-19 | Notifications hide private data | Trigger a notification on the lock screen | No private content | by hand, stored with stage-cases.py record |
| DV-20 | Uninstall removes the data | Uninstall install again and open | No earlier session | by hand, stored with stage-cases.py record |
