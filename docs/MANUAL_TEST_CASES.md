# On-device test cases (run on the phone, record the real result)

Fill the **Actual** and **Pass/Fail** columns while testing the installed app.
The same logic is already covered automatically (see TEST_RESULTS.md and UI_TEST_RESULTS.md);
these cases cover what only a real phone can show.

| ID | Steps | Expected | Actual | Pass/Fail |
|---|---|---|---|---|
| D-01 | Install the APK, open the app | Home screen shows "No key pair yet" | | |
| D-02 | My keys > Generate key pair (default) | "Key pair ready" with a fingerprint within a few seconds | | |
| D-03 | Close the app completely and reopen | Same fingerprint is still shown (key persisted) | | |
| D-04 | Sign > type "Hello" > Sign | Result shows SHA-256, r, s, fingerprint | | |
| D-05 | Save signature file | Message says saved to Documents/DSA Signer; file visible in a file manager | | |
| D-06 | Verify > type "Hello" > choose that .dsasig | VALID (green) | | |
| D-07 | Same, but type "hello" (lower-case h) | INVALID (red) with hash-mismatch note | | |
| D-08 | Sign a photo/PDF via "Choose a file instead", save, verify it | VALID | | |
| D-09 | Verify that file after editing/re-saving it elsewhere | INVALID | | |
| D-10 | Sign a large file (50 MB+) | Completes, UI stays responsive, no crash | | |
| D-11 | Verify: choose a random photo as the signature file | "INVALID FILE ... not valid JSON" | | |
| D-12 | Verify: choose a .dsasig as the public key | "INVALID FILE ... wrong file type" | | |
| D-13 | Share public key to a second phone; on that phone verify your signature with it | VALID | | |
| D-14 | My keys > generate a second key pair, then verify an old signature with the new key | INVALID | | |
| D-15 | Rotate the screen / press Home mid-sign, return | App still works, no crash | | |
| D-16 | Press the Android Back button on sub-screens | Returns to Home; on Home it exits | | |
| D-17 | My keys > Generate NEW parameters: note how long it takes; Cancel it halfway | Cancel works; previous key unchanged | | |
| D-18 | Delete key pair, then try to Sign | Clear "need a key pair" message, no crash | | |
| D-19 | Uninstall and reinstall | Key pair is gone (private app storage is wiped) | | |

Measure and record on your phone: time to generate keys ____ s, sign ____ s, verify ____ s,
new-parameter generation ____ s.
