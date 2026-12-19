# Automated end-to-end UI test (desktop, headless)

**21 / 21 passed.** Run: `xvfb-run -a python tests/ui_smoke_test.py`

| ID | Check | Expected | Actual | Result |
|---|---|---|---|---|
| U-01 | app starts with no key pair | `None` | `None` | PASS |
| U-02 | default key pair generated and stored | `True` | `True` | PASS |
| U-03 | key file exists in private dir | `True` | `True` | PASS |
| U-04 | status text shows fingerprint | `True` | `True` | PASS |
| U-05 | message signed, save button enabled | `True` | `True` | PASS |
| U-06 | signature file exported | `True` | `True` | PASS |
| U-07 | verify original message | `VALID` | `VALID` | PASS |
| U-08 | verify tampered message | `INVALID` | `INVALID` | PASS |
| U-09 | tamper note explains hash mismatch | `True` | `True` | PASS |
| U-10 | garbage signature file rejected | `INVALID FILE` | `INVALID FILE` | PASS |
| U-11 | no signature chosen -> helpful message | `True` | `True` | PASS |
| U-12 | no data -> helpful message | `True` | `True` | PASS |
| U-13 | public key exported | `True` | `True` | PASS |
| U-14 | verify using imported public key file | `VALID` | `VALID` | PASS |
| U-15 | signature file used as key rejected | `INVALID FILE` | `INVALID FILE` | PASS |
| U-16 | file signature exported | `True` | `True` | PASS |
| U-17 | verify signed file | `VALID` | `VALID` | PASS |
| U-18 | verify file after 1 byte appended | `INVALID` | `INVALID` | PASS |
| U-19 | verify with another person's public key | `INVALID` | `INVALID` | PASS |
| U-20 | key pair deleted | `True` | `True` | PASS |
| U-21 | signing without key shows an error popup, no crash | `sign` | `sign` | PASS |
