# Automated test results (DSA core)

Run `python tests/run_tests.py` to regenerate. **68 / 68 passed.**

Timing on the machine that produced this report: key generation 0.006s, sign 0.006s, verify 0.025s.

| ID | Test case | Expected | Actual | Result |
|---|---|---|---|---|
| M-01 | mod_exp equals built-in pow (random 2048-bit) | `True` | `True` | PASS |
| M-02 | mod_exp with exponent 0 | `1` | `1` | PASS |
| M-03 | mod_exp negative exponent rejected | `raises ValueError` | `raises ValueError` | PASS |
| M-04 | mod_inverse(3, 11) | `4` | `4` | PASS |
| M-05 | mod_inverse of non-coprime value rejected | `raises ValueError` | `raises ValueError` | PASS |
| M-06 | inverse property s*s^-1 = 1 mod q | `1` | `1` | PASS |
| M-07 | egcd(240, 46) gcd | `2` | `2` | PASS |
| M-08 | Miller-Rabin accepts known primes (2, 97, 2^127-1) | `True` | `True` | PASS |
| M-09 | Miller-Rabin rejects composites and Carmichael numbers | `False` | `False` | PASS |
| P-01 | bundled parameters pass full validation (primality included) | `(True, 'ok')` | `(True, 'ok')` | PASS |
| P-02 | p is 2048 bits, q is 256 bits | `(2048, 256)` | `(2048, 256)` | PASS |
| P-03 | FIPS seed/counter re-derives the same p and q | `True` | `True` | PASS |
| P-04 | tampered p is rejected | `False` | `False` | PASS |
| P-05 | g of wrong order is rejected | `False` | `False` | PASS |
| K-01 | private key in [1, q-1] | `True` | `True` | PASS |
| K-02 | public key y = g^x mod p | `True` | `True` | PASS |
| K-03 | two key pairs differ | `False` | `False` | PASS |
| K-04 | public key lies in the order-q subgroup | `(True, 'ok')` | `(True, 'ok')` | PASS |
| S-01 | sign then verify a message | `True` | `True` | PASS |
| S-02 | 0 < r, s < q | `True` | `True` | PASS |
| S-03 | same message signed twice gives different signatures | `False` | `False` | PASS |
| S-04 | ten different signatures of one message all verify | `True` | `True` | PASS |
| S-05 | unicode message (Urdu + emoji) round trip | `True` | `True` | PASS |
| I-01 | message changed by one character | `False` | `False` | PASS |
| I-02 | one bit of the message flipped | `False` | `False` | PASS |
| I-03 | r modified (r+1) | `False` | `False` | PASS |
| I-04 | s modified (s+1) | `False` | `False` | PASS |
| I-05 | swapped r and s | `False` | `False` | PASS |
| I-06 | verified with a different user's public key | `False` | `False` | PASS |
| I-07 | r = 0 | `(False, 'signature values out of range (need 0 < r,s < q)')` | `(False, 'signature values out of range (need 0 < r,s < q)')` | PASS |
| I-08 | s = 0 (no division by zero) | `False` | `False` | PASS |
| I-09 | r = q (out of range) | `False` | `False` | PASS |
| I-10 | s = q + 1 (out of range) | `False` | `False` | PASS |
| I-11 | negative r | `False` | `False` | PASS |
| I-12 | non-integer signature values | `False` | `False` | PASS |
| I-13 | public key y = 1 rejected | `False` | `False` | PASS |
| I-14 | public key y = p-1 rejected | `False` | `False` | PASS |
| I-15 | public key outside subgroup rejected | `False` | `False` | PASS |
| I-16 | invalid domain parameters rejected | `False` | `False` | PASS |
| I-17 | private key x = 0 refused for signing | `raises ValueError` | `raises ValueError` | PASS |
| I-18 | private key x = q refused for signing | `raises ValueError` | `raises ValueError` | PASS |
| I-19 | signature from another key fails | `False` | `False` | PASS |
| E-01 | empty message | `True` | `True` | PASS |
| E-02 | 5 MB file (chunked hashing) round trip | `True` | `True` | PASS |
| E-03 | file hash equals in-memory hash | `True` | `True` | PASS |
| E-04 | single-byte file | `True` | `True` | PASS |
| E-05 | all-zero 1 KB message | `True` | `True` | PASS |
| E-06 | 50 random signatures all verify | `True` | `True` | PASS |
| E-07 | 50 nonces/signatures have unique r values | `50` | `50` | PASS |
| E-08 | missing file raises OSError | `raises OSError` | `raises OSError` | PASS |
| F-01 | public key JSON round trip | `True` | `True` | PASS |
| F-02 | signature JSON round trip | `(True, True)` | `(True, True)` | PASS |
| F-03 | garbage text rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-04 | signature file used as public key rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-05 | missing field 'r' rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-06 | non-hex value rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-07 | unsupported algorithm label rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-08 | empty file rejected | `raises FormatError` | `raises FormatError` | PASS |
| F-09 | fingerprint is stable and key specific | `(True, True)` | `(True, True)` | PASS |
| F-10 | key store save/load round trip | `True` | `True` | PASS |
| F-11 | load from empty folder returns None | `None` | `None` | PASS |
| F-12 | corrupted key file returns None | `None` | `None` | PASS |
| F-13 | delete key pair | `(True, None)` | `(True, None)` | PASS |
| X-01 | library verifies a signature made by this implementation | `True` | `True` | PASS |
| X-02 | library rejects my signature on tampered data | `rejected` | `rejected` | PASS |
| X-03 | this implementation verifies a library-made signature | `True` | `True` | PASS |
| X-04 | this implementation rejects library signature on tampered data | `False` | `False` | PASS |
| X-05 | library accepts my public key as valid DSA key | `2048` | `2048` | PASS |
