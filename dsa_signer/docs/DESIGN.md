# Design notes

## Algorithm (FIPS 186-4 DSA, L=2048, N=256, SHA-256)
* **Domain parameters** p (2048-bit prime), q (256-bit prime, q | p-1), g (order q mod p).
  `dsa_core/params.py` implements FIPS 186-4 A.1.1.2: a random 256-bit seed is hashed to give q,
  then candidates p = X - (X mod 2q - 1) are built from hashes of seed+offset+j until p is prime.
  g = h^((p-1)/q) mod p. Seed and counter are stored so p and q can be re-derived (`verify_generation`).
* **Keys** x = (N+64 random bits) mod (q-1) + 1; y = g^x mod p.
* **Sign** z = SHA-256(data); k = fresh random in [1, q-1]; r = (g^k mod p) mod q; s = k^-1 (z + x r) mod q.
* **Verify** reject unless 0<r,s<q; w = s^-1; u1 = z w; u2 = r w; v = (g^u1 y^u2 mod p) mod q; valid iff v == r.
* **Math from scratch** (`mathutils.py`): square-and-multiply, extended Euclid, Miller-Rabin.
  Only SHA-256 (`hashlib`) and the OS random generator (`secrets`) come from the standard library.
  Python's built-in `pow` is used only inside the Miller-Rabin prime search for speed and is checked against `mod_exp` in the tests.

## Key and data handling
| Item | Where | Notes |
|---|---|---|
| Private key x | `keypair.json` in the app's private directory | not readable by other apps, never displayed, exported or logged |
| Public key | exported as `.dsapub` on request | safe to share |
| Per-signature nonce k | memory only | fresh from `secrets` each time; reuse would reveal x |
| Signature | `.dsasig` JSON (r, s, data hash, key fingerprint) | saved to Documents/DSA Signer or shared |
| Files being signed | copied by the Android picker into app cache, hashed in 64 KiB chunks | never uploaded; no network use at all |

## Layers
UI (Kivy screens) -> `main.py` controller code (background threads) -> `dsa_core` (no Kivy) -> `keystore` (private file).
`app_io.py` is the only place that touches Android APIs.

## Result presentation
Verify shows a large green VALID or red INVALID, the reason, the key fingerprint, and notes when the data hash
or key fingerprint stored in the signature file disagree with what was checked (informational only; the
cryptographic check never trusts those fields).

## Known limitations
* NIST FIPS 186-5 no longer approves DSA for new signatures (ECDSA/EdDSA replace it); this is a learning project.
* The private key is not password protected (relies on Android app sandboxing).
* Pure-Python 2048-bit arithmetic: signing/verifying is fast, generating *new* parameters can take a minute or more on a phone
  (hence the bundled parameter set, which is re-derivable from its stored seed).
