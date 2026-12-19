"""
Test runner: python tests/run_tests.py
Runs every case, compares EXPECTED with ACTUAL and writes docs/TEST_RESULTS.md.
"""
import json, os, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dsa_core import dsa, keystore, serialization as ser
from dsa_core.mathutils import mod_exp, mod_inverse, is_probable_prime, egcd
from dsa_core.params import load_default_parameters, validate_parameters, verify_generation

PARAMS = load_default_parameters()
PUBPARAMS = {k: PARAMS[k] for k in ('p', 'q', 'g')}
P, Q, G = PARAMS["p"], PARAMS["q"], PARAMS["g"]
X, Y = dsa.generate_keypair(PARAMS)
MSG = b"Pay Alice 100 USD"
R, S = dsa.sign_bytes(PARAMS, X, MSG)
RESULTS = []


def case(cid, desc, expected, fn):
    t = time.time()
    try:
        actual = str(fn())
    except Exception as e:                      # an unexpected exception is a failure
        actual = "EXCEPTION %s: %s" % (type(e).__name__, e)
    ok = actual == expected
    RESULTS.append((cid, desc, expected, actual, ok, time.time() - t))
    print("%-6s %-4s %s" % (cid, "PASS" if ok else "FAIL", desc))


def raises(exc, fn):
    try:
        fn()
    except exc:
        return "raises " + exc.__name__
    return "no error"


def v(data=MSG, y=Y, r=R, s=S, params=PARAMS):
    return dsa.verify_bytes(params, y, data, r, s).valid


def _bigfile(n):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(os.urandom(n)); path = f.name
    try:
        r, s = dsa.sign_file(PARAMS, X, path)
        return dsa.verify_file(PARAMS, Y, path, r, s).valid
    finally:
        os.remove(path)


def _filehash():
    d = os.urandom(300000)
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(d); path = f.name
    try:
        return dsa.sha256_file(path) == dsa.sha256_bytes(d)
    finally:
        os.remove(path)


def _ks_roundtrip():
    d = tempfile.mkdtemp(); keystore.save_keypair(d, PARAMS, X, Y)
    return keystore.load_keypair(d) == (PUBPARAMS, X, Y)

def _ks_corrupt():
    d = tempfile.mkdtemp()
    open(os.path.join(d, keystore.FILENAME), "w").write("{broken")
    return keystore.load_keypair(d)

def _ks_delete():
    d = tempfile.mkdtemp(); keystore.save_keypair(d, PARAMS, X, Y)
    return keystore.delete_keypair(d), keystore.load_keypair(d)

# ---------- A. math utilities
case("M-01", "mod_exp equals built-in pow (random 2048-bit)", "True",
     lambda: all(mod_exp(a, e, P) == pow(a, e, P) for a, e in [(G, Q), (12345, P - 2), (2, 10**30)]))
case("M-02", "mod_exp with exponent 0", "1", lambda: mod_exp(7, 0, 13))
case("M-03", "mod_exp negative exponent rejected", "raises ValueError", lambda: raises(ValueError, lambda: mod_exp(2, -1, 5)))
case("M-04", "mod_inverse(3, 11)", "4", lambda: mod_inverse(3, 11))
case("M-05", "mod_inverse of non-coprime value rejected", "raises ValueError", lambda: raises(ValueError, lambda: mod_inverse(6, 9)))
case("M-06", "inverse property s*s^-1 = 1 mod q", "1", lambda: (S * mod_inverse(S, Q)) % Q)
case("M-07", "egcd(240, 46) gcd", "2", lambda: egcd(240, 46)[0])
case("M-08", "Miller-Rabin accepts known primes (2, 97, 2^127-1)", "True",
     lambda: all(is_probable_prime(n) for n in (2, 97, 2**127 - 1)))
case("M-09", "Miller-Rabin rejects composites and Carmichael numbers", "False",
     lambda: any(is_probable_prime(n) for n in (0, 1, 91, 561, 1105, 41041, 2**127 - 3 * 5)))

# ---------- B. parameters and keys
case("P-01", "bundled parameters pass full validation (primality included)", "(True, 'ok')",
     lambda: validate_parameters(P, Q, G, full=True))
case("P-02", "p is 2048 bits, q is 256 bits", "(2048, 256)", lambda: (P.bit_length(), Q.bit_length()))
case("P-03", "FIPS seed/counter re-derives the same p and q", "True", lambda: verify_generation(PARAMS))
case("P-04", "tampered p is rejected", "False", lambda: validate_parameters(P + 2, Q, G)[0])
case("P-05", "g of wrong order is rejected", "False", lambda: validate_parameters(P, Q, 2 if mod_exp(2, Q, P) != 1 else 3)[0])
case("K-01", "private key in [1, q-1]", "True", lambda: 0 < X < Q)
case("K-02", "public key y = g^x mod p", "True", lambda: Y == pow(G, X, P))
case("K-03", "two key pairs differ", "False", lambda: dsa.generate_keypair(PARAMS) == (X, Y))
case("K-04", "public key lies in the order-q subgroup", "(True, 'ok')", lambda: dsa.validate_public_key(PARAMS, Y))

# ---------- C. sign / verify: valid inputs
case("S-01", "sign then verify a message", "True", lambda: v())
case("S-02", "0 < r, s < q", "True", lambda: 0 < R < Q and 0 < S < Q)
case("S-03", "same message signed twice gives different signatures", "False",
     lambda: dsa.sign_bytes(PARAMS, X, MSG) == (R, S))
case("S-04", "ten different signatures of one message all verify", "True",
     lambda: all(dsa.verify_bytes(PARAMS, Y, MSG, *dsa.sign_bytes(PARAMS, X, MSG)).valid for _ in range(10)))
case("S-05", "unicode message (Urdu + emoji) round trip", "True",
     lambda: (lambda d: dsa.verify_bytes(PARAMS, Y, d, *dsa.sign_bytes(PARAMS, X, d)).valid)("\u0627\u0644\u0633\u0644\u0627\u0645 \U0001F512".encode()))

# ---------- D. invalid inputs
case("I-01", "message changed by one character", "False", lambda: v(b"Pay Alice 900 USD"))
case("I-02", "one bit of the message flipped", "False", lambda: v(bytes([MSG[0] ^ 1]) + MSG[1:]))
case("I-03", "r modified (r+1)", "False", lambda: v(r=R + 1))
case("I-04", "s modified (s+1)", "False", lambda: v(s=S + 1))
case("I-05", "swapped r and s", "False", lambda: v(r=S, s=R))
case("I-06", "verified with a different user's public key", "False", lambda: v(y=dsa.generate_keypair(PARAMS)[1]))
case("I-07", "r = 0", "(False, 'signature values out of range (need 0 < r,s < q)')", lambda: tuple(dsa.verify_bytes(PARAMS, Y, MSG, 0, S)))
case("I-08", "s = 0 (no division by zero)", "False", lambda: v(s=0))
case("I-09", "r = q (out of range)", "False", lambda: v(r=Q))
case("I-10", "s = q + 1 (out of range)", "False", lambda: v(s=Q + 1))
case("I-11", "negative r", "False", lambda: v(r=-5))
case("I-12", "non-integer signature values", "False", lambda: v(r="abc", s=None))
case("I-13", "public key y = 1 rejected", "False", lambda: v(y=1))
case("I-14", "public key y = p-1 rejected", "False", lambda: v(y=P - 1))
case("I-15", "public key outside subgroup rejected", "False", lambda: v(y=2 if pow(2, Q, P) != 1 else 3))
case("I-16", "invalid domain parameters rejected", "False", lambda: v(params={"p": P + 2, "q": Q, "g": G}))
case("I-17", "private key x = 0 refused for signing", "raises ValueError", lambda: raises(ValueError, lambda: dsa.sign_bytes(PARAMS, 0, MSG)))
case("I-18", "private key x = q refused for signing", "raises ValueError", lambda: raises(ValueError, lambda: dsa.sign_bytes(PARAMS, Q, MSG)))
case("I-19", "signature from another key fails", "False",
     lambda: (lambda k: dsa.verify_bytes(PARAMS, Y, MSG, *dsa.sign_bytes(PARAMS, k[0], MSG)).valid)(dsa.generate_keypair(PARAMS)))

# ---------- E. edge cases
case("E-01", "empty message", "True", lambda: (lambda r, s: dsa.verify_bytes(PARAMS, Y, b"", r, s).valid)(*dsa.sign_bytes(PARAMS, X, b"")))
case("E-02", "5 MB file (chunked hashing) round trip", "True", lambda: _bigfile(5 * 1024 * 1024))
case("E-03", "file hash equals in-memory hash", "True", lambda: _filehash())
case("E-04", "single-byte file", "True", lambda: _bigfile(1))
case("E-05", "all-zero 1 KB message", "True", lambda: (lambda d: dsa.verify_bytes(PARAMS, Y, d, *dsa.sign_bytes(PARAMS, X, d)).valid)(bytes(1024)))
case("E-06", "50 random signatures all verify", "True",
     lambda: all(dsa.verify_bytes(PARAMS, Y, m, *dsa.sign_bytes(PARAMS, X, m)).valid for m in (os.urandom(32) for _ in range(50))))
case("E-07", "50 nonces/signatures have unique r values", "50",
     lambda: len({dsa.sign_bytes(PARAMS, X, MSG)[0] for _ in range(50)}))
case("E-08", "missing file raises OSError", "raises OSError", lambda: raises(OSError, lambda: dsa.sha256_file("/no/such/file")))


# ---------- F. serialization / key storage
SIG_JSON = ser.signature_to_json(R, S, dsa.sha256_bytes(MSG), ser.fingerprint(PARAMS, Y))
PUB_JSON = ser.public_key_to_json(PARAMS, Y)
case("F-01", "public key JSON round trip", "True", lambda: ser.public_key_from_json(PUB_JSON) == (PUBPARAMS, Y))
case("F-02", "signature JSON round trip", "(True, True)",
     lambda: (lambda d: (d["r"] == R, d["s"] == S))(ser.signature_from_json(SIG_JSON)))
case("F-03", "garbage text rejected", "raises FormatError", lambda: raises(ser.FormatError, lambda: ser.signature_from_json("not json")))
case("F-04", "signature file used as public key rejected", "raises FormatError", lambda: raises(ser.FormatError, lambda: ser.public_key_from_json(SIG_JSON)))
case("F-05", "missing field 'r' rejected", "raises FormatError",
     lambda: raises(ser.FormatError, lambda: ser.signature_from_json(json.dumps({k: v_ for k, v_ in json.loads(SIG_JSON).items() if k != "r"}))))
case("F-06", "non-hex value rejected", "raises FormatError",
     lambda: raises(ser.FormatError, lambda: ser.signature_from_json(json.dumps({**json.loads(SIG_JSON), "s": "zz"}))))
case("F-07", "unsupported algorithm label rejected", "raises FormatError",
     lambda: raises(ser.FormatError, lambda: ser.public_key_from_json(json.dumps({**json.loads(PUB_JSON), "alg": "RSA"}))))
case("F-08", "empty file rejected", "raises FormatError", lambda: raises(ser.FormatError, lambda: ser.public_key_from_json("")))
case("F-09", "fingerprint is stable and key specific", "(True, True)",
     lambda: (ser.fingerprint(PARAMS, Y) == ser.fingerprint(PARAMS, Y), ser.fingerprint(PARAMS, Y) != ser.fingerprint(PARAMS, Y + 1)))
case("F-10", "key store save/load round trip", "True", lambda: _ks_roundtrip())
case("F-11", "load from empty folder returns None", "None", lambda: keystore.load_keypair(tempfile.mkdtemp()))
case("F-12", "corrupted key file returns None", "None", lambda: _ks_corrupt())
case("F-13", "delete key pair", "(True, None)", lambda: _ks_delete())


# ---------- G. cross-validation against a trusted library (tests only)
try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa as cdsa
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    pn = cdsa.DSAParameterNumbers(P, Q, G)
    lib_pub = cdsa.DSAPublicNumbers(Y, pn).public_key()
    lib_priv = cdsa.DSAPrivateNumbers(X, cdsa.DSAPublicNumbers(Y, pn)).private_key()

    def _lib_accepts_mine():
        r, s = dsa.sign_bytes(PARAMS, X, MSG)
        lib_pub.verify(encode_dss_signature(r, s), MSG, hashes.SHA256())
        return True

    def _lib_rejects_tampered():
        r, s = dsa.sign_bytes(PARAMS, X, MSG)
        try:
            lib_pub.verify(encode_dss_signature(r, s), MSG + b"!", hashes.SHA256())
        except Exception:
            return "rejected"
        return "accepted"

    def _mine_accepts_lib():
        r, s = decode_dss_signature(lib_priv.sign(MSG, hashes.SHA256()))
        return dsa.verify_bytes(PARAMS, Y, MSG, r, s).valid

    def _mine_rejects_lib_tampered():
        r, s = decode_dss_signature(lib_priv.sign(MSG, hashes.SHA256()))
        return dsa.verify_bytes(PARAMS, Y, MSG + b"!", r, s).valid

    case("X-01", "library verifies a signature made by this implementation", "True", _lib_accepts_mine)
    case("X-02", "library rejects my signature on tampered data", "rejected", _lib_rejects_tampered)
    case("X-03", "this implementation verifies a library-made signature", "True", _mine_accepts_lib)
    case("X-04", "this implementation rejects library signature on tampered data", "False", _mine_rejects_lib_tampered)
    case("X-05", "library accepts my public key as valid DSA key", "2048", lambda: lib_pub.key_size)
except ImportError:
    print("cryptography not installed - cross-validation skipped")

# ---------- performance (informational)
t = time.time(); dsa.generate_keypair(PARAMS); t_key = time.time() - t
t = time.time(); r_, s_ = dsa.sign_bytes(PARAMS, X, MSG); t_sign = time.time() - t
t = time.time(); dsa.verify_bytes(PARAMS, Y, MSG, r_, s_); t_ver = time.time() - t

passed = sum(1 for r in RESULTS if r[4])
print("\n%d / %d passed" % (passed, len(RESULTS)))

out = os.path.join(os.path.dirname(__file__), "..", "docs", "TEST_RESULTS.md")
with open(out, "w") as f:
    f.write("# Automated test results (DSA core)\n\n")
    f.write("Run `python tests/run_tests.py` to regenerate. **%d / %d passed.**\n\n" % (passed, len(RESULTS)))
    f.write("Timing on the machine that produced this report: key generation %.3fs, sign %.3fs, verify %.3fs.\n\n" % (t_key, t_sign, t_ver))
    f.write("| ID | Test case | Expected | Actual | Result |\n|---|---|---|---|---|\n")
    for cid, desc, exp, act, ok, _ in RESULTS:
        f.write("| %s | %s | `%s` | `%s` | %s |\n" % (cid, desc, exp.replace("|", "/"), act.replace("|", "/")[:90], "PASS" if ok else "**FAIL**"))
sys.exit(0 if passed == len(RESULTS) else 1)
