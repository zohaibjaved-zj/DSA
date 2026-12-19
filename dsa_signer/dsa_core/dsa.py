"""
dsa.py - key generation, signing and verification (FIPS 186-4 DSA, SHA-256).

Notation: (p, q, g) domain parameters, x private key, y = g^x mod p public key.
Signature = (r, s) with 0 < r, s < q.
"""
import hashlib
from collections import namedtuple

from .mathutils import mod_exp, mod_inverse, rand_bits
from .params import N_BITS, validate_parameters

VerifyResult = namedtuple("VerifyResult", "valid reason")


# ---------------------------------------------------------------- hashing
def sha256_bytes(data):
    return hashlib.sha256(data).digest()


def sha256_file(path, chunk=1 << 16):
    """Hash a file in 64 KiB chunks so large files never fill phone memory."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.digest()


def _digest_to_int(digest):
    """Leftmost min(N, 8*len) bits of the digest as an integer (FIPS 186-4 4.6).
    For SHA-256 and N=256 this is simply the whole digest."""
    z = int.from_bytes(digest, "big")
    extra = 8 * len(digest) - N_BITS
    return z >> extra if extra > 0 else z


# ------------------------------------------------------------ key generation
def generate_keypair(params):
    """Private key x in [1, q-1] (FIPS B.1.1: N+64 random bits reduced mod q-1,
    which removes modulo bias); public key y = g^x mod p."""
    p, q, g = params["p"], params["q"], params["g"]
    c = rand_bits(N_BITS + 64)
    x = c % (q - 1) + 1
    y = mod_exp(g, x, p)
    return x, y


def validate_public_key(params, y):
    """Public key must be in the order-q subgroup: 1 < y < p-1 and y^q == 1 mod p."""
    p, q = params["p"], params["q"]
    if not isinstance(y, int) or not (1 < y < p - 1):
        return False, "public key out of range"
    if mod_exp(y, q, p) != 1:
        return False, "public key is not in the correct subgroup"
    return True, "ok"


# ------------------------------------------------------------------- signing
def sign_digest(params, x, digest):
    """Sign a SHA-256 digest. Returns (r, s).

        k  fresh secret random per-message nonce in [1, q-1]
        r  = (g^k mod p) mod q
        s  = k^-1 (z + x*r) mod q          z = digest as integer
    Repeats with a new k in the (very unlikely) case r == 0 or s == 0.
    NEVER reuse or leak k: two signatures with the same k reveal x.
    """
    p, q, g = params["p"], params["q"], params["g"]
    if not (0 < x < q):
        raise ValueError("private key out of range")
    z = _digest_to_int(digest)
    while True:
        k = rand_bits(N_BITS + 64) % (q - 1) + 1
        r = mod_exp(g, k, p) % q
        if r == 0:
            continue
        s = (mod_inverse(k, q) * (z + x * r)) % q
        if s == 0:
            continue
        return r, s


def sign_bytes(params, x, data):
    return sign_digest(params, x, sha256_bytes(data))


def sign_file(params, x, path):
    return sign_digest(params, x, sha256_file(path))


# -------------------------------------------------------------- verification
def verify_digest(params, y, digest, r, s):
    """Verify (r, s) over `digest`. Never raises on bad input; returns
    VerifyResult(valid, reason).

        w  = s^-1 mod q
        u1 = z*w mod q,  u2 = r*w mod q
        v  = (g^u1 * y^u2 mod p) mod q      -> valid iff v == r
    """
    ok, why = validate_parameters(params["p"], params["q"], params["g"])
    if not ok:
        return VerifyResult(False, "invalid domain parameters: " + why)
    p, q, g = params["p"], params["q"], params["g"]
    ok, why = validate_public_key(params, y)
    if not ok:
        return VerifyResult(False, why)
    if not (isinstance(r, int) and isinstance(s, int)):
        return VerifyResult(False, "signature values must be integers")
    if not (0 < r < q and 0 < s < q):
        return VerifyResult(False, "signature values out of range (need 0 < r,s < q)")
    z = _digest_to_int(digest)
    w = mod_inverse(s, q)
    u1 = (z * w) % q
    u2 = (r * w) % q
    v = ((mod_exp(g, u1, p) * mod_exp(y, u2, p)) % p) % q
    if v == r:
        return VerifyResult(True, "signature is valid")
    return VerifyResult(False, "signature does not match (data, signature or key was altered)")


def verify_bytes(params, y, data, r, s):
    return verify_digest(params, y, sha256_bytes(data), r, s)


def verify_file(params, y, path, r, s):
    return verify_digest(params, y, sha256_file(path), r, s)
