"""
params.py - DSA domain parameters (p, q, g) for L=2048, N=256.

Follows FIPS 186-4 Appendix A:
  A.1.1.2  generation of probable primes p and q from a random seed
  A.2.1    unverifiable generation of the generator g
The seed and counter are kept so anybody can re-derive p and q
(verify_generation) and prove they were not chosen maliciously.
"""
import hashlib
import json
import os

from .mathutils import is_probable_prime, mod_exp, rand_bits

L_BITS = 2048          # bit length of p
N_BITS = 256           # bit length of q
OUTLEN = 256           # SHA-256 output length
SEEDLEN = N_BITS       # seed length (must be >= N)


class Cancelled(Exception):
    """Raised when the caller's cancel() callback asks to stop generation."""


def _h(value):
    """SHA-256 of a SEEDLEN-bit integer, returned as an integer."""
    data = (value % (1 << SEEDLEN)).to_bytes(SEEDLEN // 8, "big")
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def _derive_q(seed):
    """q = 2^(N-1) + U + 1 - (U mod 2), U = Hash(seed) mod 2^(N-1)  (always odd)."""
    u = _h(seed) % (1 << (N_BITS - 1))
    return (1 << (N_BITS - 1)) + u + 1 - (u % 2)


def _derive_p(seed, q, counter):
    """Candidate p for a given counter (A.1.1.2 steps 11.1-11.5)."""
    n = -(-L_BITS // OUTLEN) - 1                 # ceil(L/outlen) - 1  = 7
    b = (L_BITS - 1) - n * OUTLEN                # = 255
    offset = 1 + counter * (n + 1)
    w = 0
    for j in range(n + 1):
        v = _h(seed + offset + j)
        if j == n:
            v %= 1 << b                          # last block is truncated
        w += v << (j * OUTLEN)
    x = w + (1 << (L_BITS - 1))                  # force top bit -> L bits
    c = x % (2 * q)
    return x - (c - 1)                           # p == 1 (mod 2q)


def generate_parameters(progress=None, cancel=None):
    """Generate fresh (p, q, g, seed, counter). Slow (seconds to minutes).

    progress(msg) - optional status callback;  cancel() -> True aborts.
    """
    attempt = 0
    while True:
        attempt += 1
        if cancel and cancel():
            raise Cancelled()
        seed = rand_bits(SEEDLEN)
        q = _derive_q(seed)
        if not is_probable_prime(q, 40):
            continue
        if progress:
            progress("Found prime q (attempt %d). Searching for p..." % attempt)
        for counter in range(4 * L_BITS):
            if cancel and cancel():
                raise Cancelled()
            if progress and counter % 50 == 0:
                progress("Searching for p: candidate %d of %d" % (counter, 4 * L_BITS))
            p = _derive_p(seed, q, counter)
            if p >= (1 << (L_BITS - 1)) and is_probable_prime(p):
                g = generate_g(p, q)
                return {"p": p, "q": q, "g": g, "seed": seed, "counter": counter}


def generate_g(p, q):
    """g = h^((p-1)/q) mod p for the smallest h >= 2 that gives g > 1."""
    e = (p - 1) // q
    h = 2
    while True:
        g = mod_exp(h, e, p)
        if g > 1:
            return g
        h += 1


def validate_parameters(p, q, g, full=False):
    """Return (ok, reason). full=True also runs the (slow) primality tests."""
    if not (isinstance(p, int) and isinstance(q, int) and isinstance(g, int)):
        return False, "parameters must be integers"
    if p.bit_length() != L_BITS:
        return False, "p must be exactly %d bits" % L_BITS
    if q.bit_length() != N_BITS:
        return False, "q must be exactly %d bits" % N_BITS
    if (p - 1) % q != 0:
        return False, "q does not divide p-1"
    if not (1 < g < p):
        return False, "g out of range"
    if mod_exp(g, q, p) != 1:
        return False, "g does not have order q"
    if full and not (is_probable_prime(q, 40) and is_probable_prime(p, 10)):
        return False, "p or q is not prime"
    return True, "ok"


def verify_generation(params):
    """Re-derive q and p from the stored seed/counter (publicly verifiable)."""
    try:
        seed, counter = params["seed"], params["counter"]
        q = _derive_q(seed)
        p = _derive_p(seed, q, counter)
        return p == params["p"] and q == params["q"]
    except (KeyError, TypeError):
        return False


def load_default_parameters():
    """Pre-generated parameter set shipped with the app (default_params.json)."""
    path = os.path.join(os.path.dirname(__file__), "default_params.json")
    with open(path) as f:
        raw = json.load(f)
    return {k: int(v, 16) for k, v in raw.items()}
