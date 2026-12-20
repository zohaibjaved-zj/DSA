"""
mathutils.py - number-theory helpers written from scratch for the DSA module.

Contents
  mod_exp(b, e, m)            square-and-multiply modular exponentiation
  egcd / mod_inverse          extended Euclidean algorithm, modular inverse
  is_probable_prime(n)        trial division + Miller-Rabin
  rand_bits / rand_below      cryptographically secure randomness (secrets)
"""
import secrets

# Small primes (< 2000) used to throw away most composite candidates cheaply.
def _sieve(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(flags[i * i::i]))
    return [i for i, f in enumerate(flags) if f]

SMALL_PRIMES = _sieve(2000)


def mod_exp(base, exp, mod):
    """Left-to-right square-and-multiply: returns base**exp mod `mod`.

    Scans the exponent from its most significant bit: square the running
    result for every bit, and multiply by `base` when the bit is 1.
    """
    if mod <= 0:
        raise ValueError("modulus must be positive")
    if exp < 0:
        raise ValueError("negative exponent not supported (use mod_inverse)")
    result = 1 % mod
    base %= mod
    for bit in bin(exp)[2:]:
        result = (result * result) % mod
        if bit == "1":
            result = (result * base) % mod
    return result


def egcd(a, b):
    """Iterative extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a,b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a, m):
    """Return a^-1 mod m, or raise ValueError when gcd(a, m) != 1."""
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("value has no modular inverse")
    return x % m


def rand_bits(n_bits):
    """Uniformly random integer with up to n_bits bits (OS CSPRNG)."""
    return secrets.randbits(n_bits)


def rand_below(n):
    """Uniformly random integer in [0, n)."""
    return secrets.randbelow(n)


def _miller_rabin_round(n, a, d, s):
    """One Miller-Rabin round with witness a. True = 'probably prime'.

    n - 1 = d * 2^s with d odd.  n passes if a^d == 1 or a^(d*2^r) == -1
    for some 0 <= r < s.
    """
    # Built-in pow() is used here only for speed: thousands of 2048-bit
    # exponentiations are needed during parameter search. It is checked
    # against mod_exp() in the test suite.
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
        return True
    for _ in range(s - 1):
        x = (x * x) % n
        if x == n - 1:
            return True
    return False


def is_probable_prime(n, rounds=None):
    """Probabilistic primality test.

    1. reject small / even numbers and anything divisible by a small prime
    2. one Miller-Rabin round with base 2 (filters nearly all composites)
    3. extra rounds with random bases (default: 5 for >=1024-bit, else 40)
    """
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    if not _miller_rabin_round(n, 2, d, s):
        return False
    if rounds is None:
        rounds = 5 if n.bit_length() >= 1024 else 40
    for _ in range(rounds):
        a = 2 + rand_below(n - 3)          # a in [2, n-2]
        if not _miller_rabin_round(n, a, d, s):
            return False
    return True
