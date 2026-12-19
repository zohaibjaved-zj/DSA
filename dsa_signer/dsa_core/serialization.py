"""
serialization.py - JSON formats for keys and signatures (all integers in hex).

  .dsapub  {"format":"dsa-public-key","alg":"DSA-2048-256-SHA256","p","q","g","y"}
  .dsasig  {"format":"dsa-signature","alg":...,"r","s","data_sha256","key_fingerprint"}
  keys.json (private, app-private storage only) adds "x"
"""
import hashlib
import json

ALG = "DSA-2048-256-SHA256"


class FormatError(ValueError):
    """Raised for malformed key / signature files."""


def _hex(n):
    return format(n, "x")


def _int(d, name):
    try:
        v = d[name]
        if not isinstance(v, str) or not v:
            raise ValueError
        return int(v, 16)
    except (KeyError, ValueError, TypeError):
        raise FormatError("missing or invalid field: %s" % name)


def _loads(text, expected_format):
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        raise FormatError("file is not valid JSON")
    if not isinstance(d, dict) or d.get("format") != expected_format:
        raise FormatError("wrong file type (expected %s)" % expected_format)
    if d.get("alg") != ALG:
        raise FormatError("unsupported algorithm: %s" % d.get("alg"))
    return d


def fingerprint(params, y):
    """Short identifier of a public key: SHA-256 over p||q||g||y (hex)."""
    blob = "|".join(_hex(v) for v in (params["p"], params["q"], params["g"], y))
    return hashlib.sha256(blob.encode()).hexdigest()


def fingerprint_pretty(fp):
    """First 16 hex chars in groups of 4, e.g. 'a1b2 c3d4 e5f6 0718'."""
    return " ".join(fp[i:i + 4] for i in range(0, 16, 4))


# ----------------------------------------------------------------- public key
def public_key_to_json(params, y):
    return json.dumps({"format": "dsa-public-key", "alg": ALG,
                       "p": _hex(params["p"]), "q": _hex(params["q"]),
                       "g": _hex(params["g"]), "y": _hex(y)}, indent=1)


def public_key_from_json(text):
    d = _loads(text, "dsa-public-key")
    params = {"p": _int(d, "p"), "q": _int(d, "q"), "g": _int(d, "g")}
    return params, _int(d, "y")


# ------------------------------------------------------------------ signature
def signature_to_json(r, s, data_digest, key_fp):
    return json.dumps({"format": "dsa-signature", "alg": ALG,
                       "r": _hex(r), "s": _hex(s),
                       "data_sha256": data_digest.hex(),
                       "key_fingerprint": key_fp}, indent=1)


def signature_from_json(text):
    d = _loads(text, "dsa-signature")
    return {"r": _int(d, "r"), "s": _int(d, "s"),
            "data_sha256": str(d.get("data_sha256", "")),
            "key_fingerprint": str(d.get("key_fingerprint", ""))}


# ---------------------------------------------------------------- private key
def keypair_to_json(params, x, y):
    return json.dumps({"format": "dsa-keypair", "alg": ALG,
                       "p": _hex(params["p"]), "q": _hex(params["q"]),
                       "g": _hex(params["g"]), "x": _hex(x), "y": _hex(y)})


def keypair_from_json(text):
    d = _loads(text, "dsa-keypair")
    params = {"p": _int(d, "p"), "q": _int(d, "q"), "g": _int(d, "g")}
    return params, _int(d, "x"), _int(d, "y")
