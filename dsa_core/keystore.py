"""keystore.py - saves the user's key pair in the app's PRIVATE directory only."""
import os

from .serialization import keypair_from_json, keypair_to_json

FILENAME = "keypair.json"


def _path(folder):
    return os.path.join(folder, FILENAME)


def save_keypair(folder, params, x, y):
    os.makedirs(folder, exist_ok=True)
    tmp = _path(folder) + ".tmp"
    with open(tmp, "w") as f:
        f.write(keypair_to_json(params, x, y))
    try:
        os.chmod(tmp, 0o600)            # owner-only where the OS supports it
    except OSError:
        pass
    os.replace(tmp, _path(folder))      # atomic: never leaves a half-written key


def load_keypair(folder):
    """Return (params, x, y) or None if no key exists / file is unreadable."""
    try:
        with open(_path(folder)) as f:
            return keypair_from_json(f.read())
    except (OSError, ValueError):
        return None


def delete_keypair(folder):
    try:
        os.remove(_path(folder))
        return True
    except OSError:
        return False
