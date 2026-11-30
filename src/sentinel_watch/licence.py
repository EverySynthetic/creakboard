"""Creakboard paid-tier licence: the key the owner pasted in, kept in the state folder (licence.json, mode 600).

What it is for: with a key, the update check asks Every Synthetic's licence server for the PAID feed (every advisory,
checked twice a day) instead of the free one (actively-exploited holes the same day, everything else 30 days later).
Both feeds are signed by the same offline key and checked by the same code in feed.py, so a key buys sooner data, never
a different trust rule: the server cannot sign anything and a stolen key cannot forge a table.

What goes out with a key: the key itself and a random install id (made here once, 32 hex; not a hardware fingerprint),
only to PAID_BASE over HTTPS, only during an update check the owner already turned on, or `creakboard licence status`.
The install id lets the server count machines against the plan's seats.

The key's contents (email, plan, shop) are shown as the key states them; the server decides whether the key is active.
Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import tempfile

from .common import nt_regular

FILE = "licence.json"
PAID_BASE = "https://everysynthetic.org/creakboard/api/v1"
KEY_RE = re.compile(r"^CB[1S]-[A-Za-z0-9_-]{16,2048}\.[A-Za-z0-9_-]{80,90}$")
INSTALL_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_FILE = 8192


def key_ok(key):
    return isinstance(key, str) and KEY_RE.match(key) is not None


def paid_base():
    """PAID_BASE, or a test/mirror base in CREAKBOARD_PAID_BASE (https, or http on this computer only)."""
    base = os.environ.get("CREAKBOARD_PAID_BASE", "").rstrip("/")
    if base.startswith("https://") or base.startswith(("http://127.0.0.1:", "http://localhost:")):
        return base
    return PAID_BASE


def paid_urls():
    b = paid_base()
    return b + "/feed.json", b + "/feed.json.sig", b + "/status"


def seat_url():
    """Where a shop key asks for a 7-day repair seat (`creakboard licence seat`). The only address that takes a POST."""
    return paid_base() + "/shop-seat"


SEAT_RE = re.compile(r"^CBS-[A-Za-z0-9_-]{16,2048}\.[A-Za-z0-9_-]{80,90}\Z")


def load(state):
    """(licence dict, status). status: absent, ok, untrusted_file, corrupt. A file anyone else could write is refused."""
    path = os.path.join(state, FILE)
    if not os.path.lexists(path):
        return None, "absent"
    try:
        st = os.lstat(path)
        if os.name != "posix":   # Windows: no owner uid or mode bits to check; refuse reparse points and odd files
            if not nt_regular(st, MAX_FILE):
                return None, "untrusted_file"
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > MAX_FILE:
            return None, "untrusted_file"
        with open(path, "rb") as f:
            data = json.loads(f.read(MAX_FILE + 1).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None, "corrupt"
    if not isinstance(data, dict) or not key_ok(data.get("key")) or not INSTALL_RE.match(str(data.get("install_id", ""))):
        return None, "corrupt"
    return data, "ok"


def _write(path, data):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".licence-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save(state, key):
    """Store a key. Keeps the install id if there is one (a new key on the same machine is the same seat)."""
    key = (key or "").strip()
    if not key_ok(key):
        return "bad_key"
    old, why = load(state)
    if why == "untrusted_file":
        return "untrusted_file"
    install = old["install_id"] if old else secrets.token_hex(16)
    os.makedirs(state, mode=0o700, exist_ok=True)
    _write(os.path.join(state, FILE), json.dumps({"key": key, "install_id": install}, sort_keys=True).encode() + b"\n")
    return "ok"


def remove(state):
    path = os.path.join(state, FILE)
    if not os.path.lexists(path):
        return "absent"
    os.unlink(path)
    return "ok"


def headers(lic):
    """The two headers the paid endpoints need. Only feed.py's paid fetch sends them, and only to paid_urls()."""
    return {"Authorization": "Bearer " + lic["key"], "X-Creakboard-Install": lic["install_id"]}


def stated(key):
    """What the key says about itself (not verified here; the server decides): plan, email, shop, seat expiry."""
    import base64
    try:
        body = key.split("-", 1)[1].split(".", 1)[0]
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8"))
    except (ValueError, IndexError, UnicodeDecodeError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for k in ("plan", "email", "shop", "expires"):
        v = data.get(k)
        if isinstance(v, (str, int)) and not isinstance(v, bool):
            out[k] = v if isinstance(v, int) else v[:120]
    out["kind"] = "shop seat" if key.startswith("CBS-") else "key"
    return out


def mask(key):
    """A key as it may be printed: the prefix and the last 6 characters."""
    return key[:4] + "…" + key[-6:] if key_ok(key) else "?"
