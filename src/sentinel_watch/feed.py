"""Creakboard update feed: one small signed file from everysynthetic.org, fetched at most once a day, only when the owner
said yes (config.json {"update_check": true}; the installer asks) or ran `creakboard update-check` themselves.

What goes out: two HTTPS GETs (feed.json and feed.json.sig) with the User-Agent "creakboard" and nothing else: no id, no
version, no machine data. The web host sees the IP address, as with any download.

What is trusted: only a feed whose Ed25519 signature checks out against PUBLIC_KEY (the private key never leaves the
maintainer's machine, so a hacked web server cannot sign one), that is no older than the last feed accepted here (no
rollback), at most MAX_BYTES, and of a known format. Anything else is ignored and the reason is reported.

What it changes: the verified feed is kept in the state folder. Its advisory table is data, never code; advisories uses it
instead of the built-in table only when its serial is newer, and re-checks the signature every time it is read. A newer
Creakboard release is announced (report, page, an optional push to the owner's own ntfy topic); nothing is downloaded or
installed by this module. Standard library only, including the signature check (RFC 8032, verify only).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
import urllib.error
import urllib.request

from . import __version__
from .common import nt_regular

FEED_URL = "https://everysynthetic.org/creakboard/feed/feed.json"
SIG_URL = FEED_URL + ".sig"
INSTALL = "curl -fsSL https://everysynthetic.org/creakboard/install.sh | sh"
# Every Synthetic's feed key, made 2026-10-22. The private half is kept on the maintainer's machine, never on the web server.
PUBLIC_KEY = bytes.fromhex("141dbbcfeba3cdb5aecb9b9e3c825004dcdfe3ef85bdac1d957927b7f35a0ad2")
MAX_BYTES = 256 * 1024
TIMEOUT = 10
CHECK_EVERY = 24 * 3600
PAID_EVERY = 12 * 3600          # paid: twice a day (the feed is rebuilt 06:30 and 18:30)
PAID_REASONS = ("bad_key", "bad_install", "inactive", "revoked", "expired", "seats_full", "rate_limited",
                "feed_unavailable")
FORMAT = 1
FEED, SIG, STATE = "feed.json", "feed.json.sig", "feed_state.json"
SETTING = "update_check"
VERSION_RE = re.compile(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
SIG_RE = re.compile(rb"^[0-9a-f]{128}\s*$")


# ------------------------------------------------------------------ Ed25519 verify (RFC 8032, section 6 reference)
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _same(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _point(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def verify(public, message, signature):
    """True only for a valid Ed25519 signature of message under the 32-byte public key."""
    if not isinstance(public, bytes) or not isinstance(signature, bytes) or len(public) != 32 or len(signature) != 64:
        return False
    a = _point(public)
    r = _point(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    return _same(_mul(s, _G), _add(r, _mul(h, a)))


# ------------------------------------------------------------------ the owner's setting
def load_setting(config_path):
    """(True | False, status). Absent means off. The file must be the owner's alone, like the other config readers."""
    path = os.path.expanduser(str(config_path))
    if not os.path.lexists(path):
        return False, "absent"
    try:
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, 4096):
                return False, "untrusted_file"
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 4096:
            return False, "untrusted_file"
        with open(path, "rb") as f:
            data = json.loads(f.read(4097).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False, "corrupt"
    if not isinstance(data, dict) or SETTING not in data:
        return False, "absent"
    if not isinstance(data[SETTING], bool):
        return False, "bad_value"
    return data[SETTING], "ok"


def save_setting(config_path, on):
    """Set update_check in config.json, keeping every other key. Refuses to overwrite a file it cannot read as JSON."""
    path = os.path.expanduser(str(config_path))
    data = {}
    if os.path.lexists(path):
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, 4096):
                return "untrusted_file"
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            return "untrusted_file"
        try:
            with open(path, "rb") as f:
                data = json.loads(f.read(4097).decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            return "corrupt"
        if not isinstance(data, dict):
            return "corrupt"
    data[SETTING] = bool(on)
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    _write(path, json.dumps(data, indent=2, sort_keys=True).encode() + b"\n")
    return "ok"


# ------------------------------------------------------------------ state folder
def _write(path, data):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".feed-", suffix=".tmp")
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


def _read(path, limit=MAX_BYTES):
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with open(path, "rb") as f:
            return f.read(limit + 1)
    except OSError:
        return None


def _serial(value):
    """A stored serial as an int; anything odd (a corrupt state file) counts as 0, never an exception (Argon F-10)."""
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def load_state(state):
    raw = _read(os.path.join(state, STATE), 65536)
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        data = {}
    return data if isinstance(data, dict) else {}


def _save_state(state, data):
    os.makedirs(state, mode=0o700, exist_ok=True)
    _write(os.path.join(state, STATE), json.dumps(data, sort_keys=True).encode())


# ------------------------------------------------------------------ what a feed must look like
def _ver(text):
    m = VERSION_RE.match(str(text or ""))
    return tuple(int(x) for x in m.groups()) if m else None


def parse(feed_bytes, sig_bytes, public=None):
    """(feed dict, None) or (None, reason). The signature is checked over the exact bytes, before anything is parsed."""
    key = PUBLIC_KEY if public is None else public
    if not key:
        return None, "no_key"
    if not isinstance(feed_bytes, bytes) or len(feed_bytes) > MAX_BYTES:
        return None, "too_large"
    if not isinstance(sig_bytes, bytes) or not SIG_RE.match(sig_bytes):
        return None, "bad_signature"
    if not verify(key, feed_bytes, bytes.fromhex(sig_bytes.strip().decode())):
        return None, "bad_signature"
    try:
        feed = json.loads(feed_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "bad_feed"
    if not isinstance(feed, dict) or feed.get("format") != FORMAT:
        return None, "bad_feed"
    serial = feed.get("serial")
    if not isinstance(serial, int) or isinstance(serial, bool) or serial <= 0:
        return None, "bad_feed"
    app = feed.get("app")
    if not isinstance(app, dict) or _ver(app.get("latest")) is None:
        return None, "bad_feed"
    table = feed.get("advisories")
    if table is not None:
        from . import advisories
        if advisories.check_table(table) is None:
            return None, "bad_feed"
    return feed, None


# ------------------------------------------------------------------ fetching
def feed_urls():
    """FEED_URL and SIG_URL, or a mirror/test copy named in CREAKBOARD_FEED_BASE (https, or http on this computer only).
    The signature check is the same either way, so a different address cannot change what is trusted."""
    base = os.environ.get("CREAKBOARD_FEED_BASE", "").rstrip("/")
    if base.startswith("https://") or base.startswith(("http://127.0.0.1:", "http://localhost:")):
        return base + "/feed.json", base + "/feed.json.sig"
    return FEED_URL, SIG_URL


def _url_ok(url):
    from . import licence
    return (url.startswith("https://everysynthetic.org/") or url in feed_urls() or url in licence.paid_urls()
            or url == licence.seat_url())


class Refused(Exception):
    """The licence server said no (401/402/429/503). reason is one of PAID_REASONS or http_<code>."""
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _refusal(err):
    try:
        data = json.loads(err.read(1024).decode("utf-8"))
        why = data.get("reason") if isinstance(data, dict) else None
    except (OSError, ValueError, UnicodeDecodeError, RecursionError, AttributeError):
        why = None
    return why if why in PAID_REASONS else f"http_{int(getattr(err, 'code', 0) or 0)}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect is refused, not followed
        return None


def default_fetch(url, headers=None, data=None):
    """bytes or raises. HTTPS only, no redirects, User-Agent "creakboard", capped. Without a licence no other header is
    sent. With one (headers), the key and install id go ONLY to the licence server's own paid addresses. A body (data,
    a POST) goes only to the shop-seat address, and only with the key."""
    if not _url_ok(url):
        raise ValueError("refused_url")
    h = {"User-Agent": "creakboard", "Accept": "*/*"}
    if data is not None:
        from . import licence
        if not headers or url != licence.seat_url():
            raise ValueError("refused_url")       # the only POST Creakboard makes is a shop asking for a seat
        h["Content-Type"] = "application/json"
    if headers:
        from . import licence
        if url not in licence.paid_urls() and url != licence.seat_url():
            raise ValueError("refused_url")       # never hand the key to any other address
        h.update(headers)
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers=h, data=data, method="POST" if data is not None else "GET")
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        if headers and e.code in (401, 402, 429, 503):
            raise Refused(_refusal(e))
        raise
    with resp:
        if resp.status != 200:
            raise ValueError("http_status")
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("too_large")
    return data


def check(state, config_path, force=False, fetch=None, now=None, public=None):
    """Fetch and verify the feed when the owner allowed it (or force: the owner typed `creakboard update-check`) and it was
    not checked in the last day. Never raises. Returns {"status", ...}; status is one of ok, off, recent, fetch_failed,
    too_large, bad_signature, bad_feed, older, no_key."""
    now = time.time() if now is None else now
    on, why = load_setting(config_path)
    if not on and not force:
        return {"status": "off", "setting": why}
    from . import licence
    lic, lic_why = licence.load(state)
    st = load_state(state)
    last = st.get("last_check")
    every = PAID_EVERY if lic else CHECK_EVERY
    if not force and isinstance(last, (int, float)) and 0 <= now - last < every:
        return {"status": "recent", "last_check": last}
    fetch = fetch or default_fetch
    result = {"last_check": int(now), "licence": lic_why, "paid_status": None}   # source: only when a feed is kept
    tries = []
    if lic:
        fu, su, _ = licence.paid_urls()
        tries.append(("paid", fu, su, licence.headers(lic)))
    tries.append(("free",) + feed_urls() + (None,))
    for source, feed_url, sig_url, hdr in tries:
        try:
            if hdr:
                feed_bytes, sig_bytes = fetch(feed_url, headers=hdr), fetch(sig_url, headers=hdr)
            else:
                feed_bytes, sig_bytes = fetch(feed_url), fetch(sig_url)
        except Refused as e:
            result["paid_status"] = e.reason
            continue
        except Exception:  # offline, DNS, TLS, timeout, refused redirect: the next run tries again
            if hdr:
                result["paid_status"] = "unreachable"
                continue
            result["status"] = "fetch_failed"
            break
        feed, reason = parse(feed_bytes, sig_bytes, public)
        if feed is None:
            result["status"] = reason
            if hdr:
                result["paid_status"] = reason
                continue
        elif feed["serial"] < _serial(st.get("serial")):
            result["status"] = "older"
            if hdr:
                result["paid_status"] = "older"
                continue
        else:
            os.makedirs(state, mode=0o700, exist_ok=True)
            _write(os.path.join(state, FEED), feed_bytes)
            _write(os.path.join(state, SIG), sig_bytes)
            result.update(status="ok", serial=feed["serial"], source=source)
            if hdr:
                result["paid_status"] = "ok"
        break
    merged = dict(st)
    merged.update({k: v for k, v in result.items() if k != "status"})
    merged["last_status"] = result["status"]
    try:
        _save_state(state, merged)
    except OSError:
        result["status_note"] = "state_not_saved"
    return result


def stored(state, public=None):
    """The verified feed kept in the state folder, re-checked now, or None."""
    feed_bytes = _read(os.path.join(state, FEED))
    sig_bytes = _read(os.path.join(state, SIG), 1024)
    if feed_bytes is None or sig_bytes is None:
        return None
    feed, _ = parse(feed_bytes, sig_bytes, public)
    if feed is None or feed["serial"] < _serial(load_state(state).get("serial")):
        return None
    return feed


def summary(state, public=None):
    """What the report and the page say about updates. Plain data; no network."""
    st = load_state(state)
    feed = stored(state, public)
    from . import licence
    out = {"current": __version__, "last_check": st.get("last_check"), "last_status": st.get("last_status") or "never",
           "latest": None, "update_available": False, "install": INSTALL, "table": "built_in", "table_serial": None,
           "licence": licence.load(state)[1], "paid_status": st.get("paid_status"),
           "source": st.get("source") if st.get("source") in ("paid", "free") else None}
    if feed is not None:
        latest = feed["app"]["latest"]
        out["latest"] = latest
        out["update_available"] = _ver(latest) > _ver(__version__) if _ver(__version__) else False
        from . import advisories
        builtin = advisories.load_builtin_table()
        table = feed.get("advisories")
        if table is not None and builtin is not None and table.get("serial", 0) > builtin.get("serial", 0):
            out["table"], out["table_serial"] = "feed", table.get("serial")
    return out


def activate(state, public=None):
    """Make advisories use the feed's table for this process when it is verified and newer than the built-in one."""
    from . import advisories
    feed = stored(state, public)
    table = feed.get("advisories") if feed else None
    builtin = advisories.load_builtin_table()
    if table is not None and builtin is not None and table.get("serial", 0) > builtin.get("serial", 0):
        advisories.FEED_TABLE = table
        return True
    advisories.FEED_TABLE = None
    return False


def notify_update(state, notify_config, sender=None, public=None):
    """Push "a newer Creakboard is out" once per version to the owner's own ntfy topic, if they configured one."""
    info = summary(state, public)
    if not info["update_available"]:
        return {"status": "none"}
    st = load_state(state)
    if st.get("notified_version") == info["latest"]:
        return {"status": "already"}
    from . import notify
    msg = f"Creakboard update: {info['latest']} is out (you have {info['current']}). Update: {INSTALL}"
    got = notify.send_text(notify_config, msg, sender=sender)
    if got.get("status") == "sent":
        st["notified_version"] = info["latest"]
        try:
            _save_state(state, st)
        except OSError:
            pass
    return got


STATUS_KEYS = ("plan", "active", "reason", "seats_used", "seats_max", "expires", "shop_name")


def request_seat(state, label="", fetch=None, now=None):
    """A shop key asks the licence server for a 7-day repair seat for one customer machine (one HTTPS POST, only on
    `creakboard licence seat`). Never raises. Returns {"status": ok|absent|untrusted_file|corrupt|not_a_shop_key|refused|
    unreachable|bad_reply, ...}; ok carries "seat" (a CBS- key to add on the customer machine) and "expires"."""
    from . import licence
    lic, why = licence.load(state)
    if lic is None:
        return {"status": why}
    if not lic["key"].startswith("CB1-") or licence.stated(lic["key"]).get("plan") != "shop":
        return {"status": "not_a_shop_key"}
    label = re.sub(r"[^\w .,'#/-]", "", str(label or ""))[:60]
    fetch = fetch or default_fetch
    try:
        raw = fetch(licence.seat_url(), headers=licence.headers(lic),
                    data=json.dumps({"label": label}).encode("utf-8"))
    except Refused as e:
        return {"status": "refused", "reason": e.reason}
    except Exception:
        return {"status": "unreachable"}
    try:
        reply = json.loads(raw[:8192].decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {"status": "bad_reply"}
    if not isinstance(reply, dict):
        return {"status": "bad_reply"}
    seat, expires = reply.get("seat"), reply.get("expires")
    t = time.time() if now is None else now
    if (not isinstance(seat, str) or not licence.SEAT_RE.match(seat) or isinstance(expires, bool)
            or not isinstance(expires, int) or not t < expires <= t + 8 * 86400):
        return {"status": "bad_reply"}
    return {"status": "ok", "seat": seat, "expires": expires, "label": label}


def licence_status(state, fetch=None):
    """Ask the licence server about this install's key (one HTTPS GET, only on `creakboard licence status`). Never raises.
    Returns {"status": ok|absent|untrusted_file|corrupt|refused|unreachable|bad_reply, ...the server's own fields}."""
    from . import licence
    lic, why = licence.load(state)
    if lic is None:
        return {"status": why}
    fetch = fetch or default_fetch
    try:
        raw = fetch(licence.paid_urls()[2], headers=licence.headers(lic))
    except Refused as e:
        return {"status": "refused", "active": False, "reason": e.reason}
    except Exception:
        return {"status": "unreachable"}
    try:
        data = json.loads(raw[:4096].decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {"status": "bad_reply"}
    if not isinstance(data, dict) or not isinstance(data.get("active"), bool):
        return {"status": "bad_reply"}
    out = {"status": "ok"}
    for k in STATUS_KEYS:
        v = data.get(k)
        if v is None or isinstance(v, bool) or isinstance(v, int) or (isinstance(v, str) and len(v) <= 120):
            out[k] = v
    return out
