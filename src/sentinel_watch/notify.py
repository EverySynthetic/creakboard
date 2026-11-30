"""Creakboard stage D: optional push (ntfy) when NEW findings reach the alert threshold. Off unless the owner writes a config.

Config ~/.config/creakboard/notify.json (the owner writes it; Creakboard never does):
    {"url": "https://ntfy.sh/your-private-topic", "token_file": "/path/to/file/holding/the/token"}   (token_file optional)
Rules: https only, except plain http to loopback or a private-network IP literal (a self-hosted ntfy on your LAN). The message
carries only counts, the top severity word and finding ids: never titles, paths, evidence or secrets, because the ntfy server
may not be yours. The token is read from the file, sent as a Bearer header and never printed, logged or returned. A finding id is
pushed once; a state file in the Creakboard state dir (mode 600) remembers which, so a timer does not repeat the same alert.
The sender is injectable so tests never touch the network.
"""
from __future__ import annotations

import ipaddress
import json
import os
import stat
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from .common import clean, nt_regular

LIMITS = {"config_bytes": 4096, "token_bytes": 512, "message": 400, "remembered": 500, "timeout": 10}
SEEN = "notified.json"


def _loopback_or_private(host):
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def _read_small(path, limit):
    """Text of a regular file we own (no symlink), at most limit bytes, else None."""
    try:
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, limit):
                return None
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > limit:
            return None
        with open(path, "rb") as f:
            data = f.read(limit + 1)
        return data.decode("utf-8") if len(data) <= limit else None
    except (OSError, UnicodeDecodeError):
        return None


def load_config(path):
    """(config or None, status): status is 'absent', 'ok', or a reason word. A bad config means no push, never a guess."""
    path = os.path.expanduser(path)
    if not os.path.lexists(path):
        return None, "absent"
    text = _read_small(path, LIMITS["config_bytes"])
    if text is None:
        return None, "untrusted_file"  # symlink, not ours, group/other-accessible, too big, or unreadable
    try:
        cfg = json.loads(text)
    except ValueError:
        return None, "corrupt"
    url = cfg.get("url") if isinstance(cfg, dict) else None
    if not isinstance(url, str):
        return None, "invalid_url"
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    if u.username or u.password or not host or not u.path.strip("/"):
        return None, "invalid_url"
    if not (u.scheme == "https" or (u.scheme == "http" and _loopback_or_private(host))):
        return None, "insecure_url"
    tf = cfg.get("token_file")
    if tf is not None and not isinstance(tf, str):
        return None, "invalid_token_file"
    return {"url": url, "token_file": os.path.expanduser(tf) if tf else None}, "ok"


def _token(cfg):
    if not cfg.get("token_file"):
        return None
    t = _read_small(cfg["token_file"], LIMITS["token_bytes"])
    return t.strip() if t and t.strip() and "\n" not in t.strip() else None


def message_for(report, new_ids):
    """The only text that ever leaves the machine. Counts, a severity word, ids."""
    top = next((r["severity_label"] for r in report["findings"] if r["id"] in new_ids), "high")
    n = len(new_ids)
    return clean(f"{n} new finding(s) at or above {report['alert_threshold']}, highest {top}. ids: {' '.join(sorted(new_ids)[:10])}. "
                 "Run: creakboard report", LIMITS["message"])


def _seen(state):
    try:
        d = json.loads((Path(state) / SEEN).read_text())
        ids = d.get("ids") if isinstance(d, dict) else None
        return [x for x in ids if isinstance(x, str)] if isinstance(ids, list) else []
    except (OSError, ValueError):
        return []


def _remember(state, ids):
    d = Path(state)
    fd, tmp = tempfile.mkstemp(dir=str(d), prefix=".notified-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"ids": ids[-LIMITS["remembered"]:]}, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, d / SEEN)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _post(cfg, message, token):
    req = urllib.request.Request(cfg["url"], data=message.encode("utf-8"), method="POST",
                                 headers={"Title": "Creakboard", "Priority": "high", "Tags": "warning"})
    if token:
        req.add_unredirected_header("Authorization", "Bearer " + token)   # a redirect never carries the token on
    with urllib.request.urlopen(req, timeout=LIMITS["timeout"]) as r:  # nosec: scheme and host checked in load_config
        return 200 <= r.status < 300


def notify_new(report, state, config_path, sender=None):
    """Push only finding ids not pushed before. Returns {'status': ..., 'new': n}. Ids are remembered only after a successful send,
    so a failed push is retried next run. Never raises; the returned status never contains the URL or the token."""
    sender = _post if sender is None else sender
    cfg, status = load_config(config_path)
    if cfg is None:
        return {"status": "off" if status == "absent" else "config_" + status, "new": 0}
    if report.get("status") != "changes_found":
        return {"status": "nothing_to_send", "new": 0}
    seen_list = _seen(state)
    seen = set(seen_list)
    new = [i for i in report.get("alert_ids", []) if isinstance(i, str) and i not in seen]
    if not new:
        return {"status": "nothing_new", "new": 0}
    try:
        ok = sender(cfg, message_for(report, set(new)), _token(cfg))
    except Exception:  # network, DNS, TLS, HTTP errors: say 'failed', never echo the exception (it can hold the URL)
        ok = False
    if not ok:
        return {"status": "send_failed", "new": len(new)}
    try:
        _remember(state, seen_list + new)
    except OSError:
        return {"status": "sent_not_remembered", "new": len(new)}
    return {"status": "sent", "new": len(new)}


def send_text(config_path, message, sender=None):
    """One plain message to the owner's own ntfy topic (used for "a newer Creakboard is out"). Same config, checks and
    silence about the URL and token as notify_new. Never raises."""
    sender = _post if sender is None else sender
    cfg, status = load_config(config_path)
    if cfg is None:
        return {"status": "off" if status == "absent" else "config_" + status}
    try:
        ok = sender(cfg, clean(message, LIMITS["message"]), _token(cfg))
    except Exception:
        ok = False
    return {"status": "sent" if ok else "send_failed"}
