"""Tell a key made on this machine, or on the owner's list, from one Creakboard does not recognize.

Local only. Never opens a private key file. A match never silences a finding; it only explains it.
Nothing here is sent anywhere.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import time

from .common import CAPS, clean, is_reparse, list_dir, open_read, read_text
from .collectors import _parse_key_line

PUB_BYTES = CAPS["text_bytes"]
LIST_BYTES = 65536
LIST_LINES = 500
NOTE_CHARS = 64
SEEN_BYTES = 65536
ORIGINS = ("made_here", "other_user", "on_your_list", "not_recognized")
_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/_-]{43}$")
_PRIVATE_BASENAMES = (
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "id_ecdsa_sk", "id_ed25519_sk", "identity",
)
_PRIVATE_EXT = (".pem", ".key", ".ppk")


def machine_homes(root):
    """[(user, rel)] for this scan: Windows Users\\, otherwise passwd and home/."""
    if os.name == "nt":
        from . import winwatch
        return winwatch.windows_homes(root)[0]
    from .common import homes
    return homes(root)


def pubs_on_machine(root, homes=None):
    """fingerprint -> [(user, relative path), ...] of readable *.pub files. Never opens any other name."""
    out = {}
    for user, home in (homes if homes is not None else machine_homes(root)):
        rel = f"{home}/.ssh"
        st, entries = list_dir(root, rel)
        if st != "ok":
            continue
        for n, is_link, is_dir in entries:
            if is_dir or is_link:
                continue
            if not n.endswith(".pub"):
                continue
            path = f"{rel}/{n}"
            s2, text = read_text(root, path, PUB_BYTES)
            if s2 != "ok" or not text:
                continue
            for line in text.splitlines()[: CAPS["items_per_source"]]:
                parsed = _parse_key_line(line)
                if not parsed:
                    continue
                fp = parsed.get("fingerprint")
                if fp and fp != "unparsable":
                    rec = (user, path)
                    bucket = out.setdefault(fp, [])
                    if rec not in bucket:
                        bucket.append(rec)
    return out


def parse_item(line, note=""):
    """One list line or pasted item -> (fingerprint, note) or None. Note argument wins over a trailing label."""
    s = str(line or "").strip()
    if not s or s.lstrip().startswith("#"):
        return None
    forced = clean(note, NOTE_CHARS).strip() if note else ""
    if s.startswith("SHA256:"):
        parts = s.split(None, 1)
        fp = parts[0]
        if not _FP_RE.match(fp):
            return None
        label = forced or (clean(parts[1], NOTE_CHARS).strip() if len(parts) > 1 else "")
        return fp, label
    parsed = _parse_key_line(s)
    if not parsed:
        return None
    fp = parsed.get("fingerprint")
    if not fp or fp == "unparsable":
        return None
    label = forced or clean(parsed.get("comment") or "", NOTE_CHARS).strip()
    return fp, label


def _parent_symlink(path):
    parent = os.path.dirname(os.path.abspath(path))
    if not parent:
        return False
    try:
        st = os.lstat(parent)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or is_reparse(st)


def _regular_file(path, limit):
    """(ok, bytes) | (None, reason). No symlink follow. Regular files only. fstat after open."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, "absent"
    if stat.S_ISLNK(st.st_mode) or is_reparse(st):
        return None, "symlink"
    if not stat.S_ISREG(st.st_mode):
        return None, "not_regular"
    if st.st_size > limit:
        return None, "too_large"
    if _parent_symlink(path):
        return None, "symlink"
    fd = None
    try:
        fd = open_read(path)
        st2 = os.fstat(fd)
        if not stat.S_ISREG(st2.st_mode):
            return None, "not_regular"
        if st2.st_size > limit:
            return None, "too_large"
        if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino):
            return None, "replaced"
        data = os.read(fd, limit)
    except OSError:
        return None, "unreadable"
    finally:
        if fd is not None:
            os.close(fd)
    return data, "ok"


def load_my_keys(path):
    """fingerprint -> note. Empty dict if missing, unreadable, a symlink, or corrupt."""
    data, why = _regular_file(path, LIST_BYTES)
    if data is None:
        return {}
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return {}
    out = {}
    for i, line in enumerate(text.splitlines()):
        if i >= LIST_LINES:
            break
        got = parse_item(line)
        if got and got[0] not in out:
            out[got[0]] = got[1]
    return out


def _write_lines(path, lines):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".my_keys-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("".join(lines))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _private_filename(path):
    """True for names that are private keys (id_ed25519, *.pem, *.ppk, ...). *.pub is never this."""
    base = os.path.basename(str(path))
    low = base.lower()
    if low.endswith(".pub"):
        return False
    if any(low.endswith(ext) for ext in _PRIVATE_EXT):
        return True
    for n in _PRIVATE_BASENAMES:
        if low == n or low.startswith(n + "_") or low.startswith(n + "."):
            return True
    return False


def _private_marker(data):
    head = data.decode("utf-8", "replace").upper()
    return "PRIVATE KEY" in head or "BEGIN OPENSSH PRIVATE" in head or "PUTTY-USER-KEY-FILE" in head


def add_item(path, item, note=""):
    """Add one fingerprint from a .pub file, a public-key line, or a SHA256: fingerprint.
    Returns ((fp, note), None) or (None, reason). Never stores a private key."""
    raw = str(item or "").strip()
    if not raw:
        return None, "empty"
    expanded = os.path.expanduser(raw)
    if os.path.lexists(expanded):
        if _private_filename(expanded):
            return None, "private_key"
        data, why = _regular_file(expanded, PUB_BYTES)
        if data is None:
            return None, why
        if _private_marker(data):
            return None, "private_key"
        if not expanded.endswith(".pub") and b"ssh-" not in data and b"ecdsa-" not in data and b"SHA256:" not in data:
            return None, "not_a_public_key"
        listed = load_my_keys(path)
        added = None
        for line in data.decode("utf-8", "replace").splitlines():
            got = parse_item(line, note)
            if not got:
                continue
            listed[got[0]] = got[1]
            added = got
        if added is None:
            return None, "no_public_key"
        _write_lines(path, [f"{fp}" + (f" {n}" if n else "") + "\n" for fp, n in listed.items()])
        return added, None
    got = parse_item(raw, note)
    if got is None:
        return None, "not_a_public_key"
    listed = load_my_keys(path)
    listed[got[0]] = got[1]
    _write_lines(path, [f"{fp}" + (f" {n}" if n else "") + "\n" for fp, n in listed.items()])
    return got, None


def classify(fingerprint, pubs, listed, user=""):
    """made_here is the same user's ~/.ssh *.pub. Another local user's .pub is other_user.
    A match never drops a finding."""
    fp = str(fingerprint or "")
    if fp in pubs:
        hits = list(pubs.get(fp) or [])
        same = [p for u, p in hits if u == user]
        if same:
            return {"origin": "made_here", "origin_file": clean(same[0], 200),
                    "origin_note": "", "origin_user": user}
        if hits:
            u, p = hits[0]
            return {"origin": "other_user", "origin_file": clean(p, 200),
                    "origin_note": "", "origin_user": u}
    if fp in listed:
        return {"origin": "on_your_list", "origin_file": "",
                "origin_note": str(listed.get(fp) or ""), "origin_user": ""}
    return {"origin": "not_recognized", "origin_file": "", "origin_note": "", "origin_user": ""}


def sentence(origin, origin_file="", origin_note="", first_seen=None, since_watching=False, origin_user=""):
    if origin == "made_here":
        return f"This key matches {origin_file} on this machine. That file can be added like the key itself, so it counts only if you made it."
    if origin == "other_user":
        who = str(origin_user or "").strip() or "another user"
        return f"This key matches {who}'s key on this machine."
    if origin == "on_your_list":
        if origin_note:
            return f"This key is on your own list of keys ({origin_note})."
        return "This key is on your own list of keys."
    when = ""
    if isinstance(first_seen, (int, float)) and first_seen > 0:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(first_seen))
    datebit = when or "this scan"
    if since_watching:
        lead = f"Creakboard has seen this key since it started watching on {datebit}."
    else:
        lead = f"Creakboard first saw this key on {datebit}."
    return (lead + " It wasn't made on this machine and isn't on your list. "
            "If you don't know where it came from, find out before you trust it.")


def options_sentence(options):
    opt = str(options or "").strip()
    if not opt:
        return ""
    if "command=" in opt:
        return f"It is set to run a specific command when someone uses it ({clean(opt, 160)})."
    return f"It has extra SSH options: {clean(opt, 160)}."


def _keys_from_obj(obj):
    out = {}
    if not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        if isinstance(k, str) and isinstance(v, (int, float)) and v > 0:
            out[k] = int(v)
    return out


def load_seen(path):
    """{"watching_since": unix or None, "keys": {user|fp: unix}}. Old flat {fp: unix} files still load."""
    empty = {"watching_since": None, "keys": {}}
    data, why = _regular_file(path, SEEN_BYTES)
    if data is None:
        return empty
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeError):
        return empty
    if not isinstance(obj, dict):
        return empty
    if isinstance(obj.get("keys"), dict):
        keys = _keys_from_obj(obj["keys"])
        ws = obj.get("watching_since")
        watching_since = int(ws) if isinstance(ws, (int, float)) and ws > 0 else None
        return {"watching_since": watching_since, "keys": keys}
    keys = _keys_from_obj({k: v for k, v in obj.items() if k not in ("watching_since", "keys")})
    return {"watching_since": min(keys.values()) if keys else None, "keys": keys}


def save_seen(path, seen):
    d = os.path.dirname(path) or "."
    payload = {"watching_since": seen.get("watching_since"), "keys": seen.get("keys") or {}}
    try:
        os.makedirs(d, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".ssh-seen-", suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump(payload, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        pass


def annotate_findings(findings, root, my_keys_path, seen_path, now=None, homes=None, persist=False):
    """Fill origin / origin_text / first_seen on ssh_key findings. Never removes a finding.
    persist=True writes seen_path for run/baseline/report (Check now). scan/check stay read-only."""
    now = int(time.time()) if now is None else int(now)
    pubs = pubs_on_machine(root, homes=homes)
    listed = load_my_keys(my_keys_path)
    meta = load_seen(seen_path)
    seen = meta["keys"]
    watching_since = meta["watching_since"]
    dirty = False
    rows = []
    for f in findings:
        if not isinstance(f, dict) or f.get("kind") != "ssh_key":
            continue
        fact = f.get("fact") if isinstance(f.get("fact"), dict) else {}
        fp = str(fact.get("fingerprint") or "")
        if not _FP_RE.match(fp):
            continue
        user = str(fact.get("user") or "")
        key = f"{user}|{fp}"
        if key not in seen:
            seen[key] = now
            dirty = True
        rows.append((f, fact, fp, seen[key], user))
    if persist and watching_since is None:
        watching_since = now
        dirty = True
    for f, fact, fp, first, user in rows:
        got = classify(fp, pubs, listed, user=user)
        since_watching = watching_since is not None and first == watching_since
        f["origin"] = got["origin"]
        f["origin_file"] = got["origin_file"]
        f["origin_note"] = got["origin_note"]
        f["first_seen"] = first
        f["origin_text"] = sentence(got["origin"], origin_file=got["origin_file"],
                                    origin_note=got["origin_note"], first_seen=first,
                                    since_watching=since_watching,
                                    origin_user=got.get("origin_user") or "")
        f["options_text"] = options_sentence(fact.get("options") or "")
    if persist and dirty:
        save_seen(seen_path, {"watching_since": watching_since, "keys": seen})
    return findings


def cli(a, path):
    """creakboard keys add|list. Local file only."""
    if a.action == "list":
        listed = load_my_keys(path)
        if not listed:
            print("no keys on your list (creakboard keys add FILE-OR-LINE [--note NAME])")
            return 0
        for fp, note in listed.items():
            print(fp + (f"  {note}" if note else ""))
        return 0
    if not getattr(a, "item", None):
        print("creakboard: keys add needs a .pub file, a public-key line, or a SHA256 fingerprint", file=sys.stderr)
        return 2
    got, why = add_item(path, a.item, getattr(a, "note", "") or "")
    if got is None:
        print(f"creakboard: not added: {why}", file=sys.stderr)
        return 2
    fp, note = got
    print(f"added {fp}" + (f" ({note})" if note else "") + f" to {path}")
    print("Nothing was sent. This list stays on this computer.")
    return 0
