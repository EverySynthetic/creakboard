"""Creakboard stage C: the owner's known-good list. Explicit, per user, never auto-learned.

A file the OWNER writes by hand, naming finding ids they have looked at and accepted:
    {"version": 1, "accepted": [{"id": "<16 hex from the scan output>", "note": "why", "by": "name", "date": "2026-10-09"}]}
Nothing in Creakboard ever writes this file. It is trusted only if it is a regular file (not a symlink), owned by the
user running the scan, not writable by group or others, in a directory that is owned by that user and not writable by
others; otherwise it is IGNORED and the scan says so (an ignored list suppresses nothing). This is a local sign-off,
not cryptography: anything running as the owner can still edit it.

The id binds status + the whole fact, so a thing that changes after it was accepted is a different id and is shown again.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat

from .common import clean, is_reparse, open_read

LIMITS = {"file_bytes": 1_000_000, "entries": 5000, "note": 200}
ID = re.compile(r"^[0-9a-f]{16}$")


def _euid():
    return os.geteuid()


def finding_id(finding):
    fact = finding.get("fact")
    body = {"s": finding.get("status"), "k": finding.get("kind"), "f": fact if isinstance(fact, dict) else {"title": finding.get("title"), "detail": finding.get("detail")}}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()[:16]


def _trusted(path):
    """None if trusted, else a reason word. Checks the file and its directory with lstat (nothing is followed)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    if os.name != "posix":
        if is_reparse(st) or not stat.S_ISREG(st.st_mode):
            return "not_regular_file"
    else:
        if not stat.S_ISREG(st.st_mode):
            return "not_regular_file"
        if st.st_uid != _euid():
            return "not_owned_by_user"
        if st.st_mode & 0o022:
            return "writable_by_others"
        try:
            dst = os.lstat(os.path.dirname(path) or ".")
        except OSError:
            return "unreadable"
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != _euid() or dst.st_mode & 0o022:
            return "directory_not_private"
    if st.st_size > LIMITS["file_bytes"]:
        return "too_large"
    return None


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate")
        d[k] = v
    return d


def load(path):
    """({id: entry}, info). info = {"status": "absent"|"ok"|"ignored", "reason": ..., "entries": n, "invalid": n}."""
    path = os.path.expanduser(str(path))
    why = _trusted(path)
    if why == "absent":
        return {}, {"status": "absent", "entries": 0, "invalid": 0}
    if why:
        return {}, {"status": "ignored", "reason": why, "entries": 0, "invalid": 0}
    fd = None
    try:
        fd = open_read(path)
        data = json.loads(os.read(fd, LIMITS["file_bytes"]).decode("utf-8"), object_pairs_hook=_no_dups)
    except (OSError, ValueError, RecursionError):
        return {}, {"status": "ignored", "reason": "unparseable", "entries": 0, "invalid": 0}
    finally:
        if fd is not None:
            os.close(fd)
    rows = data.get("accepted") if isinstance(data, dict) and data.get("version") == 1 else None
    if not isinstance(rows, list):
        return {}, {"status": "ignored", "reason": "bad_shape", "entries": 0, "invalid": 0}
    out, invalid = {}, 0
    for row in rows[: LIMITS["entries"]]:
        if isinstance(row, dict) and isinstance(row.get("id"), str) and ID.match(row["id"]):
            out[row["id"]] = {"note": clean(row.get("note", ""), LIMITS["note"]), "by": clean(row.get("by", ""), 60), "date": clean(row.get("date", ""), 20)}
        else:
            invalid += 1
    invalid += max(0, len(rows) - LIMITS["entries"])
    return out, {"status": "ok", "entries": len(out), "invalid": invalid}


def apply(findings, accepted, show_all=False):
    """Mark every finding with its id. Accepted ones are dropped from the report unless show_all (then kept, accepted=True)."""
    kept, hidden = [], 0
    for f in findings:
        f["id"] = finding_id(f)
        entry = accepted.get(f["id"])
        if entry is None:
            kept.append(f)
        elif show_all:
            f["accepted"] = True
            f["accepted_note"] = entry["note"]
            kept.append(f)
        else:
            hidden += 1
    return kept, hidden
