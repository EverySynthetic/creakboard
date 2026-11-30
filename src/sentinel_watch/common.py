"""Shared safety helpers for the Creakboard scanner (stage A). Standard library only.

Everything the scanner reads from a machine is DATA from a possibly hostile machine: sanitise it, cap it, never execute it,
never follow a symlink out of the tree. Nothing here writes anywhere.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat

try:
    import pwd
except ImportError:  # Windows has no pwd
    pwd = None

# one place for every cap (each is tested)
CAPS = {"items_per_source": 500, "text_bytes": 4096, "field_chars": 512, "name_chars": 128, "homes": 200}
# /etc/passwd on a container host can be thousands of lines; 64 KiB / 500 lines was a silent drop (RW-17).
PASSWD_LINES = 20000
PASSWD_BYTES = 2 * 1024 * 1024


def _looks_like_utf16(data):
    """True for a UTF-16 BOM plus even-length units with a NUL high byte (ASCII stored as UTF-16).

    A UTF-8 file that starts with \\xff\\xfe junk is not UTF-16: sshd skips that first line and
    honours the ASCII keys that follow. Decoding the whole file as UTF-16 would hide them.
    """
    if len(data) < 4 or len(data) % 2:
        return False
    if data.startswith(b"\xff\xfe"):
        high = data[3::2]
    elif data.startswith(b"\xfe\xff"):
        high = data[2::2]
    else:
        return False
    return (2 * sum(1 for b in high if b == 0)) >= len(data) - 2


def decode_text(data, replace=False):
    """Decode file bytes as text. UTF-8 BOM is stripped. UTF-16 only when the file is actually UTF-16."""
    errors = "replace" if replace else "strict"
    if _looks_like_utf16(data):
        enc = "utf-16-le" if data.startswith(b"\xff\xfe") else "utf-16-be"
        text = data.decode(enc, errors)
    else:
        text = data.decode("utf-8", errors)
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
# control chars, C1, zero-width, bidi overrides/isolates, BOM, line/paragraph separators
_BAD = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏ -‮⁠-⁤⁦-⁯﻿]")


def strip_controls(x):
    """Drop ANSI and control/zero-width characters with no replacement, so --pass<ZWSP>word is --password."""
    return _BAD.sub("", _ANSI.sub("", str(x)))


def clean(x, limit=None):
    """Printable, single-line, capped. ANSI sequences and bidi/zero-width characters are removed or blanked."""
    limit = CAPS["field_chars"] if limit is None else limit
    s = _ANSI.sub("", str(x))
    s = _BAD.sub(" ", s)
    return s[:limit]


def name(x):
    return clean(x, CAPS["name_chars"])


def file_key(rel):
    """Stable identity for a path: sha256 of the cleaned full relative path, so a 128-char name() cap cannot collide two files."""
    return hashlib.sha256(clean(str(rel), CAPS["text_bytes"]).encode("utf-8", "replace")).hexdigest()


def _windows_abs(target):
    """True for Unix-absolute, UNC, or a drive path X:\\... / X:/.... POSIX 'a:b/c' is not a drive."""
    t = str(target)
    if t.startswith("/") or t.startswith("\\\\"):
        return True
    return (
        len(t) >= 3
        and (("A" <= t[0] <= "Z") or ("a" <= t[0] <= "z"))
        and t[1] == ":"
        and t[2] in "\\/"
    )


def rel_join(base, target):
    """Join `target` onto `base` (/-separated, no leading slash). None if absolute, ~, or it would leave the tree."""
    t = str(target).strip().strip('"')
    if not t or t.startswith("~") or _windows_abs(t):
        return None
    parts = [p for p in str(base).split("/") if p and p != "."]
    for p in t.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(p)
    return "/".join(parts)


def capped(facts, kind):
    """Keep every not_visible marker, cap real facts, then one item_cap marker. A cap never hides another cap."""
    cap = CAPS["items_per_source"]
    real = [f for f in facts if f.get("status") != "not_visible"]
    if len(real) <= cap:
        return facts
    kept, n = [], 0
    for f in facts:
        if f.get("status") == "not_visible":
            kept.append(f)
        elif n < cap:
            kept.append(f)
            n += 1
    return kept + [{"kind": kind, "status": "not_visible", "source": name("collector"), "reason": clean("item_cap", 40)}]


def _parts(rel):
    return [p for p in str(rel).split("/") if p not in ("", ".")]


# The kernel's own /proc symlinks (and, for posture, /sys/class/net/<if>) are the ONLY symlinks ever followed: /proc/net -> self/net and /proc/self -> <pid>.
# Exact path and exact target only; anything else (including a lookalike planted elsewhere) is still refused.
_KERNEL_LINKS = {"proc/net": re.compile(r"^self/net$"), "proc/self": re.compile(r"^[0-9]{1,8}$"), "proc/thread-self": re.compile(r"^[0-9]{1,8}/task/[0-9]{1,8}$")}


# posture: /sys/class/net/<if> is the kernel's own symlink into /sys/devices/.../net/<if>; same exact-path, exact-target rule
_SYS_NET = re.compile(r"^sys/class/net/([A-Za-z0-9_.:@-]{1,15})$")


def _kernel_link(root, cur):
    rel = os.path.relpath(cur, root).replace(os.sep, "/")
    pat = _KERNEL_LINKS.get(rel)
    if pat is None:
        m = _SYS_NET.match(rel)
        if m is None:
            return False
        pat = re.compile(r"^\.\./\.\./devices/[A-Za-z0-9_.:/-]{1,300}/net/" + re.escape(m.group(1)) + r"$")
    try:
        return bool(pat.match(os.readlink(cur)))
    except OSError:
        return False


def is_reparse(st):
    """True for a symlink or any reparse point. A Windows junction sets FILE_ATTRIBUTE_REPARSE_POINT and is not always S_ISLNK."""
    if st is None:
        return False
    mode = getattr(st, "st_mode", 0) or 0
    if stat.S_ISLNK(mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0) or 0
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & flag)


def nt_regular(st, limit):
    """A file this program will read on Windows: regular, not a reparse point, within limit. Mode bits are not a check."""
    if st is None:
        return False
    size = getattr(st, "st_size", 0) or 0
    return stat.S_ISREG(mode_of(st)) and not is_reparse(st) and size <= limit


def mode_of(st):
    return getattr(st, "st_mode", 0) or 0


def open_read(path):
    """Read-only and do not follow. O_NOFOLLOW is missing on Windows; is_reparse refuses junctions before a read."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.open(path, flags)


def _walk(root, rel):
    """lstat each component under root. Returns (status, path, st): status 'ok', 'absent', or 'not_visible'(+reason in path)."""
    cur = root
    st = None
    for part in _parts(rel):
        if part == "..":
            return "not_visible", "dotdot", None
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return "absent", cur, None
        except (OSError, ValueError):
            return "not_visible", "unreadable", None
        if stat.S_ISLNK(st.st_mode):
            if not _kernel_link(root, cur):
                return "not_visible", "symlink", None
            try:
                st = os.stat(cur)           # the kernel's own /proc links: stat what they point at (relative, inside /proc)
            except (OSError, ValueError):
                return "not_visible", "unreadable", None
        elif is_reparse(st):
            return "not_visible", "reparse", None
    if st is None:
        try:
            st = os.lstat(root)
        except (OSError, ValueError):
            return "not_visible", "unreadable", None
    return "ok", cur, st


def read_text(root, rel, limit=None):
    """('ok', text) | ('absent', None) | ('not_visible', reason). Never follows a symlink (any component), regular files only."""
    return read_text_cut(root, rel, limit)[:2]


def read_text_cut(root, rel, limit=None):
    """read_text plus a third value: True when the file is longer than limit, so the text stops there (a cap to report)."""
    limit = CAPS["text_bytes"] if limit is None else limit
    status, cur, st = _walk(root, rel)
    if status != "ok":
        return ((status, None) if status == "absent" else (status, cur)) + (False,)
    if not stat.S_ISREG(st.st_mode):
        return "not_visible", "not_regular", False
    fd = None
    try:
        fd = open_read(cur)
        data = os.read(fd, limit + 1)
    except OSError:
        return "not_visible", "unreadable", False
    finally:
        if fd is not None:
            os.close(fd)
    return "ok", decode_text(data[:limit], replace=True), len(data) > limit


def list_dir(root, rel, limit=None):
    """('ok', [(name, is_symlink, is_dir)]) | ('absent', None) | ('not_visible', reason). Sorted, capped, no following."""
    return list_dir_cut(root, rel, limit)[:2]


def list_dir_cut(root, rel, limit=None, keep=None):
    """list_dir plus a third value: True when names were left out by the cap. keep(name), if given, picks the names that
    count, before the cap, so unrelated files cannot push a real entry past it."""
    limit = CAPS["items_per_source"] if limit is None else limit
    status, cur, st = _walk(root, rel)
    if status != "ok":
        return ((status, None) if status == "absent" else (status, cur)) + (False,)
    if not stat.S_ISDIR(st.st_mode):
        return "not_visible", "not_dir", False
    try:
        names = sorted(n for n in os.listdir(cur) if keep is None or keep(n))
    except (OSError, ValueError):
        return "not_visible", "unreadable", False
    cut = len(names) > limit
    out = []
    for n in names[:limit]:
        try:
            s = os.lstat(os.path.join(cur, n))
        except (OSError, ValueError):
            continue
        out.append((n, is_reparse(s), stat.S_ISDIR(s.st_mode)))
    return "ok", out, cut


def readlink_name(root, rel):
    """The final name a symlink points at (basename only; never followed, never trusted). None if not a symlink."""
    status, cur, _ = _walk(root, os.path.dirname(rel))
    if status != "ok":
        return None
    p = os.path.join(cur, os.path.basename(rel))
    try:
        if stat.S_ISLNK(os.lstat(p).st_mode):
            return name(os.path.basename(os.readlink(p)))
    except OSError:
        return None
    return None


def _home_rel_from_abs(path):
    """'/var/home/x' -> 'var/home/x'. None for '/', empty, a NUL, or a path with '..'."""
    h = str(path or "").strip()
    if "\x00" in h:
        return None
    if not h.startswith("/") or h == "/":
        return None
    parts = [p for p in h.split("/") if p]
    if not parts or any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _include_euid_home(root):
    """The running user's pw_dir is only consulted when scanning the real machine, never a fake --root."""
    return os.path.abspath(root) == "/"


def _passwd_homes(root):
    """[(user, rel)] from etc/passwd, plus whether the file was cut (too many lines or bytes)."""
    status, cur, stt = _walk(root, "etc/passwd")
    if status == "absent":
        return [], False
    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        return [], True
    fd, buf, nlines, nbytes, out, cut = None, b"", 0, 0, [], False
    try:
        fd = open_read(cur)
        while nlines < PASSWD_LINES and nbytes < PASSWD_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            nbytes += len(chunk)
            buf += chunk
            while True:
                i = buf.find(b"\n")
                if i < 0:
                    break
                line = buf[:i].decode("utf-8", "replace")
                buf = buf[i + 1:]
                nlines += 1
                if nlines > PASSWD_LINES:
                    cut = True
                    buf = b""
                    break
                x = line.split(":")
                if len(x) >= 6:
                    if "\x00" in x[5]:
                        cut = True
                    rel = _home_rel_from_abs(x[5])
                    if rel:
                        out.append((x[0], rel))
        leftover = bool(buf)
        if leftover and nlines < PASSWD_LINES:
            nlines += 1
            x = buf.decode("utf-8", "replace").split(":")
            leftover = False
            if len(x) >= 6:
                if "\x00" in x[5]:
                    cut = True
                rel = _home_rel_from_abs(x[5])
                if rel:
                    out.append((x[0], rel))
        if leftover or nlines >= PASSWD_LINES or nbytes >= PASSWD_BYTES:
            if leftover or os.read(fd, 1):
                cut = True
    except OSError:
        return out, True
    finally:
        if fd is not None:
            os.close(fd)
    return out, cut


def _homes(root):
    """(walkable [(user, rel)], gaps [(rel, reason)]). Symlink/unreadable homes are gaps, never silent.
    Accounts past the passwd or /home cap become a homes_not_listed gap (RW-17), never a green skip."""
    pairs, gaps, seen = [], [], set()
    dropped = False

    def add(user, rel, reason=None):
        nonlocal dropped
        if rel in seen:
            return
        if len(pairs) >= CAPS["homes"]:
            dropped = True
            return
        if reason:
            seen.add(rel)
            gaps.append((rel, reason))
            return
        status, cur, st = _walk(root, rel)
        if status == "absent":
            return
        if status != "ok" or st is None or not stat.S_ISDIR(st.st_mode):
            seen.add(rel)
            gaps.append((rel, cur if status == "not_visible" else "not_dir"))
            return
        seen.add(rel)
        pairs.append((name(user), rel))

    st, entries = list_dir(root, "home", CAPS["homes"] + 1)
    if st == "not_visible":
        gaps.append(("home", entries or "unreadable"))
    elif st == "ok":
        if len(entries) > CAPS["homes"]:
            dropped = True
            entries = entries[: CAPS["homes"]]
        for n, is_link, is_dir in entries:
            rel = f"home/{n}"
            if is_link:
                add(n, rel, "symlink")
            elif is_dir:
                add(n, rel)
    add("root", "root")
    pw_rows, pw_cut = _passwd_homes(root)
    for user, rel in pw_rows:
        add(user, rel)
    if pw_cut:
        dropped = True
    if _include_euid_home(root) and pwd is not None:
        try:
            pw = pwd.getpwuid(os.geteuid())
        except (KeyError, OSError):
            pw = None
        if pw is not None:
            rel = _home_rel_from_abs(pw.pw_dir)
            if rel:
                add(pw.pw_name, rel)
    if dropped:
        gaps.append(("etc/passwd", "homes_not_listed"))
    return pairs, gaps


def homes(root):
    """[(user, rel)] of real directories only. A symlinked or unreadable home is in home_gaps(), not here."""
    return _homes(root)[0]


def home_gaps(root):
    """[(rel, reason)] for homes listed under home/ or passwd that we could not walk."""
    return _homes(root)[1]
