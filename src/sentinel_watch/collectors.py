"""Creakboard stage A collectors: five read-only fact gatherers. Standard library only. Each takes a `root` (default "/";
tests pass a temp tree) and returns a list of plain-fact dicts. No scoring here. A fact it cannot read is
{"status": "not_visible", ...}: never reported as clean. Nothing is executed, nothing is written, no symlink is followed.
"""
from __future__ import annotations

import base64
import hashlib
import os
import posixpath
import socket
import struct

from .common import (CAPS, PASSWD_BYTES, PASSWD_LINES, capped, clean, home_gaps, homes, list_dir, list_dir_cut, name, read_text,
                     read_text_cut, readlink_name, rel_join)

UNIT_DIRS_SYSTEM = (("etc/systemd/system", "etc"), ("usr/lib/systemd/system", "vendor"))
UNIT_DIRS_USER_SYSTEM = (("etc/systemd/user", "etc-user"), ("usr/lib/systemd/user", "vendor-user"))
EXEC_KEYS = {"ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStop", "ExecStopPre", "ExecStopPost"}
# .socket and .path units start a service by themselves, and a .socket unit can run its own Exec lines. They are read
# outside the package folders only: every desktop ships dozens there, and they would all show as new after an update.
UNIT_SUFFIXES = (".service", ".timer", ".socket", ".path")
VENDOR_UNIT_SUFFIXES = (".service", ".timer")
CRON_PERIODIC = (("etc/cron.hourly", "cron.hourly"), ("etc/cron.daily", "cron.daily"),
                 ("etc/cron.weekly", "cron.weekly"), ("etc/cron.monthly", "cron.monthly"))
INTERESTING_SSHD = ("permitrootlogin", "passwordauthentication", "permitemptypasswords", "pubkeyauthentication",
                    "authorizedkeysfile", "port", "listenaddress", "allowusers", "allowgroups", "usepam",
                    "kbdinteractiveauthentication", "x11forwarding", "allowtcpforwarding")
WATCHED_GROUPS = ("wheel", "sudo", "adm", "docker")
NOLOGIN = ("/usr/bin/nologin", "/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/shutdown", "/sbin/halt")


def _nv(kind, source, reason):
    return {"kind": kind, "status": "not_visible", "source": name(source), "reason": clean(reason, 40)}


def _home_nvs(kind, root):
    return [_nv(kind, rel, reason) for rel, reason in home_gaps(root)]


def _mark_duplicates(facts, *keys, same=None):
    """A second (third, ...) fact with the same identity gets "duplicate": 2 (3, ...), so it is not merged into the first.
    getpwnam and sshd use the first matching line, so the first keeps the plain identity. A duplicate that says exactly
    what the first says (same(f) equal) also gets "same_as_first": True: it changes nothing, so it scores as harmless."""
    seen, first = {}, {}
    for f in facts:
        if f.get("status") == "not_visible":
            continue
        k = tuple(str(f.get(x, "")) for x in keys)
        seen[k] = seen.get(k, 0) + 1
        first.setdefault(k, f)
        if seen[k] > 1:
            f["duplicate"] = seen[k]
            if same is not None and same(f) == same(first[k]):
                f["same_as_first"] = True
    for f in facts:
        f.pop("_line", None)
    return facts


def _num(x):
    """A uid or gid as glibc reads it (decimal digits, leading zeros allowed), or None."""
    return int(x) if x.isascii() and x.isdigit() else None


def _uid0(x):
    """uid 0 as the system can read it: leading zeros, and a number past 32 bits that wraps round to 0."""
    n = _num(x)
    return n is not None and n % 2**32 == 0


def _link(root, rel):
    """Where a symlinked entry points, as text (readlink only: the target is never opened). A relative target is joined
    onto the link's folder as a string, so the score can say where it points. systemd and cron do follow these links."""
    t = readlink_target(root, rel)
    if t is None:
        return "not_visible"
    if not t.startswith("/"):
        j = rel_join(os.path.dirname(rel), t)
        t = "/" + j if j is not None else t
    return clean(posixpath.normpath(t) if t.startswith("/") else t, 256)


def _execs(text):
    out = []
    for x in text.splitlines():
        if "=" not in x:
            continue
        k, v = x.split("=", 1)
        if k.strip() in EXEC_KEYS:           # systemd ignores spaces around '='
            out.append(clean(v))
    return out[:20]


# ------------------------------------------------------------------ systemd
def _enabled_names(root):
    """Unit names that appear in a *.wants/ or *.requires/ directory under /etc (enable symlinks; names only)."""
    out = set()
    st, entries = list_dir(root, "etc/systemd/system")
    if st != "ok":
        return out
    for n, _, is_dir in entries:
        if is_dir and (n.endswith(".wants") or n.endswith(".requires")):
            s2, inner = list_dir(root, f"etc/systemd/system/{n}")
            if s2 == "ok":
                out.update(i[0] for i in inner)
    return out


def _unit_fact(root, rel, scope, user, source, enabled_names, user_scope_enabled):
    n = os.path.basename(rel)
    st, text = read_text(root, rel)
    if st != "ok":
        return _nv("systemd_unit", rel, text or "unreadable")
    execs = _execs(text)
    return {"kind": "systemd_unit", "scope": scope, "user": user, "source": source, "name": name(n),
            "enabled": (n in enabled_names) if scope == "system" else (n in user_scope_enabled), "exec": execs}


def _dropin_execs(root, rel):
    st, entries, cut = list_dir_cut(root, rel, keep=lambda n: n.endswith(".conf"))
    if st == "not_visible":
        return [], [_nv("systemd_unit", rel, entries)]
    if st != "ok":
        return [], []
    execs, nvs = [], [_nv("systemd_unit", rel, "item_cap")] if cut else []
    for n, is_link, is_dir in entries:
        if is_dir or not n.endswith(".conf"):
            continue
        if is_link:
            nvs.append(_nv("systemd_unit", f"{rel}/{n}", "symlink"))
            continue
        s2, text = read_text(root, f"{rel}/{n}")
        if s2 != "ok":
            nvs.append(_nv("systemd_unit", f"{rel}/{n}", text or "unreadable"))
            continue
        execs.extend(_execs(text))
    return execs[:20], nvs


def _collect_unit_dir(root, rel, scope, user, source, enabled_system, out):
    suffixes = VENDOR_UNIT_SUFFIXES if source.startswith("vendor") else UNIT_SUFFIXES
    st, entries, cut = list_dir_cut(root, rel, keep=lambda n: n.endswith(suffixes + tuple(x + ".d" for x in suffixes) + (".wants", ".requires")))
    if st == "not_visible":
        out.append(_nv("systemd_unit", rel, entries))
        return
    if st != "ok":
        return
    if cut:
        out.append(_nv("systemd_unit", rel, "item_cap"))
    enabled = enabled_system
    if scope != "system":
        enabled = set()
        for n, _, is_dir in entries:
            if is_dir and (n.endswith(".wants") or n.endswith(".requires")):
                s2, inner = list_dir(root, f"{rel}/{n}")
                if s2 == "ok":
                    enabled.update(i[0] for i in inner)
    facts, dropin_dirs = {}, []
    for n, is_link, is_dir in entries:
        if is_dir and n.endswith(tuple(x + ".d" for x in suffixes)):
            dropin_dirs.append(n)
            continue
        if is_dir or not n.endswith(suffixes):
            continue
        if is_link:      # `systemctl link`, an alias or a mask: systemd loads it, so it is a unit like any other
            facts[n] = {"kind": "systemd_unit", "scope": scope, "user": user, "source": source, "name": name(n),
                        "enabled": n in enabled, "exec": [], "link": _link(root, f"{rel}/{n}")}
            continue
        facts[n] = _unit_fact(root, f"{rel}/{n}", scope, user, source, enabled, enabled)
    for n in dropin_dirs:
        unit_name = n[:-2]
        extra, nvs = _dropin_execs(root, f"{rel}/{n}")
        out.extend(nvs)
        cur = facts.get(unit_name)
        if cur is not None and cur.get("status") != "not_visible":
            cur["exec"] = (extra + cur.get("exec", []))[:20]
        elif extra:
            facts[unit_name] = {"kind": "systemd_unit", "scope": scope, "user": user, "source": source,
                                "name": name(unit_name), "enabled": unit_name in enabled, "exec": extra[:20]}
    out.extend(facts.values())


def systemd_units(root="/"):
    out = _home_nvs("systemd_unit", root)
    enabled = _enabled_names(root)
    for rel, source in UNIT_DIRS_SYSTEM:
        _collect_unit_dir(root, rel, "system", "", source, enabled, out)
    for rel, source in UNIT_DIRS_USER_SYSTEM:
        _collect_unit_dir(root, rel, "user", "", source, set(), out)
    for user, home in homes(root):
        urel = f"{home}/.config/systemd/user"
        _collect_unit_dir(root, urel, "user", user, "user", set(), out)
        share = f"{home}/.local/share/systemd/user"
        _collect_unit_dir(root, share, "user", user, "user-share", set(), out)
    return capped(out, "systemd_unit")


# ------------------------------------------------------------------ cron, at, autostart
def _scheduled_file(root, rel, source, user=""):
    st, text = read_text(root, rel)
    if st != "ok":
        return _nv("scheduled", rel, text or "unreadable")
    lines = [clean(l) for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    return {"kind": "scheduled", "source": source, "user": user, "name": name(os.path.basename(rel)),
            "lines": lines[:50]}


def _autostart_dir(root, rel, user, out):
    st, entries, cut = list_dir_cut(root, rel, keep=lambda n: n.endswith(".desktop"))
    if st == "not_visible":
        out.append(_nv("scheduled", rel, entries))
        return
    if st != "ok":
        return
    if cut:
        out.append(_nv("scheduled", rel, "item_cap"))
    for n, is_link, is_dir in entries:
        if is_dir or not n.endswith(".desktop"):
            continue
        if is_link:
            out.append({"kind": "scheduled", "source": "autostart", "user": user, "name": name(n), "lines": [],
                        "link": _link(root, f"{rel}/{n}")})
            continue
        s2, text = read_text(root, f"{rel}/{n}")
        if s2 != "ok":
            out.append(_nv("scheduled", f"{rel}/{n}", text or "unreadable"))
            continue
        execs, group, runs = [], "", None
        for l in text.splitlines():
            if l.startswith("["):
                group = l.strip()
            elif "=" in l and l.split("=", 1)[0].strip() == "Exec":   # spaces around '=' are allowed
                execs.append(clean(l.split("=", 1)[1].lstrip()))
                if group == "[Desktop Entry]":
                    runs = execs[-1]                                     # the last Exec in [Desktop Entry] is the one that runs
        lines = execs[:5] if runs is None or runs in execs[:5] else execs[:4] + [runs]
        out.append({"kind": "scheduled", "source": "autostart", "user": user, "name": name(n), "lines": lines})


def scheduled(root="/"):
    out = _home_nvs("scheduled", root)
    st, text = read_text(root, "etc/crontab")
    if st == "ok":
        out.append(_scheduled_file(root, "etc/crontab", "crontab"))
    elif st == "not_visible":
        out.append(_nv("scheduled", "etc/crontab", text))
    dirs = (("etc/cron.d", "cron.d"), ("var/spool/cron", "spool"), ("var/spool/cron/crontabs", "spool"), ("var/spool/at", "at"),
            ("var/spool/cron/atjobs", "at")) + CRON_PERIODIC   # Debian and Ubuntu keep at jobs in atjobs
    for rel, source in dirs:
        st, entries, cut = list_dir_cut(root, rel)
        if st == "not_visible":
            out.append(_nv("scheduled", rel, entries))
        if st != "ok":
            continue
        if cut:
            out.append(_nv("scheduled", rel, "item_cap"))
        for n, is_link, is_dir in entries:
            if is_dir:
                continue
            if is_link:
                out.append({"kind": "scheduled", "source": source, "user": "", "name": name(n), "lines": [],
                            "link": _link(root, f"{rel}/{n}")})
            else:
                out.append(_scheduled_file(root, f"{rel}/{n}", source))
    for user, home in homes(root):
        rel = f"{home}/.config/autostart"
        _autostart_dir(root, rel, user, out)
    _autostart_dir(root, "etc/xdg/autostart", "", out)
    return capped(out, "scheduled")


# ------------------------------------------------------------------ ssh
def _fingerprint(blob_b64):
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except Exception:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


_KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


def _options_end(s):
    """Index where OpenSSH's leading options field ends: the first space or tab outside double quotes
    (a backslash-escaped quote does not toggle). None when a quote is never closed."""
    inq, i = False, 0
    while i < len(s):
        c = s[i]
        if inq and c == "\\" and i + 1 < len(s) and s[i + 1] == '"':
            i += 2
            continue
        if c == '"':
            inq = not inq
        elif c in " \t" and not inq:
            return i
        i += 1
    return None if inq else i


def _blob_type(blob_b64):
    """The key type written inside the base64 blob, or None."""
    try:
        raw = base64.b64decode(blob_b64, validate=True)
        n = int.from_bytes(raw[:4], "big")
        return raw[4:4 + n].decode("ascii") if 0 < n <= 64 and len(raw) >= 4 + n else None
    except Exception:
        return None


def _parse_key_line(line):
    # Read the line the way OpenSSH does: an optional options field first (quotes and \" escapes honoured),
    # then key type, base64 blob, comment. 0.6.6: splitting on spaces let a quoted option that held a copy of
    # the owner's key stand in for a stranger's key (Argon's audit, 2026-11-11).
    s = line.strip()
    if not s:
        return None
    opts = ""
    if not s.startswith(_KEY_TYPES):
        end = _options_end(s)
        if end is None:
            return {"type": "unknown", "fingerprint": "unparsable", "options": clean(" ".join(s.split()), 128), "comment": ""}
        opts, s = s[:end], s[end:].lstrip()
    parts = s.split(None, 2)
    if len(parts) < 2 or not parts[0].startswith(_KEY_TYPES):
        return None
    ktype, blob = parts[0], parts[1]
    fp = _fingerprint(blob) if _blob_type(blob) == ktype else None
    return {"type": clean(ktype, 40), "fingerprint": fp or "unparsable",
            "options": clean(" ".join(opts.split()), 128), "comment": clean(" ".join(parts[2].split()) if len(parts) > 2 else "", 128)}


def ssh(root="/"):
    out = _home_nvs("ssh_key", root)
    for user, home in homes(root):
        for fname in ("authorized_keys", "authorized_keys2"):   # sshd reads both unless AuthorizedKeysFile says otherwise
            rel = f"{home}/.ssh/{fname}"
            st, text, cut = read_text_cut(root, rel, CAPS["text_bytes"] * 8)
            if st == "not_visible":
                out.append(_nv("ssh_key", rel, text))
            if st != "ok":
                continue
            lines = text.splitlines()
            if cut:                                  # the last line is cut off: say so instead of reading half a key
                out.append(_nv("ssh_key", rel, "file_cap"))
                lines = lines[:-1]
            n_keys = 0
            for line in lines:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                n_keys += 1                          # only key lines count toward the cap, so comments cannot push a key out
                if n_keys > CAPS["items_per_source"]:
                    out.append(_nv("ssh_key", rel, "item_cap"))
                    break
                k = _parse_key_line(line)
                if k:
                    out.append({"kind": "ssh_key", "user": user, **k, **({"file": fname} if fname != "authorized_keys" else {})})
    flags = {}
    sshd_rels = []
    dst, dentries, dcut = list_dir_cut(root, "etc/ssh/sshd_config.d", keep=lambda n: n.endswith(".conf"))
    if dcut:
        out.append(_nv("sshd", "etc/ssh/sshd_config.d", "item_cap"))
    if dst == "ok":
        sshd_rels += [f"etc/ssh/sshd_config.d/{n}" for n, l, d in dentries if not l and not d and n.endswith(".conf")]
        out += [_nv("sshd", f"etc/ssh/sshd_config.d/{n}", "symlink") for n, l, d in dentries if l]
    elif dst == "not_visible":   # Fedora and RHEL keep this folder root-only: say so, never crash, never call it empty
        out.append(_nv("sshd", "etc/ssh/sshd_config.d", dentries or "unreadable"))
    # sshd reads an Include where it stands and keeps the first value it meets. Debian, Ubuntu and Fedora put
    # "Include /etc/ssh/sshd_config.d/*.conf" on line 1, so the drop-ins come first; with no such line, after the main file.
    st, text = read_text(root, "etc/ssh/sshd_config")
    if st == "not_visible":
        out.append(_nv("sshd", "etc/ssh/sshd_config", text))
    main = text.splitlines() if st == "ok" else []
    main = main[:next((i for i, l in enumerate(main) if [w.lower() for w in l.split()[:1]] == ["match"]), len(main))]
    at = next((i for i, l in enumerate(main) if [w.lower() for w in l.split()[:1]] == ["include"] and "sshd_config.d" in l), None)
    texts = [main] if at is None else [main[:at]]
    for rel in sshd_rels:
        st, text = read_text(root, rel)
        if st == "not_visible":
            out.append(_nv("sshd", rel, text))
        if st == "ok":
            texts.append(text.splitlines())
    if at is not None:
        texts.append(main[at + 1:])
    for lines in texts:
        for line in lines:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if parts[0].lower() == "match":      # what follows a Match line applies only to some logins: not a global value
                break
            if parts[0].lower() in INTERESTING_SSHD and len(parts) == 2:
                flags.setdefault(parts[0].lower(), clean(parts[1], 128))   # sshd: first value wins
    if flags:
        out.append({"kind": "sshd", "flags": flags})
    return capped(_mark_duplicates(out, "kind", "user", "fingerprint",
                                   same=lambda f: (f.get("type"), f.get("options"))), "ssh_key")


# ------------------------------------------------------------------ accounts and groups
def accounts(root="/"):
    out = []
    st, text, cut = read_text_cut(root, "etc/passwd", PASSWD_BYTES)
    if st != "ok":
        return [_nv("account", "etc/passwd", text or "absent")]
    lines = text.splitlines()
    if cut or len(lines) > PASSWD_LINES:         # RW-17: a long passwd is said, never silently cut
        out.append(_nv("account", "etc/passwd", "file_cap"))
        lines = (lines[:-1] if cut else lines)[:PASSWD_LINES]
    for line in lines:
        x = line.split(":")
        if len(x) < 7:
            continue
        if _uid0(x[2]) or x[6] not in NOLOGIN:
            out.append({"kind": "account", "name": name(x[0]), "uid": clean(x[2], 12), "shell": clean(x[6], 64),
                        "home": clean(x[5], 64), "_line": line.strip()})
    st, text, cut = read_text_cut(root, "etc/group", PASSWD_BYTES)
    if st == "ok":
        lines = text.splitlines()
        if cut or len(lines) > PASSWD_LINES:
            out.append(_nv("group", "etc/group", "file_cap"))
            lines = (lines[:-1] if cut else lines)[:PASSWD_LINES]
        rows = [x for x in (line.split(":") for line in lines) if len(x) >= 4]
        watched = {}
        for x in rows:
            if x[0] in WATCHED_GROUPS and _num(x[2]) is not None:
                watched.setdefault(_num(x[2]), x[0])
        for x in rows:
            if x[0] in WATCHED_GROUPS:
                out.append({"kind": "group", "name": name(x[0]), "members": clean(x[3], 256), "_line": ":".join(x).strip()})
            elif _num(x[2]) in watched:      # another name for the same group number gives the same powers
                out.append({"kind": "group", "name": name(x[0]), "members": clean(x[3], 256),
                            "same_gid_as": name(watched[_num(x[2])]), "_line": ":".join(x).strip()})
    elif st == "not_visible":
        out.append(_nv("group", "etc/group", text))
    return capped(_mark_duplicates(out, "kind", "name", same=lambda f: f.get("_line")), "account")


# ------------------------------------------------------------------ listeners
def _addr(hexaddr):
    try:
        if len(hexaddr) == 8:
            return socket.inet_ntoa(struct.pack("<I", int(hexaddr, 16)))
        if len(hexaddr) == 32:
            words = [struct.pack("<I", int(hexaddr[i:i + 8], 16)) for i in range(0, 32, 8)]
            return socket.inet_ntop(socket.AF_INET6, b"".join(words))
    except (ValueError, OSError):
        pass
    return "unparsable"


def _inode_owners(root):
    """inode -> (pid, comm) for every socket fd we may read; processes we cannot read are simply absent (not guessed)."""
    owners = {}
    st, procs = list_dir(root, "proc", 5000)
    if st != "ok":
        return owners
    for n, is_link, is_dir in procs:
        if not n.isdigit() or not is_dir:
            continue
        s2, fds = list_dir(root, f"proc/{n}/fd", 2000)
        if s2 != "ok":
            continue
        s3, comm = read_text(root, f"proc/{n}/comm", 64)
        cname = name(comm.strip()) if s3 == "ok" else "not_visible"
        for fd, _, _ in fds:
            tgt = readlink_target(root, f"proc/{n}/fd/{fd}")
            if tgt and tgt.startswith("socket:["):
                owners.setdefault(tgt[8:-1], (n, cname))
    return owners


def readlink_target(root, rel):
    from .common import _walk
    st, cur, _ = _walk(root, os.path.dirname(rel))
    if st != "ok":
        return None
    try:
        return os.readlink(os.path.join(cur, os.path.basename(rel)))
    except OSError:
        return None


# Creakboard's own page: (protocol, address, port) of loopback listeners this very process opened (ui.py adds its port while it
# serves). One is skipped only when the socket's owner is this process, so another program on that port is never hidden.
OWN_LISTENERS = set()


def _own_socket_inodes(root):
    """Socket inodes this very process holds, read from its own fd folder without the per-process cap (Argon F-12)."""
    if not OWN_LISTENERS:
        return set()
    me = str(os.getpid())
    st, fds = list_dir(root, f"proc/{me}/fd", 1_000_000)
    if st != "ok":
        return set()
    out = set()
    for fd, _, _ in fds:
        tgt = readlink_target(root, f"proc/{me}/fd/{fd}")
        if tgt and tgt.startswith("socket:[") and tgt.endswith("]"):
            out.add(tgt[8:-1])
    return out


def _own(proto, address, port, inode, own_inodes):
    return (proto, address, port) in OWN_LISTENERS and inode in own_inodes


def listeners(root="/"):
    out = []
    owners = _inode_owners(root)
    own_inodes = _own_socket_inodes(root)
    for proto, listen_state in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        st, text = read_text(root, f"proc/net/{proto}", CAPS["text_bytes"] * 32)
        if st != "ok":
            out.append(_nv("listener", f"proc/net/{proto}", text or "absent"))
            continue
        for line in text.splitlines()[1:]:
            x = line.split()
            if len(x) < 10 or x[3].upper() != listen_state:
                continue
            host, _, port = x[1].partition(":")
            try:
                p = int(port, 16)
            except ValueError:
                continue
            pid_comm = owners.get(x[9])
            if _own(proto, _addr(host), p, x[9], own_inodes):
                continue
            out.append({"kind": "listener", "protocol": proto, "address": _addr(host), "port": p, "uid": clean(x[7], 12),
                        "process": (f"{pid_comm[1]}" if pid_comm else "not_visible")})
            if len([f for f in out if f.get("status") != "not_visible"]) >= CAPS["items_per_source"]:
                return capped(out, "listener")
    return out


COLLECTORS = {"systemd": systemd_units, "scheduled": scheduled, "ssh": ssh, "accounts": accounts, "listeners": listeners}


def collect(root="/"):
    return {k: f(root) for k, f in COLLECTORS.items()}
