"""What Creakboard 0.6.7 read from the machine, kept so a baseline written by it can be brought up to date without alarms.

READ_THIS_WAY_SINCE is the first version whose machine readers (collectors.systemd_units, scheduled, ssh, accounts) read
the way this release does. A baseline written by an older version, or with no version in it, was read the old way. On the
first scan against such a baseline, these old readers run once more on today's machine: whatever they now see differently
from the baseline really changed and is compared as before; everything else is how this version reads, not a change on the
machine, and is folded into the baseline (see fold()). When a later release changes these readers again, set
READ_THIS_WAY_SINCE to that release and put this release's readers here.

The reader functions below are copied unchanged from Creakboard 0.6.7 (commit 424de77). Standard library only, read-only.
"""
from __future__ import annotations

import os

from .baseline import _ident
from .collectors import (CRON_PERIODIC, INTERESTING_SSHD, UNIT_DIRS_SYSTEM, UNIT_DIRS_USER_SYSTEM, _enabled_names, _home_nvs,
                         _mark_duplicates, _nv, _parse_key_line, _scheduled_file)
from .common import CAPS, capped, clean, homes, list_dir, name, read_text

READ_THIS_WAY_SINCE = (0, 6, 7)
SOURCES = ("systemd", "scheduled", "ssh", "accounts")
# how 0.6.7 told "the same thing" apart (baseline.KEYS then); scheduled and the rest are unchanged
KEYS = {"systemd_unit": ("scope", "user", "name"), "ssh_key": ("user", "fingerprint"), "account": ("name",), "group": ("name",)}
EXEC_KEYS = {"ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost"}
NOLOGIN = ("/usr/bin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/shutdown", "/sbin/halt")


def _execs(text):
    out = []
    for x in text.splitlines():
        if "=" not in x:
            continue
        k, v = x.split("=", 1)
        if k in EXEC_KEYS:
            out.append(clean(v))
    return out[:20]


def _unit_fact(root, rel, scope, user, source, enabled_names, user_scope_enabled):
    n = os.path.basename(rel)
    st, text = read_text(root, rel)
    if st != "ok":
        return _nv("systemd_unit", rel, text or "unreadable")
    execs = _execs(text)
    return {"kind": "systemd_unit", "scope": scope, "user": user, "source": source, "name": name(n),
            "enabled": (n in enabled_names) if scope == "system" else (n in user_scope_enabled), "exec": execs}


def _dropin_execs(root, rel):
    st, entries = list_dir(root, rel)
    if st == "not_visible":
        return [], [_nv("systemd_unit", rel, entries)]
    if st != "ok":
        return [], []
    execs, nvs = [], []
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
    st, entries = list_dir(root, rel)
    if st == "not_visible":
        out.append(_nv("systemd_unit", rel, entries))
        return
    if st != "ok":
        return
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
        if is_dir and (n.endswith(".service.d") or n.endswith(".timer.d")):
            dropin_dirs.append(n)
            continue
        if is_dir or not (n.endswith(".service") or n.endswith(".timer")):
            continue
        if is_link:
            out.append(_nv("systemd_unit", f"{rel}/{n}", "symlink"))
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


def _autostart_dir(root, rel, user, out):
    st, entries = list_dir(root, rel)
    if st == "not_visible":
        out.append(_nv("scheduled", rel, entries))
        return
    if st != "ok":
        return
    for n, is_link, is_dir in entries:
        if is_dir or not n.endswith(".desktop"):
            continue
        if is_link:
            out.append(_nv("scheduled", f"{rel}/{n}", "symlink"))
            continue
        s2, text = read_text(root, f"{rel}/{n}")
        if s2 != "ok":
            out.append(_nv("scheduled", f"{rel}/{n}", text or "unreadable"))
            continue
        execs = [clean(l.split("=", 1)[1]) for l in text.splitlines() if l.startswith("Exec=")]
        out.append({"kind": "scheduled", "source": "autostart", "user": user, "name": name(n), "lines": execs[:5]})


def scheduled(root="/"):
    out = _home_nvs("scheduled", root)
    st, text = read_text(root, "etc/crontab")
    if st == "ok":
        out.append(_scheduled_file(root, "etc/crontab", "crontab"))
    elif st == "not_visible":
        out.append(_nv("scheduled", "etc/crontab", text))
    dirs = (("etc/cron.d", "cron.d"), ("var/spool/cron", "spool"), ("var/spool/cron/crontabs", "spool"), ("var/spool/at", "at")) + CRON_PERIODIC
    for rel, source in dirs:
        st, entries = list_dir(root, rel)
        if st == "not_visible":
            out.append(_nv("scheduled", rel, entries))
        if st != "ok":
            continue
        for n, is_link, is_dir in entries:
            if is_dir:
                continue
            out.append(_nv("scheduled", f"{rel}/{n}", "symlink") if is_link else _scheduled_file(root, f"{rel}/{n}", source))
    for user, home in homes(root):
        rel = f"{home}/.config/autostart"
        _autostart_dir(root, rel, user, out)
    _autostart_dir(root, "etc/xdg/autostart", "", out)
    return capped(out, "scheduled")


def ssh(root="/"):
    out = _home_nvs("ssh_key", root)
    for user, home in homes(root):
        rel = f"{home}/.ssh/authorized_keys"
        st, text = read_text(root, rel, CAPS["text_bytes"] * 8)
        if st == "not_visible":
            out.append(_nv("ssh_key", rel, text))
        if st != "ok":
            continue
        for line in text.splitlines()[: CAPS["items_per_source"]]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            k = _parse_key_line(line)
            if k:
                out.append({"kind": "ssh_key", "user": user, **k})
    flags = {}
    sshd_rels = ["etc/ssh/sshd_config"]
    dst, dentries = list_dir(root, "etc/ssh/sshd_config.d")
    if dst == "ok":
        sshd_rels += [f"etc/ssh/sshd_config.d/{n}" for n, l, d in dentries if not l and not d and n.endswith(".conf")]
    elif dst == "not_visible":   # Fedora and RHEL keep this folder root-only: say so, never crash, never call it empty
        out.append(_nv("sshd", "etc/ssh/sshd_config.d", dentries or "unreadable"))
    for rel in sshd_rels:
        st, text = read_text(root, rel)
        if st == "not_visible":
            out.append(_nv("sshd", rel, text))
        if st != "ok":
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if parts[0].lower() in INTERESTING_SSHD and len(parts) == 2:
                flags.setdefault(parts[0].lower(), clean(parts[1], 128))   # sshd: first value wins
    if flags:
        out.append({"kind": "sshd", "flags": flags})
    return capped(out, "ssh_key")


def accounts(root="/"):
    out = []
    st, text = read_text(root, "etc/passwd", CAPS["text_bytes"] * 16)
    if st != "ok":
        return [_nv("account", "etc/passwd", text or "absent")]
    for line in text.splitlines()[: CAPS["items_per_source"]]:
        x = line.split(":")
        if len(x) < 7:
            continue
        if x[2] == "0" or x[6] not in NOLOGIN:
            out.append({"kind": "account", "name": name(x[0]), "uid": clean(x[2], 12), "shell": clean(x[6], 64),
                        "home": clean(x[5], 64)})
    st, text = read_text(root, "etc/group", CAPS["text_bytes"] * 16)
    if st == "ok":
        for line in text.splitlines()[: CAPS["items_per_source"]]:
            x = line.split(":")
            if len(x) >= 4 and x[0] in ("wheel", "sudo", "adm", "docker"):
                out.append({"kind": "group", "name": name(x[0]), "members": clean(x[3], 256)})
    elif st == "not_visible":
        out.append(_nv("group", "etc/group", text))
    return capped(out, "account")


READERS = {"systemd": systemd_units, "scheduled": scheduled, "ssh": ssh, "accounts": accounts}


def needs_fold(version):
    """True when a baseline with this version (a string, or None when it has none) was read the old way."""
    try:
        return tuple(int(x) for x in str(version).split(".")[:3]) < READ_THIS_WAY_SINCE
    except ValueError:
        return True


def _lid(fact):
    kind = fact.get("kind", "?")
    return (kind,) + tuple(str(fact.get(k, "")) for k in KEYS[kind]) if kind in KEYS else _ident(fact)


def _groups(facts):
    """Every fact the old way would call the same thing, in file order (not just the last one: a line added before an
    existing one with the same key is a real change too)."""
    out = {}
    for f in facts:
        if isinstance(f, dict) and f.get("status") != "not_visible":
            out.setdefault(_lid(f), []).append(f)
    return out


def remark(source, facts):
    """Old facts with this version's duplicate marks (copies), so they compare like with like."""
    facts = [dict(f) if isinstance(f, dict) else f for f in facts]
    if source == "ssh":
        return _mark_duplicates(facts, "kind", "user", "fingerprint", same=lambda f: (f.get("type"), f.get("options")))
    if source == "accounts":
        return _mark_duplicates(facts, "kind", "name", same=lambda f: tuple(str(f.get(k)) for k in ("uid", "shell", "home", "members")))
    return facts


def fold(old, new, root):
    """{source: facts} to compare `new` against, for the four machine sources. The old readers run on today's machine:
    a thing (by 0.6.7's identity) they see differently from the baseline really changed, so its baseline facts are kept
    and the change is reported as before. Every other thing is taken as this version reads it now: no finding."""
    out = {}
    for source in SOURCES:
        if source not in old or source not in new:
            continue
        before, now = _groups(old[source]), _groups(READERS[source](root))
        changed = {i for i in before.keys() | now.keys() if before.get(i) != now.get(i)}
        kept = [f for f in new[source] if not isinstance(f, dict) or f.get("status") == "not_visible" or _lid(f) not in changed]
        back = [f for f in remark(source, old[source]) if isinstance(f, dict) and f.get("status") != "not_visible" and _lid(f) in changed]
        out[source] = back + kept
    return out
