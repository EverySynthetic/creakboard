"""Outbound connections this computer already has, from the kernel socket tables only.

Reads /proc/net/{tcp,tcp6,udp,udp6} and, where the directory is readable, /proc/<pid>/fd. It does not open a socket,
does not read packet contents, and does not contact any address it finds. A process whose fd directory cannot be read
is counted as not_visible. That count is never reported as none.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import time
from pathlib import Path

from .collectors import _addr
from .common import CAPS, capped, clean, list_dir, name, read_text
from .common import _walk

PROTOS = ("tcp", "tcp6", "udp", "udp6")
ESTABLISHED = "01"
ADDR_CAP = 64
PORT_CAP = 32
PID_CAP = 5000
FD_CAP = 2000
READ_LIMIT = CAPS["text_bytes"] * 32
INTERVAL = 5
MAX_MINUTES = 120
SAMPLE_SHOW = 8
DELETED_SUFFIX = " (deleted)"
_TMP = re.compile(r"^/(tmp|var/tmp|dev/shm)(/|$)")
_DOWNLOAD = {"Downloads", "downloads", "Download"}
SLEEP = time.sleep
NOW = time.monotonic


def _nv(source, reason, **extra):
    row = {"kind": "connection", "status": "not_visible", "source": source, "reason": clean(reason, 40)}
    row.update(extra)
    return row


def _readlink(root, rel):
    status, cur, _ = _walk(root, os.path.dirname(rel))
    if status != "ok":
        return None
    try:
        return os.readlink(os.path.join(cur, os.path.basename(rel)))
    except OSError:
        return None


def load_ports(path=None):
    """The relay-port table, or None when it cannot be read. A missing table does not invent ports."""
    p = Path(path) if path else Path(__file__).resolve().with_name("relay_ports.json")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("ports"), list):
        return None
    out = {}
    for row in data["ports"]:
        if not isinstance(row, dict) or not isinstance(row.get("port"), int) or isinstance(row.get("port"), bool):
            continue
        why = row.get("why") if isinstance(row.get("why"), str) else ""
        clients = row.get("clients") if isinstance(row.get("clients"), list) else []
        out[row["port"]] = {"why": why, "clients": [c.lower() for c in clients if isinstance(c, str)]}
    return out or None


def _outbound(addr, port):
    if not isinstance(port, int) or isinstance(port, bool) or port <= 0 or port > 65535:
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and (mapped.is_loopback or mapped.is_unspecified or mapped.is_multicast):
        return False
    return True


def _sockets(root):
    """(sockets, not_visible facts). One not_visible per table that could not be read. An empty table is not not_visible."""
    found, nvs = [], []
    for proto in PROTOS:
        rel = f"proc/net/{proto}"
        status, text = read_text(root, rel, READ_LIMIT)
        if status != "ok":
            nvs.append(_nv(rel, "absent" if status == "absent" else text or "unreadable"))
            continue
        if len(text) >= READ_LIMIT:
            nvs.append(_nv(rel, "truncated"))
        for line in text.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 10 or cols[3].upper() != ESTABLISHED:
                continue
            local, _, _lport = cols[1].partition(":")
            remote, _, rport = cols[2].partition(":")
            try:
                port = int(rport, 16)
            except ValueError:
                continue
            addr = _addr(remote)
            if not _outbound(addr, port):
                continue
            found.append({"proto": proto, "port": port, "addr": addr, "inode": cols[9]})
    return found, nvs


def _on_disk(root, path):
    """True, False, or None when a symlink stops the check. None is not 'deleted'."""
    parts = [p for p in path.split("/") if p and p != "."]
    if not parts or ".." in parts:
        return None
    status, _cur, st = _walk(root, "/".join(parts))
    if status == "absent":
        return False
    if status != "ok" or st is None or not stat.S_ISREG(st.st_mode):
        return None
    return True


def _world_writable(root, path):
    parts = [p for p in path.split("/") if p and p != "."][:-1]
    walked = []
    for part in parts:
        if part == "..":
            return False
        walked.append(part)
        status, _cur, st = _walk(root, "/".join(walked))
        if status != "ok" or st is None or not stat.S_ISDIR(st.st_mode):
            return False
        if stat.S_IMODE(st.st_mode) & 0o002:
            return True
    return False


def _risky(root, path):
    why = []
    if _TMP.match(path):
        why.append("tmp")
    parts = [p for p in path.split("/") if p]
    if any(p in _DOWNLOAD for p in parts):
        why.append("download")
    if any(p.startswith(".") and p not in (".", "..") for p in parts):
        why.append("hidden")
    if _world_writable(root, path):
        why.append("world_writable")
    return why


def _program(root, pid):
    """(identity, fact fields) or None when this process cannot be named without using its pid."""
    raw = _readlink(root, f"proc/{pid}/exe")
    if raw and raw.startswith("/"):
        flagged = raw.endswith(DELETED_SUFFIX)
        path = raw[: -len(DELETED_SUFFIX)] if flagged else raw
        on_disk = _on_disk(root, path)
        deleted = bool(flagged or on_disk is False)
        why = _risky(root, path)
        ident = clean(path, 300)
        return ident, {"exe": ident, "name": name(os.path.basename(path) or path), "deleted": deleted,
                       "risky_dir": bool(why), "risky_why": why}
    status, text = read_text(root, f"proc/{pid}/comm", 64)
    if status == "ok" and text.strip():
        comm = name(text.strip())
        return "comm:" + comm, {"exe": "", "name": comm, "deleted": False, "risky_dir": False, "risky_why": []}
    return None


def _blank(ident, fields):
    return {"identity": ident, "ports": set(), "addrs": set(), **fields}


def collect(root="/"):
    """Facts for established TCP sockets and connected UDP sockets. Programs that share an executable are merged."""
    sockets, facts = _sockets(root)
    if load_ports() is None:
        facts.append(_nv("relay_ports.json", "table_missing"))
    status, procs = list_dir(root, "proc", PID_CAP)
    if status != "ok":
        facts.append(_nv("proc", "absent" if status == "absent" else (procs or "unreadable")))
        return facts
    owners, unseen = {}, 0
    for n, _is_link, is_dir in procs:
        if not n.isdigit() or not is_dir:
            continue
        st, fds = list_dir(root, f"proc/{n}/fd", FD_CAP)
        if st != "ok":
            unseen += 1
            continue
        named = None
        for fd, _link, _dir in fds:
            tgt = _readlink(root, f"proc/{n}/fd/{fd}")
            if not tgt or not tgt.startswith("socket:[") or not tgt.endswith("]"):
                continue
            inode = tgt[8:-1]
            if named is None:
                named = _program(root, n)
            if named is None:
                unseen += 1
                break
            owners.setdefault(inode, named)
    if unseen:
        facts.append(_nv("proc/pids", "unreadable_processes", count=unseen))
    programs = {}
    for sock in sockets:
        owned = owners.get(sock["inode"])
        if owned is None:
            continue
        ident, fields = owned
        slot = programs.get(ident)
        if slot is None:
            slot = _blank(ident, fields)
            programs[ident] = slot
        if len(slot["ports"]) < PORT_CAP:
            slot["ports"].add(sock["port"])
        if len(slot["addrs"]) < ADDR_CAP:
            slot["addrs"].add(sock["addr"])
    for ident in sorted(programs):
        slot = programs[ident]
        facts.append({
            "kind": "connection", "status": "ok", "identity": ident, "name": slot["name"], "exe": slot["exe"],
            "deleted": slot["deleted"], "risky_dir": slot["risky_dir"], "risky_why": list(slot["risky_why"]),
            "ports": sorted(slot["ports"]), "address_count": len(slot["addrs"]),
            "addresses": sorted(slot["addrs"])[:ADDR_CAP],
        })
    return capped(facts, "connection")


def _rows(facts):
    if not isinstance(facts, list):
        return None
    return [f for f in facts if isinstance(f, dict)]


def comparable(facts):
    """False when a socket table or the proc directory could not be read. The unreadable-process count does not block."""
    rows = _rows(facts)
    if rows is None:
        return False
    for f in rows:
        if f.get("status") != "not_visible":
            continue
        src = str(f.get("source") or "")
        if f.get("reason") == "unreadable_processes":
            continue
        if src == "proc" or src.startswith("proc/net/"):
            return False
    return True


def _programs(facts):
    out = {}
    for f in _rows(facts) or []:
        if f.get("status") == "ok" and f.get("kind") == "connection" and isinstance(f.get("identity"), str):
            out[f["identity"]] = f
    return out


def _ports_of(fact):
    return {p for p in fact.get("ports") or [] if isinstance(p, int) and not isinstance(p, bool)}


def _client(fact):
    exe = fact.get("exe") if isinstance(fact.get("exe"), str) else ""
    base = os.path.basename(exe) if exe else fact.get("name") or ""
    return str(base).lower()


def _risky_now(fact):
    return bool(fact.get("deleted") or fact.get("risky_dir"))


def compare(old, new):
    """Rule ids only. A table that is not_visible, or a baseline that was not a list, yields no 'new' claims."""
    if not comparable(old) or not comparable(new):
        return []
    table = load_ports() or {}
    before, after = _programs(old), _programs(new)
    changes = []
    for ident in sorted(set(after) - set(before)):
        fact = after[ident]
        changes.append(_change("connection_new_program", "new", fact, _ports_of(fact)))
        if _risky_now(fact):
            changes.append(_change("connection_risky_exe", "new", fact, _ports_of(fact)))
        relay = _relay(fact, _ports_of(fact), table)
        if relay:
            changes.append(_change("connection_relay_port", "new", fact, relay))
    for ident in sorted(set(after) & set(before)):
        fact, prev = after[ident], before[ident]
        added = _ports_of(fact) - _ports_of(prev)
        if added:
            changes.append(_change("connection_new_port", "changed", fact, added))
        if _risky_now(fact) and not _risky_now(prev):
            changes.append(_change("connection_risky_exe", "changed", fact, _ports_of(fact)))
        relay = _relay(fact, added, table)
        if relay:
            changes.append(_change("connection_relay_port", "changed", fact, relay))
    return changes


def _relay(fact, ports, table):
    client = _client(fact)
    return {p for p in ports if p in table and client not in table[p]["clients"]}


def _why(ports, table):
    parts = []
    for port in sorted(ports):
        row = table.get(port) if table else None
        parts.append(f"port {port}: {row['why']}" if row and row.get("why") else f"port {port}")
    return ", ".join(parts)


def _change(rule, status, fact, ports):
    shown = sorted(ports)[:PORT_CAP]
    addrs = fact.get("addresses") if isinstance(fact.get("addresses"), list) else []
    return {
        "rule": rule, "status": status, "name": fact.get("name") or "", "exe": fact.get("exe") or "",
        "ports": shown, "addresses": [a for a in addrs if isinstance(a, str)][:SAMPLE_SHOW],
        "address_count": fact.get("address_count") if isinstance(fact.get("address_count"), int) else len(addrs),
        "deleted": bool(fact.get("deleted")), "risky_dir": bool(fact.get("risky_dir")),
        "risky_why": [w for w in fact.get("risky_why") or [] if isinstance(w, str)][:4],
    }


def to_finding(change):
    """One scored finding. The raw address sample stays in the detail; the rule id is what scoring reads."""
    rule = change.get("rule") or ""
    nm = change.get("name") or "program"
    exe = change.get("exe") or nm
    ports = change.get("ports") or []
    table = load_ports() or {}
    port_text = _why(ports, table)
    if rule == "connection_new_program":
        title, detail = f"Outbound connection from {nm} was not in the baseline", f"{exe}; {port_text}; {change.get('address_count', 0)} remote address(es)"
    elif rule == "connection_new_port":
        title, detail = f"{nm} is using a remote port it did not use before", f"new remote ports {port_text}; {exe}"
    elif rule == "connection_risky_exe":
        why = ", ".join(change.get("risky_why") or []) or ("deleted" if change.get("deleted") else "risky")
        title, detail = f"Outbound connection from {nm} ({why})", f"{exe}; deleted={bool(change.get('deleted'))}; {why}"
    else:
        title, detail = f"{nm} connected to a remote-shell or anonymity-relay port", f"{port_text}; {exe}"
    return {
        "kind": "connection", "status": change.get("status") or "changed",
        "title": clean(title, 200), "detail": clean(detail, 400),
        "fact": {"kind": "connection", "rule": rule, "name": clean(nm, 128), "exe": clean(exe, 300),
                 "ports": list(ports), "deleted": bool(change.get("deleted")), "risky_dir": bool(change.get("risky_dir"))},
    }


def merge(samples):
    """Union of one watch. address_count is the union size; the stored address sample stays capped."""
    programs, nvs, unseen = {}, [], 0
    for facts in samples:
        for f in _rows(facts) or []:
            if f.get("status") == "not_visible":
                if f.get("reason") == "unreadable_processes":
                    count = f.get("count")
                    if isinstance(count, int) and not isinstance(count, bool):
                        unseen = max(unseen, count)
                else:
                    nvs.append(f)
                continue
            if f.get("status") != "ok" or not isinstance(f.get("identity"), str):
                continue
            slot = programs.get(f["identity"])
            if slot is None:
                slot = _blank(f["identity"], {"exe": f.get("exe") or "", "name": f.get("name") or "",
                                              "deleted": False, "risky_dir": False, "risky_why": []})
                programs[f["identity"]] = slot
            slot["ports"].update(p for p in f.get("ports") or [] if isinstance(p, int))
            slot["addrs"].update(a for a in f.get("addresses") or [] if isinstance(a, str))
            slot["deleted"] = slot["deleted"] or bool(f.get("deleted"))
            slot["risky_dir"] = slot["risky_dir"] or bool(f.get("risky_dir"))
            for w in f.get("risky_why") or []:
                if w not in slot["risky_why"]:
                    slot["risky_why"].append(w)
    out = list(nvs)
    if unseen:
        out.append(_nv("proc/pids", "unreadable_processes", count=unseen))
    for ident in sorted(programs):
        slot = programs[ident]
        out.append({
            "kind": "connection", "status": "ok", "identity": ident, "name": slot["name"], "exe": slot["exe"],
            "deleted": slot["deleted"], "risky_dir": slot["risky_dir"], "risky_why": slot["risky_why"][:4],
            "ports": sorted(slot["ports"])[:PORT_CAP], "address_count": min(len(slot["addrs"]), ADDR_CAP),
            "addresses": sorted(slot["addrs"])[:ADDR_CAP],
        })
    return capped(out, "connection")


def sample(root, minutes, sleep=None, now=None):
    """Sample every INTERVAL seconds until `minutes` have passed. KeyboardInterrupt ends early and keeps what was seen."""
    sleep = SLEEP if sleep is None else sleep
    now = NOW if now is None else now
    end = now() + max(0, minutes) * 60
    partial = False
    samples = []
    limit = int(max(0, minutes) * 60 / INTERVAL) + 2
    while len(samples) < limit:
        samples.append(collect(root))
        left = end - now()
        if left <= 0:
            break
        try:
            sleep(min(INTERVAL, left))
        except KeyboardInterrupt:
            partial = True
            break
    return merge(samples), partial
