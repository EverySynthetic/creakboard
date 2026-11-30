"""Devices this computer has recently talked to, from the kernel neighbour table only.

`ip -j neigh show` is the same read-only command posture already uses for the gateway MAC. Nothing is probed, scanned,
or paired. MAC addresses stay in the baseline. Findings carry the same 8-hex fingerprint posture uses. Vendor names
are not looked up: the IEEE OUI database's licence does not clearly allow bundling it.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess

from .common import clean, name
from . import procs

NV = "not_visible"
NEIGH_ARGV = ("ip", "-j", "neigh", "show")
CAP = 64
CMD_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C", "TERM": "dumb", "NO_COLOR": "1"}
OUT_CAP = 262144
TIMEOUT = 4
RUNNER = None
CHURN_MIN = 4


def fingerprint(addr):
    """8 hex of sha256(address): the same fingerprint posture shows instead of a MAC."""
    return hashlib.sha256(str(addr).strip().lower().encode("utf-8", "replace")).hexdigest()[:8]


def _real_root(root):
    return os.path.abspath(root).strip("/") == ""


def _nv(reason):
    return {"kind": "neighbor", "status": NV, "source": "ip neigh", "reason": clean(reason, 40)}


def default_runner(argv, timeout):
    """(returncode, stdout, stderr). Argument list, no shell, no stdin, scrubbed environment, hard timeout."""
    p = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=dict(CMD_ENV), shell=False, check=False, creationflags=procs.NO_WINDOW)
    return p.returncode, p.stdout[:OUT_CAP], p.stderr[:OUT_CAP]


def _exec(run, argv):
    try:
        rc, out, err = run(list(argv), TIMEOUT)
    except FileNotFoundError:
        return "command_missing", ""
    except subprocess.TimeoutExpired:
        return "timeout", ""
    except Exception:
        return "exec_error", ""
    if not isinstance(rc, int) or isinstance(rc, bool) or rc != 0:
        return "exec_error", ""
    return None, str(out)[:OUT_CAP]


def _mac(value):
    v = str(value).strip().lower()
    parts = v.split(":")
    if len(parts) == 6 and all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts):
        return v
    return ""


def _ip(value):
    text = str(value).strip()
    if not text or len(text) > 64 or any(c in text for c in " /%\t"):
        return ""
    return clean(text, 64)


def _state(value):
    if isinstance(value, list):
        value = ",".join(str(x) for x in value[:4])
    return clean(value or "", 32)


def _parse(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, list):
        return None
    rows = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ip, dev = _ip(entry.get("dst")), name(entry.get("dev") or "")
        if not ip or not dev:
            continue
        rows.append({"kind": "neighbor", "status": "ok", "dev": dev, "ip": ip, "mac": _mac(entry.get("lladdr") or ""),
                     "state": _state(entry.get("state"))})
        if len(rows) > CAP:
            break
    return rows


def collect(root="/", runner=None):
    """Neighbour facts, or one not_visible. A fake root with no injected runner does not ask this machine."""
    if runner is None and RUNNER is None and not _real_root(root):
        return [_nv("not_this_machine")]
    run = runner if runner is not None else (RUNNER or default_runner)
    if tuple(NEIGH_ARGV) != ("ip", "-j", "neigh", "show"):
        return [_nv("command_refused")]
    reason, out = _exec(run, NEIGH_ARGV)
    if reason:
        return [_nv(reason)]
    rows = _parse(out)
    if rows is None:
        return [_nv("bad_json")]
    facts = rows[:CAP]
    if len(rows) > CAP:
        facts.append(_nv("item_cap"))
    return facts


def gateway_ips(posture_facts):
    """Gateway IPs already covered by the posture gateway_mac_changed rule. Those are not counted again here."""
    out = set()
    for fact in posture_facts or []:
        if not isinstance(fact, dict) or fact.get("check") != "gateway":
            continue
        for route in fact.get("routes") or []:
            if isinstance(route, dict) and isinstance(route.get("gateway"), str) and route["gateway"]:
                out.add(route["gateway"])
    return out


def _rows(facts):
    if not isinstance(facts, list):
        return None
    return [f for f in facts if isinstance(f, dict) and f.get("status") == "ok" and f.get("kind") == "neighbor"]


def _blocked(facts):
    if not isinstance(facts, list):
        return True
    return any(isinstance(f, dict) and f.get("status") == NV for f in facts)


def _macs(rows):
    return {f["mac"] for f in rows if f.get("mac")}


def compare(old, new, gateways=()):
    """New MAC (low), churn (info, one finding), or the same IP answering with a different MAC (medium)."""
    if _blocked(old) or _blocked(new):
        return []
    before, after = _rows(old), _rows(new)
    if before is None or after is None:
        return []
    skip = set(gateways or ())
    old_macs, new_macs = _macs(before), _macs(after)
    added = new_macs - old_macs
    changes = []
    old_ip = {(f.get("dev"), f.get("ip")): f.get("mac") for f in before if f.get("mac")}
    replaced = set()
    for f in after:
        mac = f.get("mac") or ""
        if not mac:
            continue
        prev = old_ip.get((f.get("dev"), f.get("ip")))
        if prev and prev != mac:
            replaced.add(mac)  # the gateway case stays high in the posture rule; do not double count
            if f.get("ip") in skip:
                continue
            changes.append({
                "rule": "neighbor_ip_mac_changed", "status": "changed", "dev": f.get("dev"), "ip": f.get("ip"),
                "fingerprint": fingerprint(mac), "previous": fingerprint(prev), "state": f.get("state") or "",
            })
    fresh = added - replaced
    if len(fresh) >= CHURN_MIN and len(fresh) * 2 > max(1, len(new_macs)):
        changes.append({
            "rule": "neighbor_churn", "status": "new", "dev": "", "ip": "",
            "fingerprint": "", "count": len(fresh), "fingerprints": sorted(fingerprint(m) for m in fresh)[:8],
            "state": "",
        })
    else:
        for mac in sorted(fresh):
            row = next(f for f in after if f.get("mac") == mac)
            changes.append({
                "rule": "neighbor_new_mac", "status": "new", "dev": row.get("dev"), "ip": row.get("ip"),
                "fingerprint": fingerprint(mac), "state": row.get("state") or "",
            })
    return changes


def to_finding(change):
    rule = change.get("rule") or ""
    fp = change.get("fingerprint") or ""
    dev, ip = change.get("dev") or "", change.get("ip") or ""
    if rule == "neighbor_churn":
        ids = ", ".join(change.get("fingerprints") or [])
        title = "Neighbour table is churning"
        detail = f"{change.get('count', 0)} new device ids and the table is changing; this is not a single new device. ids {ids}"
    elif rule == "neighbor_ip_mac_changed":
        title = f"{ip} on {dev} now answers with a different device"
        detail = f"device id {change.get('previous') or ''} -> {fp} on {dev}. The default gateway is a separate check."
    else:
        title = f"Device {fp} on {dev} was not in the baseline"
        detail = f"device id {fp} address {ip} on {dev} state {change.get('state') or ''}"
    fact = {"kind": "neighbor", "rule": rule, "dev": clean(dev, 16), "ip": clean(ip, 64), "fingerprint": clean(fp, 8)}
    if rule == "neighbor_churn":
        fact["count"] = change.get("count") if isinstance(change.get("count"), int) else 0
    return {"kind": "neighbor", "status": change.get("status") or "changed", "title": clean(title, 200),
            "detail": clean(detail, 400), "fact": fact}
