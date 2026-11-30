"""Creakboard posture: what THIS machine's own network links and radios look like, compared with the baseline.

Three parts: wired (routing, DNS, tunnels, firewall service), wifi (what NetworkManager already reports) and bluetooth (the
adapter flags and the paired/trusted devices). Each part reports one of three verdicts and nothing else:
    unchanged     everything Creakboard could compare is the same as in the baseline
    changed       something differs; the change list says what
    not_visible   Creakboard could not look, or could not compare (missing command, failure, nothing to compare with)
There is no 'solid', 'safe', 'secure' or 'clean' verdict: "unchanged" means only that what was readable matches the baseline.

What is read (all read-only, argument lists, no shell, no sudo, scrubbed environment, short timeouts, capped output):
    ip -j route show default, ip -j neigh show          the kernel's routing and neighbour tables
    resolvectl status                                   (fallback: /etc/resolv.conf)
    /sys/class/net/<if>/{operstate,speed,flags}
    systemctl is-active firewalld|ufw|nftables
    nmcli -t ... device status / device wifi list --rescan no / connection show   (what NetworkManager already knows)
    bluetoothctl show / devices Paired / devices Trusted
It never scans for networks or devices, never pairs, connects or trusts anything, never changes a setting, never captures
traffic and never contacts another host (the tools above only ask the local kernel or local daemons).

Addresses (MAC, BSSID, Bluetooth address) are kept in the baseline file only. Findings and the report show an 8-hex fingerprint
instead. Everything that comes from a command or the baseline file is treated as hostile text: cleaned, capped, type-checked.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import posixpath
import re
import stat
import subprocess

from .common import clean, list_dir, name, nt_regular, read_text
from . import procs

PCAPS = {"routes": 8, "resolvers": 16, "tunnels": 32, "profiles": 64, "devices": 64, "out_bytes": 262144, "text": 160,
         "timeout": 4, "bt_timeout": 4, "nmcli_timeout": 4, "config_bytes": 4096, "changes_per_check": 10}
CMD_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C", "TERM": "dumb", "NO_COLOR": "1"}
RUNNER = None                      # tests set this; None means "really run the commands" (and only on the real "/")

PARTS = ("wired", "wifi", "bluetooth")
PART_LABEL = {"wired": "wired/routing", "wifi": "Wi-Fi", "bluetooth": "Bluetooth"}
VERDICTS = ("unchanged", "changed", "not_visible")
# (part, check) in report order
CHECKS = (("wired", "gateway"), ("wired", "dns"), ("wired", "tunnels"), ("wired", "firewall_firewalld"),
          ("wired", "firewall_ufw"), ("wired", "firewall_nftables"),
          ("wifi", "wifi_active"), ("wifi", "wifi_profiles"),
          ("bluetooth", "bt_adapter"), ("bluetooth", "bt_paired"), ("bluetooth", "bt_trusted"))
CHECK_PART = dict((c, p) for p, c in CHECKS)
TUNNEL_PREFIXES = ("tailscale", "wg", "tun", "tap")
FIREWALLS = ("firewalld", "ufw", "nftables")
FW_DOWN = ("inactive", "failed", "deactivating")
FW_STATES = ("active", "inactive", "failed", "deactivating", "activating", "reloading", "maintenance", "refreshing")

NV = "not_visible"
IFNAME = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SEC_RANK = {"--": 0, "OWE": 1, "WEP": 1, "WPA1": 2, "WPA": 2, "WPA2": 3, "WPA3": 4}   # 802.1X is an auth method, not a rank
OPERSTATES = ("up", "down", "unknown", "dormant", "lowerlayerdown", "notpresent", "testing")
ONESHOT_ARGV = (                     # every command Creakboard may run for posture; tests assert nothing else is ever run
    ("ip", "-j", "route", "show", "default"), ("ip", "-j", "neigh", "show"), ("resolvectl", "status"),
    ("systemctl", "is-active", "firewalld"), ("systemctl", "is-active", "ufw"), ("systemctl", "is-active", "nftables"),
    ("nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"),
    ("nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY,CHAN,FREQ,SIGNAL", "device", "wifi", "list", "--rescan", "no"),
    ("nmcli", "-t", "-f", "NAME,UUID,TYPE,AUTOCONNECT", "connection", "show"),
    ("bluetoothctl", "--version"), ("bluetoothctl", "show"), ("bluetoothctl", "devices", "Paired"),
    ("bluetoothctl", "paired-devices"), ("bluetoothctl", "devices", "Trusted"))
PROFILE_ARGV_HEAD = ("nmcli", "-t", "-f", "802-11-wireless-security.key-mgmt,802-11-wireless.ssid,connection.autoconnect",
                     "connection", "show", "uuid")


# ------------------------------------------------------------------ running commands
def default_runner(argv, timeout):
    """(returncode, stdout, stderr). argv list, no shell, no stdin, scrubbed environment, hard timeout, capped output."""
    p = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=dict(CMD_ENV), shell=False, check=False, creationflags=procs.NO_WINDOW)
    return p.returncode, p.stdout[: PCAPS["out_bytes"]], p.stderr[: PCAPS["out_bytes"]]


def _exec(run, argv, timeout=None):
    """(reason, rc, out, err). reason is None when the command ran; otherwise a fixed word and nothing else is trustworthy."""
    try:
        rc, out, err = run(list(argv), timeout or PCAPS["timeout"])
    except FileNotFoundError:
        return "command_missing", None, "", ""
    except subprocess.TimeoutExpired:
        return "timeout", None, "", ""
    except Exception:                  # PermissionError, OSError, a broken injected runner: never echo the exception text
        return "exec_error", None, "", ""
    if not isinstance(rc, int) or isinstance(rc, bool):
        return "exec_error", None, "", ""
    return None, rc, str(out)[: PCAPS["out_bytes"]], str(err)[: PCAPS["out_bytes"]]


def _fact(part, check, **data):
    return {"kind": "posture", "part": part, "check": check, "status": "ok", **data}


def _nv(part, check, reason):
    return {"kind": "posture", "part": part, "check": check, "status": NV, "source": f"posture/{part}/{check}", "reason": clean(reason, 40)}


def _lines(text):
    return [clean(x, 400) for x in str(text).splitlines() if x.strip()]


def fingerprint(addr):
    """8 hex of sha256(address): enough to tell two addresses apart, not enough to read one."""
    return hashlib.sha256(str(addr).strip().lower().encode("utf-8", "replace")).hexdigest()[:8]


def _mac(value):
    v = str(value).strip().lower()
    return v if MAC.match(v) else None


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


# ------------------------------------------------------------------ wired: gateway
def _if_state(root, dev):
    """(operstate, speed_mbps or None) from /sys/class/net/<dev>/. A name we do not trust or a file we cannot read gives not_visible."""
    if not IFNAME.match(dev):
        return NV, None
    st, text = read_text(root, f"sys/class/net/{dev}/operstate", 32)
    state = clean(text.strip(), 20) if st == "ok" else NV
    if state not in OPERSTATES:
        state = NV
    speed = None
    s2, t2 = read_text(root, f"sys/class/net/{dev}/speed", 16)
    if s2 == "ok":
        try:
            v = int(t2.strip())
            speed = v if 0 < v < 10_000_000 else None
        except ValueError:
            speed = None
    return state, speed


def _gateway(root, run):
    part, check = "wired", "gateway"
    reason, rc, out, _ = _exec(run, ["ip", "-j", "route", "show", "default"])
    if reason or rc != 0:
        return _nv(part, check, reason or "command_failed")
    try:
        rows = json.loads(out) if out.strip() else []
    except (ValueError, RecursionError):
        return _nv(part, check, "unparsable_output")
    if not isinstance(rows, list):
        return _nv(part, check, "unparsable_output")
    routes = []
    for r in rows:
        if not isinstance(r, dict) or r.get("dst") != "default":
            continue
        gw = r.get("gateway")
        gw_ip = _ip(gw) if gw is not None else ""
        dev = r.get("dev")
        if gw_ip is None or not isinstance(dev, str) or not IFNAME.match(dev):
            return _nv(part, check, "unparsable_output")
        metric = r.get("metric")
        routes.append({"gateway": gw_ip, "dev": dev, "metric": metric if isinstance(metric, int) and not isinstance(metric, bool) else None})
    truncated = len(routes) > PCAPS["routes"]
    routes = routes[: PCAPS["routes"]]
    nreason, nrc, nout, _ = _exec(run, ["ip", "-j", "neigh", "show"])
    neigh, nstatus = {}, None
    if nreason or nrc != 0:
        nstatus = "neigh_not_visible"
    else:
        try:
            nrows = json.loads(nout) if nout.strip() else []
            if not isinstance(nrows, list):
                raise ValueError
        except (ValueError, RecursionError):
            nrows, nstatus = [], "neigh_not_visible"
        for e in nrows:
            if isinstance(e, dict) and isinstance(e.get("dst"), str) and isinstance(e.get("dev"), str):
                neigh.setdefault((_ip(e["dst"]) or "", e["dev"]), e)
    for r in routes:
        state, speed = _if_state(root, r["dev"])
        r["operstate"], r["speed_mbps"] = state, speed
        if not r["gateway"]:
            r["mac"], r["mac_status"], r["neigh_state"] = "", "no_gateway_ip", ""
            continue
        e = neigh.get((r["gateway"], r["dev"]))
        if nstatus:
            r["mac"], r["mac_status"], r["neigh_state"] = "", nstatus, ""
        elif e is None:
            r["mac"], r["mac_status"], r["neigh_state"] = "", "no_neighbour_entry", ""
        else:
            mac = _mac(e.get("lladdr", ""))
            st = e.get("state")
            r["neigh_state"] = clean(st[0], 16) if isinstance(st, list) and st and isinstance(st[0], str) else ""
            r["mac"], r["mac_status"] = (mac, "ok") if mac else ("", "no_lladdr")
    return _fact(part, check, routes=routes, truncated=truncated)


# ------------------------------------------------------------------ wired: DNS
_KEYLINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ./_-]{0,40}):(?:\s+(.*))?$")


def _resolver_token(tok):
    t = tok.split("#", 1)[0].split("%", 1)[0].strip("[]")
    ip = _ip(t)
    return ip if ip else clean(tok, 64)


def parse_resolvectl(text):
    """Active DNS servers from `resolvectl status`: every 'DNS Servers:' entry (global and per link, with its wrapped
    continuation lines). 'Fallback DNS Servers' and 'Current DNS Server' are not the configured resolvers and are skipped."""
    found, collecting = [], False
    for raw in str(text).splitlines():
        m = _KEYLINE.match(raw)
        if m:
            collecting = m.group(1).strip() == "DNS Servers"
            if collecting and m.group(2):
                found += m.group(2).split()
            continue
        if collecting and raw[:1].isspace() and raw.strip():
            found += raw.split()
        elif raw.strip():
            collecting = False
    out = sorted(set(_resolver_token(t) for t in found if t))
    return out


def parse_resolv_conf(text):
    out = []
    for line in str(text).splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            out.append(_resolver_token(parts[1]))
    return sorted(set(out))


RESOLV_LINK_OK = ("/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/resolv.conf", "/usr/lib/systemd/resolv.conf",
                  "/run/NetworkManager/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf", "/run/resolvconf/resolv.conf")


def _read_resolv_conf(root):
    """('ok', text) | ('not_visible', reason). A symlink is followed only when its text is exactly one of RESOLV_LINK_OK
    (as an absolute path, or relative to /etc); the target itself must then be a regular file reached without symlinks."""
    st, text = read_text(root, "etc/resolv.conf")
    if st == "ok":
        return "ok", text
    if st == "absent":
        return NV, "resolv_conf_absent"
    if text != "symlink":
        return NV, clean(text or "unreadable", 40)
    try:
        link = os.readlink(os.path.join(root, "etc/resolv.conf"))
    except OSError:
        return NV, "unreadable"
    target = link if link.startswith("/") else posixpath.normpath(posixpath.join("/etc", link))
    if target not in RESOLV_LINK_OK:
        return NV, "symlink_not_followed"
    s2, t2 = read_text(root, target.lstrip("/"))
    return ("ok", t2) if s2 == "ok" else (NV, "resolv_conf_target_" + ("absent" if s2 == "absent" else clean(t2 or "unreadable", 20)))


def _dns(root, run):
    part, check = "wired", "dns"
    reason, rc, out, _ = _exec(run, ["resolvectl", "status"])
    if reason is None and rc == 0 and out.strip():
        res = parse_resolvectl(out)
        return _fact(part, check, source="resolvectl", resolvers=res[: PCAPS["resolvers"]], truncated=len(res) > PCAPS["resolvers"])
    st, text = _read_resolv_conf(root)
    if st != "ok":
        return _nv(part, check, "no_resolver_source")
    res = parse_resolv_conf(text)
    return _fact(part, check, source="resolv.conf", resolvers=res[: PCAPS["resolvers"]], truncated=len(res) > PCAPS["resolvers"])


# ------------------------------------------------------------------ wired: tunnels
def _link_state(root, dev):
    """'up' | 'down' | not_visible. tun/wg/tailscale devices report operstate 'unknown' while up, so the UP flag decides then."""
    st, text = read_text(root, f"sys/class/net/{dev}/operstate", 32)
    oper = clean(text.strip(), 20) if st == "ok" else NV
    if oper == "up":
        return "up", oper
    if oper in ("down", "lowerlayerdown", "notpresent"):
        return "down", oper
    s2, t2 = read_text(root, f"sys/class/net/{dev}/flags", 16)
    if s2 == "ok":
        try:
            return ("up" if int(t2.strip(), 16) & 0x1 else "down"), (oper if oper in OPERSTATES else NV)
        except ValueError:
            pass
    return NV, (oper if oper in OPERSTATES else NV)


def _tunnels(root, run):
    part, check = "wired", "tunnels"
    st, entries = list_dir(root, "sys/class/net", 5000)
    if st != "ok":
        return _nv(part, check, "sys_class_net_unreadable" if st == NV else "sys_class_net_absent")
    names = [n for n, _, _ in entries if IFNAME.match(n) and n.lower().startswith(TUNNEL_PREFIXES)]
    truncated = len(names) > PCAPS["tunnels"]
    ifaces = []
    for n in names[: PCAPS["tunnels"]]:
        state, oper = _link_state(root, n)
        ifaces.append({"name": name(n), "state": state, "operstate": oper})
    return _fact(part, check, interfaces=ifaces, truncated=truncated)


# ------------------------------------------------------------------ wired: firewall service
def _firewall(service):
    def one(root, run):
        part, check = "wired", f"firewall_{service}"
        reason, rc, out, _ = _exec(run, ["systemctl", "is-active", service])
        if reason:
            return _nv(part, check, reason)
        word = out.strip().splitlines()[0].strip() if out.strip() else ""
        if word not in FW_STATES:
            return _nv(part, check, "unrecognised_output")
        if word not in ("active",) + FW_DOWN:
            return _nv(part, check, "transient_state")
        return _fact(part, check, service=service, state=word)
    return one


# ------------------------------------------------------------------ Wi-Fi (NetworkManager only; never a scan)
def terse_split(line):
    """Split one `nmcli -t` line on unescaped ':' and unescape '\\:' and '\\\\'."""
    out, cur, i = [], [], 0
    s = str(line)
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            cur.append(s[i + 1])
            i += 2
            continue
        if ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def band_of(freq_mhz):
    if not isinstance(freq_mhz, int):
        return "unknown"
    if 2400 <= freq_mhz < 2500:
        return "2.4GHz"
    if 4900 <= freq_mhz < 5900:
        return "5GHz"
    if 5925 <= freq_mhz <= 7125:
        return "6GHz"
    return "unknown"


def security_rank(text):
    """0 none, 1 OWE/WEP, 2 WPA1, 3 WPA2, 4 WPA3, or None when not understood. The WEAKEST protocol the network offers decides:
    a network that still offers WPA1 is a WPA1 network for the purpose of 'weaker than before'. '802.1X' alone has no rank."""
    toks = [t for t in str(text).split() if t != "802.1X"]
    if not toks:
        return 0 if str(text).strip() in ("", "--") else None
    ranks = [SEC_RANK.get(t.upper()) for t in toks]
    return None if any(r is None for r in ranks) else min(ranks)


def _nm_fail(reason, rc):
    if reason:
        return reason
    return "nm_not_running" if rc == 8 else "command_failed"


def _num(text):
    m = re.match(r"\d+", str(text).strip())
    return int(m.group(0)) if m else None


def _wifi_active(root, run):
    part, check = "wifi", "wifi_active"
    reason, rc, out, _ = _exec(run, ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"], PCAPS["nmcli_timeout"])
    if reason or rc != 0:
        return _nv(part, check, _nm_fail(reason, rc))
    devs = []
    for line in out.splitlines():
        f = terse_split(line)
        if len(f) >= 3 and f[1] == "wifi":
            devs.append(f[2].strip())
    if not devs:
        return _fact(part, check, state="no_wifi_device")
    connected = [d for d in devs if d.startswith("connected")]
    if not connected:
        if all(d == "unmanaged" for d in devs):
            return _nv(part, check, "wifi_unmanaged")
        if any(d.startswith(("connecting", "deactivating")) for d in devs):
            return _nv(part, check, "transient_state")
        return _fact(part, check, state="not_connected")
    reason, rc, out, _ = _exec(run, ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY,CHAN,FREQ,SIGNAL", "device", "wifi", "list",
                                     "--rescan", "no"], PCAPS["nmcli_timeout"])
    if reason or rc != 0:
        return _nv(part, check, _nm_fail(reason, rc))
    for line in out.splitlines():
        f = terse_split(line)
        if len(f) < 7 or f[0] != "yes":
            continue
        bssid = _mac(f[2])
        if bssid is None:
            return _nv(part, check, "unparsable_output")
        freq, chan, sig = _num(f[5]), _num(f[4]), _num(f[6])
        sec = clean(f[3], 60) or "--"
        return _fact(part, check, state="connected", ssid=name(f[1]), bssid=bssid, security=sec, security_rank=security_rank(sec),
                     channel=chan, band=band_of(freq), signal=sig)
    return _nv(part, check, "active_ap_not_listed")


def _wifi_profiles(root, run):
    part, check = "wifi", "wifi_profiles"
    reason, rc, out, _ = _exec(run, ["nmcli", "-t", "-f", "NAME,UUID,TYPE,AUTOCONNECT", "connection", "show"], PCAPS["nmcli_timeout"])
    if reason or rc != 0:
        return _nv(part, check, _nm_fail(reason, rc))
    rows = []
    for line in out.splitlines():
        f = terse_split(line)
        if len(f) >= 4 and f[2] in ("802-11-wireless", "wifi"):
            if not UUID.match(f[1].strip()):
                return _nv(part, check, "unparsable_output")
            rows.append((name(f[0]), f[1].strip().lower(), f[3].strip().lower() == "yes"))
    truncated = len(rows) > PCAPS["profiles"]
    profiles, stop = [], None
    for pname, uuid, auto in rows[: PCAPS["profiles"]]:
        entry = {"name": pname, "uuid": uuid, "autoconnect": auto, "key_mgmt": NV, "open": None}
        if stop is None:
            r2, rc2, o2, _ = _exec(run, list(PROFILE_ARGV_HEAD) + [uuid], PCAPS["nmcli_timeout"])
            if r2 in ("timeout", "command_missing"):
                stop = r2
            elif r2 is None and rc2 == 0:
                kv = {}
                for ln in o2.splitlines():
                    k, _, v = ln.partition(":")
                    kv[k.strip()] = v.strip()
                if "connection.autoconnect" in kv:
                    # the security setting is simply absent from the output of an open profile (the autoconnect line proves the read worked)
                    km = kv.get("802-11-wireless-security.key-mgmt", "")
                    entry["key_mgmt"] = clean(km, 30) if km not in ("", "--") else "open"
                    entry["open"] = km in ("", "--")
        profiles.append(entry)
    return _fact(part, check, profiles=profiles, truncated=truncated)


# ------------------------------------------------------------------ Bluetooth (read only; no scan, pair, connect or trust)
_BT_ADDR = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def _yesno(v):
    return True if v == "yes" else False if v == "no" else None


def parse_bt_show(text):
    """('no_adapter', None) | ('ok', {...}) | ('bad', None)."""
    lines = _lines(text)
    if any("No default controller available" in x for x in lines):
        return "no_adapter", None
    first = next((i for i, x in enumerate(lines) if x.startswith("Controller ")), None)
    if first is None:
        return "bad", None
    head = lines[first].split()
    if len(head) < 2 or not _BT_ADDR.match(head[1]):
        return "bad", None
    flags = {}
    for ln in lines[first + 1:]:
        k, _, v = ln.strip().partition(":")
        if k in ("Powered", "Discoverable", "Pairable"):
            flags[k.lower()] = _yesno(v.strip())
    return "ok", {"address": head[1].lower(), "powered": flags.get("powered"), "discoverable": flags.get("discoverable"),
                  "pairable": flags.get("pairable")}


def parse_bt_devices(text):
    """{address: name} from `Device AA:BB:.. Name` lines; every other line is ignored."""
    out = {}
    for ln in _lines(text):
        parts = ln.split(None, 2)
        if len(parts) >= 2 and parts[0] == "Device" and _BT_ADDR.match(parts[1]):
            out[parts[1].lower()] = name(parts[2]) if len(parts) == 3 else ""
    return out


def _bluez_version(text):
    m = re.search(r"(\d+)\.(\d+)", str(text))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _bluetooth(root, run):
    part = "bluetooth"
    reason, rc, out, err = _exec(run, ["bluetoothctl", "show"], PCAPS["bt_timeout"])
    if reason is None and rc != 0 and "No default controller available" not in out + err:
        reason = "command_failed"
    if reason:                                     # one failure (typically bluetoothd not answering) skips the rest: no more waiting
        return [_nv(part, c, reason) for c in ("bt_adapter", "bt_paired", "bt_trusted")]
    status, adapter = parse_bt_show(out + "\n" + err)
    if status == "bad":
        return [_nv(part, c, "unrecognised_output") for c in ("bt_adapter", "bt_paired", "bt_trusted")]
    if status == "no_adapter":
        return [_fact(part, "bt_adapter", present=False)] + [_fact(part, c, adapter_present=False, devices=[], truncated=False) for c in ("bt_paired", "bt_trusted")]
    facts = [_fact(part, "bt_adapter", present=True, **adapter)]
    vreason, vrc, vout, verr = _exec(run, ["bluetoothctl", "--version"], PCAPS["bt_timeout"])
    version = _bluez_version(vout + verr) if vreason is None and vrc == 0 else None
    for check, filt, legacy in (("bt_paired", "Paired", ["bluetoothctl", "paired-devices"]), ("bt_trusted", "Trusted", None)):
        if version is not None and version >= (5, 65):
            argv = ["bluetoothctl", "devices", filt]
        elif legacy is not None and version is not None:
            argv = legacy                          # bluez older than 5.65 has no filter argument; `devices` would list unpaired devices too
        else:
            facts.append(_nv(part, check, "bluez_version_unknown" if version is None else "bluez_too_old"))
            continue
        r, c, o, e = _exec(run, argv, PCAPS["bt_timeout"])
        if r is None and c != 0:
            r = "command_failed"
        if r:
            facts.append(_nv(part, check, r))
            continue
        devs = parse_bt_devices(o)
        items = [{"address": a, "name": n} for a, n in sorted(devs.items())]
        facts.append(_fact(part, check, adapter_present=True, devices=items[: PCAPS["devices"]], truncated=len(items) > PCAPS["devices"]))
    return facts


# ------------------------------------------------------------------ collect
def collect(root="/", runner=None, platform=None):
    """The posture facts, one per check, always all of them: a check that could not run is a not_visible fact. Commands run
    only through `runner` (tests) or, on the real '/', through default_runner. On Windows the Windows checks run instead:
    the Linux tools (ip, systemctl, nmcli, bluetoothctl) are never started there."""
    if (os.name if platform is None else platform) == "nt":
        return collect_windows(root, runner or RUNNER)
    run = runner or RUNNER or default_runner
    out = [_gateway(root, run), _dns(root, run), _tunnels(root, run)]
    out += [_firewall(s)(root, run) for s in FIREWALLS]
    out += [_wifi_active(root, run), _wifi_profiles(root, run)]
    out += _bluetooth(root, run)
    return out


# ------------------------------------------------------------------ Windows (11-02: a real first run listed firewalld/ufw/nftables)
# Read with Windows' own tools, read-only, no admin: Get-NetRoute/Get-NetNeighbor (default gateway and its MAC), Get-NetAdapter
# (link state, VPN adapters), Get-DnsClientServerAddress, Get-NetFirewallProfile, and `netsh wlan show interfaces`.
# Bluetooth and saved Wi-Fi profiles are not posture checks on Windows (profile names are already watched by winwatch.wifi);
# they are left out rather than counted as places Creakboard could not look.
WIN_FW_PROFILES = ("Domain", "Private", "Public")
WIN_CHECKS = (("wired", "gateway"), ("wired", "dns"), ("wired", "tunnels"),
              ("wired", "firewall_win_domain"), ("wired", "firewall_win_private"), ("wired", "firewall_win_public"),
              ("wifi", "wifi_active"))
WIN_PARTS = ("wired", "wifi")
WIN_NOT_APPLICABLE = ("bluetooth",)
WIN_TUNNEL_WORDS = ("tailscale", "wireguard", "wintun", "openvpn", "tap-windows", "tap-win", "zerotier", "nordlynx", "proton")
WIN_STATUS = {"up": "up", "disconnected": "down", "disabled": "down", "not present": "notpresent", "notpresent": "notpresent"}
WIN_AUTH = {"open": "--", "wep": "WEP", "wpa-personal": "WPA", "wpa-enterprise": "WPA", "wpa2-personal": "WPA2",
            "wpa2-enterprise": "WPA2", "wpa3-personal": "WPA3", "wpa3-enterprise": "WPA3", "wpa3-sae": "WPA3", "owe": "OWE"}


def _win_exec(root, runner, argv):
    """(reason, rc, out) through winwatch's allow-list, scrubbed environment and full System32 paths (no PATH search, so no
    program planted in the current folder is ever started). rc is returned: netsh says 'no wireless interface' with rc 1."""
    from . import winwatch
    run = winwatch._runner(root, runner)
    if run is None:
        return "not_this_machine", None, ""
    if tuple(argv) not in winwatch.ALLOWED:
        return "command_refused", None, ""
    try:
        got = run(list(argv), winwatch._timeout(argv))
    except FileNotFoundError:
        return "command_missing", None, ""
    except subprocess.TimeoutExpired:
        return "timeout", None, ""
    except Exception:
        return "exec_error", None, ""
    if not isinstance(got, tuple) or len(got) != 3 or not isinstance(got[0], int) or isinstance(got[0], bool):
        return "exec_error", None, ""
    return None, got[0], str(got[1])[: PCAPS["out_bytes"]]


def _win_list(v):
    return [x for x in (v if isinstance(v, list) else [v] if isinstance(v, dict) else []) if isinstance(x, dict)]


def _win_mac(value):
    m = str(value or "").strip().lower().replace("-", ":")
    return m if MAC.match(m) and m != "00:00:00:00:00:00" and m != "ff:ff:ff:ff:ff:ff" else ""


def win_posture_facts(data):
    """The wired-part facts from the POSTURE_COMMAND JSON (already parsed to a dict). Shapes match the Linux facts, so the
    same comparisons and rules apply."""
    errs = {e for e in data.get("Errors") or [] if isinstance(e, str)} if isinstance(data.get("Errors"), list) else set()
    adapters = {}
    for a in _win_list(data.get("Adapters"))[: PCAPS["devices"]]:
        nm = clean(str(a.get("Name") or ""), 64)
        if nm:
            adapters[nm] = {"desc": clean(str(a.get("InterfaceDescription") or ""), 120),
                            "state": WIN_STATUS.get(str(a.get("Status") or "").strip().lower(), "unknown")}
    out = []
    # gateway
    if "Routes" in errs:
        out.append(_nv("wired", "gateway", "command_failed"))
    else:
        neigh = {}
        if "Neigh" not in errs:
            for x in _win_list(data.get("Neigh")):
                neigh[(_ip(x.get("IPAddress")), clean(str(x.get("InterfaceAlias") or ""), 64))] = x
        routes = []
        for r in _win_list(data.get("Routes"))[: PCAPS["routes"]]:
            gw = _ip(r.get("NextHop"))
            gw = "" if gw in ("", "0.0.0.0") else gw
            dev = clean(str(r.get("InterfaceAlias") or ""), 64)
            if not dev:
                continue
            metric = r.get("RouteMetric") if isinstance(r.get("RouteMetric"), int) and not isinstance(r.get("RouteMetric"), bool) else None
            row = {"gateway": gw, "dev": dev, "metric": metric, "operstate": adapters.get(dev, {}).get("state", NV) if "Adapters" not in errs else NV}
            if not gw:
                row.update(mac="", mac_status="no_gateway_ip", neigh_state="")
            elif "Neigh" in errs:
                row.update(mac="", mac_status=NV, neigh_state="")
            else:
                e = neigh.get((gw, dev))
                mac = _win_mac(e.get("LinkLayerAddress")) if e else ""
                row.update(mac=mac, mac_status="ok" if mac else "no_entry", neigh_state=clean(str(e.get("State") or ""), 16) if e else "")
            routes.append(row)
        out.append(_fact("wired", "gateway", routes=routes, truncated=len(_win_list(data.get("Routes"))) > PCAPS["routes"]))
    # DNS: the servers of every adapter that has any, as one set (Windows asks them per adapter)
    if "Dns" in errs:
        out.append(_nv("wired", "dns", "command_failed"))
    else:
        res = []
        for d in _win_list(data.get("Dns")):
            vals = d.get("ServerAddresses")
            for v in (vals if isinstance(vals, list) else [vals] if isinstance(vals, str) else []):
                ip = _ip(v)
                if ip and ip not in res:
                    res.append(ip)
        out.append(_fact("wired", "dns", source="windows", resolvers=res[: PCAPS["resolvers"]], truncated=len(res) > PCAPS["resolvers"]))
    # tunnels: VPN adapters Windows lists (Tailscale, WireGuard, OpenVPN TAP, ...)
    if "Adapters" in errs:
        out.append(_nv("wired", "tunnels", "command_failed"))
    else:
        tun = [{"name": nm, "state": a["state"] if a["state"] in ("up", "down") else NV} for nm, a in sorted(adapters.items())
               if any(w in (nm + " " + a["desc"]).lower() for w in WIN_TUNNEL_WORDS)]
        out.append(_fact("wired", "tunnels", interfaces=tun[: PCAPS["tunnels"]], truncated=len(tun) > PCAPS["tunnels"]))
    # firewall: one check per Windows Firewall profile
    prof = {}
    if "Firewall" not in errs:
        for f in _win_list(data.get("Firewall")):
            prof[str(f.get("Name") or "")] = str(f.get("Enabled") or "")
    for p in WIN_FW_PROFILES:
        check = "firewall_win_" + p.lower()
        if "Firewall" in errs:
            out.append(_nv("wired", check, "command_failed"))
            continue
        word = {"true": "active", "false": "inactive"}.get(prof.get(p, "").strip().lower())
        if word is None:
            out.append(_nv("wired", check, "unrecognised_output"))
        else:
            out.append(_fact("wired", check, service=f"Windows Firewall ({p} networks)", state=word))
    return out


_NETSH_LINE = re.compile(r"^\s{0,8}([A-Za-z][A-Za-z0-9 ()/-]{0,40}?)\s*:\s?(.*)$")


def parse_netsh_interfaces(text):
    """The first Wi-Fi interface from `netsh wlan show interfaces` (English). Returns a fact dict without part/check, or a
    reason word. Another language's labels give 'unrecognised_output', never a guess."""
    t = str(text).lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    low = t.lower()
    if "no wireless interface" in low:
        return {"state": "no_wifi_device"}
    if "wlansvc" in low and "not running" in low:
        return {"state": "wifi_service_off"}
    kv = {}
    for line in t.split("\n"):
        m = _NETSH_LINE.match(line)
        if not m:
            continue
        key = m.group(1).strip().lower()
        if key == "name" and "name" in kv:
            break                                      # only the first interface
        kv.setdefault(key, m.group(2).strip())
    state = kv.get("state", "").lower()
    if not state:
        return "unrecognised_output"
    if state != "connected":
        return {"state": "disconnected" if state in ("disconnected", "disconnecting") else clean(state, 24)}
    ssid = clean(kv.get("ssid", ""), 64)
    bssid = (kv.get("ap bssid") or kv.get("bssid") or "").strip().lower().replace("-", ":")   # Windows 11 says "AP BSSID"
    if not ssid or not MAC.match(bssid):
        return "unrecognised_output"
    sec = WIN_AUTH.get(kv.get("authentication", "").strip().lower())
    ch = _num(kv.get("channel", ""))
    band_text = kv.get("band", "").replace(" ", "").lower()
    band = {"2.4ghz": "2.4GHz", "5ghz": "5GHz", "6ghz": "6GHz"}.get(band_text) or (
        "2.4GHz" if isinstance(ch, int) and 1 <= ch <= 14 else "unknown")
    return {"state": "connected", "ssid": ssid, "bssid": bssid, "security": sec or clean(kv.get("authentication", ""), 24),
            "security_rank": security_rank(sec) if sec else None, "channel": ch, "band": band}


def collect_windows(root="/", runner=None):
    from . import winwatch
    reason, rc, out = _win_exec(root, runner, winwatch._ps(winwatch.POSTURE_COMMAND))
    data = None
    if not reason:
        try:
            data = json.loads(str(out).lstrip("﻿").strip() or "null")
        except ValueError:
            data = None
        if rc != 0 or not isinstance(data, dict):
            reason, data = ("command_failed" if rc != 0 else "unparsable_output"), None
    if data is None:
        facts = [_nv(p, c, reason) for p, c in WIN_CHECKS if p == "wired"]
    else:
        facts = win_posture_facts(data)
    reason, rc, out = _win_exec(root, runner, winwatch.WLAN_IF_ARGV)
    if reason:
        facts.append(_nv("wifi", "wifi_active", reason))
    else:
        got = parse_netsh_interfaces(out)
        facts.append(_nv("wifi", "wifi_active", got) if isinstance(got, str) else _fact("wifi", "wifi_active", **got))
    return facts


# ------------------------------------------------------------------ owner's opt-out
def load_config(path):
    """(posture setting or None, status). The file is the owner's: a regular file they own, no group/other access, under 4 KB:
    {"posture": false} turns posture off. Anything wrong with the file is reported and posture then stays ON (reading is the default)."""
    path = os.path.expanduser(str(path))
    if not os.path.lexists(path):
        return None, "absent"
    try:
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, PCAPS["config_bytes"]):
                return None, "untrusted_file"
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > PCAPS["config_bytes"]:
            return None, "untrusted_file"
        with open(path, "rb") as f:
            data = json.loads(f.read(PCAPS["config_bytes"] + 1).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None, "corrupt"
    if not isinstance(data, dict):
        return None, "corrupt"
    if "posture" not in data:
        return None, "ok"
    if not isinstance(data["posture"], bool):
        return None, "bad_value"
    return data["posture"], "ok"


# ------------------------------------------------------------------ comparing with the baseline
def _safe(obj, depth=0):
    """The baseline file may have been edited: keep plain JSON types only, re-clean strings, bound the sizes."""
    if depth > 5:
        return None
    if isinstance(obj, str):
        return clean(obj, 200)
    if isinstance(obj, bool) or obj is None or isinstance(obj, int):
        return obj
    if isinstance(obj, dict):
        return {name(k): _safe(v, depth + 1) for k, v in list(obj.items())[:40]}
    if isinstance(obj, list):
        return [_safe(v, depth + 1) for v in obj[:200]]
    return None


def _d(x):
    return x if isinstance(x, dict) else {}


def _l(x):
    return [e for e in x if isinstance(e, dict)] if isinstance(x, list) else []


def _s(x):
    return x if isinstance(x, str) else ""


def _t(text):
    return clean(text, PCAPS["text"])


def _ch(rule, status, what):
    return {"rule": rule, "status": status, "what": _t(what)}


def _show(items, n=4):
    items = sorted(items)
    return ", ".join(items[:n]) + (f" (+{len(items) - n} more)" if len(items) > n else "")


def _quote(s):
    return "'" + _t(s) + "'"


def _diff_gateway(o, n):
    changes, nv = [], []
    ok_ = {(_s(r.get("gateway")), _s(r.get("dev"))): r for r in _l(o.get("routes"))}
    nk = {(_s(r.get("gateway")), _s(r.get("dev"))): r for r in _l(n.get("routes"))}
    if o.get("truncated") or n.get("truncated"):
        nv.append("item_cap")
    for k in sorted(ok_.keys() & nk.keys()):
        a, b = ok_[k], nk[k]
        gw, dev = k
        if gw:
            ma, mb = _s(a.get("mac")), _s(b.get("mac"))
            if _s(a.get("mac_status")) == "ok" and _s(b.get("mac_status")) == "ok" and ma and mb:
                if ma != mb:
                    changes.append(_ch("gateway_mac_changed", "changed", f"gateway {gw} on {dev} now has a different MAC (id {fingerprint(ma)} -> {fingerprint(mb)})"))
            else:
                nv.append("gateway_mac_unavailable")
        oa, ob = _s(a.get("operstate")), _s(b.get("operstate"))
        if NV in (oa, ob):
            nv.append("operstate_not_visible")
        elif oa != ob:
            changes.append(_ch("unscored_change", "changed", f"{dev} operstate {oa} -> {ob}"))
    added, removed = set(nk) - set(ok_), set(ok_) - set(nk)
    for gw in sorted({k[0] for k in added} & {k[0] for k in removed} - {""}):
        da = sorted(k[1] for k in removed if k[0] == gw)
        db = sorted(k[1] for k in added if k[0] == gw)
        changes.append(_ch("unscored_change", "changed", f"default route via {gw} moved from {_show(da)} to {_show(db)}"))
        added = {k for k in added if k[0] != gw}
        removed = {k for k in removed if k[0] != gw}
    for gw, dev in sorted(added):
        changes.append(_ch("unscored_change", "new", f"new default route{' via ' + gw if gw else ''} on {dev}"))
    for gw, dev in sorted(removed):
        changes.append(_ch("unscored_change", "gone", f"default route{' via ' + gw if gw else ''} on {dev} is gone"))
    return changes, nv


def _diff_dns(o, n):
    if _s(o.get("source")) != _s(n.get("source")):
        return [], ["dns_source_differs"]
    nv = ["item_cap"] if o.get("truncated") or n.get("truncated") else []
    a = {x for x in o.get("resolvers", []) if isinstance(x, str)} if isinstance(o.get("resolvers"), list) else set()
    b = {x for x in n.get("resolvers", []) if isinstance(x, str)} if isinstance(n.get("resolvers"), list) else set()
    if a == b:
        return [], nv
    bits = (["added " + _show(b - a)] if b - a else []) + (["removed " + _show(a - b)] if a - b else [])
    return [_ch("dns_changed", "changed", "DNS resolvers changed: " + "; ".join(bits))], nv


def _diff_tunnels(o, n):
    changes, nv = [], (["item_cap"] if o.get("truncated") or n.get("truncated") else [])
    a = {_s(x.get("name")): _s(x.get("state")) for x in _l(o.get("interfaces"))}
    b = {_s(x.get("name")): _s(x.get("state")) for x in _l(n.get("interfaces"))}
    for nm in sorted(a):
        if a[nm] == "up" and b.get(nm) == "down":
            changes.append(_ch("tunnel_down", "changed", f"tunnel/VPN interface {nm} was up and is now down"))
        elif a[nm] == "up" and nm not in b:
            changes.append(_ch("tunnel_down", "gone", f"tunnel/VPN interface {nm} was up and is now gone"))
        elif a[nm] == "down" and b.get(nm) == "up":
            changes.append(_ch("unscored_change", "changed", f"tunnel/VPN interface {nm} is now up"))
        elif NV in (a[nm], b.get(nm)):
            nv.append("tunnel_state_not_visible")
    for nm in sorted(set(b) - set(a)):
        if b[nm] == "up":
            changes.append(_ch("unscored_change", "new", f"new tunnel/VPN interface {nm} is up"))
        elif b[nm] == NV:
            nv.append("tunnel_state_not_visible")
    return changes, nv


def _diff_firewall(o, n):
    a, b, svc = _s(o.get("state")), _s(n.get("state")), _s(n.get("service")) or "firewall"
    if a == "active" and b in FW_DOWN:
        return [_ch("firewall_inactive", "changed", f"firewall service {svc} was active and is now {b}")], []
    if a != b:
        return [_ch("unscored_change", "changed", f"firewall service {svc} is {b} (baseline: {a})")], []
    return [], []


def _open_wifi(rank):
    return rank == 0


def _diff_wifi_active(o, n):
    so, sn = _s(o.get("state")), _s(n.get("state"))
    if sn != "connected":
        if so == "connected":
            return [_ch("unscored_change", "changed", f"Wi-Fi: no longer connected (was {_quote(_s(o.get('ssid')))})")], []
        return ([_ch("unscored_change", "changed", f"Wi-Fi state {so} -> {sn}")] if so != sn else []), []
    ssid, bssid, sec = _s(n.get("ssid")), _s(n.get("bssid")), _s(n.get("security"))
    rn = n.get("security_rank") if isinstance(n.get("security_rank"), int) and not isinstance(n.get("security_rank"), bool) else None
    nv = []
    if so != "connected":
        if _open_wifi(rn):
            return [_ch("wifi_open_connected", "new", f"Wi-Fi: connected to {_quote(ssid)} with no security")], nv
        return [_ch("unscored_change", "new", f"Wi-Fi: now connected to {_quote(ssid)} ({sec})")], nv
    ro = o.get("security_rank") if isinstance(o.get("security_rank"), int) and not isinstance(o.get("security_rank"), bool) else None
    if _s(o.get("ssid")) != ssid:
        if _open_wifi(rn):
            return [_ch("wifi_open_connected", "changed", f"Wi-Fi: connected to {_quote(ssid)} with no security (baseline: {_quote(_s(o.get('ssid')))})")], nv
        return [_ch("unscored_change", "changed", f"Wi-Fi: now on {_quote(ssid)} ({sec}), baseline was {_quote(_s(o.get('ssid')))}")], nv
    # same SSID
    if ro is not None and rn is not None and rn < ro:
        return [_ch("wifi_security_weaker", "changed", f"Wi-Fi {_quote(ssid)}: security is weaker than in the baseline ({_s(o.get('security'))} -> {sec})")], nv
    ch = []
    if _s(o.get("bssid")) != bssid:
        ch.append(_ch("wifi_bssid_changed", "changed", f"Wi-Fi {_quote(ssid)}: connected to a different access point (id {fingerprint(_s(o.get('bssid')))} -> {fingerprint(bssid)}, {_s(n.get('band'))} channel {n.get('channel')})"))
    elif _s(o.get("security")) != sec:
        if ro is None or rn is None:
            nv.append("security_rank_unknown")
        ch.append(_ch("unscored_change", "changed", f"Wi-Fi {_quote(ssid)}: security text changed ({_s(o.get('security'))} -> {sec})"))
    return ch, nv


def _open_auto(p):
    return p.get("open") is True and p.get("autoconnect") is True


def _diff_wifi_profiles(o, n):
    changes, nv = [], (["item_cap"] if o.get("truncated") or n.get("truncated") else [])
    a = {_s(p.get("uuid")): p for p in _l(o.get("profiles"))}
    b = {_s(p.get("uuid")): p for p in _l(n.get("profiles"))}
    for u in sorted(b):
        pn, old = b[u], a.get(u)
        nm = _quote(_s(pn.get("name")))
        if pn.get("open") is None or (old is not None and old.get("open") is None):
            nv.append("profile_security_not_visible")
        if _open_auto(pn) and not (old is not None and _open_auto(old)):
            changes.append(_ch("open_profile_autoconnect", "new" if old is None else "changed", f"saved Wi-Fi profile {nm} has no security and autoconnect on"))
        elif old is None:
            changes.append(_ch("unscored_change", "new", f"saved Wi-Fi profile {nm} added"))
        elif _s(old.get("name")) != _s(pn.get("name")) or old.get("autoconnect") != pn.get("autoconnect") or (
                old.get("open") is not None and pn.get("open") is not None and _s(old.get("key_mgmt")) != _s(pn.get("key_mgmt"))):
            changes.append(_ch("unscored_change", "changed", f"saved Wi-Fi profile {nm} changed (name, security type or autoconnect)"))
    for u in sorted(set(a) - set(b)):
        changes.append(_ch("unscored_change", "gone", f"saved Wi-Fi profile {_quote(_s(a[u].get('name')))} removed"))
    return changes, nv


def _diff_bt_adapter(o, n):
    po, pn = o.get("present"), n.get("present")
    if po is not True or pn is not True:
        if po != pn:
            return [_ch("unscored_change", "changed", "Bluetooth adapter " + ("appeared" if pn else "is gone"))], []
        return [], []
    changes, nv = [], []
    if _s(o.get("address")) != _s(n.get("address")):
        changes.append(_ch("unscored_change", "changed", f"Bluetooth adapter is a different one (id {fingerprint(_s(o.get('address')))} -> {fingerprint(_s(n.get('address')))})"))
    for flag in ("powered", "discoverable", "pairable"):
        a, b = o.get(flag), n.get(flag)
        if not isinstance(a, bool) or not isinstance(b, bool):
            nv.append(f"{flag}_not_visible")
        elif flag == "discoverable" and b and not a:
            changes.append(_ch("bt_discoverable", "changed", "Bluetooth adapter became discoverable"))
        elif a != b:
            changes.append(_ch("unscored_change", "changed", f"Bluetooth adapter {flag}: {'yes' if a else 'no'} -> {'yes' if b else 'no'}"))
    return changes, nv


def _device_diff(rule, word):
    def diff(o, n):
        if o.get("adapter_present") is not True or n.get("adapter_present") is not True:
            if o.get("adapter_present") != n.get("adapter_present"):
                return [], ["adapter_presence_changed"]
            return [], []
        nv = ["item_cap"] if o.get("truncated") or n.get("truncated") else []
        a = {_s(d.get("address")): _s(d.get("name")) for d in _l(o.get("devices"))}
        b = {_s(d.get("address")): _s(d.get("name")) for d in _l(n.get("devices"))}
        changes = []
        for ad in sorted(set(b) - set(a)):
            changes.append(_ch(rule, "new", f"new {word} Bluetooth device {_quote(b[ad] or '(no name)')} (id {fingerprint(ad)})"))
        for ad in sorted(set(a) - set(b)):
            changes.append(_ch("unscored_change", "gone", f"{word} Bluetooth device {_quote(a[ad] or '(no name)')} (id {fingerprint(ad)}) removed"))
        for ad in sorted(set(a) & set(b)):
            if a[ad] != b[ad]:
                changes.append(_ch("unscored_change", "changed", f"{word} Bluetooth device (id {fingerprint(ad)}) renamed {_quote(a[ad])} -> {_quote(b[ad])}"))
        return changes, nv
    return diff


DIFFERS = {"gateway": _diff_gateway, "dns": _diff_dns, "tunnels": _diff_tunnels,
           "firewall_firewalld": _diff_firewall, "firewall_ufw": _diff_firewall, "firewall_nftables": _diff_firewall,
           "wifi_active": _diff_wifi_active, "wifi_profiles": _diff_wifi_profiles,
           "bt_adapter": _diff_bt_adapter, "bt_paired": _device_diff("bt_new_paired_device", "paired"),
           "bt_trusted": _device_diff("bt_new_trusted_device", "trusted")}
DIFFERS.update({"firewall_win_" + p.lower(): _diff_firewall for p in WIN_FW_PROFILES})
CHECK_PART.update((c, p) for p, c in WIN_CHECKS)


def _index(facts):
    out = {}
    for f in facts if isinstance(facts, list) else []:
        if isinstance(f, dict) and f.get("kind") == "posture" and isinstance(f.get("check"), str):
            out.setdefault(f["check"], _safe(f))
    return out


def _check_result(of, nf, check):
    """{'verdict', 'reason', 'changes'} for one check."""
    if nf is None:
        return {"verdict": NV, "reason": "not_collected", "changes": []}
    if nf.get("status") == NV:
        return {"verdict": NV, "reason": clean(_s(nf.get("reason")) or "unknown", 40), "changes": []}
    if of is None:
        return {"verdict": NV, "reason": "not_baselined", "changes": []}
    if of.get("status") == NV:
        return {"verdict": NV, "reason": "baseline_not_visible", "changes": []}
    try:
        changes, nvs = DIFFERS[check](of, nf)
    except Exception:                  # a hostile or malformed baseline must not take the report down
        return {"verdict": NV, "reason": "compare_error", "changes": []}
    changes = [dict(c, part=CHECK_PART[check], check=check) for c in changes[: PCAPS["changes_per_check"]]]
    if changes:
        return {"verdict": "changed", "reason": "", "changes": changes}
    if nvs:
        return {"verdict": NV, "reason": clean(nvs[0], 40), "changes": []}
    return {"verdict": "unchanged", "reason": "", "changes": []}


def compare(old_facts, new_facts):
    """{'parts': {part: {'verdict', 'checks': [{'check','verdict','reason','changes'}]}}, 'changes': [flat list]}.
    A part is 'changed' if any of its checks found a change, else 'not_visible' if any check could not look or compare,
    else 'unchanged'."""
    old, new = _index(old_facts), _index(new_facts)
    windows = any(c.startswith("firewall_win_") for c in new)
    parts, flat = {}, []
    for part in (WIN_PARTS if windows else PARTS):
        checks = []
        for p, check in (WIN_CHECKS if windows else CHECKS):
            if p != part:
                continue
            r = _check_result(old.get(check), new.get(check), check)
            checks.append(dict(r, check=check))
            flat += r["changes"]
        verdicts = [c["verdict"] for c in checks]
        parts[part] = {"verdict": "changed" if "changed" in verdicts else NV if NV in verdicts else "unchanged", "checks": checks}
    out = {"parts": parts, "changes": flat}
    if windows:
        out["not_applicable"] = list(WIN_NOT_APPLICABLE)
    return out


def to_finding(change):
    """The finding for one change: scored by scoring.py from the rule id in its fact (see POSTURE_RULES)."""
    part = change.get("part", "")
    what = _t(change.get("what", ""))
    return {"kind": "posture", "status": change.get("status", "changed"), "title": clean(f"Posture ({PART_LABEL.get(part, part)}): {what}", 200),
            "detail": what, "fact": {"kind": "posture", "part": part, "check": change.get("check", ""), "rule": change.get("rule", ""), "what": what}}
