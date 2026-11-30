"""Windows read-only collectors. Linux scans do not call this module.

Every command is a fixed argument list (no shell, no user text in the command). Tests pass a runner and a
registry reader, so this file runs on Linux against saved output. A fake root with no runner does not ask
this machine. A fact that cannot be read is not_visible. Wi-Fi facts are profile names only.
"""
from __future__ import annotations

import json
import os
import subprocess

from . import advisories
from . import agent_collectors
from . import collectors
from .common import CAPS, clean, list_dir, name, read_text
from .connections import _outbound
from . import procs

NV = "not_visible"
NV_REASONS = frozenset({
    "unparsed_output", "reparse", "command_missing", "timeout", "exec_error",
    "not_this_machine", "winreg_unavailable", "hive_refused", "unreadable", "item_cap",
    "command_refused", "bad_json", "ollama_not_found", "no_homes",
})
OUT_CAP = 262144
PS_TIMEOUT = 20
SHORT_TIMEOUT = 8
CAP = CAPS["items_per_source"]
READ_CAP = CAP + 1  # one past the keep cap so _cap can emit item_cap


def _valid_system_root(value):
    """True only for exactly X:\\Windows. Trailing slash, extra components, whitespace, and control characters are refused.
    Drive letter is ASCII A-Z; long-s Windowſ and non-ASCII drives are refused."""
    text = str(value or "")
    if len(text) != 10:
        return False
    if '"' in text or "/" in text:
        return False
    if not ("A" <= text[0] <= "Z" or "a" <= text[0] <= "z"):
        return False
    return text[1] == ":" and text[2] == "\\" and text[3:].lower() == "windows"


def _windows_directory():
    """Ask the OS for the Windows directory. None when this is not Windows or the call fails."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        n = ctypes.windll.kernel32.GetWindowsDirectoryW(buf, len(buf))
    except (AttributeError, OSError, ValueError, ImportError):
        return None
    if not n:
        return None
    text = buf.value
    return text if _valid_system_root(text) else None


def _system_root():
    os_dir = _windows_directory()
    if os_dir:
        return os_dir
    raw = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or ""
    if _valid_system_root(raw):
        return raw
    return "C:\\Windows"


def _win_path(*parts):
    return "\\".join(parts)


POWERSHELL = _win_path(_system_root(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
NETSH = _win_path(_system_root(), "System32", "netsh.exe")
ARP = _win_path(_system_root(), "System32", "arp.exe")

PS_ARGV_HEAD = (POWERSHELL, "-NoProfile", "-NonInteractive", "-Command")
SVC_COMMAND = "Get-CimInstance -ClassName Win32_Service | Select-Object Name,StartMode,PathName,StartName | ConvertTo-Json -Compress"
TASK_COMMAND = (
    "Get-ScheduledTask | ForEach-Object { [PSCustomObject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; "
    "State=$_.State.ToString(); UserId=$_.Principal.UserId} } | ConvertTo-Json -Compress"
)
LISTEN_COMMAND = "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress"
CONN_COMMAND = (
    "Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,"
    "OwningProcess | ConvertTo-Json -Compress"
)
PROC_COMMAND = "Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress"
USER_COMMAND = "Get-LocalUser | Select-Object Name,Enabled | ConvertTo-Json -Compress"
ADMIN_COMMAND = "Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectClass | ConvertTo-Json -Compress"
OLLAMA_COMMAND = (
    "$names = @(\"$env:LOCALAPPDATA\\Programs\\Ollama\\ollama.exe\", \"$env:ProgramFiles\\Ollama\\ollama.exe\"); "
    "$rows = foreach ($n in $names) { if (Test-Path -LiteralPath $n) { $i = Get-Item -LiteralPath $n; "
    "[PSCustomObject]@{Path=$n; Version=[string]$i.VersionInfo.ProductVersion} } }; "
    "[PSCustomObject]@{Rows=@($rows); Host=[string]$env:OLLAMA_HOST} | ConvertTo-Json -Compress -Depth 4"
)
WIFI_ARGV = (NETSH, "wlan", "show", "profiles")
ARP_ARGV = (ARP, "-a")
WLAN_IF_ARGV = (NETSH, "wlan", "show", "interfaces")
# Posture on Windows (11-02, a real first run listed Linux firewall tools): one read-only script. Each part reports its own
# failure in Errors, so "could not read" is never confused with "there is nothing". No setting is changed, no admin needed.
POSTURE_COMMAND = (
    "$e=@(); "
    "try { $r=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Select-Object NextHop,InterfaceAlias,RouteMetric) } catch { $r=@(); $e+='Routes' }; "
    "try { $n=@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Select-Object IPAddress,InterfaceAlias,LinkLayerAddress,@{n='State';e={$_.State.ToString()}}) } catch { $n=@(); $e+='Neigh' }; "
    "try { $a=@(Get-NetAdapter -ErrorAction Stop | Select-Object Name,InterfaceDescription,@{n='Status';e={$_.Status.ToString()}}) } catch { $a=@(); $e+='Adapters' }; "
    "try { $d=@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceAlias,ServerAddresses) } catch { $d=@(); $e+='Dns' }; "
    "try { $f=@(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,@{n='Enabled';e={$_.Enabled.ToString()}}) } catch { $f=@(); $e+='Firewall' }; "
    "[PSCustomObject]@{Routes=$r;Neigh=$n;Adapters=$a;Dns=$d;Firewall=$f;Errors=$e} | ConvertTo-Json -Compress -Depth 4"
)

WINLOGON = ("HKLM", "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon")
WINLOGON_VALUES = frozenset({"shell", "userinit"})
# QueryValueEx these two names only. Winlogon can hold DefaultPassword in plain text; EnumValue is not used on this key.
WINLOGON_NAMES = ("Shell", "Userinit")
RUN_KEYS = (
    ("HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ("HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    ("HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
    ("HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ("HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    ("HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
    ("HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ("HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    WINLOGON,
)
SKIP_USERS = {"public", "default", "default user", "all users", "defaultaccount"}
MACHINE_STARTUP = "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"


def _ps(command):
    return PS_ARGV_HEAD + (command,)


ALLOWED = frozenset({
    _ps(SVC_COMMAND), _ps(TASK_COMMAND), _ps(LISTEN_COMMAND), _ps(CONN_COMMAND), _ps(PROC_COMMAND),
    _ps(USER_COMMAND), _ps(ADMIN_COMMAND), _ps(OLLAMA_COMMAND), WIFI_ARGV, ARP_ARGV,
    _ps(POSTURE_COMMAND), WLAN_IF_ARGV,
})


def _nv(kind, source, reason):
    return {"kind": kind, "status": NV, "source": name(source), "reason": clean(reason, 40)}


def _real_machine(root):
    return os.path.abspath(root) == os.path.abspath(os.sep)


def _runner(root, runner):
    if runner is None and not _real_machine(root):
        return None
    return runner if runner is not None else default_runner


def _reg_reader(root, reg_reader):
    if reg_reader is not None:
        return reg_reader
    if not _real_machine(root):
        return None
    return default_reg_reader


def _exe_name(argv):
    head = str(argv[0] if argv else "")
    return head.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _timeout(argv):
    return PS_TIMEOUT if _exe_name(argv) in ("powershell.exe", "powershell") else SHORT_TIMEOUT


def _local_win_dir(value):
    """A local X:\\... directory. UNC, slash, and parent-traversal values are refused."""
    text = str(value or "")
    if len(text) < 3 or ".." in text or "/" in text or "\n" in text or "\r" in text:
        return ""
    if not (text[0].isalpha() and text[1] == ":" and text[2] == "\\"):
        return ""
    return text


def _runner_env():
    """Allowlist for powershell/netsh/arp. Attacker PATH, COMSPEC, TEMP, CLR, DOTNET, and compat shims do not inherit.
    OLLAMA_HOST is kept so the fixed Ollama script can read it."""
    root = _system_root()
    system32 = _win_path(root, "System32")
    env = {
        "SystemRoot": root,
        "WINDIR": root,
        "SystemDrive": root[:2] if len(root) >= 2 else "C:",
        "OS": "Windows_NT",
        "PATH": system32,
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "COMSPEC": _win_path(system32, "cmd.exe"),
        "PSModulePath": _win_path(root, "System32", "WindowsPowerShell", "v1.0", "Modules"),
        "TEMP": _win_path(root, "Temp"),
        "TMP": _win_path(root, "Temp"),
    }
    user = os.environ.get("USERNAME") or ""
    if user and all(c.isalnum() or c in "._-" for c in user) and len(user) <= 64:
        env["USERNAME"] = user
    for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
                "ProgramData", "PUBLIC"):
        val = _local_win_dir(os.environ.get(key, ""))
        if val:
            env[key] = val
    if "OLLAMA_HOST" in os.environ:
        env["OLLAMA_HOST"] = os.environ.get("OLLAMA_HOST") or ""
    return env


def default_runner(argv, timeout):
    """(returncode, stdout, stderr). Argument list, no shell. Profiler hooks and a user PSModulePath are not passed."""
    p = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=_runner_env(), shell=False, check=False, creationflags=procs.NO_WINDOW)
    return p.returncode, p.stdout[:OUT_CAP], p.stderr[:OUT_CAP]


def _call(root, runner, argv):
    run = _runner(root, runner)
    if run is None:
        return "not_this_machine", ""
    if tuple(argv) not in ALLOWED:
        return "command_refused", ""
    try:
        got = run(list(argv), _timeout(argv))
    except FileNotFoundError:
        return "command_missing", ""
    except subprocess.TimeoutExpired:
        return "timeout", ""
    except Exception:
        return "exec_error", ""
    if not isinstance(got, tuple) or len(got) != 3:
        return "exec_error", ""
    rc, out, _err = got
    if not isinstance(rc, int) or isinstance(rc, bool) or rc != 0:
        return "exec_error", ""
    return None, str(out)[:OUT_CAP]


def _json_rows(text):
    raw = str(text).lstrip("\ufeff").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if data is None:
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    return None


def _cap(rows, kind, source):
    real = [row for row in rows if row.get("status") != NV]
    if len(real) <= CAP:
        return rows
    kept, seen = [], 0
    for row in rows:
        if row.get("status") == NV:
            kept.append(row)
        elif seen < CAP:
            kept.append(row)
            seen += 1
    kept.append(_nv(kind, source, "item_cap"))
    return kept


def _pid(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if text.isdigit():
        return int(text)
    return None


def _port(value):
    pid = _pid(value)
    if pid is None or pid < 1 or pid > 65535:
        return None
    return pid


def _procs(rows):
    out = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        pid = _pid(row.get("ProcessId"))
        path = row.get("ExecutablePath") or ""
        if pid is None or not isinstance(path, str) or not path.strip():
            continue
        out[pid] = agent_collectors.redact_display(path, 300, windows=True)
    return out


def services(root="/", runner=None):
    reason, out = _call(root, runner, _ps(SVC_COMMAND))
    if reason:
        return [_nv("win_service", "Win32_Service", reason)]
    rows = _json_rows(out)
    if rows is None:
        return [_nv("win_service", "Win32_Service", "bad_json")]
    facts = []
    for row in rows:
        service = name(row.get("Name") or "")
        if not service:
            continue
        facts.append({
            "kind": "win_service", "name": service,
            "start_mode": clean(row.get("StartMode") or "", 32),
            "path": agent_collectors.redact_display(row.get("PathName") or "", 300, windows=True),
            "account": clean(row.get("StartName") or "", 80),
        })
    return _cap(facts, "win_service", "Win32_Service")


def scheduled_tasks(root="/", runner=None):
    reason, out = _call(root, runner, _ps(TASK_COMMAND))
    if reason:
        return [_nv("scheduled", "Get-ScheduledTask", reason)]
    rows = _json_rows(out)
    if rows is None:
        return [_nv("scheduled", "Get-ScheduledTask", "bad_json")]
    facts = []
    for row in rows:
        task = name(row.get("TaskName") or "")
        if not task:
            continue
        facts.append({
            "kind": "scheduled", "source": "windows_task", "user": clean(row.get("UserId") or "", 80),
            "name": task, "path": clean(row.get("TaskPath") or "", 160), "state": clean(row.get("State") or "", 32),
        })
    return _cap(facts, "scheduled", "Get-ScheduledTask")


def _own_pid():
    return os.getpid()


def _listeners(rows, procs, own_pid=None):
    """A socket is skipped only when THIS process owns it AND it is the page's registered socket, as on Linux
    (collectors._own), so another program on that port is never hidden."""
    facts = []
    for row in rows:
        port = _port(row.get("LocalPort"))
        addr = clean(row.get("LocalAddress") or "", 64)
        if port is None or not addr:
            continue
        pid = _pid(row.get("OwningProcess"))
        if own_pid is not None and pid == own_pid and ("tcp", addr, port) in collectors.OWN_LISTENERS:
            continue
        exe = procs.get(pid, "") if pid is not None else ""
        facts.append({
            "kind": "listener", "protocol": "tcp", "address": addr, "port": port,
            "process": exe or NV,
        })
    return facts


def _risky_win(path):
    """Reasons when a Windows path sits in temp or Downloads. 8.3 names and trailing dots count."""
    parts = []
    for part in str(path or "").replace("\\", "/").split("/"):
        part = part.rstrip(" .").lower()
        if "~" in part:
            stem = part.split("~", 1)[0]
            if "downloads".startswith(stem) and len(stem) >= 6:
                part = "downloads"
            elif stem in ("tmp", "temp") or ("temp".startswith(stem) and len(stem) >= 3):
                part = "temp"
        parts.append(part)
    low = "/" + "/".join(p for p in parts if p)
    why = []
    if "/temp/" in low + "/" or "/tmp/" in low + "/":
        why.append("tmp")
    if "/downloads/" in low + "/":
        why.append("download")
    return why


def _connections(rows, procs, own_pid=None):
    """Creakboard's own outbound sockets (the signed feed it just fetched, in this same process) are not a change on the
    machine. Only this exact process id is skipped: another program, even one run with the same python.exe, is still seen."""
    groups = {}
    for row in rows:
        port = _port(row.get("RemotePort"))
        addr = clean(row.get("RemoteAddress") or "", 64)
        pid = _pid(row.get("OwningProcess"))
        if port is None or not addr or pid is None:
            continue
        if own_pid is not None and pid == own_pid:
            continue
        if not _outbound(addr, port):
            continue
        exe = procs.get(pid, "")
        ident = exe or f"pid:{pid}"
        slot = groups.setdefault(ident, {"exe": exe, "ports": set(), "addrs": set()})
        if len(slot["ports"]) < 32:
            slot["ports"].add(port)
        if len(slot["addrs"]) < 64:
            slot["addrs"].add(addr)
    facts = []
    for ident in sorted(groups):
        slot = groups[ident]
        exe = slot["exe"]
        why = _risky_win(exe)
        base = os.path.basename(exe.replace("\\", "/")) if exe else ident
        facts.append({
            "kind": "connection", "status": "ok", "identity": clean(ident, 300), "name": name(base),
            "exe": clean(exe, 300), "deleted": False, "risky_dir": bool(why), "risky_why": why,
            "ports": sorted(slot["ports"]), "address_count": len(slot["addrs"]),
            "addresses": sorted(slot["addrs"]),
        })
    return facts


def net(root="/", runner=None):
    """(listeners, connections). A failed process listing leaves the pid as not_visible and still returns the sockets."""
    reason_p, out_p = _call(root, runner, _ps(PROC_COMMAND))
    procs, notes = {}, []
    if reason_p:
        notes.append(_nv("listener", "Win32_Process", reason_p))
    else:
        parsed = _json_rows(out_p)
        if parsed is None:
            notes.append(_nv("listener", "Win32_Process", "bad_json"))
        else:
            procs = _procs(parsed)
    listeners = list(notes)
    reason, out = _call(root, runner, _ps(LISTEN_COMMAND))
    if reason:
        listeners.append(_nv("listener", "Get-NetTCPConnection", reason))
    else:
        rows = _json_rows(out)
        if rows is None:
            listeners.append(_nv("listener", "Get-NetTCPConnection", "bad_json"))
        else:
            listeners.extend(_listeners(rows, procs, _own_pid()))
    conns = []
    if reason_p:
        conns.append(_nv("connection", "Win32_Process", reason_p))
    reason_c, out_c = _call(root, runner, _ps(CONN_COMMAND))
    if reason_c:
        conns.append(_nv("connection", "Get-NetTCPConnection", reason_c))
    else:
        rows = _json_rows(out_c)
        if rows is None:
            conns.append(_nv("connection", "Get-NetTCPConnection", "bad_json"))
        else:
            conns.extend(_connections(rows, procs, _own_pid()))
    return _cap(listeners, "listener", "listeners"), _cap(conns, "connection", "connections")


def accounts(root="/", runner=None):
    facts = []
    reason, out = _call(root, runner, _ps(USER_COMMAND))
    if reason:
        facts.append(_nv("account", "Get-LocalUser", reason))
    else:
        rows = _json_rows(out)
        if rows is None:
            facts.append(_nv("account", "Get-LocalUser", "bad_json"))
        else:
            for row in rows:
                user = name(row.get("Name") or "")
                if not user:
                    continue
                enabled = row.get("Enabled")
                facts.append({
                    "kind": "account", "name": user,
                    "enabled": "true" if enabled is True else "false" if enabled is False else clean(enabled, 16),
                })
    reason, out = _call(root, runner, _ps(ADMIN_COMMAND))
    if reason:
        facts.append(_nv("group", "Administrators", reason))
    else:
        rows = _json_rows(out)
        if rows is None:
            facts.append(_nv("group", "Administrators", "bad_json"))
        else:
            members = []
            for row in rows:
                who = clean(row.get("Name") or "", 80)
                if who:
                    members.append(who)
            facts.append({"kind": "group", "name": "Administrators", "members": clean(", ".join(members), 256)})
    return _cap(facts, "account", "accounts")


def windows_homes(root):
    """([(user, rel)], not_visible facts). Public and Default are skipped. A junction home is not walked."""
    pairs, gaps = [], []
    status, entries = list_dir(root, "Users", CAP)
    if status == "absent":
        return [], [_nv("account", "Users", "absent")]
    if status != "ok":
        return [], [_nv("account", "Users", entries or "unreadable")]
    for entry_name, is_link, is_dir in entries:
        if entry_name.lower() in SKIP_USERS:
            continue
        rel = f"Users/{entry_name}"
        if is_link:
            gaps.append(_nv("account", rel, "reparse"))
            continue
        if is_dir:
            pairs.append((name(entry_name), rel))
    return pairs, gaps


def _user_startup(home):
    return f"{home}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"


def default_reg_reader(hive, subkey):
    """Read one allowed Run, RunOnce, or Winlogon key. Refuses any other hive or path. Never writes.
    Winlogon is QueryValueEx of Shell and Userinit only; other values on that key are not read."""
    if (hive, subkey) not in RUN_KEYS:
        return NV, "hive_refused"
    if os.name != "nt":
        return NV, "winreg_unavailable"
    try:
        import winreg
    except ImportError:
        return NV, "winreg_unavailable"
    root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        key = winreg.OpenKey(root, subkey, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        return NV, "unreadable"
    found = {}
    try:
        if (hive, subkey) == WINLOGON:
            for value_name in WINLOGON_NAMES:
                try:
                    value, _typ = winreg.QueryValueEx(key, value_name)
                except FileNotFoundError:
                    continue
                except OSError:
                    continue
                found[str(value_name)] = value if isinstance(value, str) else ""
        else:
            index = 0
            while index < READ_CAP:
                try:
                    value_name, value, _typ = winreg.EnumValue(key, index)
                except OSError:
                    break
                found[str(value_name)] = value if isinstance(value, str) else ""
                index += 1
    finally:
        winreg.CloseKey(key)
    return "ok", found


def _startup_dir(root, rel, out):
    status, entries = list_dir(root, rel)
    if status == "absent":
        return
    if status != "ok":
        out.append(_nv("startup", rel, entries or "unreadable"))
        return
    for entry_name, is_link, is_dir in entries:
        child = f"{rel}/{entry_name}"
        if is_link:
            out.append(_nv("startup", child, "reparse"))
            continue
        if is_dir:
            continue
        out.append({"kind": "startup", "source": "startup_folder", "name": name(entry_name),
                    "path": clean(child, 300), "value": clean(child, 300)})


def startup(root="/", reg_reader=None):
    reader = _reg_reader(root, reg_reader)
    facts = []
    if reader is None:
        facts.append(_nv("startup", "registry", "not_this_machine"))
    else:
        for hive, sub in RUN_KEYS:
            status, data = reader(hive, sub)
            source = hive + "\\" + sub
            if status == "absent":
                continue
            if status != "ok" or not isinstance(data, dict):
                facts.append(_nv("startup", source, data if isinstance(data, str) else "unreadable"))
                continue
            items = list(data.items())
            if (hive, sub) == WINLOGON:
                items = [(key, raw) for key, raw in items if str(key).casefold() in WINLOGON_VALUES]
            for key, raw in items[:READ_CAP]:
                facts.append({
                    "kind": "startup", "source": name(source), "name": name(key),
                    "value": agent_collectors.redact_display(raw, 300, windows=True),
                })
    _startup_dir(root, MACHINE_STARTUP, facts)
    for _user, home in windows_homes(root)[0]:
        _startup_dir(root, _user_startup(home), facts)
    return _cap(facts, "startup", "startup")


def ssh_facts(root, pairs):
    facts = []
    if not pairs:
        return [_nv("ssh_key", "Users", "no_homes")]
    for user, home in pairs:
        rel = f"{home}/.ssh/authorized_keys"
        status, text = read_text(root, rel, CAPS["text_bytes"] * 8)
        if status == NV:
            facts.append(_nv("ssh_key", rel, text))
        if status != "ok" or text is None:
            continue
        for line in text.splitlines()[:READ_CAP]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parsed = collectors._parse_key_line(line)
            if parsed:
                facts.append({"kind": "ssh_key", "user": user, **parsed})
    return _cap(facts, "ssh_key", "ssh")


def _wifi_placeholder(value):
    """True for <None> and any other value wrapped in angle brackets."""
    text = str(value).strip()
    return len(text) >= 2 and text.startswith("<") and text.endswith(">")


def parse_wifi(text):
    """Profile names from indented 'label : value' lines. Non-indented headers, empty values, and
    angle-bracket placeholders are ignored. A line whose label mentions a key is dropped."""
    names, _pairs = _wifi_lines(text)
    return names


def _wifi_lines(text):
    names = []
    pairs = 0
    for line in str(text).splitlines():
        if not line[:1].isspace():
            continue
        if ":" not in line:
            continue
        label, _, value = line.partition(":")
        value = value.strip()
        if not value or _wifi_placeholder(value):
            continue
        pairs += 1
        if "key" in label.lower():
            continue
        names.append(clean(value, 128))
        if len(names) >= READ_CAP:
            break
    return names, pairs


def wifi(root="/", runner=None):
    if tuple(WIFI_ARGV) != (NETSH, "wlan", "show", "profiles"):
        return [_nv("wifi_profile", "netsh", "command_refused")]
    reason, out = _call(root, runner, WIFI_ARGV)
    if reason:
        return [_nv("wifi_profile", "netsh", reason)]
    names, pairs = _wifi_lines(out)
    if not names and pairs:
        return [_nv("wifi_profile", "netsh", "unparsed_output")]
    facts = [{"kind": "wifi_profile", "name": item} for item in names]
    return _cap(facts, "wifi_profile", "netsh")


def _colon_mac(value):
    text = str(value or "").strip().lower().replace("-", ":")
    parts = text.split(":")
    if len(parts) == 6 and all(len(part) == 2 and all(ch in "0123456789abcdef" for ch in part) for part in parts):
        if text == "ff:ff:ff:ff:ff:ff":
            return ""
        return text
    return ""


def _ipv4(value):
    parts = str(value).split(".")
    if len(parts) != 4:
        return ""
    try:
        nums = [int(part) for part in parts]
    except ValueError:
        return ""
    if any(num < 0 or num > 255 for num in nums):
        return ""
    return ".".join(str(num) for num in nums)


def parse_arp(text):
    facts = []
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        ip = _ipv4(parts[0])
        if not ip:
            continue
        mac = _colon_mac(parts[1])
        if not mac:
            continue
        facts.append({
            "kind": "neighbor", "status": "ok", "dev": "arp", "ip": ip, "mac": mac,
            "state": clean(parts[2], 32),
        })
        if len(facts) >= READ_CAP:
            break
    return facts


def arp_neighbors(root="/", runner=None):
    reason, out = _call(root, runner, ARP_ARGV)
    if reason:
        return [_nv("neighbor", "arp", reason)]
    return _cap(parse_arp(out), "neighbor", "arp")


def _exposure_word(listeners, host):
    host_line = f"OLLAMA_HOST={host}" if host else ""
    exposed = advisories.exposure_ollama(listeners, host_line, 11434)
    return {True: "exposed", False: "not_exposed"}.get(exposed, NV)


def ollama(root="/", runner=None, listeners=None):
    reason, out = _call(root, runner, _ps(OLLAMA_COMMAND))
    if reason:
        return [_nv("ollama_win", "ollama", reason)]
    raw = str(out).lstrip("\ufeff").strip()
    if not raw:
        return [_nv("ollama_win", "ollama", "ollama_not_found")]
    try:
        data = json.loads(raw)
    except ValueError:
        return [_nv("ollama_win", "ollama", "bad_json")]
    if not isinstance(data, dict):
        return [_nv("ollama_win", "ollama", "bad_json")]
    host = clean(data.get("Host") or "", 160)
    rows = data.get("Rows")
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        rows = []
    facts = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        path = clean(row.get("Path") or "", 300)
        version = clean(row.get("Version") or "", 40)
        if not path:
            continue
        facts.append({
            "kind": "ollama_win", "path": path, "version": version, "host": host,
            "exposure": _exposure_word(listeners, host),
        })
    if not facts:
        return [_nv("ollama_win", "ollama", "ollama_not_found")]
    return _cap(facts, "ollama_win", "ollama")


def collect(root="/", runner=None, reg_reader=None, agents=False):
    """Fact lists keyed like the Linux scan, plus services, startup, wifi and ollama_win."""
    listeners, connections = net(root, runner)
    pairs, home_gaps = windows_homes(root)
    out = {
        "services": services(root, runner),
        "scheduled": scheduled_tasks(root, runner),
        "startup": startup(root, reg_reader),
        "listeners": listeners,
        "connections": connections,
        "accounts": accounts(root, runner) + home_gaps,
        "ssh": ssh_facts(root, pairs),
        "wifi": wifi(root, runner),
        "neighbors": arp_neighbors(root, runner),
        "ollama_win": ollama(root, runner, listeners),
    }
    if agents:
        out.update(agent_collectors.collect_agents(root, home_pairs=pairs))
    return out
