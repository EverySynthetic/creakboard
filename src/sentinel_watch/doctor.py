"""Creakboard stage D: `doctor`, a read-only self-check. It looks at Creakboard's own setup and writes nothing, creates nothing, sends nothing.

Each check is {name, status ok|warn|fail, detail}. A fail means Creakboard cannot do its job (no usable baseline); a warn means
something optional or advisable is missing. The detail never contains file contents, only words and counts.
"""
from __future__ import annotations

import os
import sys

from . import baseline
from . import knowngood
from . import notify
from .common import clean

MIN_PYTHON = (3, 11)


def _c(name, status, detail):
    return {"name": name, "status": status, "detail": clean(detail, 200)}


def run(state, known_good="~/.config/creakboard/known_good.json", notify_config="~/.config/creakboard/notify.json",
        unit_dir="~/.config/systemd/user", euid=None, platform=None):
    state = os.path.expanduser(state)
    checks = []
    py = sys.version_info[:2]
    checks.append(_c("python", "ok" if py >= MIN_PYTHON else "fail", f"{py[0]}.{py[1]} (needs {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+)"))
    platform = os.name if platform is None else platform
    if platform != "posix":
        checks.append(_c("not_root", "warn", "this platform has no user-id check"))
    else:
        euid = os.geteuid() if euid is None else euid
        checks.append(_c("not_root", "ok" if euid != 0 else "warn", "runs as your user" if euid != 0 else "running as root; Creakboard needs no root"))
    data, warning = baseline.load(state)
    if warning:
        checks.append(_c("baseline", "fail", f"{warning}: a scan compares nothing (exit 3). Run: creakboard --agents baseline"))
    else:
        checks.append(_c("baseline", "ok", f"{len(data)} source(s) recorded"))
        missing = [k for k in baseline.AGENT_SOURCES if k not in data]
        checks.append(_c("agent_baseline", "ok" if not missing else "warn",
                         "agent footprint baselined" if not missing else "not baselined: " + ", ".join(missing) + ". Run: creakboard --agents baseline"))
    if platform != "posix":
        checks.append(_c("state_dir", "warn", "mode bits are not checked on this platform. Creakboard does not read ACLs"))
        checks.append(_c("windows_read", "warn",
                         "ordinary (unelevated) runs may not read HKLM Run, Winlogon, or some services. "
                         "Run from an elevated prompt to read those. Creakboard does not change the registry or services"))
    else:
        try:
            mode = os.lstat(state).st_mode & 0o777
            checks.append(_c("state_dir", "ok" if mode & 0o077 == 0 else "warn", f"mode {mode:03o}" + ("" if mode & 0o077 == 0 else " (should be 700)")))
        except OSError:
            checks.append(_c("state_dir", "warn", "absent until the first baseline is taken"))
    _, kg = knowngood.load(os.path.expanduser(known_good))
    kgs = kg.get("status")
    checks.append(_c("known_good", "ok" if kgs in ("ok", "absent") else "warn", f"{kgs}" + (" (optional)" if kgs == "absent" else "")))
    _, nstatus = notify.load_config(notify_config)
    checks.append(_c("notify", "ok" if nstatus in ("ok", "absent") else "warn", f"{nstatus}" + (" (optional; no push will be sent)" if nstatus == "absent" else "")))
    ud = os.path.expanduser(unit_dir)
    have = all(os.path.isfile(os.path.join(ud, f)) for f in ("creakboard.service", "creakboard.timer"))
    checks.append(_c("timer_units", "ok" if have else "warn", "installed" if have else "not installed (optional). See the README, section Hourly timer"))
    worst = "fail" if any(c["status"] == "fail" for c in checks) else "warn" if any(c["status"] == "warn" for c in checks) else "ok"
    return {"overall": worst, "checks": checks}


def render_text(res):
    mark = {"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}
    return "CREAKBOARD DOCTOR: " + res["overall"] + "\n" + "".join(f"  {mark[c['status']]} {c['name']}: {c['detail']}\n" for c in res["checks"])
