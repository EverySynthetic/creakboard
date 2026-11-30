"""`creakboard service install | remove | status`: set up the hourly check (and, if asked, the tripwire watcher) as systemd
user units, in one command the owner runs on purpose. The installer never does this by itself.

What it writes: ~/.config/systemd/user/creakboard.service and creakboard.timer, plus creakboard-tripwire.service with
--tripwires. They are the templates shipped in units/ (the same files as packaging/), with @CREAKBOARD_BIN@ replaced by the
absolute path of the creakboard command. Each written file carries a marker line, so `remove` deletes only files it wrote
and never a unit the owner made by hand. A different existing file of the same name is left alone and reported.

What it runs: `systemctl --user daemon-reload`, then `enable --now` for the timer and (with --tripwires) the watcher. It
never asks for root. Standard library only.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from . import procs

MARK = "# Written by `creakboard service install`; `creakboard service remove` deletes it.\n"
UNITS_DIR = Path(__file__).resolve().with_name("units")
BASIC = ("creakboard.service", "creakboard.timer")
TRIP = "creakboard-tripwire.service"
ENABLE = {"creakboard.timer": "creakboard.timer", TRIP: TRIP}
# The path goes into ExecStart, so it must be a plain absolute path: no spaces, quotes, % (systemd specifiers) or newlines.
SAFE_BIN = re.compile(r"^/[A-Za-z0-9._/+-]{1,400}$")


def unit_dir(home=None):
    base = os.environ.get("XDG_CONFIG_HOME") if home is None else None
    return Path(base) / "systemd/user" if base else Path(home or os.path.expanduser("~")) / ".config/systemd/user"


def find_bin():
    """The creakboard command's absolute path, or None."""
    import shutil
    for cand in (shutil.which("creakboard"), os.path.expanduser("~/.local/bin/creakboard")):
        if cand and os.path.isfile(cand):
            for p in (os.path.abspath(cand), os.path.realpath(cand)):
                if SAFE_BIN.match(p):
                    return p
    return None


def render(name, bin_path):
    """The unit text for one template, or raise ValueError for an unsafe command path."""
    if not isinstance(bin_path, str) or not SAFE_BIN.match(bin_path) or "/../" in bin_path or bin_path.endswith("/.."):
        raise ValueError("unsafe_bin")
    text = (UNITS_DIR / name).read_text(encoding="utf-8")
    return MARK + text.replace("@CREAKBOARD_BIN@", bin_path)


def _ours(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.readline() == MARK
    except (OSError, UnicodeDecodeError):
        return False


def _systemctl(*args):
    try:
        r = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=30, creationflags=procs.NO_WINDOW)
        return r.returncode, (r.stderr or r.stdout).strip()[:300]
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)[:300]


def install(bin_path, tripwires=False, home=None, run=None, planted=True):
    """Write the units and enable them. Returns {"written", "kept", "refused", "enabled", "errors"}."""
    run = run or _systemctl
    out = {"written": [], "kept": [], "refused": [], "enabled": [], "errors": []}
    names = list(BASIC) + ([TRIP] if tripwires else [])
    texts = {n: render(n, bin_path) for n in names}       # raises before anything is written
    d = unit_dir(home)
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        p = d / n
        if os.path.lexists(p):
            if p.is_symlink() or not p.is_file():
                out["refused"].append(n)
                continue
            current = p.read_text(encoding="utf-8", errors="replace")
            if current == texts[n]:
                out["kept"].append(n)
                continue
            if not _ours(p):
                out["refused"].append(n)        # the owner's own unit: never overwritten
                continue
        tmp = p.with_name("." + n + ".tmp")
        tmp.write_text(texts[n], encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)
        out["written"].append(n)
    rc, msg = run("daemon-reload")
    if rc != 0:
        out["errors"].append("daemon-reload: " + msg)
        return out
    for n in names:
        unit = ENABLE.get(n)
        if not unit or n in out["refused"]:
            continue
        if unit == TRIP and not planted:
            out["errors"].append("tripwire watcher not started: nothing is planted yet (run: creakboard tripwire plant)")
            continue
        rc, msg = run("enable", "--now", unit)
        (out["enabled"] if rc == 0 else out["errors"]).append(unit if rc == 0 else f"{unit}: {msg}")
    return out


def remove(home=None, run=None):
    """Stop and disable our units, then delete only the files this command wrote."""
    run = run or _systemctl
    out = {"removed": [], "left": [], "errors": []}
    d = unit_dir(home)
    for unit in ("creakboard.timer", TRIP, "creakboard.service"):
        p = d / unit
        if not os.path.lexists(p):
            continue
        if not _ours(p):
            out["left"].append(unit)
            continue
        rc, msg = run("disable", "--now", unit)
        if rc != 0 and "not loaded" not in msg and "does not exist" not in msg:
            out["errors"].append(f"{unit}: {msg}")
        p.unlink()
        out["removed"].append(unit)
    run("daemon-reload")
    return out


def status(home=None, run=None):
    run = run or _systemctl
    d = unit_dir(home)
    out = {}
    for unit in ("creakboard.timer", TRIP):
        p = d / unit
        if not os.path.lexists(p):
            out[unit] = "not installed"
            continue
        _, enabled = run("is-enabled", unit)
        _, active = run("is-active", unit)
        out[unit] = f"{enabled or '?'}, {active or '?'}" + ("" if _ours(p) else " (your own unit file)")
    return out
