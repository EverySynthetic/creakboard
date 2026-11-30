"""Split one advisory table into the paid table and the free table (maintainer's machine only; nothing here ships).

Don's rule (2026-10-29):
- Paid gets every advisory the day it is checked.
- Free gets the table from DELAY_DAYS (30) ago, BUT any product section with a hole that is being actively exploited
  right now goes to free the same day. We do not let a free user get hacked to sell a subscription.
- Free never goes backwards past the table shipped in the newest release, because that table is already public.

A section counts as exploited when "exploited": true appears anywhere inside it (on the section or on any advisory,
branch or range within it). This is all-or-nothing per section, and it errs toward giving free users more: one
exploited Node hole sends the whole current Node section, including its non-exploited entries.

Snapshots: every paid table published is archived as SNAPSHOT_DIR/<YYYY-MM-DD>_<serial>.json, so the free table of any
day can be rebuilt and checked later.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
from pathlib import Path

DELAY_DAYS = 30
SNAP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_(\d+)\.json$")


def exploited(node):
    """True when "exploited": true appears anywhere in this section."""
    if isinstance(node, dict):
        if node.get("exploited") is True:
            return True
        return any(exploited(v) for v in node.values())
    if isinstance(node, list):
        return any(exploited(v) for v in node)
    return False


def _serial(t):
    s = t.get("serial") if isinstance(t, dict) else None
    return s if isinstance(s, int) and not isinstance(s, bool) else -1


def load_snapshots(folder):
    """[(date, table)] oldest first. Files that do not match the name pattern are ignored."""
    out = []
    d = Path(folder)
    if not d.is_dir():
        return out
    for p in sorted(d.iterdir()):
        m = SNAP_RE.match(p.name)
        if m:
            out.append((dt.date.fromisoformat(m.group(1)), json.loads(p.read_text(encoding="utf-8"))))
    out.sort(key=lambda x: (x[0], _serial(x[1])))
    return out


def free_table(current, snapshots, release_table, today, delay_days=DELAY_DAYS):
    """The free table for `today`. current is the paid table; snapshots is [(date, table)]; release_table is the table
    inside the newest released Creakboard. Returns (table, info)."""
    cutoff = today - dt.timedelta(days=delay_days)
    old = [t for d, t in snapshots if d <= cutoff]
    base_snap = max(old, key=_serial) if old else None
    base = release_table
    if base_snap is not None and _serial(base_snap) > _serial(release_table):
        base = base_snap
    if not isinstance(base, dict):
        raise ValueError("no release table and no snapshot old enough: nothing safe to give the free tier")
    out = copy.deepcopy(base)
    sent_now = []
    for key, section in current.items():
        if isinstance(section, (dict, list)) and exploited(section):
            out[key] = copy.deepcopy(section)
            sent_now.append(key)
    # The current serial, so installed copies prefer this over their built-in table. Its content is never older than
    # the newest release's, so that is never a step backwards.
    out["serial"] = current["serial"]
    info = {"base_serial": _serial(base), "base": "snapshot" if base is base_snap else "release",
            "exploited_sent_now": sorted(sent_now), "delay_days": delay_days, "cutoff": cutoff.isoformat()}
    return out, info


def archive(current, folder, today):
    """Keep this paid table as a snapshot. Never overwrites one with the same name."""
    d = Path(folder)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{today.isoformat()}_{current['serial']}.json"
    if not p.exists():
        p.write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return p
