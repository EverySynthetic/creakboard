#!/usr/bin/env python3
"""Build and sign Creakboard's update feed: dist/site/creakboard/feed/feed.json and feed.json.sig (hex Ed25519).

Runs on the maintainer's machine only (the private key is ~/.config/creakboard-signing/feed_ed25519.key, mode 600; it is
not in the repository and never goes to the web server). Uses the `cryptography` package for signing; the app itself
verifies with its own standard-library code (sentinel_watch.feed.verify), and this script checks the result that way.

The feed carries: the newest app version, the install line, and the advisory table (src/sentinel_watch/advisories.json, or
--table FILE). Installed copies use the feed's table only when its "serial" is higher than their built-in one, so bump
"serial" in the table when you publish new threat data. The feed's own serial is the time (YYYYMMDDHHMM) and must grow:
installed copies refuse an older feed.
Paid and free (2026-10-29): with --release-table, it writes TWO feeds with the same serial. --paid-out (dist/paid_feed, never inside the
public site folder) holds the full table, served only by the licence server to valid keys. OUT/ holds the free table from feedsplit.py: 30 days late,
except sections with an actively exploited hole, which go out the same day. Each paid table is archived in --snapshots.
Usage: python3 packaging/make_feed.py [--table FILE] [--notes TEXT] [--out DIR] [--release-table FILE --snapshots DIR]
"""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from sentinel_watch import advisories, feed  # noqa: E402

KEY = Path.home() / ".config/creakboard-signing/feed_ed25519.key"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--table", default=str(ROOT / "src/sentinel_watch/advisories.json"))
    ap.add_argument("--notes", default="")
    ap.add_argument("--out", default=str(ROOT / "dist/site/creakboard/feed"))
    ap.add_argument("--release-table", default=None, help="the table inside the newest released Creakboard")
    ap.add_argument("--paid-out", default=str(ROOT / "dist/paid_feed"),
                    help="where the paid feed goes: OUTSIDE the public site folder, it is copied only to the licence server")
    ap.add_argument("--snapshots", default=str(Path.home() / ".config/creakboard-signing/snapshots"))
    a = ap.parse_args()
    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
    table = advisories.check_table(json.loads(Path(a.table).read_text()))
    if table is None or not isinstance(table.get("serial"), int):
        sys.exit("the table is not usable or has no integer serial")
    out = Path(a.out)
    serial = int(time.strftime("%Y%m%d%H%M", time.gmtime()))
    old = out / "feed.json"
    if old.exists():
        prev = json.loads(old.read_text()).get("serial", 0)
        if serial <= prev:
            serial = prev + 1
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    jobs = [(out, table, "")]
    if a.release_table:
        import datetime as dt
        sys.path.insert(0, str(ROOT / "packaging"))
        import feedsplit
        release = advisories.check_table(json.loads(Path(a.release_table).read_text()))
        if release is None:
            sys.exit("the release table is not usable")
        today = dt.datetime.now(dt.timezone.utc).date()
        free, info = feedsplit.free_table(table, feedsplit.load_snapshots(a.snapshots), release, today)
        if advisories.check_table(free) is None:
            sys.exit("the free table does not pass the app's own table check")
        feedsplit.archive(table, a.snapshots, today)
        paid_out = Path(a.paid_out).resolve()
        if paid_out == out.resolve() or out.resolve() in paid_out.parents or (ROOT / "dist/site").resolve() in paid_out.parents:
            sys.exit("--paid-out must not be inside the public site folder")
        jobs = [(paid_out, table, " (paid)"), (out, free, f" (free: base {info['base']} {info['base_serial']}, "
                                                             f"exploited now: {', '.join(info['exploited_sent_now']) or 'none'})")]
    for where, tbl, label in jobs:
        doc = {"format": feed.FORMAT, "serial": serial, "issued": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "app": {"latest": version, "install": feed.INSTALL, "notes": a.notes[:400]},
               "advisories": tbl}
        body = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()
        if len(body) > feed.MAX_BYTES:
            sys.exit("feed too large")
        sig = key.sign(body).hex().encode() + b"\n"
        got, why = feed.parse(body, sig)
        if got is None:
            sys.exit(f"the signed feed does not verify with the app's own key and code: {why}")
        where.mkdir(parents=True, exist_ok=True)
        (where / "feed.json").write_bytes(body)
        (where / "feed.json.sig").write_bytes(sig)
        print(f"feed {serial}{label}: app {version}, table serial {tbl['serial']}, {len(body)} bytes, verified")


if __name__ == "__main__":
    main()
