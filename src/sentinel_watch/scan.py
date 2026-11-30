#!/usr/bin/env python3
"""Creakboard CLI. Read-only scan, baseline, diff. baseline, scan, report and run do no remediation and need no root. creakboard fix is separate: it confirms one remedy, writes a backup, and can need root.

  creakboard baseline [--state DIR] [--root /]     take a baseline (writes ONLY into --state)
  creakboard scan --json [--evidence] [--state DIR] [--root /]  diff against the baseline, print findings + what was not visible
                                                (--evidence: bounded evidence + deterministic severity)
  creakboard watch [--minutes N] [--state DIR] [--root /]  sample this computer's own connections, then report once
  --agents (before the command, for baseline AND scan): also collect agent footprint
  ui [--port N] [--bind 127.0.0.1] [--no-browser]   Creakboard UI: one local page (127.0.0.1 only, random token) with the report
                                                and the buttons "Check now" and "Accept the current state as the new baseline"
  ai on|off|status                              turn the AI connector on or off (off until you turn it on)
  mcp                                           Model Context Protocol server on stdin/stdout (refused unless ai on)
  agents [--json]                               one card per AI tool found on this computer (read-only footprints)
  keys add FILE-OR-LINE [--note NAME]           put a public key fingerprint on your local list (nothing is sent)
  keys list                                     show that list
  --no-posture (or {"posture": false} in config.json): do not read this machine's network posture (wired, Wi-Fi, Bluetooth)
  scan --ids / --all / --known-good FILE: finding ids and the owner's known-good list (see the README)

Exit codes: 0 = finished, no alert at or above the threshold; 1 = doctor found a failure; 2 = usage error (also: --root
other than / without --state on a command that writes state); 3 = no usable baseline (nothing compared: NOT 'clean');
4 = report/run found at least one alert at or above the threshold.
creakboard fix: 0 listed or not applied; 1 when --yes was refused because the remedy needs root; 4 when an applied re-check is still vulnerable.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__  # noqa: E402
from . import advisories  # noqa: E402
from . import posture  # noqa: E402
from .baseline import AGENT_SOURCES, diff, load, not_visible, write  # noqa: E402
from .collectors import collect  # noqa: E402


def _with_evidence(findings, root):
    from . import evidence
    from . import scoring
    findings = evidence.attach_all(findings, root)
    for f in findings:
        parts = scoring.score_parts(f)
        f["severity"] = parts["score"]
        f["severity_label"] = scoring.severity_label(f["severity"])
        f["score_parts"] = {k: parts[k] for k in ("base", "novelty", "unusual", "floor", "routine")}
    return findings


DEFAULT_STATE = "~/.local/share/creakboard"
DEFAULT_CONFIG = "~/.config/creakboard"
EXIT_CODES_HELP = """exit codes:
  0  finished; no alert at or above the threshold (NOT a verdict that the machine is clean)
  1  doctor found a failure (for example the baseline is missing)
  2  usage error, including: --root DIR (not /) without --state DIR on baseline or run, and on fix, which would overwrite your real state
  3  no usable baseline: nothing was compared (NOT clean). Take one: creakboard --agents baseline
  4  report or run found at least one alert at or above the threshold (alerts reach you through notify if configured)
  fix  0 listed or not applied; 1 when --yes was refused because the remedy needs root; 4 when an applied re-check is still vulnerable
  watch samples connections and then uses the same codes as report. It does not write state."""


def windows_paths(platform, environ):
    """State and config directories. Linux stays on the home paths. Windows uses LOCALAPPDATA and APPDATA."""
    state, config = DEFAULT_STATE, DEFAULT_CONFIG
    if platform == "nt":
        local = environ.get("LOCALAPPDATA")
        roam = environ.get("APPDATA")
        if local:
            state = os.path.join(local, "Creakboard")
        if roam:
            config = os.path.join(roam, "Creakboard")
    return state, config


def _use_platform_paths():
    global DEFAULT_STATE, DEFAULT_CONFIG
    if os.name != "nt":
        return
    DEFAULT_STATE, DEFAULT_CONFIG = windows_paths(os.name, os.environ)


def _is_real_root(root, platform=None):
    """True for '/', '//', '/.' and the like (lexical only: a symlink to / is NOT treated as the real root).
    On Windows the process root is a drive root, which abspath('/') already is."""
    if (os.name if platform is None else platform) == "nt":
        return os.path.abspath(root) == os.path.abspath(os.sep)
    return os.path.abspath(root).strip("/") == ""


def _ui_root_ok(a, state_given):
    """`creakboard ui` has a baseline button that writes state, so it follows the rule for `baseline`: a fake --root needs --state."""
    if state_given or _is_real_root(a.root):
        return True
    print(f"creakboard: refusing to ui: --root {a.root} is not / and --state was not given, so its baseline button would write the "
          "state of a different tree over your real baseline. Pass --state DIR as well (see the README).", file=sys.stderr)
    return False


def _default_config(state, state_given, filename):
    """known_good.json / notify.json follow --state when it was given (so an experiment never touches your real config);
    otherwise they live in ~/.config/creakboard."""
    return os.path.join(state if state_given else DEFAULT_CONFIG, filename)


def _tripwire(a, state):
    """`creakboard tripwire ...` and `creakboard logbook ...`. Plant writes bait files the owner asked for; the rest only
    reads, or appends to Creakboard's own logbook."""
    from . import tripwire as T
    if a.cmd == "logbook":
        if a.action == "verify":
            res = T.verify(state)
            if a.json:
                print(json.dumps(res, sort_keys=True))
            else:
                print(f"logbook: {res['status']}, {res['lines']} lines, {res['hits']} hits"
                      + (f", problem: {res['problem']}" if res["problem"] else "")
                      + (f", head {res['head'][:12]}" if res.get("head") else ""))
                for g in res["gaps"]:
                    print(f"  watcher not running from {time.strftime('%Y-%m-%d %H:%M', time.localtime(g['from']))} "
                          f"to {time.strftime('%Y-%m-%d %H:%M', time.localtime(g['to']))} (machine off, or someone stopped it)")
            return 0 if res["status"] in ("ok", "empty") else 1
        out = a.out or f"creakboard-evidence-{time.strftime('%Y%m%d-%H%M%S')}.zip"
        res = T.export(state, out)
        print(json.dumps({"out": out, "verify": res}) if a.json else f"wrote {out} (logbook {res['status']}, {res['hits']} hits)")
        return 0 if res["status"] in ("ok", "empty") else 1
    notify_config = a.notify_config or _default_config(state, a.state is not None, "notify.json")
    if a.action == "plant":
        res = T.plant(state, home=os.path.expanduser(a.home) if a.home else None)
        if a.json:
            print(json.dumps({"planted": [{"kind": b["kind"], "path": b["path"]} for b in res["planted"]], "skipped": res["skipped"]}))
        else:
            for b in res["planted"]:
                print(f"planted {b['kind']}: {b['path']}  (fake; only an intruder has a reason to open it)")
            for b in res["skipped"]:
                print(f"skipped {b['kind']}: {b['path']} ({b['why']})")
            print("Start the watcher: systemctl --user enable --now creakboard-tripwire.service")
        return 0
    if a.action == "status":
        data = T.load(state)
        baits = [] if not data else [dict(kind=b["kind"], path=b["path"], state=T.bait_state(b)) for b in data["baits"]]
        res = T.verify(state)
        if a.json:
            print(json.dumps({"baits": baits, "logbook": res}, sort_keys=True))
        else:
            if not baits:
                print("no tripwires planted (creakboard tripwire plant)")
            for b in baits:
                print(f"{b['kind']}: {b['path']} [{b['state']}]")
            print(f"logbook: {res['status']}, {res['hits']} hits")
        return 0
    if a.action == "ok":
        if a.seq is None or T.mark_ok(state, a.seq) is None:
            print("creakboard: give the logbook number of a hit (creakboard tripwire status)", file=sys.stderr)
            return 2
        print(f"hit #{a.seq} marked as yours (a new logbook line; nothing was edited)")
        return 0
    import signal
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))     # systemctl stop: let the watcher write its watch_stop line
    hits = T.watch(state, notify_config=notify_config)
    if hits < 0:
        print("creakboard: no tripwires planted (creakboard tripwire plant)", file=sys.stderr)
        return 3
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Creakboard scanner (read-only collectors)", epilog=EXIT_CODES_HELP,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"creakboard {__version__}")
    ap.add_argument("--state", default=None, help="state folder (default ~/.local/share/creakboard; on Windows, "
                    "%%LOCALAPPDATA%%\\Creakboard; known_good.json and notify.json default to this folder when it is given)")
    ap.add_argument("--root", default="/")
    ap.add_argument("--agents", action="store_true", help="also collect agent footprint (MCP, hooks, git hooks, rc files, ...)")
    ap.add_argument("--no-posture", action="store_true", help="do not read the network posture (wired, Wi-Fi, Bluetooth); "
                    "a config.json with {\"posture\": false} does the same")
    ap.add_argument("--config", default=None, help="owner config file (default: config.json in the state folder when --state is "
                    "given, else ~/.config/creakboard/config.json); keys are posture and explain")
    sub = ap.add_subparsers(dest="cmd", required=True)
    bl = sub.add_parser("baseline")
    sc = sub.add_parser("scan")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--evidence", action="store_true", help="attach bounded evidence and a deterministic severity")
    sc.add_argument("--ids", action="store_true", help="add a stable id to every finding (for the known-good list)")
    sc.add_argument("--all", action="store_true", help="keep findings the owner accepted (marked accepted) instead of dropping them")
    sc.add_argument("--known-good", default=None)
    for nm, hlp in (("report", "scan (agents, evidence, ids) and print the one-page report"),
                    ("run", "report, remember it in the state dir, push NEW alerts if notify.json exists (for the timer)")):
        p2 = sub.add_parser(nm, help=hlp)
        p2.add_argument("--json", action="store_true")
        p2.add_argument("--threshold", type=int, default=None, help="severity that counts as an alert (default: scoring.ALERT_AT)")
        p2.add_argument("--known-good", default=None)
        p2.add_argument("--notify-config", default=None)
        p2.add_argument("--explain", action="store_true", help="ask the configured loopback model to explain medium findings and above")
    w = sub.add_parser("watch", help="sample this computer's own connections, then report once (read-only)")
    w.add_argument("--minutes", type=int, default=10, help="how long to sample, from 1 to 120 (default 10)")
    w.add_argument("--json", action="store_true")
    w.add_argument("--threshold", type=int, default=None)
    w.add_argument("--explain", action="store_true", help="ask the configured loopback model to explain medium findings and above")
    ui = sub.add_parser("ui", help="Creakboard UI: serve one local page (127.0.0.1 only) with the report and the baseline buttons")
    ui.add_argument("--port", type=int, default=0, help="port to listen on (default: a free one)")
    ui.add_argument("--bind", default="127.0.0.1", help="address to listen on; only 127.0.0.1 is accepted")
    ui.add_argument("--no-browser", action="store_true", help="print the link but do not open a browser")
    ui.add_argument("--exit-when-idle", type=int, default=0, metavar="MINUTES",
                    help="stop by itself MINUTES after the page was closed (the Windows shortcut uses this; default: run until Ctrl+C)")
    ui.add_argument("--threshold", type=int, default=None, help="severity that counts as an alert (default: scoring.ALERT_AT)")
    ui.add_argument("--known-good", default=None)
    for sp in (bl, sc, sub.choices["report"], sub.choices["run"], w, ui):       # --no-posture is accepted after the command too
        sp.add_argument("--no-posture", action="store_true", default=argparse.SUPPRESS, help="same as --no-posture before the command")
    fx = sub.add_parser("fix", help="list or apply one confirmed remedy; baseline, scan, report and run stay read-only")
    fx.add_argument("--only", default=None, help="apply only this fix id; required with --yes")
    fx.add_argument("--yes", action="store_true", help="confirm the --only remedy; refused when --only is absent")
    fx.add_argument("--undo", default=None, help="restore one fix from its undo record")
    fx.add_argument("--json", action="store_true")
    up = sub.add_parser("updates", help="turn the daily check of Creakboard's signed update feed on or off, or show it")
    up.add_argument("setting", choices=("on", "off", "status"))
    uc = sub.add_parser("update-check", help="check Creakboard's signed update feed now (one HTTPS request to everysynthetic.org)")
    uc.add_argument("--json", action="store_true")
    sv = sub.add_parser("service", help="set up (or remove) the hourly check and, with --tripwires, the tripwire watcher "
                        "as systemd user units")
    sv.add_argument("action", choices=("install", "remove", "status"))
    sv.add_argument("--tripwires", action="store_true", help="with install: also the tripwire watcher")
    sv.add_argument("--bin", default=None, help="the creakboard command's absolute path (default: found on PATH)")
    li = sub.add_parser("licence", help="add, check or remove a paid-tier key (live signed feed twice a day)")
    li.add_argument("action", choices=("add", "status", "remove", "seat"))
    li.add_argument("key", nargs="?", default=None, help="with add: the key from your email")
    li.add_argument("--label", default="", help="with seat: a note for your records, e.g. the customer's name or ticket")
    li.add_argument("--json", action="store_true")
    tw = sub.add_parser("tripwire", help="bait files that only an intruder would touch, and a watcher that writes every touch down")
    tw.add_argument("action", choices=("plant", "status", "watch", "ok"))
    tw.add_argument("seq", nargs="?", type=int, default=None, help="with ok: the logbook number of a hit that was your own backup or search")
    tw.add_argument("--home", default=None, help="plant into this folder instead of your home (for a test)")
    tw.add_argument("--notify-config", default=None)
    tw.add_argument("--json", action="store_true")
    lb = sub.add_parser("logbook", help="check the tripwire logbook's hash chain, or export it as evidence")
    lb.add_argument("action", choices=("verify", "export"))
    lb.add_argument("--out", default=None, help="with export: the zip to write (default creakboard-evidence-<time>.zip here)")
    lb.add_argument("--json", action="store_true")
    dc = sub.add_parser("doctor", help="read-only self-check of Creakboard's own setup")
    dc.add_argument("--json", action="store_true")
    dc.add_argument("--known-good", default=None)
    dc.add_argument("--notify-config", default=None)
    ai = sub.add_parser("ai", help="turn the AI connector on or off, or show it (off until you turn it on)")
    ai.add_argument("setting", choices=("on", "off", "status"))
    sub.add_parser("mcp", help="Model Context Protocol server on stdin/stdout (JSON-RPC 2.0); refused unless creakboard ai on")
    ag = sub.add_parser("agents", help="one card per AI tool found on this computer (read-only footprints)")
    ag.add_argument("--json", action="store_true")
    ky = sub.add_parser("keys", help="your own list of SSH keys (local only; nothing is sent)")
    ky.add_argument("action", choices=("add", "list"))
    ky.add_argument("item", nargs="?", default=None,
                    help="with add: a .pub file, a public-key line, or a SHA256 fingerprint")
    ky.add_argument("--note", default="", help="with add: a short label, e.g. Frosty or laptop")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    state_given = a.state is not None
    _use_platform_paths()
    state = os.path.expanduser(a.state if state_given else DEFAULT_STATE)
    if a.cmd in ("baseline", "run", "fix", "watch") or (a.cmd == "keys" and getattr(a, "action", "") == "add"):
        if not _is_real_root(a.root) and not state_given:
            print(f"creakboard: refusing to {a.cmd}: --root {a.root} is not / and --state was not given, so this would write the "
                  "state of a different tree over your real baseline. Pass --state DIR as well (see the README).", file=sys.stderr)
            return 2
    if a.cmd == "ui" and not _ui_root_ok(a, state_given):
        return 2
    if a.config is None:
        a.config = _default_config(state, state_given, "config.json")
    if hasattr(a, "known_good") and a.known_good is None:
        a.known_good = _default_config(state, state_given, "known_good.json")
    if hasattr(a, "notify_config") and a.notify_config is None:
        a.notify_config = _default_config(state, state_given, "notify.json")
    if a.cmd in ("tripwire", "logbook", "service") and os.name == "nt":
        print(f"creakboard {a.cmd}: Linux only for now. On Windows, open Creakboard from the Start menu to see the report.",
              file=sys.stderr)
        return 2
    if a.cmd in ("tripwire", "logbook"):
        return _tripwire(a, state)
    if a.cmd == "service":
        return _service(a, state)
    if a.cmd == "watch":
        from . import connections
        if not 1 <= a.minutes <= connections.MAX_MINUTES:
            sys.stderr.write("creakboard: --minutes must be from 1 to 120\n")
            return 2
    explain_cfg = None
    if getattr(a, "explain", False):
        from . import explain
        explain_cfg, status = explain.load_config(a.config)
        if status != "ok":
            sys.stderr.write(f"creakboard: --explain refused ({status})\n")
            return 2
    a.explain_cfg = explain_cfg
    from . import feed
    if a.cmd in ("ai", "mcp"):
        from . import mcp as mcp_mod
        return mcp_mod.cli(a, state)
    if a.cmd == "updates":
        return _updates(a, state, feed)
    if a.cmd == "licence":
        return _licence(a, state, feed)
    if a.cmd == "update-check":
        got = feed.check(state, a.config, force=True)
        info = feed.summary(state)
        info["setting"] = feed.load_setting(a.config)[0]
        print(json.dumps({"check": got, "updates": info}) if a.json else "\n".join(_report().updates_text(info)))
        return 0 if got.get("status") == "ok" else 1
    if a.cmd == "run":
        a.feed_check = feed.check(state, a.config)       # at most once a day, and only when the owner said yes
    feed.activate(state)                                  # a newer signed threat table, if one was accepted
    if a.cmd == "watch":
        return _watch(a, state)
    if a.cmd == "fix":
        from . import fixes
        return fixes.cli(a.root, state, only=a.only, yes=a.yes, undo_id=a.undo, json_out=a.json)
    if a.cmd == "ui":
        from . import ui as ui_mod
        return ui_mod.run(a, state)
    if a.cmd == "doctor":
        from . import doctor
        res = doctor.run(state, a.known_good, a.notify_config)
        print(json.dumps(res) if a.json else doctor.render_text(res), end="" if not a.json else "\n")
        return 1 if res["overall"] == "fail" else 0
    if a.cmd == "agents":
        from . import agents_view
        return agents_view.cli(a, state)
    if a.cmd == "keys":
        from . import ssh_origin
        return ssh_origin.cli(a, _default_config(state, state_given, "my_keys.txt"))
    if a.cmd in ("report", "run"):
        a.agents, a.evidence, a.ids, a.all = True, True, True, False
        a.fold_migration = a.cmd == "run" or _is_real_root(a.root) or a.state is not None
        payload, code = _scan(a, state)
        from . import report
        rep = report.build(payload, threshold=a.threshold if a.threshold is not None else report.scoring.ALERT_AT)
        if a.explain_cfg:
            from . import explain
            rep = explain.attach(rep, a.explain_cfg)
        rep["updates"] = dict(feed.summary(state), setting=feed.load_setting(a.config)[0])
        from . import tripwire
        rep["tripwires"] = tripwire.summary(state)
        if a.cmd == "run" and code == 0:
            from . import notify
            rep["notify"] = notify.notify_new(rep, state, a.notify_config)
            rep["notify_update"] = feed.notify_update(state, a.notify_config)
            _save_last(rep, state)
        print(json.dumps(share_safe(rep)) if a.json else report.render_text(rep), end="" if not a.json else "\n")
        if code == 0 and (rep["counts"]["alerts"] > 0 or (rep.get("tripwires") or {}).get("alarm")):
            return 4
        return code
    payload, code = _scan(a, state)
    print(json.dumps(share_safe(payload)))
    return code


def _report():
    from . import report
    return report


SHARE_EXEC_KEYS = ("exec", "lines")        # the raw ExecStart= / cron lines of systemd_unit and scheduled facts


def share_safe(obj):
    """A copy for printing: command lines in systemd_unit and scheduled facts go through redact_text, so a person pasting
    `scan --json` or `report --json` into a bug report does not paste a secret (R-03). The baseline file and the diff keep
    the raw text, so what Creakboard compares does not change."""
    from .agent_collectors import redact_text
    if isinstance(obj, dict):
        out = {k: share_safe(v) for k, v in obj.items()}
        if obj.get("kind") in ("systemd_unit", "scheduled"):
            if isinstance(out.get("detail"), str):      # a finding carries the fact as a JSON string
                out["detail"] = redact_text(out["detail"])
            for k in SHARE_EXEC_KEYS:
                v = out.get(k)
                if isinstance(v, str):
                    out[k] = redact_text(v)
                elif isinstance(v, list):
                    out[k] = [redact_text(x) if isinstance(x, str) else x for x in v]
        return out
    if isinstance(obj, list):
        return [share_safe(v) for v in obj]
    return obj


def _service(a, state):
    """`creakboard service install [--tripwires] | remove | status`."""
    from . import service, tripwire
    if a.action == "status":
        for unit, st in service.status().items():
            print(f"{unit}: {st}")
        return 0
    if a.action == "remove":
        got = service.remove()
        for u in got["removed"]:
            print(f"stopped and removed {u}")
        for u in got["left"]:
            print(f"left {u} alone: it was not written by this command")
        for e in got["errors"]:
            print("problem: " + e, file=sys.stderr)
        if not got["removed"] and not got["left"]:
            print("nothing to remove")
        print("Your baseline, reports, logbook and any bait files are kept. Bait files are listed by: creakboard tripwire status")
        return 1 if got["errors"] else 0
    bin_path = a.bin or service.find_bin()
    if not bin_path:
        print("creakboard: could not find the creakboard command's path; pass it with --bin /absolute/path", file=sys.stderr)
        return 2
    try:
        got = service.install(bin_path, tripwires=a.tripwires, planted=tripwire.load(state) is not None)
    except ValueError:
        print(f"creakboard: refusing {bin_path!r}: the path must be absolute, with no spaces, quotes or %", file=sys.stderr)
        return 2
    for u in got["written"]:
        print(f"wrote {service.unit_dir() / u}")
    for u in got["kept"]:
        print(f"{u}: already up to date")
    for u in got["refused"]:
        print(f"left {u} alone: a different file of that name is already there (yours, not ours)")
    for u in got["enabled"]:
        print(f"enabled and started {u}")
    for e in got["errors"]:
        print("problem: " + e, file=sys.stderr)
    if "creakboard.timer" in got["enabled"]:
        print("The hourly check runs `creakboard run`. Until you take a baseline (creakboard --agents baseline) it reports "
              "that nothing was compared. To keep it running while you are logged out: loginctl enable-linger $USER")
    return 1 if got["errors"] or got["refused"] else 0


def _licence(a, state, feed):
    """`creakboard licence add KEY | status | remove | seat`. Only status and seat talk to the network, and only to the
    licence server."""
    from . import licence
    if a.action == "seat":
        res = feed.request_seat(state, a.label)
        if a.json:
            print(json.dumps(res))
        else:
            print("\n".join(_report().seat_text(res)))
        return 0 if res.get("status") == "ok" else 1
    if a.action == "add":
        got = licence.save(state, a.key or "")
        if got != "ok":
            print(f"creakboard: licence not added: {got}" + (" (paste the whole key from the email, it starts CB1-)"
                                                              if got == "bad_key" else ""), file=sys.stderr)
            return 2
        on = feed.load_setting(a.config)[0]
        print(f"Licence added ({licence.mask(a.key.strip())}). Update checks now ask for the paid feed, twice a day.")
        if not on:
            print("Update checks are off, so nothing will be fetched yet. Turn them on with: creakboard updates on")
        print("Fetch now with: creakboard update-check")
        return 0
    if a.action == "remove":
        got = licence.remove(state)
        print("Licence removed; update checks use the free feed." if got == "ok" else "No licence was stored.")
        return 0
    lic, why = licence.load(state)
    res = feed.licence_status(state)
    if lic:
        res["stated"] = licence.stated(lic["key"])
        res["key"] = licence.mask(lic["key"])
    if a.json:
        print(json.dumps(res))
    else:
        print("\n".join(_report().licence_text(res)))
    return 0 if res.get("status") == "ok" and res.get("active") else 1


def _updates(a, state, feed):
    """`creakboard updates on|off|status`: the update_check key in config.json (other keys are kept)."""
    if a.setting == "status":
        on, why = feed.load_setting(a.config)
        info = dict(feed.summary(state), setting=on)
        print("\n".join(_report().updates_text(info)))
        print("  setting: " + ("on (once a day, during `creakboard run`)" if on else f"off ({why})"))
        return 0
    got = feed.save_setting(a.config, a.setting == "on")
    if got != "ok":
        print(f"creakboard: could not change {a.config}: {got}", file=sys.stderr)
        return 2
    print("Daily update checks are " + ("on: once a day, `creakboard run` fetches one signed file from everysynthetic.org; "
                                         "nothing about you is sent." if a.setting == "on" else "off."))
    return 0


def _save_last(rep, state):
    """The last report, kept inside the state dir only (mode 600, atomic). Best effort: a full disk must not hide the report."""
    import tempfile
    try:
        fd, tmp = tempfile.mkstemp(dir=state, prefix=".last-", suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump(rep, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(state, "last_report.json"))
    except OSError:
        pass


def _posture_plan(a):
    """(mode, why, config note). mode: 'on', 'off' (flag or config) or 'skipped' (a fake --root: posture reads the live machine,
    so it is not run there unless a test supplies its own command runner)."""
    setting, cstatus = posture.load_config(a.config)
    note = cstatus if cstatus not in ("absent", "ok") else ""
    if getattr(a, "no_posture", False):
        return "off", "flag", note
    if setting is False:
        return "off", "config", note
    if not _is_real_root(a.root) and posture.RUNNER is None:
        return "skipped", "root_not_real", note
    return "on", "", note


def _posture_status(mode, why, note, cmp=None):
    out = {"status": {"on": "compared"}.get(mode, mode)}
    if why:
        out["reason"] = why
    if note:
        out["config_ignored"] = note
    if cmp is not None:
        out["parts"] = cmp["parts"]
        if cmp.get("not_applicable"):
            out["not_applicable"] = list(cmp["not_applicable"])
    return out


def _apply_windows(data, root, platform=None, runner=None, reg_reader=None, agents=False):
    """On Windows, replace the Linux command facts with winwatch. On any other platform this returns data unchanged."""
    if (os.name if platform is None else platform) != "nt":
        return data
    from . import winwatch
    data.update(winwatch.collect(root, runner=runner, reg_reader=reg_reader, agents=agents))
    return data


def _ssh_facts_as_findings(data):
    """Collector ssh facts as ssh_key findings, so baseline can remember them without a diff."""
    out = []
    for f in data.get("ssh") or []:
        if isinstance(f, dict) and f.get("kind") == "ssh_key":
            out.append({"kind": "ssh_key", "fact": f})
    return out


def _annotate_ssh_origin(a, state, findings, have_baseline=True):
    """Origin text on ssh_key findings. Persist first_seen for run/baseline/report (Check now).
    report with a fake --root and no --state stays read-only so it cannot write the live state folder.
    run/report with no usable baseline do not create ssh_first_seen.json."""
    from . import ssh_origin
    persist = a.cmd in ("run", "baseline", "report") and (
        a.cmd != "report" or _is_real_root(a.root) or a.state is not None)
    if persist and a.cmd != "baseline" and not have_baseline:
        persist = False
    ssh_origin.annotate_findings(
        findings, a.root,
        _default_config(state, a.state is not None, "my_keys.txt"),
        os.path.join(state, "ssh_first_seen.json"),
        persist=persist,
    )


def _fold_after_update(a, state, old, data, written_by):
    """The first scan against a baseline an older Creakboard wrote (legacy.py): what only this version's way of reading
    shows is folded into `old` (in place), so it is not compared, and returned as scored findings to list once under their
    own heading. Real changes the old version would also have seen stay in the compare. The folded baseline is written
    only when a.fold_migration is set (run, report and Check now under the same rule as ssh_first_seen.json); a
    read-only caller folds again next time. None when there is nothing to fold."""
    from . import legacy
    if os.name == "nt" or not legacy.needs_fold(written_by):
        return None
    folded = legacy.fold(old, data, a.root)
    if not folded:
        return None
    from . import evidence, scoring
    newly = evidence.findings_with_facts({k: legacy.remark(k, old[k]) for k in folded}, folded)
    for f in newly:
        f["severity"] = scoring.score(f)
    if getattr(a, "fold_migration", False):
        path = os.path.join(state, "baseline.json")
        when = os.stat(path).st_mtime
        write({**old, **folded}, state)
        os.utime(path, (when, when))          # still the day the owner took the baseline
    old.update(folded)
    return newly


def _scan(a, state):
    """The scan itself: returns (result dict, exit code). Exit 3 = no usable baseline (nothing compared: NOT clean)."""
    t0 = time.time()
    data = collect(a.root)
    if a.agents:
        from . import agent_collectors
        data.update(agent_collectors.collect_agents(a.root))
    pmode, pwhy, pnote = _posture_plan(a)
    if pmode == "on":
        data["posture"] = posture.collect(a.root)
    data["advisory_files"] = advisories.collect_files(a.root)
    from . import connections, neighbors
    data["connections"] = connections.collect(a.root)
    data["neighbors"] = neighbors.collect(a.root)
    _apply_windows(data, a.root, agents=bool(a.agents))
    assessed = advisories.assess(a.root, data)
    litellm = advisories.collect_litellm(a.root)
    assessed = advisories.attach_litellm(assessed, litellm)
    if a.cmd == "baseline":
        write(data, state)
        _annotate_ssh_origin(a, state, _ssh_facts_as_findings(data))
        return {"baseline": "written", "counts": {k: len(v) for k, v in data.items()},
                "not_visible": len(not_visible(data)) + len(litellm.get("not_visible") or []),
                "posture": _posture_status(pmode, pwhy, pnote)["status"],
                "advisories": advisories.section(assessed, "recorded")}, 0
    old, warning, written_by = load(state, with_version=True)
    newly = _fold_after_update(a, state, old, data, written_by) if warning is None else None
    new_posture, old_posture = data.pop("posture", None), old.pop("posture", None)
    new_adv, old_adv = data.pop("advisory_files", None), old.pop("advisory_files", None)
    new_conn, old_conn = data.pop("connections", None), old.pop("connections", None)
    new_nei, old_nei = data.pop("neighbors", None), old.pop("neighbors", None)
    extra = {}
    if a.agents:
        extra["not_baselined"] = [k for k in AGENT_SOURCES if k not in old] if warning is None else []
        data = {k: v for k, v in data.items() if k not in extra["not_baselined"]}
    else:
        old = {k: v for k, v in old.items() if k not in AGENT_SOURCES}
    from . import knowngood
    accepted, kg = knowngood.load(a.known_good)
    use_facts = a.evidence or a.agents or a.ids or kg["status"] == "ok"
    cmp, pairs = None, []
    if pmode == "on" and warning is None:
        if old_posture is None:
            extra.setdefault("not_baselined", []).append("posture")
        else:
            from . import scoring
            cmp = posture.compare(old_posture, new_posture)
            pairs = [(c, posture.to_finding(c)) for c in cmp["changes"]]
            for _, f in pairs:
                f["severity"] = scoring.score(f)
    pfindings = [f for _, f in pairs]
    adv_findings, cfindings, nfindings = [], [], []
    fp_status = "no_baseline" if warning is not None else ("not_baselined" if old_adv is None else "compared")
    if warning is None:
        from . import scoring
        if old_adv is None:
            extra.setdefault("not_baselined", []).append("advisory_files")
        else:
            for ch in advisories.compare(old_adv, new_adv or []):
                f = advisories.to_finding(ch)
                f["severity"] = scoring.score(f)
                adv_findings.append(f)
        for f in advisories.version_findings(assessed):
            f["severity"] = scoring.score(f)
            adv_findings.append(f)
        for f in advisories.litellm_findings(litellm):
            f["severity"] = scoring.score(f)
            adv_findings.append(f)
        if old_conn is None:
            extra.setdefault("not_baselined", []).append("connections")
        else:
            for ch in connections.compare(old_conn, new_conn or []):
                cf = connections.to_finding(ch)
                cf["severity"] = scoring.score(cf)
                cfindings.append(cf)
        if old_nei is None:
            extra.setdefault("not_baselined", []).append("neighbors")
        else:
            for ch in neighbors.compare(old_nei, new_nei or [], neighbors.gateway_ips(new_posture)):
                nf = neighbors.to_finding(ch)
                nf["severity"] = scoring.score(nf)
                nfindings.append(nf)
    if warning is not None:
        findings = []
    elif use_facts:
        from . import evidence
        findings = evidence.findings_with_facts(old, data) + pfindings + adv_findings + cfindings + nfindings
        if a.agents:
            from . import agent_collectors
            agent_collectors.annotate(findings, old)
        findings, kg["hidden"] = knowngood.apply(findings, accepted, a.all)
        if a.evidence:
            findings = _with_evidence(findings, a.root)
    else:
        findings = diff(old, data) + pfindings + adv_findings + cfindings + nfindings
    _annotate_ssh_origin(a, state, findings, have_baseline=warning is None)
    if newly is not None:
        extra["newly_visible"] = _with_evidence(newly, a.root) if a.evidence else newly
        extra["newly_visible_saved"] = bool(getattr(a, "fold_migration", False))
    if kg["status"] != "absent":
        extra["known_good"] = kg
    kept = {id(f) for f in findings}
    for c, f in pairs:                         # tie each change to its finding id; an accepted one stays listed but marked
        c["id"] = f.get("id", "")
        c["accepted"] = id(f) not in kept or bool(f.get("accepted"))
    section = _posture_status(pmode, pwhy, pnote, cmp)
    if pmode == "on" and warning is None and cmp is None:
        section["status"] = "not_baselined"
    if warning is not None and pmode == "on":
        section["status"] = "no_baseline"
    return {"findings": findings, "not_visible": not_visible(data) + not_visible({"posture": new_posture or []}) + not_visible({"advisory_files": new_adv or []}) + not_visible({"connections": new_conn or []}) + not_visible({"neighbors": new_nei or []}) + (litellm.get("not_visible") or []),
            "warning": warning, "posture": section, "advisories": advisories.section(assessed, fp_status),
            "counts": {k: len(v) for k, v in data.items()}, "seconds": round(time.time() - t0, 2), **extra}, 3 if warning else 0




def _watch(a, state):
    """Sample connections, then apply the connection and neighbour rules once. Does not write the baseline or last_report."""
    from . import connections, neighbors, posture, report, scoring
    observed, partial = connections.sample(a.root, a.minutes)
    neigh = neighbors.collect(a.root)
    old, warning = load(state)
    findings, extra_nb = [], []
    if warning is None:
        old_conn, old_nei = old.get("connections"), old.get("neighbors")
        if old_conn is None:
            extra_nb.append("connections")
        else:
            for ch in connections.compare(old_conn, observed):
                cf = connections.to_finding(ch)
                cf["severity"] = scoring.score(cf)
                findings.append(cf)
        if old_nei is None:
            extra_nb.append("neighbors")
        else:
            gws = set()
            if not getattr(a, "no_posture", False) and _is_real_root(a.root) and posture.RUNNER is None:
                gws = neighbors.gateway_ips(posture.collect(a.root))
            elif isinstance(old.get("posture"), list):
                gws = neighbors.gateway_ips(old.get("posture"))
            for ch in neighbors.compare(old_nei, neigh, gws):
                nf = neighbors.to_finding(ch)
                nf["severity"] = scoring.score(nf)
                findings.append(nf)
    payload = {
        "findings": findings,
        "not_visible": not_visible({"connections": observed or [], "neighbors": neigh or []}),
        "warning": warning, "scope": "watch", "partial": partial,
        "posture": {"status": "skipped", "reason": "watch"},
        "advisories": {"status": "no_baseline" if warning else "not_baselined", "products": [],
                       "mitigation": {"status": "not_visible", "reason": "watch", "note": ""}},
        "not_baselined": extra_nb,
    }
    _annotate_ssh_origin(a, state, findings)
    limit = a.threshold if a.threshold is not None else report.scoring.ALERT_AT
    rep = report.build(payload, threshold=limit)
    if a.explain_cfg:
        from . import explain
        rep = explain.attach(rep, a.explain_cfg)
    # watch never writes the baseline or last_report
    print(json.dumps(rep) if a.json else report.render_text(rep), end="" if not a.json else "\n")
    code = 3 if warning else 0
    n = rep["counts"]["alerts"]
    return 4 if code == 0 and n > 0 else code


if __name__ == "__main__":
    raise SystemExit(main())
