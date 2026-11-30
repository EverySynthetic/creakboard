"""Mutation demonstration for tripwires in the report and on the page (tripwire.summary, report.tripwire_text, the exit
code, ui._tripwires_view): disable ONE guard in a temp copy; tests/test_tripwire_report.py must FAIL. An unmutated copy
must pass first.
Run: python3 -I tests/mutation_tripwire_report.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_tripwire_report.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md", "packaging/feedsplit.py"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


TW, RP, SCN, UI = "tripwire.py", "report.py", "scan.py", "ui.py"

m("marked_ok_hits_are_closed", TW, 'if r.get("kind") == "hit" and r.get("seq") not in oked:', 'if r.get("kind") == "hit":')
m("ok_names_one_seq", TW, 'oked = {r.get("detail", {}).get("hit") for r', 'oked = {r.get("seq") for r')
m("alarm_on_open_hits", TW, 'out["alarm"] = bool(hits) or', 'out["alarm"] = False or')
m("alarm_on_broken_chain", TW, 'chk["status"] in ("broken", "unreadable") or any(', 'any(')
m("alarm_on_missing_bait", TW, ' or any(b["state"] != "ok" for b in baits)', "")
m("bait_state_is_checked", TW, '"state": bait_state(b)}', '"state": "ok"}')
m("silent_watcher_seen", TW, 'now - last["time"] > GAP_AFTER', "False")
m("stopped_watcher_seen", TW, '    elif last.get("kind") == "watch_stop":', "    elif False:")
m("heartbeats_count_as_alive", TW, '("watch_start", "heartbeat", "hit", "watch_stop")', '("watch_start", "hit", "watch_stop")')
m("attention_on_gaps", TW, ' or out["gaps"] > 0', "")
m("attention_on_watcher", TW, 'out["alarm"] or watcher != "running" or', 'out["alarm"] or')
m("newest_hit_first", TW, "list(reversed(hits))[:10]", "hits[:10]")
m("report_shows_the_block", RP, '    if isinstance(tw, dict) and tw.get("attention"):\n        out.append("")\n        out += tripwire_text(tw)', '    if False:\n        out.append("")\n        out += tripwire_text(tw)')
m("report_names_who_held_it", RP, 'by = f", held open by {', 'by = f"{')
m("report_says_missing", RP, '"missing": "MISSING (deleted or moved)"', '"missing": "gone"')
m("report_says_chain_broken", RP, '    if tw.get("chain") in ("broken", "unreadable"):\n        out.append(f"  LOGBOOK', '    if False:\n        out.append(f"  LOGBOOK')
m("report_says_watcher_state", RP, '    if tw.get("watcher") != "running":\n        out.append("  watcher: "', '    if False:\n        out.append("  watcher: "')
m("report_says_what_to_do", RP, 'run: creakboard logbook export")', 'run: creakboard")')
m("exit_4_on_a_tripwire_alarm", SCN, ' or (rep.get("tripwires") or {}).get("alarm"))', ")")
m("report_reads_the_tripwires", SCN, '        rep["tripwires"] = tripwire.summary(state)\n', '        rep["tripwires"] = None\n')
m("page_alarm_flag", UI, '"alarm": bool(tw.get("alarm")), "lines": report_mod', '"alarm": False, "lines": report_mod')
m("page_gets_the_block", UI, '        "tripwires": _tripwires_view(rep.get("tripwires")),\n', "")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    try:
        return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=90).returncode
    except subprocess.TimeoutExpired:      # a mutation that makes the server hang is noticed too (the tests did not finish)
        return -9


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    with tempfile.TemporaryDirectory() as d:  # an unmutated COPY must pass too, or every 'failure' below proves nothing
        write_tree(d, base)
        assert run(d) == 0, "the unmutated copy must pass"
    print("=== BASELINE: passes (source and an unmutated copy) ===")
    names = [x[0] for x in M]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    bad = 0
    only = set(sys.argv[1:])
    for name, f, pairs in M:
        if only and name not in only:
            continue
        text = base[f]
        ok = True
        for find, repl in pairs:
            if text.count(find) != 1:
                print(f"GUARD {name}: PATTERN {'NOT FOUND' if text.count(find) == 0 else 'AMBIGUOUS'} (fix the mutation)")
                ok = False
                break
            text = text.replace(find, repl)
        if not ok:
            bad += 1
            continue
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, base, f, text)
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" + (" (tests hung and were stopped)" if rc == -9 else "") if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
