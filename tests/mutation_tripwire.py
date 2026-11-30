"""Mutation demonstration for the tripwires (tripwire.py): disable ONE protection in a temp copy; tests/test_tripwire.py
must FAIL. A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero. An UNMUTATED
copy must pass first, so a failure can only come from the mutation.
Run: python3 -I tests/mutation_tripwire.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_tripwire.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


TW = "tripwire.py"
# ------------------------------------------------------------------ planting
m("plant_never_overwrites", TW, "        if os.path.lexists(path):\n            skipped.append", "        if False:\n            skipped.append")
m("plant_skips_known", TW, "        if path in known:", "        if False:")
m("bait_owner_only", TW, "        os.chmod(tmp, 0o600)\n        os.replace(tmp, path)", "        os.chmod(tmp, 0o644)\n        os.replace(tmp, path)")
m("bait_carries_token", TW, "    body = _rand_b64(300) + token", "    body = _rand_b64(300)")
m("bait_state_sees_missing", TW, '    except OSError:\n        return "missing"', '    except OSError:\n        return "ok"')
# ------------------------------------------------------------------ the chain
m("verify_checks_seq", TW, '        if rec.get("seq") != seq + 1:', "        if False:")
m("verify_checks_prev", TW, '        if rec.get("prev") != prev:', "        if False:")
m("verify_checks_hash", TW, '        if rec.get("hash") != _digest(rec):', "        if False:")
m("digest_covers_detail", TW, '    body = {k: v for k, v in rec.items() if k != "hash"}', '    body = {k: v for k, v in rec.items() if k not in ("hash", "detail")}')
m("gap_reported", TW, "                gaps.append({\"from\": last_alive, \"to\": t})", "                pass")
m("restart_resets_gap", TW, '            if rec.get("kind") == "watch_start" or last_alive is None:', '            if last_alive is None:')
m("mark_ok_needs_a_hit", TW, '    if not any(r.get("seq") == seq and r.get("kind") == "hit" for r in records(state)):\n        return None\n', "")
# ------------------------------------------------------------------ the watcher
m("mask_sees_open", TW, "MASK = IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_OPEN | IN_MOVE_SELF | IN_DELETE_SELF", "MASK = IN_MODIFY | IN_MOVE_SELF | IN_DELETE_SELF")
m("coalesce_a_burst", TW, "COALESCE = 2.0 ", "COALESCE = 0.0 ")
m("hit_is_pushed", TW, "        notify.send_text(notify_config, msg, sender=sender)", "        pass")
m("push_names_the_seq", TW, 'f"Logbook #{rec[\'seq\']} {rec[\'hash\'][:12]}. ', 'f"Logbook entry. ')
m("snapshot_saved", TW, '    _write_private(os.path.join(sdir, digest + ".json"), body)', "    pass")
m("snapshot_failure_contained", TW, "    except Exception as e:      # a snapshot", "    except ZeroDivisionError as e:      # a snapshot")
m("bait_state_stats_not_opens", TW, '        st = os.lstat(entry["path"])\n    except OSError:\n        return "missing"',
  '        st = os.lstat(entry["path"])\n        open(entry["path"], "rb").close()\n    except OSError:\n        return "missing"')
m("nothing_planted_refused", TW, "    if not data or not data[\"baits\"]:\n        return -1", "    if not data:\n        return -1")
m("holder_named", TW, '                    shot["holding_it"] = holders(path)', '                    shot["holding_it"] = []')
m("holder_matches_the_bait", TW, "                if os.readlink(os.path.join(fdd, fd)) == target:", "                if False:")
# ------------------------------------------------------------------ evidence
m("export_has_what_to_do", TW, '        z.writestr("WHAT_TO_DO.txt", WHAT_TO_DO)', "        pass")
m("export_owner_only", TW, "    os.chmod(out_path, 0o600)\n    return res", "    return res")
m("export_has_snapshots", TW, '                z.write(sp, f"{SNAPSHOTS}/{d[\'snapshot\']}.json")', "                pass")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    try:
        return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=240).returncode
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
