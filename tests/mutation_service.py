"""Mutation demonstration for `creakboard service` (service.py and its CLI): disable ONE guard in a temp copy;
tests/test_service.py must FAIL. An unmutated copy must pass first. systemctl is never run (the tests inject a fake).
Run: python3 -I tests/mutation_service.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_service.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md", "src/sentinel_watch/units/creakboard.service", "src/sentinel_watch/units/creakboard.timer", "src/sentinel_watch/units/creakboard-tripwire.service"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


SV, SCN = "service.py", "scan.py"

m("bin_path_charset", SV, r'SAFE_BIN = re.compile(r"^/[A-Za-z0-9._/+-]{1,400}$")', r'SAFE_BIN = re.compile(r"^/.{1,400}$")')
m("bin_path_no_dotdot", SV, ' or "/../" in bin_path or bin_path.endswith("/..")', "")
m("units_carry_the_mark", SV, "    return MARK + text.replace(", "    return text.replace(")
m("mark_must_match_exactly", SV, "            return f.readline() == MARK", "            return True")
m("symlink_refused", SV, "            if p.is_symlink() or not p.is_file():", "            if False:")
m("owner_unit_never_overwritten", SV, '            if not _ours(p):\n                out["refused"].append(n)', '            if False:\n                out["refused"].append(n)')
m("same_text_kept", SV, "            if current == texts[n]:", "            if False:")
m("reload_failure_stops", SV, '        out["errors"].append("daemon-reload: " + msg)\n        return out', '        out["errors"].append("daemon-reload: " + msg)')
m("refused_unit_not_enabled", SV, '        if not unit or n in out["refused"]:', "        if not unit:")
m("watcher_needs_planting", SV, "        if unit == TRIP and not planted:", "        if False:")
m("enable_now", SV, 'run("enable", "--now", unit)', 'run("enable", unit)')
m("tripwire_unit_only_when_asked", SV, "names = list(BASIC) + ([TRIP] if tripwires else [])", "names = list(BASIC) + [TRIP]")
m("remove_only_ours", SV, '        if not _ours(p):\n            out["left"].append(unit)', '        if False:\n            out["left"].append(unit)')
m("remove_disables", SV, '        rc, msg = run("disable", "--now", unit)', '        rc, msg = 0, ""')
m("remove_reloads", SV, '    run("daemon-reload")\n    return out', "    return out")
m("cli_knows_if_planted", SCN, "planted=tripwire.load(state) is not None", "planted=True")
m("cli_exit_1_on_problems", SCN, '    return 1 if got["errors"] or got["refused"] else 0', "    return 0")
m("cli_refuses_a_bad_path", SCN, '    except ValueError:\n        print(f"creakboard: refusing {bin_path!r}', '    except KeyError:\n        print(f"creakboard: refusing {bin_path!r}')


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
