"""Mutation demonstration for SSH key origin. Disable ONE guard in a temp copy; tests/test_ssh_origin.py must FAIL.
Run: python3 -I tests/mutation_ssh_origin.py
"""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_ssh_origin.py"
PKG = SRC / "src" / "sentinel_watch"


def m(name, f, find, repl):
    M.append((name, f, find, repl))


M = []
m("only_pub_files", "ssh_origin.py", 'if not n.endswith(".pub"):', "if False:")
m("made_here_match", "ssh_origin.py", "if fp in pubs:", "if False:")
m("list_match", "ssh_origin.py", "if fp in listed:", "if False:")
m("never_opens_private_on_add", "ssh_origin.py", "if _private_marker(data):", "if False:")
m("annotate_keeps_findings", "ssh_origin.py",
  '        f["options_text"] = options_sentence(fact.get("options") or "")\n    if persist and dirty:\n        save_seen(seen_path, {"watching_since": watching_since, "keys": seen})\n    return findings',
  '        f["options_text"] = options_sentence(fact.get("options") or "")\n        if got["origin"] == "made_here":\n            f.clear()\n    if persist and dirty:\n        save_seen(seen_path, {"watching_since": watching_since, "keys": seen})\n    return [x for x in findings if x]\n')
m("persist_first_seen", "scan.py",
  'persist = a.cmd in ("run", "baseline", "report") and (',
  "persist = False and (")
m("watching_since_without_keys", "ssh_origin.py",
  "if persist and watching_since is None:",
  "if persist and watching_since is None and seen:")
m("never_opens_private_filename", "ssh_origin.py",
  "if _private_filename(expanded):",
  "if False:")


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir), "HOME": "/tmp"}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=180).returncode


def main():
    files = sorted(p.name for p in PKG.glob("*.py"))
    base = {f: (PKG / f).read_text() for f in files}
    assert run(SRC) == 0, "baseline must pass first"
    print("=== BASELINE: passes ===")
    bad = 0
    for name, f, find, repl in M:
        idx = base[f].find(find)
        if idx < 0:
            print(f"GUARD {name}: PATTERN NOT FOUND (fix the mutation)"); bad += 1; continue
        with tempfile.TemporaryDirectory() as d:
            srcdir = Path(d)
            pkg = srcdir / "src" / "sentinel_watch"
            pkg.mkdir(parents=True)
            for g in files:
                text = base[g]
                if g == f:
                    text = text[:idx] + repl + text[idx + len(find):]
                (pkg / g).write_text(text)
            # package data the tests/scan import
            for extra in ("advisories.json", "relay_ports.json"):
                src = PKG / extra
                if src.exists():
                    shutil.copy2(src, pkg / extra)
            rc = run(srcdir)
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"))
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
