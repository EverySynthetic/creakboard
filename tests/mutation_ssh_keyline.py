"""Mutation demonstration for the 0.6.6 authorized_keys parser: break ONE guard in a temp copy; test_ssh_keyline must FAIL.
Run: python3 -I tests/mutation_ssh_keyline.py"""
import shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
F = "src/sentinel_watch/collectors.py"
M = [
    ("quotes_respected", '        if c == \'"\':\n            inq = not inq', '        if False:\n            inq = not inq'),
    ("escaped_quote_skipped", '        if inq and c == "\\\\" and i + 1 < len(s) and s[i + 1] == \'"\':', '        if False:'),
    ("unterminated_quote_refused", "    return None if inq else i", "    return i"),
    ("blob_type_must_match", "    fp = _fingerprint(blob) if _blob_type(blob) == ktype else None", "    fp = _fingerprint(blob)"),
]
bad = 0
for name, find, repl in M:
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(ROOT / "src", Path(d) / "src"); shutil.copytree(ROOT / "tests", Path(d) / "tests")
        p = Path(d) / F; s = p.read_text()
        if s.count(find) != 1:
            print(f"MUTATION {name}: find string not found once"); bad += 1; continue
        p.write_text(s.replace(find, repl))
        r = subprocess.run([sys.executable, "-I", "tests/test_ssh_keyline.py"], cwd=d, capture_output=True, text=True)
        ok = r.returncode != 0
        print(f"GUARD {name}: {'test failed as required' if ok else 'NOT DEMONSTRATED'}")
        bad += 0 if ok else 1
print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
sys.exit(1 if bad else 0)
