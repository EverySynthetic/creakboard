"""Mutation demonstration for the paid tier, client side (licence.py, feed.py's paid fetch, feedsplit.py, the licence
command and its words): disable ONE guard in a temp copy; tests/test_paid.py must FAIL. A guard the tests do not notice
prints NOT DEMONSTRATED and the run exits non-zero. An unmutated copy must pass first.
Run: python3 -I tests/mutation_paid.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_paid.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md", "packaging/feedsplit.py"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


LI, FD, RP, SCN, FS = "licence.py", "feed.py", "report.py", "scan.py", "packaging/feedsplit.py"

# ------------------------------------------------------------------ the key file
m("windows_key_file_check", LI, '        if os.name != "posix":   # Windows', '        if False:   # Windows')
m("linux_only_commands_refused_on_windows", "scan.py", 'if a.cmd in ("tripwire", "logbook", "service") and os.name == "nt":', "if False:")
m("key_shape_anchored", LI, r'KEY_RE = re.compile(r"^CB[1S]-[A-Za-z0-9_-]{16,2048}\.[A-Za-z0-9_-]{80,90}$")', r'KEY_RE = re.compile(r"CB[1S]-[A-Za-z0-9_-]{16,2048}\.[A-Za-z0-9_-]{80,90}")')
m("key_prefix_cb1_or_cbs", LI, 'r"^CB[1S]-', 'r"^CB.-')
m("licence_file_owner_only", LI, "st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > MAX_FILE", "st.st_uid != os.geteuid() or st.st_size > MAX_FILE")
m("licence_file_regular", LI, "        elif not stat.S_ISREG(st.st_mode) or st.st_uid", "        elif st.st_uid")
m("licence_file_key_checked", LI, 'not key_ok(data.get("key")) or ', "")
m("licence_file_install_checked", LI, ' or not INSTALL_RE.match(str(data.get("install_id", "")))', "")
m("save_validates_the_key", LI, '    if not key_ok(key):\n        return "bad_key"\n', "")
m("save_keeps_the_install_id", LI, 'install = old["install_id"] if old else secrets.token_hex(16)', "install = secrets.token_hex(16)")
m("save_refuses_an_untrusted_file", LI, '    if why == "untrusted_file":\n        return "untrusted_file"\n', "")
m("licence_file_mode_600", LI, "        os.chmod(tmp, 0o600)", "        os.chmod(tmp, 0o644)")
m("paid_base_https_or_loopback", LI, '    if base.startswith("https://") or base.startswith(("http://127.0.0.1:", "http://localhost:")):\n        return base\n    return PAID_BASE', "    if base:\n        return base\n    return PAID_BASE")
m("mask_hides_the_key", LI, '    return key[:4] + "…" + key[-6:] if key_ok(key) else "?"', "    return key")
m("stated_names_a_shop_seat", LI, '"shop seat" if key.startswith("CBS-") else "key"', '"key"')
# ------------------------------------------------------------------ where the key may go
m("key_only_to_paid_urls", FD, '        if url not in licence.paid_urls() and url != licence.seat_url():\n            raise ValueError("refused_url")', '        if False:\n            raise ValueError("refused_url")')
m("refused_only_with_a_key", FD, "        if headers and e.code in (401, 402, 429, 503):", "        if e.code in (401, 402, 429, 503):")
m("refusal_reasons_listed", FD, "    return why if why in PAID_REASONS else", "    return why if why else")
m("free_feed_fetched_without_the_key", FD, '    tries.append(("free",) + feed_urls() + (None,))', '    tries.append(("free",) + feed_urls() + (licence.headers(lic) if lic else None,))')
# ------------------------------------------------------------------ the paid check
m("paid_twice_a_day", FD, "    every = PAID_EVERY if lic else CHECK_EVERY", "    every = CHECK_EVERY")
m("free_once_a_day", FD, "    every = PAID_EVERY if lic else CHECK_EVERY", "    every = PAID_EVERY")
m("paid_tried_with_a_key", FD, "    if lic:\n        fu, su, _ = licence.paid_urls()", "    if False:\n        fu, su, _ = licence.paid_urls()")
m("refused_falls_back_to_free", FD, '            result["paid_status"] = e.reason\n            continue', '            result["paid_status"] = e.reason\n            break')
m("unreachable_falls_back_to_free", FD, '                result["paid_status"] = "unreachable"\n                continue', '                result["paid_status"] = "unreachable"\n                break')
m("bad_paid_feed_falls_back", FD, '                result["paid_status"] = reason\n                continue', '                result["paid_status"] = reason\n                break')
m("older_paid_feed_falls_back", FD, '                result["paid_status"] = "older"\n                continue', '                result["paid_status"] = "older"\n                break')
m("source_only_on_success", FD, '"paid_status": None}   # source', '"paid_status": None, "source": "free"}   # source')
m("status_caps_strings", FD, "(isinstance(v, str) and len(v) <= 120)", "isinstance(v, str)")
m("status_needs_a_bool_active", FD, ' or not isinstance(data.get("active"), bool)', "")
# ------------------------------------------------------------------ the command and its words
m("add_never_turns_checks_on", SCN, "        on = feed.load_setting(a.config)[0]\n        print(f\"Licence added", "        on = feed.save_setting(a.config, True) == \"ok\"\n        print(f\"Licence added")
m("add_never_prints_the_key", SCN, "Licence added ({licence.mask(a.key.strip())})", "Licence added ({a.key.strip()})")
m("report_says_why_paid_failed", RP, '    if u.get("licence") == "ok" and ps not in (None, "ok"):', "    if False:")
m("report_names_the_paid_feed", RP, '{"paid": "paid live feed", "free": "free feed"}', '{"free": "free feed"}')
# ------------------------------------------------------------------ the free table
m("free_waits_thirty_days", FS, "    old = [t for d, t in snapshots if d <= cutoff]", "    old = [t for d, t in snapshots]")
m("thirty_days_inclusive", FS, "if d <= cutoff]", "if d < cutoff]")
m("free_never_older_than_release", FS, "    if base_snap is not None and _serial(base_snap) > _serial(release_table):", "    if base_snap is not None:")
m("newest_old_snapshot", FS, "max(old, key=_serial) if old else None", "old[-1] if old else None")
m("exploited_goes_out_now", FS, "        if isinstance(section, (dict, list)) and exploited(section):", "        if False:")
m("exploited_must_be_true", FS, '        if node.get("exploited") is True:', '        if node.get("exploited"):')
m("exploited_searched_inside", FS, "        return any(exploited(v) for v in node.values())", "        return False")
m("exploited_searched_in_lists", FS, "        return any(exploited(v) for v in node)\n", "        return False\n")
m("free_serial_is_current", FS, '    out["serial"] = current["serial"]\n', "")
m("free_copies_sections", FS, "            out[key] = copy.deepcopy(section)", "            out[key] = section")
m("no_base_refuses", FS, "    if not isinstance(base, dict):\n        raise", "    if False:\n        raise")
m("archive_never_overwrites", FS, "    if not p.exists():", "    if True:")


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
