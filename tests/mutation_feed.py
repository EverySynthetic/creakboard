"""Mutation demonstration for the update feed (feed.py): disable ONE protection or rule in a temp copy; the UI tests
(tests/test_ui.py) must FAIL. A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
The copy holds every module, advisories.json and the README, and an UNMUTATED copy must pass first (so a failure can only come
from the mutation). The server in each run listens on 127.0.0.1 only (one mutation removes that guard; it binds for a moment in
a test, answers 403 to anything without the random token, and is stopped by the test).
Run: python3 -I tests/mutation_ui.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_feed.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


FD, AD, RP, UI, SCN = "feed.py", "advisories.py", "report.py", "ui.py", "scan.py"

# ------------------------------------------------------------------ the signature check
m("verify_refuses_big_s", FD, "    if s >= _L:\n        return False\n", "")
m("verify_checks_the_equation", FD, "    return _same(_mul(s, _G), _add(r, _mul(h, a)))", "    return True")
m("verify_hash_covers_the_key", FD, "hashlib.sha512(signature[:32] + public + message)", "hashlib.sha512(signature[:32] + message)")
m("verify_hash_covers_r", FD, "hashlib.sha512(signature[:32] + public + message)", "hashlib.sha512(public + message)")
m("verify_needs_points", FD, "    if a is None or r is None:\n        return False\n", "")
m("point_rejects_y_at_or_above_p", FD, "    if y >= _P:\n        return None\n", "")
m("point_rejects_a_non_square", FD, "    if (x * x - x2) % _P != 0:\n        return None\n", "")
m("verify_lengths", FD, "len(public) != 32 or len(signature) != 64", "len(public) < 1")
# ------------------------------------------------------------------ what a feed must be
m("parse_checks_the_signature", FD, "    if not verify(key, feed_bytes, bytes.fromhex(sig_bytes.strip().decode())):", "    if False:")
m("parse_without_a_key_trusts_nothing", FD, '    if not key:\n        return None, "no_key"\n', "")
m("parse_size_cap", FD, "len(feed_bytes) > MAX_BYTES:", "len(feed_bytes) > MAX_BYTES * 100:")
m("parse_format", FD, 'feed.get("format") != FORMAT:', "False:")
m("parse_serial_positive", FD, "or serial <= 0:", "or serial < -10:")
m("parse_serial_not_bool", FD, "isinstance(serial, bool) or serial <= 0", "serial <= 0")
m("parse_version_shape", FD, '    if not isinstance(app, dict) or _ver(app.get("latest")) is None:', '    if not isinstance(app, dict):')
m("parse_table_shape", FD, "        if advisories.check_table(table) is None:", "        if False:")
m("table_serial_must_be_a_number", AD, '    if serial is not None and (not isinstance(serial, int) or isinstance(serial, bool) or serial < 0):\n        return None\n', "")
# ------------------------------------------------------------------ when it fetches
m("off_means_no_fetch", FD, "    if not on and not force:", "    if not on and False:")
m("once_a_day", FD, "0 <= now - last < every", "False")
m("rollback_refused", FD, '        elif feed["serial"] < _serial(st.get("serial")):', "        elif False:")
m("f10_corrupt_serial_is_zero", FD, "    except (TypeError, ValueError, OverflowError):\n        return 0", "    except OverflowError:\n        return 0")
m("only_everysynthetic_urls", FD, '    if not _url_ok(url):\n        raise ValueError("refused_url")\n', "")
m("prefix_ends_with_a_slash", FD, 'url.startswith("https://everysynthetic.org/")', 'url.startswith("https://everysynthetic.org")')
m("mirror_https_or_loopback", FD, 'if base.startswith("https://") or base.startswith(("http://127.0.0.1:", "http://localhost:")):', "if base:")
m("run_checks_only_by_the_setting", SCN, "        a.feed_check = feed.check(state, a.config)", "        a.feed_check = feed.check(state, a.config, force=True)")
# ------------------------------------------------------------------ what it keeps and uses
m("stored_feed_rechecked", FD, "    feed, _ = parse(feed_bytes, sig_bytes, public)\n    if feed is None or feed[\"serial\"]", "    feed = json.loads(feed_bytes)\n    if feed is None or feed[\"serial\"]")
m("feed_files_owner_only", FD, "        os.chmod(tmp, 0o600)", "        os.chmod(tmp, 0o644)")
m("activate_only_newer", FD, '    if table is not None and builtin is not None and table.get("serial", 0) > builtin.get("serial", 0):\n        advisories.FEED_TABLE = table', '    if table is not None and builtin is not None and table.get("serial", 0) >= builtin.get("serial", 0):\n        advisories.FEED_TABLE = table')
m("table_handed_out_as_a_copy", AD, "        return json.loads(json.dumps(FEED_TABLE))", "        return FEED_TABLE")
m("explicit_path_not_replaced", AD, "    if path:\n        try:\n            return check_table", "    if path and FEED_TABLE is None:\n        try:\n            return check_table")
# ------------------------------------------------------------------ the owner's setting
m("setting_owner_only", FD, "st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 4096", "st.st_uid != os.geteuid() or st.st_size > 4096")
m("setting_must_be_a_bool", FD, "    if not isinstance(data[SETTING], bool):\n        return False, \"bad_value\"\n    return data[SETTING], \"ok\"", "    return bool(data[SETTING]), \"ok\"")
m("unreadable_config_never_overwritten", FD, '        except (OSError, ValueError, RecursionError):\n            return "corrupt"\n        if not isinstance(data, dict):\n            return "corrupt"\n    data[SETTING]', '        except (OSError, ValueError, RecursionError):\n            data = {}\n        if not isinstance(data, dict):\n            data = {}\n    data[SETTING]')
m("save_keeps_other_keys", FD, "    data[SETTING] = bool(on)\n", "    data = {SETTING: bool(on)}\n")
# ------------------------------------------------------------------ what it says
m("push_once_per_version", FD, '    if st.get("notified_version") == info["latest"]:', "    if False:")
m("push_remembered_only_when_sent", FD, '    if got.get("status") == "sent":\n        st["notified_version"]', '    if True:\n        st["notified_version"]')
m("only_newer_versions_are_updates", FD, '_ver(latest) > _ver(__version__)', '_ver(latest) != _ver(__version__)')
m("report_names_the_new_version", RP, '    if u.get("update_available") and u.get("latest"):', "    if False:")
m("report_says_where_the_table_came_from", RP, '    if u.get("table") == "feed":', "    if False:")
m("page_line_for_a_new_version", UI, '    if u.get("update_available") and u.get("latest"):\n        how = (', '    if False:\n        how = (')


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
