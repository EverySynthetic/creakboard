"""Mutation demonstration for the Creakboard stage A scanner: disable ONE guard in a temp copy; the tests must FAIL.
A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
Run: python3 -I tests/mutation_creakboard.py"""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_creakboard.py"
PKG = "src/sentinel_watch/"
FILES = ["__init__.py", "common.py", "collectors.py", "baseline.py", "scan.py"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f

# (name, file, find, replace)
M = [
    ("clean_strips_ansi", "common.py", 's = _ANSI.sub("", str(x))', "s = str(x)"),
    ("clean_strips_bidi_zero_width_controls", "common.py", 's = _BAD.sub(" ", s)', "s = s"),
    ("clean_caps_length", "common.py", "return s[:limit]", "return s"),
    ("walk_refuses_symlinks", "common.py", "if not _kernel_link(root, cur):", "if False:"),
    ("kernel_link_exact_target_only", "common.py", '"proc/net": re.compile(r"^self/net$")', '"proc/net": re.compile(r"^.*$")'),
    ("walk_refuses_dotdot", "common.py", 'if part == "..":', "if False:"),
    ("read_regular_files_only", "common.py", "if not stat.S_ISREG(st.st_mode):\n        return \"not_visible\", \"not_regular\"", "if False:\n        return \"not_visible\", \"not_regular\""),
    ("read_cap_bytes", "common.py", "decode_text(data[:limit], replace=True)", "decode_text(data, replace=True)"),
    ("list_dir_cap", "common.py", "for n in names[:limit]:", "for n in names:"),
    ("list_dir_does_not_follow_symlinks", "common.py", "s = os.lstat(os.path.join(cur, n))", "s = os.stat(os.path.join(cur, n))"),
    ("systemd_enabled_from_wants", "collectors.py", '"enabled": (n in enabled_names) if scope == "system" else (n in user_scope_enabled)', '"enabled": False'),
    ("systemd_per_user_units", "collectors.py", "for user, home in homes(root):\n        urel", "for user, home in []:\n        urel"),
    ("systemd_item_cap", "collectors.py", 'return capped(out, "systemd_unit")\n\n\n# ------------------------------------------------------------------ cron', 'return out\n\n\n# ------------------------------------------------------------------ cron'),
    ("scheduled_per_user_autostart", "collectors.py", "for user, home in homes(root):\n        rel = f\"{home}/.config/autostart\"", "for user, home in []:\n        rel = f\"{home}/.config/autostart\""),
    ("ssh_fingerprint_computed", "collectors.py", 'return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")', 'return "SHA256:x"'),
    ("ssh_per_user_keys", "collectors.py", "for user, home in homes(root):\n        for fname in (", "for user, home in []:\n        for fname in ("),
    ("sshd_first_value_wins", "collectors.py", "flags.setdefault(parts[0].lower(), clean(parts[1], 128))", "flags[parts[0].lower()] = clean(parts[1], 128)"),
    ("sshd_only_interesting_flags", "collectors.py", "if parts[0].lower() in INTERESTING_SSHD and len(parts) == 2:", "if len(parts) == 2:"),
    ("accounts_uid0_always_reported", "collectors.py", 'if _uid0(x[2]) or x[6] not in NOLOGIN:', "if x[6] not in NOLOGIN:"),
    ("accounts_login_shells_only", "collectors.py", 'if _uid0(x[2]) or x[6] not in NOLOGIN:', 'if _uid0(x[2]) or True:'),
    ("listeners_only_listening_state", "collectors.py", "or x[3].upper() != listen_state:", "or False:"),
    ("listeners_process_attribution", "collectors.py", "pid_comm = owners.get(x[9])", "pid_comm = None"),
    ("listeners_never_guess_process", "collectors.py", '(f"{pid_comm[1]}" if pid_comm else "not_visible")', '(f"{pid_comm[1]}" if pid_comm else "unknown-guess")'),
    ("baseline_atomic_replace", "baseline.py", "os.replace(tmp, d / \"baseline.json\")", "(d / \"baseline.json\").write_text(Path(tmp).read_text()); os.unlink(tmp)"),
    ("baseline_file_mode_600", "baseline.py", "os.chmod(tmp, 0o600)", "os.chmod(tmp, 0o644)"),
    ("baseline_dir_mode_700", "baseline.py", "os.chmod(d, 0o700)", "os.chmod(d, 0o755)"),
    ("baseline_corrupt_reported", "baseline.py", 'except (OSError, ValueError):\n        return {}, "baseline_corrupt"', 'except (OSError, ValueError):\n        return {}, None'),
    ("baseline_missing_reported", "baseline.py", 'except FileNotFoundError:\n        return {}, "baseline_missing"', 'except FileNotFoundError:\n        return {}, None'),
    ("baseline_shape_validated", "baseline.py", "if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):", "if False:"),
    ("diff_detects_changes", "baseline.py", "if a[ident] != b[ident] and not quiet(ident):", "if False:"),
    ("not_visible_never_a_finding", "baseline.py", 'if isinstance(f, dict) and f.get("status") != "not_visible":', "if isinstance(f, dict):"),
    ("finding_title_sanitised", "baseline.py", 'return clean(f"{verb} {k.replace(\'_\', \' \')}: {n}", 200)', 'return f"{verb} {k.replace(\'_\', \' \')}: {n}"'),
    ("finding_detail_sanitised_and_capped", "baseline.py", "return clean(json.dumps({k: v for k, v in fact.items() if k != \"kind\"}, sort_keys=True), CAPS[\"field_chars\"])", "return json.dumps({k: v for k, v in fact.items() if k != \"kind\"}, sort_keys=True)"),
    ("scan_no_baseline_is_exit_3", "scan.py", "}, 3 if warning else 0", "}, 0"),
    ("scan_no_compare_without_baseline", "scan.py", "    if warning is not None:\n        findings = []\n    elif use_facts:", "    if False:\n        findings = []\n    elif use_facts:"),
    ("scan_usage_exit_2", "scan.py", "return 2 if e.code else 0", "return 1 if e.code else 0"),
    ("homes_symlink_is_a_gap", "common.py", 'if is_link:\n                add(n, rel, "symlink")', 'if False:\n                add(n, rel, "symlink")'),
    ("homes_from_passwd", "common.py", "    pw_rows, pw_cut = _passwd_homes(root)", "    pw_rows, pw_cut = [], False"),
    ("passwd_cut_is_homes_not_listed", "common.py", '    if pw_cut:\n        dropped = True', "    if False:\n        dropped = True"),
    ("homes_cap_is_homes_not_listed", "common.py", '        if len(pairs) >= CAPS["homes"]:\n            dropped = True\n            return', '        if len(pairs) >= CAPS["homes"]:\n            return'),
    ("dropped_homes_are_said", "common.py", '    if dropped:\n        gaps.append(("etc/passwd", "homes_not_listed"))', "    if False:\n        gaps.append((\"etc/passwd\", \"homes_not_listed\"))"),
    ("passwd_nonregular_is_cut", "common.py",
     '    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):\n        return [], True',
     '    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):\n        return [], False'),
    ("passwd_leftover_buf_is_cut", "common.py",
     '        leftover = bool(buf)\n        if leftover and nlines < PASSWD_LINES:',
     '        leftover = False\n        if leftover and nlines < PASSWD_LINES:'),
    ("passwd_nul_in_home_is_cut", "common.py",
     '                x = line.split(":")\n                if len(x) >= 6:\n                    if "\\x00" in x[5]:\n                        cut = True',
     '                x = line.split(":")\n                if len(x) >= 6:\n                    if False:\n                        cut = True'),
    ("home_rel_rejects_nul", "common.py",
     '    if "\\x00" in h:\n        return None',
     '    if False:\n        return None'),
    ("walk_catches_valueerror", "common.py",
     '        try:\n            st = os.lstat(cur)\n        except FileNotFoundError:\n            return "absent", cur, None\n        except (OSError, ValueError):\n            return "not_visible", "unreadable", None',
     '        try:\n            st = os.lstat(cur)\n        except FileNotFoundError:\n            return "absent", cur, None\n        except OSError:\n            return "not_visible", "unreadable", None'),
    ("euid_home_not_on_fake_root", "common.py", 'return os.path.abspath(root) == "/"', "return True"),
    ("euid_home_on_real_root", "common.py", 'return os.path.abspath(root) == "/"', "return False"),
    ("item_cap_marker_said", "common.py", 'return kept + [{"kind": kind, "status": "not_visible", "source": name("collector"), "reason": clean("item_cap", 40)}]', "return kept"),
    ("rel_join_refuses_dotdot_escape", "common.py", 'if p == "..":\n            if not parts:\n                return None\n            parts.pop()\n            continue', 'if p == "..":\n            if parts:\n                parts.pop()\n            continue'),
    ("systemd_home_gaps_said", "collectors.py", 'out = _home_nvs("systemd_unit", root)', "out = []"),
    ("systemd_user_share", "collectors.py", 'share = f"{home}/.local/share/systemd/user"', 'share = f"{home}/.local/share/systemd/user_unused"'),
    ("systemd_user_system_dirs", "collectors.py", "for rel, source in UNIT_DIRS_USER_SYSTEM:", "for rel, source in ():"),
    ("systemd_dropins", "collectors.py", 'if is_dir and n.endswith(tuple(x + ".d" for x in suffixes)):', "if False:"),
    ("systemd_exec_pre_post_stop", "collectors.py", 'EXEC_KEYS = {"ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStop", "ExecStopPre", "ExecStopPost"}', 'EXEC_KEYS = {"ExecStart"}'),
    ("scheduled_cron_periodic", "collectors.py", '("var/spool/cron/atjobs", "at")) + CRON_PERIODIC', '("var/spool/cron/atjobs", "at"))'),
    ("scheduled_xdg_autostart", "collectors.py", '_autostart_dir(root, "etc/xdg/autostart", "", out)', "pass"),
    ("sshd_config_d_listing_status_checked", "collectors.py", '    if dst == "ok":\n        sshd_rels +=', '    if True:\n        sshd_rels +='),
    ("sshd_config_d_not_visible_said", "collectors.py", '        out.append(_nv("sshd", "etc/ssh/sshd_config.d", dentries or "unreadable"))', "        pass"),
]


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=180).returncode


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    print("=== BASELINE: passes ===")
    bad = 0
    for name, f, find, repl in M:
        idx = base[f].find(find)
        if idx < 0:
            print(f"GUARD {name}: PATTERN NOT FOUND (fix the mutation)"); bad += 1; continue
        with tempfile.TemporaryDirectory() as d:
            for g in FILES:
                _w(Path(d), g, base[g][:idx] + repl + base[g][idx + len(find):] if g == f else base[g])
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"))
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
