"""Mutation demonstration for the Windows read-only beta. Disable ONE guard in a temp copy; tests/test_winwatch.py
must FAIL. A guard the tests do not notice prints NOT DEMONSTRATED and the script exits non-zero.
Run: python3 -I tests/mutation_winwatch.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TESTS = [HERE / "test_winwatch.py", HERE / "test_audit_windows.py", HERE / "test_audit_argon_windows_reaudit.py",
         HERE / "test_no_window.py", HERE / "test_vm_fixes.py"]
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "src/sentinel_watch/advisories.json",
    "packaging/windows/install.ps1",
    "packaging/windows/uninstall.ps1",
    "README.md",
    "tests/fixtures/winwatch/netsh_wlan_profiles_en.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_en_none.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_fr.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_de.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_es.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_it.txt",
    "tests/fixtures/winwatch/netsh_wlan_profiles_ja.txt",
    "tests/fixtures/winwatch/posture_win_ok.json",
    "tests/fixtures/winwatch/netsh_wlan_interfaces_en.txt",
    "tests/fixtures/winwatch/netsh_wlan_interfaces_none.txt",
    "tests/fixtures/winwatch/netsh_wlan_interfaces_fr.txt",
]


def rel(f):
    return f if "/" in f or f == "README.md" or not f.endswith(".py") else PKG + f


M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


WW, CM, BL, DR, NT, FD, PO, EX, KG, FX = (
    "winwatch.py", "common.py", "baseline.py", "doctor.py", "notify.py", "feed.py", "posture.py", "explain.py",
    "knowngood.py", "fixes.py",
)

# 11-02 Windows posture (a real first run listed Linux firewall tools) and wording
m("win_posture_branch", PO, 'if (os.name if platform is None else platform) == "nt":\n        return collect_windows', 'if (os.name if platform is None else platform) == "never":\n        return collect_windows')
m("win_posture_allowlisted", WW, "    _ps(POSTURE_COMMAND), WLAN_IF_ARGV,\n", "    WLAN_IF_ARGV,\n")
m("win_firewall_error_respected", PO, '        if "Firewall" in errs:\n            out.append(_nv("wired", check, "command_failed"))', '        if False:\n            out.append(_nv("wired", check, "command_failed"))')
m("win_firewall_words", PO, '{"true": "active", "false": "inactive"}', '{"true": "active", "false": "active"}')
m("win_gateway_mac_read", PO, 'mac_status="ok" if mac else "no_entry"', 'mac_status="no_entry"')
m("win_dns_read", PO, "                if ip and ip not in res:\n                    res.append(ip)", "                if False:\n                    res.append(ip)")
m("win_tunnels_read", PO, "if any(w in (nm + \" \" + a[\"desc\"]).lower() for w in WIN_TUNNEL_WORDS)]", "if False]")
m("win_bad_json_is_not_visible", PO, "        if rc != 0 or not isinstance(data, dict):", "        if rc != 0:")
m("win_ap_bssid", PO, '(kv.get("ap bssid") or kv.get("bssid") or "")', '(kv.get("bssid") or "")')
m("win_no_wifi_is_a_fact", PO, '    if "no wireless interface" in low:\n        return {"state": "no_wifi_device"}\n', "")
m("win_compare_uses_windows_checks", PO, '    windows = any(c.startswith("firewall_win_") for c in new)', "    windows = False")
m("win_bluetooth_left_out_of_page", "ui.py", "            continue                 # e.g. Bluetooth on Windows", "            pass                 # e.g. Bluetooth on Windows")
m("win_bluetooth_report_line", "report.py", '        if pd is None and part in p.get("not_applicable", []):', '        if False:')
m("win_drive_root_is_live", "advisories.py", '    return a.strip("/") == "" or a == os.path.abspath(os.sep)', '    return a.strip("/") == ""')
m("win_no_linux_pkg_tool", "advisories.py", '    if run is None and os.name == "nt" and argv[0] in [t for t, _ in PKG_TOOLS]:', '    if False:')
m("win_not_installed_wording", "ui.py", '"Not installed on this computer, nothing to check."', '"Could not be checked: not installed."')
m("own_feed_connection_skipped", WW, "        if own_pid is not None and pid == own_pid:\n            continue\n", "")
m("own_page_listener_skipped", WW, 'and ("tcp", addr, port) in collectors.OWN_LISTENERS:\n            continue', 'and ("tcp", addr, port) in collectors.OWN_LISTENERS:\n            pass')
m("own_skip_is_only_this_pid", WW, "        if own_pid is not None and pid == own_pid:\n            continue\n", "        if own_pid is not None and procs.get(pid, '') == procs.get(own_pid, ''):\n            continue\n")
m("own_listener_needs_registration", WW, 'pid == own_pid and ("tcp", addr, port) in collectors.OWN_LISTENERS', 'pid == own_pid')
m("powershell_does_not_bypass", WW,
  'PS_ARGV_HEAD = (POWERSHELL, "-NoProfile", "-NonInteractive", "-Command")',
  'PS_ARGV_HEAD = (POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command")')
m("poisoned_system_root_is_refused", WW,
  '    if len(text) != 10:\n        return False\n    if \'"\' in text or "/" in text:\n        return False\n    if not ("A" <= text[0] <= "Z" or "a" <= text[0] <= "z"):\n        return False\n    return text[1] == ":" and text[2] == "\\\\" and text[3:].lower() == "windows"',
  'return True')
m("system_root_is_exactly_x_windows", WW,
  '    if len(text) != 10:\n        return False\n    if \'"\' in text or "/" in text:\n        return False\n    if not ("A" <= text[0] <= "Z" or "a" <= text[0] <= "z"):\n        return False\n    return text[1] == ":" and text[2] == "\\\\" and text[3:].lower() == "windows"',
  '    if not text or \'"\' in text or "/" in text:\n        return False\n    if text.startswith("\\\\\\\\"):\n        return False\n    return len(text) >= 3 and text[0].isalpha() and text[1] == ":" and text[2] == "\\\\"')
m("system_root_ascii_drive_not_casefold", WW,
  '    if not ("A" <= text[0] <= "Z" or "a" <= text[0] <= "z"):\n        return False\n    return text[1] == ":" and text[2] == "\\\\" and text[3:].lower() == "windows"',
  '    return text[0].isalpha() and text[1] == ":" and text[2] == "\\\\" and text[3:].casefold() == "windows"')
m("allowed_programs_are_absolute", WW, [
    ('PS_ARGV_HEAD = (POWERSHELL,', 'PS_ARGV_HEAD = ("powershell",'),
    ('WIFI_ARGV = (NETSH, "wlan", "show", "profiles")', 'WIFI_ARGV = ("netsh", "wlan", "show", "profiles")'),
    ('ARP_ARGV = (ARP, "-a")', 'ARP_ARGV = ("arp", "-a")'),
    ('return PS_TIMEOUT if _exe_name(argv) in ("powershell.exe", "powershell") else SHORT_TIMEOUT',
     'return PS_TIMEOUT if argv and argv[0] == "powershell" else SHORT_TIMEOUT'),
], None)
m("fake_root_does_not_run", WW, "if runner is None and not _real_machine(root):", "if False:")
m("argv_must_be_allowed", WW, "if tuple(argv) not in ALLOWED:", "if False:")
m("runner_has_no_shell", WW, "shell=False, check=False, creationflags=procs.NO_WINDOW)", "shell=True, check=False, creationflags=procs.NO_WINDOW)")
# 0.6.4 VM run: without CREATE_NO_WINDOW every helper program opens a Terminal window in front of the page on Windows 11
m("runner_has_no_window", WW, "shell=False, check=False, creationflags=procs.NO_WINDOW)", "shell=False, check=False)")
m("no_window_flag_value", "procs.py", "NO_WINDOW = CREATE_NO_WINDOW if os.name == \"nt\" else 0", "NO_WINDOW = 0")
m("plans_box_scrolls", "packaging/windows/install.ps1", '$plans.ScrollBars = "Vertical"', '$plans.ScrollBars = "None"')
m("installed_apps_entry_removed_on_uninstall", "packaging/windows/uninstall.ps1", "if (Test-Path -LiteralPath $arp) { Remove-Item -LiteralPath $arp -Recurse -Force }", "")
m("page_section_tags_closed", "ui_page.py", 'aria-label="Changes found"></section>', 'aria-label="Changes found"></section')
m("page_status_retry", "ui_page.py", "if (r.status === -1) { poll(); return; }", "")
m("agents_built_in_worker", "ui.py", "                self.agents = agents_view_now", "                self.agents = None")
m("page_load_retries_slow_answer", "ui_page.py", "if (r.status === -1) { setTimeout(load, 1500); return null; }", "")
m("default_runner_scrubs_untrusted_env", WW,
  "timeout=timeout, env=_runner_env(), shell=False, check=False, creationflags=procs.NO_WINDOW)",
  "timeout=timeout, env=dict(os.environ), shell=False, check=False, creationflags=procs.NO_WINDOW)")
m("child_env_is_an_allowlist", WW,
  '    if "OLLAMA_HOST" in os.environ:\n        env["OLLAMA_HOST"] = os.environ.get("OLLAMA_HOST") or ""\n    return env',
  '    return dict(os.environ)')
m("service_path_redacted", WW, 'agent_collectors.redact_display(row.get("PathName") or "", 300, windows=True)', 'clean(row.get("PathName") or "", 300)')
m("redact_before_truncating", WW, 'agent_collectors.redact_display(row.get("PathName") or "", 300, windows=True)', 'agent_collectors.redact_text(clean(row.get("PathName") or "", 300))')
m("sanitize_before_redact", WW, 'agent_collectors.redact_display(row.get("PathName") or "", 300, windows=True)', 'clean(agent_collectors.redact_text(row.get("PathName") or ""), 300)')
m("windows_slash_password_is_redacted", "agent_collectors.py",
  '    return _WIN_OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)',
  '    return s')
m("linux_redact_does_not_use_bare_pass_or_key", "agent_collectors.py",
  '_FLAG_KW = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key"',
  '_FLAG_KW = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key|pwd|pass|key"')
m("linux_redact_does_not_apply_win_slash_option", "agent_collectors.py",
  '    s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    return SECRET_FORMAT.sub("<redacted>", s)',
  '    s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    s = _WIN_OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    return SECRET_FORMAT.sub("<redacted>", s)')
m("startup_value_redacted", WW, 'agent_collectors.redact_display(raw, 300, windows=True)', 'clean(raw, 300)')
m("wifi_drops_key_lines", WW, '        if "key" in label.lower():\n            continue\n', '        if "key" in label.lower():\n            pass\n')
m("wifi_unparsed_output_is_said", WW,
  'if not names and pairs:\n        return [_nv("wifi_profile", "netsh", "unparsed_output")]',
  'if False:\n        return [_nv("wifi_profile", "netsh", "unparsed_output")]')
m("wifi_reads_indented_pairs_without_english_profile", WW,
  '        if "key" in label.lower():\n            continue\n        names.append(clean(value, 128))',
  '        if "key" in label.lower():\n            continue\n        if "profile" not in label.lower():\n            continue\n        names.append(clean(value, 128))')
m("wifi_argv_is_profiles_only", WW, 'if tuple(WIFI_ARGV) != (NETSH, "wlan", "show", "profiles"):', "if False:")
m("arp_drops_a_bad_mac", WW, "        if not mac:\n            continue\n", "        if False:\n            continue\n")
m("arp_drops_broadcast", WW, '        if text == "ff:ff:ff:ff:ff:ff":\n            return ""\n', "")
m("ollama_exposure_comes_from_the_host", WW, "exposed = advisories.exposure_ollama(listeners, host_line, 11434)", "exposed = False")
m("windows_loopback_is_not_outbound", WW, "        if not _outbound(addr, port):\n            continue\n", "        if False:\n            continue\n")
m("risky_win_flags_downloads", WW, 'if "/downloads/" in low + "/":', "if False:")
m("risky_win_eight_three", WW, '        if "~" in part:', "        if False:")
m("withheld_windows_casefold", "evidence.py", "    folded = p.lower()", "    folded = p")
m("withheld_ntfs_trailing_dot_space", "evidence.py", '        part = part.rstrip(" .")', "        part = part")
m("withheld_ntfs_ads_stream", "evidence.py", '        part = part.split(":", 1)[0]', "        part = part")
m("withheld_ntfs_eight_three", "evidence.py",
  '    if any(_EIGHT_THREE.search(part) for part in parts):\n        return True',
  '    if False:\n        return True')
m("ollama_win_reaches_advisories", "advisories.py",
  "            extra = _ollama_win_versions(machine, table)\n            if extra:\n",
  "            extra = []\n            if extra:\n")
m("item_cap_is_said", WW, 'kept.append(_nv(kind, source, "item_cap"))', "pass")
m("item_cap_reads_one_past_the_keep_cap", WW, "READ_CAP = CAP + 1  # one past the keep cap so _cap can emit item_cap", "READ_CAP = CAP")
m("registry_paths_are_fixed", WW, '    if (hive, subkey) not in RUN_KEYS:\n        return NV, "hive_refused"\n', "")
m("wow64_policies_and_winlogon_are_listed", WW, [
    ('    ("HKLM", "Software\\\\WOW6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"),\n', ""),
    ('    ("HKLM", "Software\\\\WOW6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce"),\n', ""),
    ('    ("HKCU", "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Policies\\\\Explorer\\\\Run"),\n', ""),
    ('    ("HKLM", "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Policies\\\\Explorer\\\\Run"),\n', ""),
    ("    WINLOGON,\n", ""),
], None)
m("winlogon_keeps_shell_and_userinit_only", WW,
  '            if (hive, sub) == WINLOGON:\n                items = [(key, raw) for key, raw in items if str(key).casefold() in WINLOGON_VALUES]\n',
  "")
m("startup_fake_root_does_not_read_live_registry", WW,
  '    if not _real_machine(root):\n        return None\n    return default_reg_reader',
  '    if False:\n        return None\n    return default_reg_reader')
m("winlogon_queries_named_values_only", WW,
  '        if (hive, subkey) == WINLOGON:\n            for value_name in WINLOGON_NAMES:\n                try:\n                    value, _typ = winreg.QueryValueEx(key, value_name)\n                except FileNotFoundError:\n                    continue\n                except OSError:\n                    continue\n                found[str(value_name)] = value if isinstance(value, str) else ""\n        else:\n            index = 0\n            while index < READ_CAP:\n                try:\n                    value_name, value, _typ = winreg.EnumValue(key, index)\n                except OSError:\n                    break\n                found[str(value_name)] = value if isinstance(value, str) else ""\n                index += 1\n',
  '        index = 0\n        while index < READ_CAP:\n            try:\n                value_name, value, _typ = winreg.EnumValue(key, index)\n            except OSError:\n                break\n            found[str(value_name)] = value if isinstance(value, str) else ""\n            index += 1\n')
m("windows_homes_reach_agent_configs", WW, "collect_agents(root, home_pairs=pairs)", "collect_agents(root)")
m("rel_join_refuses_windows_drive", CM,
  '    if not t or t.startswith("~") or _windows_abs(t):',
  '    if not t or t.startswith("~"):')
m("rel_join_posix_colon_name_is_kept", CM,
  '        and t[2] in "\\\\/"',
  '        and True')
m("git_hooks_path_windows_drive", "agent_collectors.py",
  'or (len(n) >= 2 and n[0].isalpha() and n[1] == ":")', "")
m("utf8_bom_is_stripped", CM, '    if text.startswith("\\ufeff"):\n        text = text[1:]', '    if False:\n        text = text[1:]')
m("utf16_bom_is_decoded", CM,
  '    if _looks_like_utf16(data):\n        enc = "utf-16-le" if data.startswith(b"\\xff\\xfe") else "utf-16-be"\n        text = data.decode(enc, errors)',
  '    if False:\n        enc = "utf-16-le" if data.startswith(b"\\xff\\xfe") else "utf-16-be"\n        text = data.decode(enc, errors)')
m("utf16_planted_bom_keeps_utf8_lines", CM,
  '    if _looks_like_utf16(data):',
  '    if data.startswith(b"\\xff\\xfe") or data.startswith(b"\\xfe\\xff"):')
m("startup_reparse_before_dir_skip", WW,
  '        if is_link:\n            out.append(_nv("startup", child, "reparse"))\n            continue\n        if is_dir:\n            continue\n',
  '        if is_dir:\n            continue\n        if is_link:\n            out.append(_nv("startup", child, "reparse"))\n            continue\n')
m("walk_refuses_reparse", CM, '        elif is_reparse(st):\n            return "not_visible", "reparse", None\n', '        elif False:\n            return "not_visible", "reparse", None\n')
m("win_service_identity", BL, '    "win_service": ("name",),\n', "")
m("startup_identity", BL, '    "startup": ("source", "name", "path"),\n', "")
m("startup_folder_path_in_identity", BL, '    "startup": ("source", "name", "path"),\n', '    "startup": ("source", "name"),\n')
m("wifi_profile_identity", BL, '    "wifi_profile": ("name",),\n', "")
m("ollama_win_identity", BL, '    "ollama_win": ("path",),\n', "")
m("doctor_says_mode_bits_are_not_checked", DR, 'checks.append(_c("state_dir", "warn", "mode bits are not checked on this platform. Creakboard does not read ACLs"))', "pass")
m("doctor_says_run_from_an_elevated_prompt", DR,
  '                         "Run from an elevated prompt to read those. Creakboard does not change the registry or services"',
  '                         "Creakboard does not change the registry or services"')
m("winwatch_reasons_have_a_human_sentence", "ui_text.py",
  '"unparsed_output": "the Wi-Fi profile list was not in a form Creakboard can read. Run netsh wlan show profiles from a Command Prompt and compare the text",\n',
  "")
m("linux_unreadable_does_not_say_elevated", "ui_text.py",
  '    if os.name != "nt":\n        if w == "unreadable":\n',
  '    if False:\n        if w == "unreadable":\n')
m("report_lists_windows_not_visible_reasons", "report.py",
  '        why = ui_text.human(item.get("reason") or "unknown")',
  '        why = item.get("reason") or "unknown"')
m("notify_ignores_mode_bits", NT, "        if os.name != \"posix\":\n            if not nt_regular(st, limit):\n                return None\n", "        if False:\n            if not nt_regular(st, limit):\n                return None\n")
m("feed_load_ignores_mode_bits", FD, '        if os.name != "posix":\n            if not nt_regular(st, 4096):\n                return False, "untrusted_file"\n', '        if False:\n            if not nt_regular(st, 4096):\n                return False, "untrusted_file"\n')
m("feed_save_ignores_mode_bits", FD, '        if os.name != "posix":\n            if not nt_regular(st, 4096):\n                return "untrusted_file"\n', '        if False:\n            if not nt_regular(st, 4096):\n                return "untrusted_file"\n')
m("posture_config_ignores_mode_bits", PO, '        if os.name != "posix":\n            if not nt_regular(st, PCAPS["config_bytes"]):\n                return None, "untrusted_file"\n', '        if False:\n            if not nt_regular(st, PCAPS["config_bytes"]):\n                return None, "untrusted_file"\n')
m("explain_config_ignores_mode_bits", EX, '        if os.name != "posix":\n            if not nt_regular(st, CONFIG_BYTES):\n                return None, "untrusted_file"\n', '        if False:\n            if not nt_regular(st, CONFIG_BYTES):\n                return None, "untrusted_file"\n')
m("known_good_ignores_mode_bits", KG, '    if os.name != "posix":\n', '    if False:\n')
m("fix_refuses_on_windows", FX, '    if (os.name if platform is None else platform) == "nt":\n        return _windows_refuse(json_out)\n', "    if False:\n        return _windows_refuse(json_out)\n")
m("readme_windows_nothing_is_changed", "README.md",
  "Creakboard does not change the registry, services, scheduled tasks, files, or Wi-Fi.",
  "Creakboard may change the registry.")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    for test in TESTS:
        if not test.is_file():
            continue
        rc = subprocess.run([sys.executable, "-I", str(test)], env=env, capture_output=True, text=True, timeout=180).returncode
        if rc != 0:
            return rc
    return 0


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    with tempfile.TemporaryDirectory() as d:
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
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
