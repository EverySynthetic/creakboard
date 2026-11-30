"""Mutation demonstration for Creakboard stage D: disable ONE guard in a temp copy; the stage D tests must FAIL.
A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero. The copy holds every module,
the packaging files and pyproject.toml, and an UNMUTATED copy must pass first (so a failure can only come from the mutation).
Run: python3 -I tests/mutation_staged.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_staged.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["pyproject.toml", "packaging/creakboard.service", "packaging/creakboard.timer", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f

M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


R, N, D, S = "report.py", "notify.py", "doctor.py", "scan.py"
SVC, TMR, PYP, RDM = "packaging/creakboard.service", "packaging/creakboard.timer", "pyproject.toml", "README.md"

# ------------------------------------------------------------------ report: statuses and honesty
m("status_no_baseline", R, '    if result.get("warning"):\n        status = "no_baseline"', '    if False:\n        status = "no_baseline"')
m("status_changes_found", R, "    elif findings:", "    elif False:")
m("no_baseline_text_says_not_clean", R, "NO BASELINE: nothing was compared. This is not a clean result.", "NO BASELINE.")
m("no_changes_text_is_not_a_safety_claim", R, "(this is not a statement that the machine is safe)", "(the machine is safe)")
m("limits_text_says_cannot_show_safe", R, "It cannot show that a machine is ", "It shows that a machine is ")
m("limits_text_printed", R, '    out.append(rep["limits"])', "    pass")
m("not_visible_counted", R, '"not_visible": len(nv),', '"not_visible": 0,')
m("not_baselined_shown", R, '    if rep["not_baselined"]:', "    if False:")
# ------------------------------------------------------------------ report: order, counts, caps
m("sort_by_severity_desc", R, 'findings = sorted((_one(f) for f in raw), key=lambda r: (-r["severity"], r["id"], r["title"])', 'findings = sorted((_one(f) for f in raw), key=lambda r: (r["severity"], r["id"], r["title"])')
m("sort_tiebreak_by_id", R, 'findings = sorted((_one(f) for f in raw), key=lambda r: (-r["severity"], r["id"], r["title"])', 'findings = sorted((_one(f) for f in raw), key=lambda r: (-r["severity"],)')
m("alert_threshold_inclusive", R, 'if r["severity"] >= threshold]', 'if r["severity"] > threshold]')
m("bad_threshold_defaults", R, "threshold = threshold if isinstance(threshold, int) and not isinstance(threshold, bool) else scoring.ALERT_AT", "threshold = threshold")
m("bool_threshold_refused", R, "isinstance(threshold, int) and not isinstance(threshold, bool)", "isinstance(threshold, int)")
m("severity_clamped_to_100", R, "sev = max(0, min(100, sev))", "sev = max(0, sev)")
m("negative_severity_recomputed", R, "    if sev < 0:", "    if False:")
m("severity_label_from_scoring", R, '"severity_label": scoring.severity_label(sev),', '"severity_label": "high",')
m("verdict_from_scoring", R, '"verdict": scoring.verdict_for(sev),', '"verdict": "watch",')
m("by_severity_counted", R, '        by_band[r["severity_label"]] += 1', "        pass")
m("findings_capped", R, '"findings": findings[: LIMITS["findings"]],', '"findings": findings,')
m("omission_counted", R, '"omitted": max(0, len(findings) - LIMITS["findings"]),', '"omitted": 0,')
m("omission_said", R, '    if rep["omitted"]:', "    if False:")
m("alert_ids_capped", R, '[r["id"] for r in alerts][: LIMITS["ids"]]', '[r["id"] for r in alerts]')
m("files_per_finding_capped", R, '[:LIMITS["files_per_finding"]]', "[:]")
m("reasons_skip_zero_points", R, 'if pts and len(reasons) < LIMITS["reasons"]:', 'if len(reasons) < LIMITS["reasons"]:')
m("reasons_capped", R, 'if pts and len(reasons) < LIMITS["reasons"]:', "if pts:")
m("generated_uses_given_now", R, "int(time.time() if now is None else now)", "int(time.time())")
# ------------------------------------------------------------------ report: untrusted text
m("title_cleaned", R, '"title": clean(f.get("title", ""), LIMITS["title"]),', '"title": str(f.get("title", "")),')
m("path_cleaned", R, "files.append(clean(x.get(\"path\"), LIMITS[\"path\"]))", 'files.append(str(x.get("path")))')
m("id_cleaned", R, '"id": clean(f.get("id", ""), 16),', '"id": str(f.get("id", "")),')
m("kind_cleaned", R, '"kind": clean(f.get("kind", ""), 64),', '"kind": str(f.get("kind", "")),')
m("warning_cleaned", R, '"warning": clean(result.get("warning"), 64) if result.get("warning") else None,', '"warning": result.get("warning") if result.get("warning") else None,')
m("hostile_score_guarded", R, "        except Exception:  # a hostile fact must not take the report down", "        except KeyError:")
m("hostile_explain_guarded", R, "    except Exception:\n        reasons = []", "    except KeyError:\n        reasons = []")
m("non_dict_result_ok", R, "    result = result if isinstance(result, dict) else {}", "    result = result")
m("non_list_findings_ok", R, 'raw = result.get("findings") if isinstance(result.get("findings"), list) else []', 'raw = result.get("findings")')
# ------------------------------------------------------------------ notify: config trust
m("push_https_only", N, 'if not (u.scheme == "https" or (u.scheme == "http" and _loopback_or_private(host))):', 'if not (u.scheme in ("https", "http")):')
m("http_needs_private_host", N, "return ip.is_loopback or ip.is_private", "return True")
m("localhost_is_exact", N, 'if host in ("localhost",):', 'if host.startswith("localhost"):')
m("url_userinfo_refused", N, 'if u.username or u.password or not host or not u.path.strip("/"):', 'if not host or not u.path.strip("/"):')
m("url_topic_required", N, 'if u.username or u.password or not host or not u.path.strip("/"):', "if u.username or u.password or not host:")
m("url_host_required", N, 'if u.username or u.password or not host or not u.path.strip("/"):', 'if u.username or u.password or not u.path.strip("/"):')
m("config_must_be_regular_file", N, "if not stat.S_ISREG(st.st_mode) or st.st_uid", "if st.st_uid")
m("config_must_be_ours", N, "st.st_uid != os.geteuid() or st.st_mode & 0o077", "st.st_mode & 0o077")
m("config_not_group_or_world_accessible", N, "or st.st_mode & 0o077 or st.st_size > limit:", "or st.st_size > limit:")
m("config_corrupt_is_refused", N, '    except ValueError:\n        return None, "corrupt"', '    except ZeroDivisionError:\n        return None, "corrupt"')
m("token_file_type_checked", N, 'if tf is not None and not isinstance(tf, str):', "if False:")
m("token_must_be_one_line", N, 'and "\\n" not in t.strip() else None', "else None")
# ------------------------------------------------------------------ notify: what is sent, and when
m("message_has_no_titles", N, '"Run: creakboard report", LIMITS["message"])', '"Run: creakboard report " + str([r["title"] for r in report["findings"]]), LIMITS["message"])')
m("message_has_no_paths", N, '"Run: creakboard report", LIMITS["message"])', '"Run: creakboard report " + str([r["files"] for r in report["findings"]]), LIMITS["message"])')
m("each_id_pushed_once", N, "if isinstance(i, str) and i not in seen]", "if isinstance(i, str)]")
m("only_changes_found_pushes", N, '    if report.get("status") != "changes_found":', "    if False:")
m("failed_send_not_remembered", N, '    if not ok:\n        return {"status": "send_failed", "new": len(new)}', '    if False:\n        return {"status": "send_failed", "new": len(new)}')
m("send_errors_swallowed", N, "    except Exception:  # network, DNS, TLS, HTTP errors: say 'failed', never echo the exception (it can hold the URL)", "    except ZeroDivisionError:")
m("unwritable_state_reported", N, '    except OSError:\n        return {"status": "sent_not_remembered", "new": len(new)}', '    except ZeroDivisionError:\n        return {"status": "sent_not_remembered", "new": len(new)}')
m("state_file_is_private", N, "os.chmod(tmp, 0o600)", "os.chmod(tmp, 0o666)")
m("remembered_ids_capped", N, 'json.dump({"ids": ids[-LIMITS["remembered"]:]}, f)', 'json.dump({"ids": ids}, f)')
m("token_reaches_sender", N, "ok = sender(cfg, message_for(report, set(new)), _token(cfg))", "ok = sender(cfg, message_for(report, set(new)), None)")
m("bearer_header", N, 'req.add_unredirected_header("Authorization", "Bearer " + token)', "req.add_unredirected_header(\"Authorization\", token)")
m("bearer_not_carried_on_redirect", N, 'req.add_unredirected_header("Authorization"', 'req.add_header("Authorization"')
m("post_has_timeout", N, 'timeout=LIMITS["timeout"]', "timeout=None")
m("post_checks_status", N, "return 200 <= r.status < 300", "return True")
m("post_is_post", N, 'method="POST"', 'method="GET"')
m("absent_config_is_off", N, 'return {"status": "off" if status == "absent" else "config_" + status, "new": 0}', 'return {"status": "off", "new": 0}')
# ------------------------------------------------------------------ doctor
m("doctor_python_checked", D, '"ok" if py >= MIN_PYTHON else "fail"', '"ok"')
m("doctor_root_warns", D, '"ok" if euid != 0 else "warn"', '"ok"')
m("doctor_baseline_fails", D, 'checks.append(_c("baseline", "fail",', 'checks.append(_c("baseline", "warn",')
m("doctor_agent_baseline_warns", D, '"ok" if not missing else "warn"', '"ok"')
m("doctor_state_dir_mode_warns", D, '"ok" if mode & 0o077 == 0 else "warn"', '"ok"')
m("doctor_known_good_warns", D, '"ok" if kgs in ("ok", "absent") else "warn"', '"ok"')
m("doctor_notify_warns", D, '"ok" if nstatus in ("ok", "absent") else "warn"', '"ok"')
m("doctor_both_units_needed", D, "have = all(", "have = any(")
m("doctor_overall_fail", D, 'worst = "fail" if any(c["status"] == "fail" for c in checks)', 'worst = "fail" if any(False for c in checks)')
m("doctor_overall_warn", D, 'else "warn" if any(c["status"] == "warn" for c in checks)', 'else "warn" if any(False for c in checks)')
# doctor_detail_cleaned: retired. Every detail is built from fixed words and counts (no hostile text reaches it); clean() there is defence in depth.
# ------------------------------------------------------------------ commands
m("doctor_exit_code", S, 'return 1 if res["overall"] == "fail" else 0', "return 0")
m("report_runs_agents", S, "a.agents, a.evidence, a.ids, a.all = True, True, True, False", "a.agents, a.evidence, a.ids, a.all = False, True, True, False")
m("report_keeps_accepted_hidden", S, "a.agents, a.evidence, a.ids, a.all = True, True, True, False", "a.agents, a.evidence, a.ids, a.all = True, True, True, True")
m("report_exit_code_kept", S, "            return 4\n        return code", "            return 4\n        return 0")
m("run_saves_only_with_a_baseline", S, '        if a.cmd == "run" and code == 0:', '        if a.cmd == "run":')
m("run_pushes_through_notify", S, "rep[\"notify\"] = notify.notify_new(rep, state, a.notify_config)", 'rep["notify"] = {"status": "off", "new": 0}')
m("last_report_is_private", S, "os.chmod(tmp, 0o600)", "os.chmod(tmp, 0o644)")
m("last_report_stays_in_state", S, 'os.path.join(state, "last_report.json")', 'os.path.join(os.path.dirname(state), "last_report.json")')
m("threshold_flag_used", S, "threshold=a.threshold if a.threshold is not None else report.scoring.ALERT_AT", "threshold=report.scoring.ALERT_AT")
m("scan_uses_given_root_for_doctor", S, "res = doctor.run(state, a.known_good, a.notify_config)", "res = doctor.run(state, '~/.config/creakboard/known_good.json', a.notify_config)")
# ------------------------------------------------------------------ packaging
m("service_allows_exit_3", SVC, "SuccessExitStatus=3 4\n", "")
m("service_is_oneshot", SVC, "Type=oneshot", "Type=simple")
m("service_runs_run", SVC, "ExecStart=@CREAKBOARD_BIN@ run", "ExecStart=@CREAKBOARD_BIN@ --agents scan")
m("service_no_new_privileges", SVC, "NoNewPrivileges=yes", "NoNewPrivileges=no")
m("service_adds_protect_system", SVC, "LockPersonality=yes", "LockPersonality=yes\nProtectSystem=strict")
m("service_adds_protect_home", SVC, "LockPersonality=yes", "LockPersonality=yes\nProtectHome=read-only")
m("service_adds_private_tmp", SVC, "LockPersonality=yes", "LockPersonality=yes\nPrivateTmp=yes")
m("service_adds_private_devices", SVC, "LockPersonality=yes", "LockPersonality=yes\nPrivateDevices=yes")
m("service_adds_read_write_paths", SVC, "LockPersonality=yes", "LockPersonality=yes\nReadWritePaths=%h/.local/share/creakboard")
m("service_restricts_families", SVC, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET")
m("service_allows_netlink_for_ip", SVC, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
m("service_lock_personality", SVC, "LockPersonality=yes", "LockPersonality=no")
m("service_no_writable_exec_memory", SVC, "MemoryDenyWriteExecute=yes", "MemoryDenyWriteExecute=no")
m("service_no_suid", SVC, "RestrictSUIDSGID=yes", "RestrictSUIDSGID=no")
m("timer_persistent", TMR, "Persistent=true", "Persistent=false")
m("timer_is_hourly", TMR, "OnCalendar=hourly", "OnCalendar=daily")
m("timer_installs_to_timers", TMR, "WantedBy=timers.target", "WantedBy=default.target")
m("pyproject_lists_the_package", PYP, 'packages = ["sentinel_watch"]', 'packages = []')
m("pyproject_python_floor", PYP, 'requires-python = ">=3.11"', 'requires-python = ">=3.10"')
m("version_flag_reports_version", "__init__.py", '__version__ = "0.6.8"', '__version__ = "0.0.0"')
m("pyproject_entry_point", PYP, 'creakboard = "sentinel_watch.scan:main"', 'creakboard = "sentinel_watch.scan:run"')
m("pyproject_no_dependencies", PYP, "dependencies = []", 'dependencies = ["requests"]')
m("readme_documents_exit_3", RDM, "No usable baseline (nothing was compared: NOT clean)", "ok")
m("report_header_explains_scale", R, "(score 0-100; 70 and up is an alert, 35 and up is worth a look)", "")
m("limits_text_overclaim_fix", R, 'the collectors are read-only; the program writes only into its own state folder, "\n               "and sends a push only if you configured one.', "Creakboard never changes anything on it.")
m("service_comment_overclaim_fix", SVC, "The collectors are read-only; the program writes only into its own state folder, and sends a push only if you configured one.", "Creakboard never changes the machine by design.")
m("readme_exit_0_not_clean", RDM, "The scan finished and found no alert at or above the threshold. This is NOT a verdict that anything is clean.", "0 ok")
m("readme_prerequisites_and_mkdir", RDM, "mkdir -p ~/.local/bin ~/.config/systemd/user", "")
m("readme_known_good_schema", RDM, '"version": 1,', '"version": 2,')
m("readme_commands_and_glossary", RDM, "the token file itself must also be mode 600", "")
m("scan_docstring_no_stages", S, '"""Creakboard CLI. Read-only scan, baseline, diff.', '"""Creakboard stage A CLI. Read-only scan, baseline, diff.')

# ------------------------------------------------------------------ 2026-10-21 fix 1: --root without --state must not write
m("root_guard_covers_baseline", S, 'if a.cmd in ("baseline", "run", "fix", "watch") or (a.cmd == "keys"', 'if a.cmd in ("run", "fix", "watch") or (a.cmd == "keys"')
m("root_guard_covers_run", S, 'if a.cmd in ("baseline", "run", "fix", "watch") or (a.cmd == "keys"', 'if a.cmd in ("baseline", "fix", "watch") or (a.cmd == "keys"')
m("root_guard_leaves_read_only_commands_alone", S, 'if a.cmd in ("baseline", "run", "fix", "watch") or (a.cmd == "keys"', 'if a.cmd in ("baseline", "run", "fix", "watch", "report", "scan", "doctor") or (a.cmd == "keys"')
m("root_guard_exit_2", S, "(see the README).\", file=sys.stderr)\n            return 2", "(see the README).\", file=sys.stderr)\n            return 1")
m("root_guard_allows_explicit_state", S, "not _is_real_root(a.root) and not state_given:", "not _is_real_root(a.root):")
m("state_given_is_detected", S, "state_given = a.state is not None", "state_given = False")
m("real_root_is_allowed", S, 'return os.path.abspath(root).strip("/") == ""', "return False")
m("real_root_spellings_normalised", S, 'return os.path.abspath(root).strip("/") == ""', 'return root == "/"')
m("fake_root_is_not_real_root", S, 'return os.path.abspath(root).strip("/") == ""', "return True")
m("known_good_follows_state", S, '_default_config(state, state_given, "known_good.json")', '_default_config(state, False, "known_good.json")')
m("notify_follows_state", S, '_default_config(state, state_given, "notify.json")', '_default_config(state, False, "notify.json")')
m("config_defaults_to_home_without_state", S, "os.path.join(state if state_given else DEFAULT_CONFIG, filename)", "os.path.join(state, filename)")
m("explicit_known_good_flag_wins", S, 'if hasattr(a, "known_good") and a.known_good is None:', 'if hasattr(a, "known_good"):')
m("explicit_notify_flag_wins", S, 'if hasattr(a, "notify_config") and a.notify_config is None:', 'if hasattr(a, "notify_config"):')
m("readme_documents_root_rule", RDM, "without `--state DIR` on `baseline` or `run`", "")
m("readme_documents_state_following_config", RDM, "`DIR/known_good.json` and `DIR/notify.json`", "the home config")
# ------------------------------------------------------------------ 2026-10-21 fix 2: exit 4 = alert found
m("exit_4_when_an_alert_is_found", S, 'if code == 0 and (rep["counts"]["alerts"] > 0 or (rep.get("tripwires") or {}).get("alarm")):', "if False:")
m("exit_4_not_for_changes_below_threshold", S, 'rep["counts"]["alerts"] > 0', 'rep["counts"]["findings"] > 0')
m("exit_4_is_four", S, "            return 4\n        return code", "            return 5\n        return code")
m("exit_3_not_overridden_by_4", S, 'if code == 0 and (rep["counts"]["alerts"] > 0 or (rep.get("tripwires") or {}).get("alarm")):', 'if rep["counts"]["alerts"] >= 0 and code != 99:')
m("scan_exit_unchanged", S, "    print(json.dumps(share_safe(payload)))\n    return code", '    print(json.dumps(share_safe(payload)))\n    return 4 if payload.get("findings") else code')
m("service_allows_exit_4", SVC, "SuccessExitStatus=3 4\n", "SuccessExitStatus=3\n")
m("service_allows_exit_3_and_4", SVC, "SuccessExitStatus=3 4\n", "SuccessExitStatus=4\n")
m("service_does_not_allow_exit_1", SVC, "SuccessExitStatus=3 4\n", "SuccessExitStatus=1 3 4\n")
m("readme_unit_copy_allows_exit_4", RDM, "    SuccessExitStatus=3 4\n", "    SuccessExitStatus=3\n")
m("readme_documents_exit_4", RDM, "| 4 | `report` or `run` found at least one alert at or above the threshold", "| 4 | x")
m("help_documents_exit_4", S, "  4  report or run found at least one alert at or above the threshold", "  4  x")
m("help_documents_exit_2_root_rule", S, "--root DIR (not /) without --state DIR on baseline or run", "x")
m("docstring_documents_exit_4", S, "4 = report/run found at least one alert", "4 = x")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=300).returncode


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
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
