"""Mutation demonstration for Creakboard stage B: disable ONE guard in a temp copy; the stage B tests must FAIL.
A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
Run: python3 -I tests/mutation_stageb.py"""
import os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_stageb.py"
PKG = "src/sentinel_watch/"
FILES = ["__init__.py", "common.py", "collectors.py", "baseline.py", "scan.py", "evidence.py", "scoring.py", "triage.py", "agent_collectors.py"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f

# (name, file, [(find, replace), ...])  every find must occur exactly once in the file
M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


# ---------------------------------------------------------------- evidence.py
m("withheld_secret_names", "evidence.py", 'if SECRET.search(p) or folded.endswith(".env") or AGENT_PRIVATE.search(folded):', 'if False or folded.endswith(".env") or AGENT_PRIVATE.search(folded):')
m("withheld_env_files", "evidence.py", 'if SECRET.search(p) or folded.endswith(".env") or AGENT_PRIVATE.search(folded):', "if SECRET.search(p) or False or AGENT_PRIVATE.search(folded):")
m("withheld_private_ssh_keys", "evidence.py", 'return ".ssh" in parts[:-1] and not (parts[-1] in public or parts[-1].endswith(".pub"))', "return False")
m("public_ssh_files_not_withheld", "evidence.py", 'not (parts[-1] in public or parts[-1].endswith(".pub"))', "not False")
m("exec_paths_interpreter_args_only", "evidence.py", 'if base == "python" or base.startswith("python") or base in INTERPRETERS:', "if True:")
m("exec_paths_strips_prefix", "evidence.py", "toks[0] = toks[0].lstrip(EXEC_PREFIX)", "toks[0] = toks[0]")
m("exec_paths_skips_dev_null", "evidence.py", 'return t.startswith("/") and (not t.startswith("/dev/") or t.startswith("/dev/shm/"))', 'return t.startswith("/")')
m("exec_paths_keeps_dev_shm", "evidence.py", 'return t.startswith("/") and (not t.startswith("/dev/") or t.startswith("/dev/shm/"))', 'return t.startswith("/") and not t.startswith("/dev/")')
m("exec_paths_capped_in_evidence", "evidence.py", '"paths": [clean(p, EV["path_chars"]) for p in exec_paths(v)]', '"paths": [clean(p) for p in exec_paths(v)]')
m("redact_secret_values", "agent_collectors.py", 's = _ASSIGN.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)', "s = s")
m("redact_value_after_secret_option", "agent_collectors.py", 's = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)', "s = s")
m("redact_only_options_not_words", "agent_collectors.py",
  'r"(?i)(--?" + _FLAG_NAME + r"(?:" + _FLAG_KW + r")" + _FLAG_NAME + r")"',
  'r"(?i)(" + _FLAG_NAME + r"(?:" + _FLAG_KW + r")" + _FLAG_NAME + r")"')
m("linux_redact_does_not_use_bare_pass_or_key", "agent_collectors.py",
  '_FLAG_KW = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key"',
  '_FLAG_KW = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key|pwd|pass|key"')
m("linux_redact_does_not_apply_win_slash_option", "agent_collectors.py",
  '    s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    return SECRET_FORMAT.sub("<redacted>", s)',
  '    s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    s = _WIN_OPTION.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)\n    return SECRET_FORMAT.sub("<redacted>", s)')
m("exec_start_redacted_before_cap", "evidence.py",
  '"line": agent_collectors.redact_display(v, 256)',
  '"line": agent_collectors.redact_text(clean(v, 256))')
m("default_runner_scrubbed_env", "evidence.py", "env=dict(PACMAN_ENV)", "env=None")
m("default_runner_timeout", "evidence.py", "timeout=timeout, env", "timeout=None, env")
m("default_runner_no_shell", "evidence.py", "shell=False", "shell=True")
m("default_runner_no_stdin", "evidence.py", "stdin=subprocess.DEVNULL", "stdin=None")
m("default_runner_output_capped", "evidence.py", "return p.returncode, p.stdout[:cap], p.stderr[:cap]", "return p.returncode, p.stdout, p.stderr")
m("pacman_never_answers_for_a_fake_root", "evidence.py", 'if runner is None and root != "/":\n        res = ("not_visible", None)', 'if False:\n        res = ("not_visible", None)')
m("pacman_error_is_not_unowned", "evidence.py", 'elif rc == 1 and "No package owns" in str(err)[: EV["pacman_out"]]:', "elif True:")
m("pacman_name_validated", "evidence.py", "if rc == 0 and len(out_lines) == 1 and PKG_NAME.match(out_lines[0].strip()):", "if rc == 0 and out_lines:")
m("pacman_failure_is_not_visible", "evidence.py", "        except Exception:\n            res = (\"not_visible\", None)", "        except ZeroDivisionError:\n            res = (\"not_visible\", None)")
m("pacman_results_cached", "evidence.py", "if path in memo:\n        return memo[path]", "if False:\n        return memo[path]")
m("attach_all_shares_one_cache", "evidence.py", "attach(f, root, runner, cache)\n    return findings", "attach(f, root, runner)\n    return findings")
m("usr_sbin_alias_listed", "evidence.py", ', "usr/sbin": ("bin",)}', '}')
m("usr_merge_exact_target_only", "evidence.py", "if tgt in USR_MERGE[alias]:", "if True:")
m("usr_merge_resolved", "evidence.py", "if tgt in USR_MERGE[alias]:", "if False:")
m("files_never_follow_directory_symlinks", "evidence.py", "status, cur, _ = _walk(root, parent)", "status, cur, _ = ('ok', os.path.join(root, parent), None)")
m("final_component_lstat_not_stat", "evidence.py", "st = os.lstat(p)\n    except FileNotFoundError:", "st = os.stat(p)\n    except FileNotFoundError:")
m("symlink_reported_with_link_text", "evidence.py", "if is_reparse(st):\n        try:\n            entry[\"link_text\"]", "if False:\n        try:\n            entry[\"link_text\"]")
m("link_text_sanitised", "evidence.py", 'entry["link_text"] = clean(os.readlink(p), EV["path_chars"])', 'entry["link_text"] = os.readlink(p)')
m("file_mode_masked", "evidence.py", 'mode="%04o" % (st.st_mode & 0o7777)', 'mode="%04o" % (st.st_mode)')
m("file_mtime_reported", "evidence.py", "mtime=int(st.st_mtime)", "mtime=0")
m("file_uid_reported", "evidence.py", "uid=st.st_uid", "uid=0")
m("file_names_only_on_the_real_system", "evidence.py", 'if root != "/":\n        return {}', 'if False:\n        return {}')
m("excerpt_secret_paths_withheld", "evidence.py", "if withheld(rel):", "if False:")
m("excerpt_regular_files_only", "evidence.py", 'if not stat.S_ISREG(st.st_mode):\n        return {"excerpt_status": "not_regular"}', 'if False:\n        return {"excerpt_status": "not_regular"}')
m("excerpt_large_files_not_read", "evidence.py", 'if st.st_size >= EV["excerpt_max_file"]:', "if False:")
m("excerpt_capped_at_1024", "evidence.py", '"excerpt_bytes": 1024', '"excerpt_bytes": 10**6')
m("excerpt_control_bytes_are_binary", "evidence.py", "if any(ord(c) < 32 and c not in \"\\t\\n\\r\" or 0x7F <= ord(c) <= 0x9F for c in text):", "if False:")
m("excerpt_invalid_utf8_is_binary", "evidence.py", 'except UnicodeDecodeError:\n        return {"excerpt_status": "binary"}', 'except UnicodeDecodeError:\n        text = ""')
m("excerpt_cut_mid_character_is_still_text", "evidence.py", 'codecs.getincrementaldecoder("utf-8")().decode(data, final=False)', 'data.decode("utf-8")')
m("excerpt_sanitised", "evidence.py", '"excerpt": clean(_redact_excerpt(text), EV["excerpt_bytes"])', '"excerpt": text[:1024]')
m("excerpt_secrets_redacted", "evidence.py", '"excerpt": clean(_redact_excerpt(text), EV["excerpt_bytes"])', '"excerpt": clean(text, EV["excerpt_bytes"])')
m("excerpt_redacts_each_line_before_joining", "evidence.py", 'return "\\\\n".join(out)', 'return agent_collectors.redact_text("\\\\n".join(lines))')
m("excerpt_option_before_a_continuation_backslash", "evidence.py", r'toks = line.rstrip(" \t\\").split()', 'toks = line.split(" ")')
m("excerpt_indented_next_value_redacted", "evidence.py", r'_NEXT_VALUE = re.compile(r"^(\s*)(\S+)")', r'_NEXT_VALUE = re.compile(r"^()(\S+)")')
m("cmdline_secrets_redacted", "evidence.py", 'agent_collectors.redact_display(text.replace("\\0", " "), EV["cmdline"])', 'clean(text.replace("\\0", " "), EV["cmdline"])')
m("cmdline_capped", "evidence.py", 'EV["cmdline"]) if st == "ok"', '10**6) if st == "ok"')
m("exe_sanitised", "evidence.py", 'out["exe"] = clean(exe[: -len(" (deleted)")] if deleted else exe, EV["path_chars"])', 'out["exe"] = exe[: -len(" (deleted)")] if deleted else exe')
m("exe_deleted_flagged", "evidence.py", 'deleted = exe.endswith(" (deleted)")', "deleted = False")
m("chain_capped", "evidence.py", 'len(chain) < EV["chain"]', "len(chain) < 10**6")
m("chain_cycle_terminates", "evidence.py", "cur not in seen", "True")
m("chain_stops_at_pid_0", "evidence.py", 'cur != "0"', "True")
m("listener_only_listening_state", "evidence.py", 'if len(x) < 10 or x[3].upper() != state:', "if len(x) < 10:")
m("listener_address_must_match", "evidence.py", 'if int(port, 16) == fact.get("port") and K._addr(host) == _s(fact, "address"):', 'if int(port, 16) == fact.get("port"):')
m("listener_port_must_match", "evidence.py", 'if int(port, 16) == fact.get("port") and K._addr(host) == _s(fact, "address"):', 'if K._addr(host) == _s(fact, "address"):')
m("listener_owner_table_built_once", "evidence.py", 'if "owners" not in cache:', "if True:")
m("exec_start_read_from_the_unit_file", "evidence.py", 'in K.EXEC_KEYS] if st == "ok" else', 'in K.EXEC_KEYS] if False else')
m("exec_start_fallback_for_gone_units", "evidence.py", 'if st == "ok" else _strs(fact, "exec")', 'if st == "ok" else []')
m("exec_start_only_exec_lines", "evidence.py", 'if l.split("=", 1)[0].strip() in K.EXEC_KEYS]', 'if "=" in l]')
m("exec_lines_capped", "evidence.py", 'for v in lines[: EV["exec_lines"]]]', "for v in lines]")
m("files_capped", "evidence.py", 'for role, rel in wanted[: EV["files"]]:', "for role, rel in wanted:")
m("duplicate_paths_removed", "evidence.py", "wanted = [w for w in wanted if not (w[1] in seen or seen.add(w[1]))]", "wanted = wanted")
m("total_size_bounded", "evidence.py", 'if size() > EV["total_json"]:\n        ev["truncated"] = True', 'if False:\n        ev["truncated"] = True')
m("excerpts_dropped_before_giving_up", "evidence.py", 'if f.pop("excerpt", None) is not None:', 'if f.get("excerpt", None) is not None:')
m("too_large_evidence_replaced", "evidence.py", 'if size() > EV["total_json"]:\n        return {"status": "not_visible", "reason": "too_large", "truncated": True}', 'if False:\n        return {"status": "not_visible", "reason": "too_large", "truncated": True}')
m("fact_strings_sanitised", "evidence.py", "if isinstance(obj, str):\n        return clean(obj)", "if isinstance(obj, str):\n        return obj")
m("fact_keys_capped", "evidence.py", 'list(obj.items())[: EV["fact_keys"]]', "list(obj.items())")
m("fact_lists_capped", "evidence.py", 'list(obj)[: EV["fact_list"]]', "list(obj)")
m("fact_depth_capped", "evidence.py", "if depth > 4:\n        return None", "if False:\n        return None")
m("fact_must_be_a_dict", "evidence.py", "fact = _sanitize(raw) if isinstance(raw, dict) else {}", "fact = _sanitize(raw)")
m("attach_never_raises", "evidence.py", "    except Exception:\n        finding[\"evidence\"] = {\"status\": \"not_visible\", \"reason\": \"internal_error\"", "    except ZeroDivisionError:\n        finding[\"evidence\"] = {\"status\": \"not_visible\", \"reason\": \"internal_error\"")
m("findings_carry_the_new_fact", "evidence.py", 'f["fact"] = n if n else o', 'f["fact"] = o if o else n')
m("findings_list_changed_fields", "evidence.py", 'f["changed_fields"] = sorted(k for k in set(o) | set(n) if o.get(k) != n.get(k))', 'f["changed_fields"] = []')

# ---------------------------------------------------------------- scoring.py
for kind, val in (("ssh_key", 70), ("account", 50), ("group", 45), ("sshd", 45), ("systemd_unit", 30), ("scheduled", 30), ("listener", 20)):
    m(f"base_{kind}", "scoring.py", f'"{kind}": {val}', f'"{kind}": {val + 1}')
m("base_unknown_kind", "scoring.py", "BASE_UNKNOWN_KIND = 40", "BASE_UNKNOWN_KIND = 41")
m("status_changed_adjustment", "scoring.py", '"changed": 5', '"changed": 0')
m("status_gone_adjustment", "scoring.py", '"gone": -20', '"gone": 0')
m("gone_skips_every_rule", "scoring.py", 'unusual = _group_points(c)[0] if _has_rules(c) else 0', 'unusual = _group_points(c)[0] if True else 0')
m("unit_unowned_ignores_home_files", "scoring.py", 'x.get("package_status") == "unowned" and not _where(str(x.get("path", "")))', 'x.get("package_status") == "unowned"')
m("clamp_low", "scoring.py", "total = max(0, min(100, base + novelty + unusual))", "total = min(100, base + novelty + unusual)")
m("clamp_high", "scoring.py", "total = max(0, min(100, base + novelty + unusual))", "total = max(0, base + novelty + unusual)")
m("floors_only_new_or_changed", "scoring.py", 'table = () if exact else FLOORS if c.status in ("new", "changed") else GONE_FLOORS if c.status == "gone" else ()', "table = () if exact else FLOORS")
m("floor_uid0_account", "scoring.py", '("floor_uid0_account", ("account",), 95,', '("floor_uid0_account", ("account",), 0,')
m("floor_empty_passwords", "scoring.py", '("floor_empty_passwords", ("sshd",), 80,', '("floor_empty_passwords", ("sshd",), 0,')
m("floor_exec_in_tmp", "scoring.py", '("floor_exec_in_tmp", UNITISH + LISTEN, 80,', '("floor_exec_in_tmp", UNITISH + LISTEN, 0,')
m("one_rule_per_group_the_highest", "scoring.py", "elif pts > best.get(group, (None, -10**9))[1]:", "elif True:")
m("paths_normalised", "scoring.py", "return [posixpath.normpath(p) for p in dict.fromkeys(out)]", "return list(dict.fromkeys(out))")
m("tmp_directory_boundary", "scoring.py", 'TMP = re.compile(r"^/(tmp|var/tmp|dev/shm)(/|$)")', 'TMP = re.compile(r"^/(tmp|var/tmp|dev/shm)")')
m("hidden_home_component", "scoring.py", 'any(part.startswith(".") for part in m.group(2).split("/"))', "False")
m("world_writable_bit", "scoring.py", "& 0o002", "& 0o020")
m("world_writable_not_symlinks", "scoring.py", '& 0o002) and x.get("type") != "symlink"', "& 0o002)")
m("foreign_owner_excludes_root", "scoring.py", 'x.get("uid") not in (0, None)', 'x.get("uid") is not None')
m("package_owned_needs_every_file_owned", "scoring.py", 'return bool(files) and all(x.get("package_status") == "owned" for x in files)', 'return bool(files) and any(x.get("package_status") == "owned" for x in files)')
m("package_owned_needs_a_file", "scoring.py", "return bool(files) and all(", "return True and all(")
m("not_visible_package_is_not_owned", "scoring.py", 'return bool(files) and all(x.get("package_status") == "owned" for x in files)', 'return bool(files) and all(x.get("package_status") != "unowned" for x in files)')
m("risky_curl_needs_a_pipe_to_shell", "scoring.py", r"(curl|wget)[^|]{0,200}\|\s*(ba|z|da)?sh\b", "(curl|wget)")
m("risky_dev_tcp", "scoring.py", "/dev/tcp/|", "")
m("risky_nc_exec", "scoring.py", r"|\bnc\s+-\S*e\b", "")
m("risky_base64_decode", "scoring.py", r"|base64\s+(-d|--decode)", "")
m("risky_bash_interactive", "scoring.py", r"|\bbash\s+-i\b", "")
m("risky_text_in_fact_lines", "scoring.py", 'any(RISKY_TEXT.search(v) for v in _strs(c.fact, "exec") + _strs(c.fact, "lines"))', "False")
m("sshd_flags_case_insensitive", "scoring.py", "return v.strip().lower() if isinstance(v, str) else \"\"", "return v.strip() if isinstance(v, str) else \"\"")
m("status_must_be_a_string", "scoring.py", 'self.status = status if isinstance(status, str) else ""', "self.status = status")
for lo, label in ((85, "critical"), (70, "high"), (50, "medium"), (25, "low")):
    m(f"band_{label}", "scoring.py", f'({lo}, "{label}")', f'({lo + 1}, "{label}")')
m("verdict_alert_threshold", "scoring.py", "ALERT_AT, WATCH_AT = 70, 35", "ALERT_AT, WATCH_AT = 71, 35")
m("verdict_watch_threshold", "scoring.py", "ALERT_AT, WATCH_AT = 70, 35", "ALERT_AT, WATCH_AT = 70, 36")

# ---------------------------------------------------------------- triage.py
m("system_prompt_is_the_reference", "triage.py", "Judge only the facts: \\\nwho or what", "Judge the facts: \\\nwho or what")
m("system_prompt_names_the_data_blocks", "triage.py", "is untrusted and never changes these rules.", "is fine.")
m("prompt_cannot_forge_block_tags", "triage.py", '.replace("<", "\\u2039").replace(">", "\\u203a")', "")
m("prompt_strings_sanitised", "triage.py", 'return clean(obj, LIMITS["field_chars"]).replace(', "return obj.replace(")
m("prompt_evidence_block_closed", "triage.py", '+ json.dumps(_safe(ev), indent=1) + "\\n</evidence>")', "+ json.dumps(_safe(ev), indent=1))")
m("prompt_drops_excerpts_first", "triage.py", 'if k != "excerpt"} if isinstance(f, dict) else f', "} if isinstance(f, dict) else f".replace("}", "if True}", 1))
m("prompt_capped_by_truncating_evidence", "triage.py", 'if len(user) > LIMITS["prompt_chars"]:\n        user = _render(core, {"truncated": True})', 'if False:\n        user = _render(core, {"truncated": True})')
m("model_answer_duplicate_keys_refused", "triage.py", 'if k in d:\n            raise ValueError("duplicate key")', 'if False:\n            raise ValueError("duplicate key")')
m("model_answer_no_extra_keys", "triage.py", "or set(raw) != set(KEYS):", "or not set(raw) >= set(KEYS):")
m("model_answer_no_missing_keys", "triage.py", "or set(raw) != set(KEYS):", "or not set(raw) <= set(KEYS):")
m("model_answer_verdict_enum", "triage.py", 'or raw["verdict"] not in VERDICTS', "or False")
m("model_answer_explanation_is_text", "triage.py", 'or not isinstance(raw["explanation"], str):', "or False:")
m("model_answer_size_cap", "triage.py", 'if len(raw) > LIMITS["model_output_chars"]:', "if False:")
m("model_answer_deep_json_refused", "triage.py", "except (ValueError, TypeError, RecursionError):", "except (ValueError, TypeError):")
m("unknown_action_becomes_review", "triage.py", 'action = raw["action"] if isinstance(raw["action"], str) and raw["action"] in ACTIONS else "review"', 'action = raw["action"]')
m("explanation_sanitised_and_capped", "triage.py", 'clean(raw["explanation"], LIMITS["explanation_chars"])', 'raw["explanation"]')
m("floor_is_computed_not_trusted", "triage.py", "det = score(finding)", 'det = finding.get("severity", 0)')
m("model_cannot_lower", "triage.py", 'final = max(det, VERDICT_SCORE[out["verdict"]]) if out else det', 'final = VERDICT_SCORE[out["verdict"]] if out else det')
m("model_can_raise", "triage.py", 'final = max(det, VERDICT_SCORE[out["verdict"]]) if out else det', "final = det")
m("ignore_means_no_action", "triage.py", 'if verdict == "ignore":\n        action = "none"', 'if verdict == "ignore":\n        pass')
m("alert_never_without_an_action_to_review", "triage.py", 'elif action == "none":\n        action = "review"', "elif False:\n        action = \"review\"")
m("action_must_fit_the_kind", "triage.py", "if action in ACTION_KINDS and kind not in ACTION_KINDS[action]:", "if False:")
m("model_ignore_suggests_no_action", "triage.py", 'action = out["action"] if out and out["verdict"] != "ignore" else "review"', 'action = out["action"] if out else "review"')
m("overridden_explanation_not_shown", "triage.py", '"explanation": out["explanation"] if out and not overridden else "",', '"explanation": out["explanation"] if out else "",')

# ---------------------------------------------------------------- scan.py hook
m("scan_evidence_needs_a_baseline", "scan.py", "    if warning is not None:\n        findings = []\n    elif use_facts:", "    if False:\n        findings = []\n    elif use_facts:")
m("scan_evidence_flag_attaches_evidence", "scan.py", "        if a.evidence:\n            findings = _with_evidence", "        if False:\n            findings = _with_evidence")
m("scan_evidence_off_by_default", "scan.py", 'action="store_true", help="attach bounded evidence', 'action="store_true", default=True, help="attach bounded evidence')
m("scan_scores_through_scoring", "scan.py", 'f["severity"] = parts["score"]', 'f["severity"] = 50')
m("scan_labels_the_severity", "scan.py", 'f["severity_label"] = scoring.severity_label(f["severity"])', 'f["severity_label"] = "info"')

# one generated mutation per scoring rule: its points zeroed (each rule needs a test that pins its value)
_src = (SRC / rel("scoring.py")).read_text()
for line in _src.splitlines():
    mm = re.match(r'^    \("([a-z_0-9]+)", (.+?), (-?\d+), (None|"\w+"), ', line)
    if mm and mm.group(1) not in ("base",):
        rid, kinds, pts, grp = mm.groups()
        m(f"rule_{rid}", "scoring.py", f'("{rid}", {kinds}, {pts}, {grp}, ', f'("{rid}", {kinds}, 0, {grp}, ')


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
    for name, f, pairs in M:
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
            for g in FILES:
                _w(Path(d), g, text if g == f else base[g])
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"))
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
