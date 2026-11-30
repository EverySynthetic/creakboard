"""Mutation demonstration for the October 2026 PHP and Ollama advisory checks. Disable ONE guard, version boundary,
rule or not_visible path in a temp copy; tests/test_advisories.py must FAIL. A guard the tests do not notice prints
NOT DEMONSTRATED and the run exits non-zero. The copy holds every module, advisories.json, the packaging files,
pyproject.toml and the README. An UNMUTATED copy must pass first.
Run: python3 -I tests/mutation_advisories.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_advisories.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "src/sentinel_watch/advisories.json", "pyproject.toml", "packaging/creakboard.service", "packaging/creakboard.timer", "README.md"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f


M = []


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


AD, SC, RP, SCN, RDM, JS = "advisories.py", "scoring.py", "report.py", "scan.py", "README.md", "src/sentinel_watch/advisories.json"

# ------------------------------------------------------------------ version boundaries (the comparison, and the table)
m("boundary_103663_includes_0_34_2", AD, "if start <= ver < fixed:", "if start < ver < fixed:")
m("boundary_103663_includes_0_34_99", AD, "if start <= ver < fixed:", "if start <= ver < (0, 34, 99):")
m("boundary_103663_excludes_0_35_0", AD, "if start <= ver < fixed:", "if start <= ver <= fixed:")
m("boundary_108836_includes_0_34_1", AD, 'if ver <= up_to:\n        return "vulnerable"', 'if ver < up_to:\n        return "vulnerable"')
m("boundary_108836_below_is_reported", AD, 'if ver < below:\n        return "reported"', 'if False:\n        return "reported"')
m("boundary_7482_includes_0_17_0", AD, 'if ver < before:\n        return "vulnerable"', 'if False:\n        return "vulnerable"')
m("boundary_7482_excludes_0_17_1", AD, 'if ver < before:\n        return "vulnerable"', 'if ver <= before:\n        return "vulnerable"')
m("boundary_php_below_fix_is_vulnerable", AD,
  'if ver < fixed or (prerelease and ver == fixed):\n        return "vulnerable"\n    return "not_affected"',
  'if ver < fixed or (prerelease and ver == fixed):\n        return "not_affected"\n    return "not_affected"')
m("boundary_php_at_fix_is_not_affected", AD,
  'if ver < fixed or (prerelease and ver == fixed):\n        return "vulnerable"\n    return "not_affected"',
  'if ver < fixed or (prerelease and ver == fixed):\n        return "vulnerable"\n    return "vulnerable"')
m("prerelease_of_the_fix_is_vulnerable", AD,
  "if ver < fixed or (prerelease and ver == fixed):",
  "if ver < fixed:")
m("boundary_php_8_1_is_end_of_life", AD, "return ver < bound", "return False")
m("json_php_8_4_27", JS, '"fixed": [8, 4, 27]', '"fixed": [8, 4, 26]')
m("json_php_8_5_12", JS, '"fixed": [8, 5, 12]', '"fixed": [8, 5, 11]')
m("json_php_8_3_36", JS, '"fixed": [8, 3, 36]', '"fixed": [8, 3, 35]')
m("json_php_8_2_35", JS, '"fixed": [8, 2, 35]', '"fixed": [8, 2, 34]')
m("json_eol_below_8_2", JS, '"eol_below": [8, 2, 0]', '"eol_below": [8, 1, 0]')
m("json_103663_starts_at_0_34_2", JS, '"affected_from": [0, 34, 2]', '"affected_from": [0, 34, 3]')
m("json_103663_fixed_in_0_35_0", JS, '"fixed": [0, 35, 0]', '"fixed": [0, 36, 0]')
m("json_108836_up_to_0_34_1", JS, '"up_to": [0, 34, 1]', '"up_to": [0, 34, 0]')
m("json_108836_unclear_below_0_34_0", JS, '"unclear_below": [0, 34, 0]', '"unclear_below": [0, 0, 0]')
m("json_7482_before_0_17_1", JS, '"affected_before": [0, 17, 1]', '"affected_before": [0, 17, 0]')

# ------------------------------------------------------------------ each scoring rule
m("rule_vulnerable_exposed", AD, 'return "advisory_vulnerable_exposed"', 'return "advisory_vulnerable_unexposed"')
m("rule_vulnerable_unexposed", AD, 'return "advisory_vulnerable_unexposed"', 'return "advisory_vulnerable_exposed"')
m("rule_vulnerable_exposure_not_visible", AD, 'return "advisory_vulnerable_exposure_not_visible"', 'return "advisory_vulnerable_unexposed"')
m("rule_reported_exposed", AD, 'return "advisory_reported_exposed"', 'return "advisory_reported_unexposed"')
m("rule_reported_unexposed", AD, 'return "advisory_reported_unexposed"', 'return "advisory_reported_exposed"')
m("rule_reported_exposure_not_visible", AD, 'return "advisory_reported_exposure_not_visible"', 'return "advisory_reported_unexposed"')
m("rule_end_of_life", AD, 'if verdict == "end_of_life":\n        return "advisory_end_of_life"', 'if verdict == "end_of_life":\n        return None')
m("rule_ollama_lib", AD, 'return "advisory_ollama_lib"', 'return "advisory_footprint_gone"')
m("rule_ollama_model_layout", AD, 'return "advisory_ollama_model_layout"', 'return "advisory_footprint_gone"')
m("rule_php_web_changed", AD, 'return "advisory_php_web_changed"', 'return "advisory_php_web_upload"')
m("rule_php_web_new", AD, 'return "advisory_php_web_new"', 'return "advisory_php_web_upload"')
m("rule_php_web_upload", AD, 'if status == "new" and new.get("upload_like") is True:\n            return "advisory_php_web_upload"',
  'if False:\n            return "advisory_php_web_upload"')
m("rule_php_ini_changed", AD, 'return "advisory_php_ini_changed"', 'return "advisory_php_auto_prepend"')
m("rule_php_auto_prepend", AD, 'return "advisory_php_auto_prepend"', 'return "advisory_php_ini_changed"')
m("rule_footprint_gone", AD, '{"rule": "advisory_footprint_gone", "status": "gone"', '{"rule": "advisory_ollama_lib", "status": "gone"')
m("advisory_score_ignores_gone_penalty", SC, 'return 0 if _exact_duplicate(c) or c.kind in ("posture", "advisory", "connection", "neighbor") else STATUS_ADJ.get(c.status, 0)',
  'return 0 if _exact_duplicate(c) or c.kind in ("posture",) else STATUS_ADJ.get(c.status, 0)')
m("advisory_gone_still_uses_its_rule", SC, 'return c.status != "gone" or c.kind in ("posture", "advisory", "connection", "neighbor")',
  'return c.status != "gone" or c.kind in ("posture",)')

# ------------------------------------------------------------------ not_visible paths and the command allow-list
# load_table(path): a missing file and a file that is not JSON are both None (2026-10-22: the loader takes both in one except)
m("nv_table_missing", AD, "        except (OSError, ValueError):\n            return None",
  '        except OSError:\n            return {"version": 1, "php": {}, "ollama": {}}\n        except ValueError:\n            return None')
m("nv_bad_json", AD, "        except (OSError, ValueError):\n            return None",
  '        except OSError:\n            return None\n        except ValueError:\n            return {"version": 1, "php": {}, "ollama": {}}')
m("nv_bad_version", AD, '    if not isinstance(data, dict) or data.get("version") != 1:\n        return None', "    if not isinstance(data, dict):\n        return None")
m("nv_command_refused", AD, 'return "command_refused", None, "", ""', 'return None, 0, "", ""')
m("nv_fake_root_not_this_machine", AD, "if run is None and not _real_root(root):", "if False and not _real_root(root):")
m("nv_timeout", AD, 'except subprocess.TimeoutExpired:\n        return "timeout", None, "", ""',
  'except subprocess.TimeoutExpired:\n        return "exec_error", None, "", ""')
m("nv_exec_error", AD, "except Exception:                  # PermissionError, OSError, a broken injected runner: never echo the exception text",
  "except ZeroDivisionError:          # x")
m("nv_odd_return_code", AD, "if not isinstance(rc, int) or isinstance(rc, bool):", "if False:")
m("nv_exec_output_capped", AD, 'return None, rc, str(out)[: ACAPS["out_bytes"]], str(err)[: ACAPS["out_bytes"]]', "return None, rc, str(out), str(err)")
m("nv_runner_has_no_shell", AD, "shell=False, check=False, creationflags=procs.NO_WINDOW)", "shell=True, check=False, creationflags=procs.NO_WINDOW)")
m("nv_runner_gives_no_stdin", AD, "stdin=subprocess.DEVNULL, capture_output=True", "capture_output=True")
m("nv_runner_scrubs_environment", AD, "env=dict(CMD_ENV)", "env=None")
m("nv_runner_has_timeout", AD, "timeout=timeout, env=dict(CMD_ENV)", "timeout=None, env=None")
m("nv_runner_output_capped", AD, 'return p.returncode, p.stdout[: ACAPS["out_bytes"]], p.stderr[: ACAPS["out_bytes"]]', "return p.returncode, p.stdout, p.stderr")
m("nv_php_needs_n_and_v", AD, 'return rest == ["-n", "-v"] and "ollama" not in base', 'return rest == ["-v"]')
m("nv_ollama_is_never_run", AD, '        return rest == ["-n", "-v"] and "ollama" not in base\n    return False',
  '        return rest == ["-n", "-v"] and "ollama" not in base\n    return True')
m("nv_version_not_in_binary", AD, 'return "version_not_in_binary", None', 'return "ok", (0, 35, 0)')
# 2026-10-22: the three Ollama version layouts, every match collected, and no guessing
m("mark_ldflags_layout", AD, '    re.compile(br"ollama/version\\.Version=(\\d{1,4})\\.(\\d{1,4})\\.(\\d{1,4})(?![\\d.])"),\n', "")
m("mark_new_layout", AD, '    re.compile(br"(?<![\\d.])(\\d{1,4})\\.(\\d{1,4})\\.(\\d{1,4})\\x00{1,8}\\$a\\xcdc\\x01"),\n', "")
m("mark_new_layout_lookbehind", AD, 'br"(?<![\\d.])(\\d{1,4})', 'br"(\\d{1,4})')
m("mark_ldflags_no_longer_number", AD, '(\\d{1,4})(?![\\d.])"),', '(\\d{1,4})"),')
m("two_versions_are_ambiguous", AD,
  '    if len(found) > 1 or truncated:\n        return "version_ambiguous", None\n    return "ok", found.pop()',
  '    if truncated:\n        return "version_ambiguous", None\n    return "ok", found.pop()')
m("marks_across_chunks", AD, "MARK_OVERLAP = 128", "MARK_OVERLAP = 1")
# 2026-10-22: Debian/Ubuntu PHP packages and their changelogs
UI_, UT_ = "ui.py", "ui_text.py"
m("dpkg_status_must_be_installed", AD, 'if state == "installed" and rest.strip()]', 'if rest.strip()]')
m("metapackage_does_not_stop_the_search", AD, "                unparsable = True      # a metapackage", '                return rows, "unparsable_output"  # a metapackage')
m("changelog_with_both_cves_is_patched", AD, "    if cves and not missing:\n", "    if False:\n")
m("changelog_missing_cves_are_named", AD, '    return {**row, "phrase": row.get("phrase", "") + PHRASE_DISTRO_MISSING.format(cves=", ".join(missing))}', "    return row")
m("no_changelog_is_not_visible", AD, '        why = why if text is None else "distro_changelog_version_missing"\n        return {**row, "verdict": NV,', '        why = why if text is None else "distro_changelog_version_missing"\n        return {**row, "verdict": row["verdict"],')
m("rpm_build_is_not_visible", AD, '    if tool == "rpm":\n', "    if False:\n")
m("fedora_compares_upstream", AD, '        if FEDORA_RELEASE.search(str(row.get("raw") or "")):', "        if False:")
m("fedora_tag_is_exact", AD, 'FEDORA_RELEASE = re.compile(r"-[0-9][^-\\s]*\\.fc[0-9]{2,3}(?:\\.[a-z0-9_]+)?$")', 'FEDORA_RELEASE = re.compile(r"\\.(fc|el)[0-9]")')
m("pacman_builds_are_not_distro_checked", AD, '    if row.get("verdict") not in ("vulnerable", "end_of_life") or tool not in ("dpkg-query", "rpm"):', '    if row.get("verdict") not in ("vulnerable", "end_of_life"):')
m("eol_distro_builds_are_checked", AD, '    if row.get("verdict") not in ("vulnerable", "end_of_life") or tool', '    if row.get("verdict") not in ("vulnerable",) or tool')
m("doc_link_followed_by_name", AD, "    names.append(link if link and PKG_NAME.match(link) else pkg)", "    names.append(pkg)")
m("common_package_changelog_is_read", AD, '    if m and f"php{m.group(1)}-common" not in names:', "    if False:")
m("cve_number_must_end", AD, 'pat = re.compile(re.escape(cve) + r"(?![0-9])")', "pat = re.compile(re.escape(cve))")
m("dpkg_query_asks_for_status", AD, '    reason, rc, out, err = _exec(root, run, [tool, flag, DPKG_FMT, pkg] if dpkg else [tool, flag, pkg])', '    reason, rc, out, err = _exec(root, run, [tool, flag, pkg])')
m("page_not_visible_by_verdict", UI_, 'if phrase == "not_visible" or pr.get("verdict") == "not_visible":', 'if phrase == "not_visible":')
m("report_allows_the_patched_phrase", "report.py", ' "patched by your distribution (its changelog lists ",', "")
m("debian_ini_paths_are_read", AD, "    for rel in list(table.get(\"php_ini\") or []) + php_ini_versioned(root, table):", "    for rel in list(table.get(\"php_ini\") or []):")
m("only_branch_folders_count", AD, 'PHP_VER_DIR = re.compile(r"^\\d{1,2}\\.\\d{1,2}$")', 'PHP_VER_DIR = re.compile(r"^.*$")')
m("nv_unreadable_binary", AD, 'if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):\n        return "unreadable", None',
  'if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):\n        return "ok", (0, 35, 0)')
m("nv_unreadable_listeners_are_not_unexposed", AD, "if unit_exposed is True:\n        return True\n    if not _listeners_readable(listeners):\n        return None",
  "if unit_exposed is True:\n        return True\n    if not _listeners_readable(listeners):\n        return False")
m("nv_empty_listeners_were_read", AD, 'if any(f.get("status") == NV for f in rows) and not any(f.get("status") != NV and "port" in f for f in rows):\n        return False\n    return True',
  'if any(f.get("status") == NV for f in rows) and not any(f.get("status") != NV and "port" in f for f in rows):\n        return False\n    return False')
m("nv_process_not_visible_does_not_hide_exposure", AD, 'if _nonloop(f.get("address")) is True:\n            return True',
  'if _nonloop(f.get("address")) is True and proc != "not_visible":\n            return True')
m("nv_hostname_is_not_called_exposed", AD, 'if a in ("::", "0.0.0.0") or IPV4.match(a) or ":" in a:\n        return False\n    return None',
  'if a in ("::", "0.0.0.0") or IPV4.match(a) or ":" in a:\n        return False\n    return False')
m("nv_gone_under_unreadable_is_suppressed", AD, 'if any(path == p or path.startswith(p + "/") for p in blocked):\n            continue',
  "if False:\n            continue")
m("nv_hash_cap", AD, 'if size > ACAPS["hash_bytes"]:\n        return "", NV', 'if False:\n        return "", NV')
m("nv_model_blobs_and_manifests_skipped", AD, 'if family == "ollama_model" and n in MODEL_OK and depth == 0:\n                continue',
  "if False:\n                continue")
m("nv_upload_high_only_when_new", AD, 'if status == "new" and new.get("upload_like") is True:', 'if new.get("upload_like") is True:')
m("nv_auto_prepend_only_when_newly_set", AD, 'if not (_set_directive(new.get("auto_prepend")) or _set_directive(new.get("auto_append"))):\n        return False',
  'if not (_set_directive(new.get("auto_prepend")) or _set_directive(new.get("auto_append"))):\n        return True')
m("nv_not_affected_is_not_a_finding", AD, 'return "advisory_reported_exposure_not_visible"\n    return None',
  'return "advisory_reported_exposure_not_visible"\n    return "advisory_end_of_life"')
m("nv_unknown_php_branch", AD, 'return NV, "version_not_in_table", []', 'return "not_affected", PHRASE_OK, []')
m("nv_worse_version_wins", AD, '{"vulnerable": 4, "incident": 4, "reported": 3, "end_of_life": 2, NV: 1, "not_affected": 0, "absent": 0}',
  '{"vulnerable": 0, "incident": 4, "reported": 3, "end_of_life": 2, NV: 1, "not_affected": 0, "absent": 0}')
m("f01_not_visible_outranks_not_affected", AD, '{"vulnerable": 4, "incident": 4, "reported": 3, "end_of_life": 2, NV: 1, "not_affected": 0, "absent": 0}',
  '{"vulnerable": 4, "incident": 4, "reported": 3, "end_of_life": 2, NV: 0, "not_affected": 1, "absent": 0}')
m("f02_changelog_scoped_to_installed", AD, 'scoped = changelog_for_installed(text, str(row.get("raw") or "")) if text is not None else None', "scoped = text")
m("f02_binnmu_stanza", AD, 'want = {installed, BINNMU.sub("", installed)} - {""}', 'want = {installed} - {""}')
m("f03_negation_in_the_entry", AD, "    return any(pat.search(e) and not NEGATION.search(e) for e in entries)", "    return any(pat.search(e) for e in entries)")
m("f03_entries_are_split", AD, '        if re.match(r"^\\s{2}\\*\\s", line) or re.match(r"^\\s+-\\s", line):', "        if False:")
m("f06_paths_are_checked", AD, "        if not isinstance(paths, list) or not all(_path_ok(p, allowed) for p in paths):\n            return None", "        if False:\n            return None")
m("f06_no_dotdot", AD, 'any(p in ("", ".", "..") for p in rel.split("/"))', "False")
m("f11_separate_copy_checked", AD, '        if packaged and not str(rel).startswith("usr/local/"):\n            continue', "        if packaged:\n            continue")
m("f11_unreadable_copy_counts", AD, "    best = worst(versions)  # every copy counts", '    best = worst([v for v in versions if v.get("version")] or versions)  # every copy counts')
m("eol_warning_kept_without_a_backport", AD, '        if row.get("verdict") == "end_of_life":\n            return row', "        if False:\n            return row")
m("nv_missing_package_manager_is_not_fatal", AD, 'if status == "command_missing":\n                missing = True\n                break',
  'if status == "command_missing":\n                return rows, "timeout"')
m("nv_ini_over_cap_is_not_parsed", AD, 'if stt.st_size > ACAPS["ini_bytes"]:', 'if False and stt.st_size > ACAPS["ini_bytes"]:')
m("nv_ini_comments_are_not_settings", AD, 'if not s or s.startswith(";") or s.startswith("#"):\n            continue', "if not s:\n            continue")
m("nv_mitigation_is_not_a_full_fix", AD, 'MITIGATION_NOTE = "partial mitigation for CVE-2026-109619, not a full fix"',
  'MITIGATION_NOTE = "partial mitigation for CVE-2026-109619, a full fix"')
m("nv_symlink_is_not_followed", AD, "out.append(_link_fact(root, family, child))", "out.append(_file_fact(root, family, child))")
m("nv_item_cap_is_said", AD, 'if len(entries) > ACAPS["files"]:\n        entries = entries[: ACAPS["files"]]\n        nvs.append(_nv(family, rel, "item_cap"))',
  'if len(entries) > ACAPS["files"]:\n        entries = entries[: ACAPS["files"]]\n        pass')
m("nv_depth_cap_is_said", AD, 'if depth > ACAPS["depth"]:\n        nvs.append(_nv(family, rel, "depth_cap"))\n        return',
  "if False:\n        nvs.append(_nv(family, rel, \"depth_cap\"))\n        return")
m("nv_no_baseline_emits_no_finding", SCN, [
    ("if warning is None:\n        from . import scoring\n        if old_adv is None:",
     "if True:\n        from . import scoring\n        if old_adv is None:"),
    ("if warning is not None:\n        findings = []", "if False:\n        findings = []"),
], None)
m("nv_footprint_title_says_changed_since_baseline", AD, "changed since your baseline: {path}", "different: {path}")
m("nv_report_rejects_a_bad_phrase", RP, "return isinstance(text, str) and any(text.startswith(p) for p in ADV_PHRASES)", "return True")

# ------------------------------------------------------------------ Node.js 21 Oct 2026 (never execute node)
m("json_node_26_12_1", JS, '"fixed": [26, 12, 1]', '"fixed": [26, 12, 0]')
m("json_node_24_22_1", JS, '"fixed": [24, 22, 1]', '"fixed": [24, 22, 0]')
m("json_node_22_23_4", JS, '"fixed": [22, 23, 4]', '"fixed": [22, 23, 3]')
m("json_node_eol_below_22", JS, '"eol_below": [22, 0, 0]', '"eol_below": [18, 0, 0]')
m("json_node_distro_cve", JS, '"distro_cve": "CVE-2026-111497"', '"distro_cve": "CVE-2026-000000"')
m("node_20_is_end_of_life", AD,
  "    if bound is not None and ver < bound:\n        return True\n    return bool(ver) and ver[0] % 2 == 1 and ver[0] < 26",
  "    if bound is not None and ver < bound:\n        return False\n    return False")
m("node_is_never_executed", AD, "        st, ver = node_version_from_binary(root, rel, budget)",
  "        st, ver = php_binary_version(root, run, rel)")
m("node_uses_its_own_marks", AD, "    return version_from_binary(root, rel, NODE_VERSION_MARKS, budget=budget)",
  "    return version_from_binary(root, rel, budget=budget)")
m("versioned_nvm_dirs_outrank_empty_cap_fillers", AD,
  "        versioned = [n for n in names if _node_dir_version(n) is not None]\n        others = [n for n in names if _node_dir_version(n) is None]\n        names = (versioned + others)[:NODE_DIR_CAP]",
  "        names = names[:NODE_DIR_CAP]")
m("truncated_binary_is_not_ok", AD,
  '    if len(found) > 1 or truncated:\n        return "version_ambiguous", None',
  '    if len(found) > 1:\n        return "version_ambiguous", None')
m("binary_too_large_when_no_mark", AD,
  '    if truncated and not found:\n        return "binary_too_large", None',
  '    if False:\n        return "binary_too_large", None')
m("node_binary_cap_is_256_mib", AD,
  '"binary_cap": 268435456',
  '"binary_cap": 1048576')
m("unread_homes_are_a_note_not_copies", AD,
  '        if not _home_searchable(root, home):\n            unread += 1\n            continue',
  '        if False:\n            unread += 1\n            continue')
m("home_gaps_are_not_visible_copies", AD,
  'def home_gap_versions(root, copy_rel=""):\n    """not_visible rows for every home_gaps() entry. Product collectors must use apply_home_gaps()."""\n    out = []',
  'def home_gap_versions(root, copy_rel=""):\n    """not_visible rows for every home_gaps() entry. Product collectors must use apply_home_gaps()."""\n    return []\n    out = []')
m("fstat_after_open_sets_size", AD,
  '        stt = os.fstat(fd)\n        size = stt.st_size\n        truncated = size > cap or (budget is not None and budget.exhausted and size > pos)',
  '        truncated = False')
m("match_at_window_end_is_retried", AD,
  '                    if more and m.end() == len(window):\n                        continue\n                    found.add(tuple(int(x) for x in m.groups()))',
  '                    found.add(tuple(int(x) for x in m.groups()))')
m("scan_budget_stops_the_read", AD,
  '        if budget is not None and budget.remaining() <= 0:\n            return "scan_budget", None',
  '        if False:\n            return "scan_budget", None')
m("scan_budget_is_one_gib", AD, '"scan_bytes": 1073741824', '"scan_bytes": 1')
m("empty_sparse_is_not_ok", AD,
  '    if not found and read == 0 and size > BINARY_CHUNK:\n        return "sparse", None',
  '    if False:\n        return "sparse", None')
m("homes_not_listed_is_not_green_for_php_ollama", AD,
  '    for rel, reason in home_gaps(root):\n        src = rel if reason == "homes_not_listed" else (f"{rel}/{copy_rel}" if copy_rel else rel)',
  '    for rel, reason in home_gaps(root):\n        if reason == "homes_not_listed":\n            continue\n        src = rel if reason == "homes_not_listed" else (f"{rel}/{copy_rel}" if copy_rel else rel)')
m("apply_home_gaps_cannot_be_a_noop", AD,
  '    gaps = home_gap_versions(root, copy_rel)\n    if not gaps or not isinstance(result, dict):\n        return result',
  '    return result\n    gaps = home_gap_versions(root, copy_rel)\n    if not gaps or not isinstance(result, dict):\n        return result')
m("apply_home_gaps_keeps_vulnerable", AD,
  '    if nested:\n        if prod.get("verdict") not in keep:',
  '    if nested:\n        if True:')
m("seek_data_einval_is_sequential", AD,
  '        if getattr(exc, "errno", None) in _SEEK_UNSUPPORTED:\n            return pos',
  '        if getattr(exc, "errno", None) in _SEEK_UNSUPPORTED:\n            return None')
m("assess_shares_one_scan_budget", AD, [
  ('        got = _collect_product(root, run, table, product, budget=budget)',
   '        got = _collect_product(root, run, table, product)'),
  ('    products.append(collect_node(root, run, table, budget=budget))',
   '    products.append(collect_node(root, run, table))'),
], None)
m("unread_home_note_names_the_count", AD,
  '    return f"{n} other accounts\' home folders could not be read; run as root to include them"',
  '    return None')
m("unread_home_note_is_singular_for_one", AD,
  '        return "1 other account\'s home folder could not be read; run as root to include it"',
  '        return "1 other accounts\' home folders could not be read; run as root to include them"')
m("unreadable_walk_is_not_called_symlink", AD,
  '        if why == "symlink":\n            skipped.append(rel)\n        elif st == NV:\n            nvs.append(_nv("node", rel, why or "unreadable"))',
  '        if st == NV or why == "symlink":\n            skipped.append(rel)')
m("nvm_path_is_the_version_record", AD,
  "        # File marks, never the folder name: a 26.12.0 binary in v26.12.1 is vulnerable (NL-01).\n        st, ver = node_version_from_binary(root, rel, budget)",
  '        if rel in path_versions:\n            st, ver = "ok", path_versions[rel]\n        else:\n            st, ver = node_version_from_binary(root, rel, budget)')
m("node_finding_is_high", AD, '                rule = "advisory_node_vulnerable"', '                rule = "advisory_end_of_life"')
m("node_mark_inspector", AD, '    re.compile(br"node\\.js/v(\\d{1,4})\\.(\\d{1,4})\\.(\\d{1,4})\\x00"),\n', "")
m("nv_unknown_node_branch", AD, 'return NV, "version_not_in_table", list()', 'return "not_affected", PHRASE_OK, []')
m("node_22_omits_cve_105483", AD,
  '            cves = list(branch.get("cves") or spec.get("cves") or [])\n            return "vulnerable", PHRASE_VULN.format(fixed=fmt_ver(fixed_for)), cves',
  '            return "vulnerable", PHRASE_VULN.format(fixed=fmt_ver(fixed_for)), list(spec.get("cves") or [])')
m("node_distro_changelog_is_checked", AD,
  "    versions = [distro_node(root, v, table) for v in versions]",
  "    versions = list(versions)")
m("changelog_sub_bullets_are_separate", AD,
  '        if re.match(r"^\\s{2}\\*\\s", line) or re.match(r"^\\s+-\\s", line):',
  '        if re.match(r"^\\s{2}\\*\\s", line):')
m("symlink_node_is_kept_with_a_package", AD,
  '    for rel in skipped:\n        versions.append({"source": rel, "version": None, "verdict": NV, "phrase": "symlink", "cves": [], "reason": "symlink"})',
  "    skipped = []")

# ------------------------------------------------------------------ README
m("readme_section_title", RDM, "## Checks for the October 2026 PHP and Ollama advisories", "## October checks")
m("readme_cannot_see_an_attack", RDM, "Creakboard cannot see an attack in progress.", "Creakboard watches live attacks.")
m("readme_cannot_prove_clean", RDM, "Creakboard cannot prove a machine was not compromised.", "Creakboard proves the machine was not compromised.")
m("readme_not_a_patch_replacement", RDM, "This is not a replacement for patching.", "This replaces patching.")
m("readme_bans_the_safety_words", RDM, "The report never calls the machine safe, clean, protected, or not compromised.", "The report may call the machine safe.")
for rid, level, pts, newlevel, newpts in (
    ("advisory_vulnerable_exposed", "high", 75, "low", 25),
    ("advisory_vulnerable_unexposed", "medium", 50, "low", 25),
    ("advisory_vulnerable_exposure_not_visible", "high", 75, "low", 25),
    ("advisory_reported_exposed", "high", 75, "low", 25),
    ("advisory_reported_unexposed", "medium", 50, "low", 25),
    ("advisory_reported_exposure_not_visible", "high", 75, "low", 25),
    ("advisory_end_of_life", "medium", 50, "low", 25),
    ("advisory_ollama_lib", "high", 75, "low", 25),
    ("advisory_ollama_model_layout", "high", 75, "low", 25),
    ("advisory_php_web_changed", "medium", 50, "low", 25),
    ("advisory_php_web_new", "medium", 50, "high", 75),
    ("advisory_php_web_upload", "high", 75, "low", 25),
    ("advisory_php_ini_changed", "medium", 50, "low", 25),
    ("advisory_php_auto_prepend", "high", 75, "low", 25),
    ("advisory_footprint_gone", "info", 10, "high", 75),
    ("advisory_node_vulnerable", "high", 75, "low", 25),
):
    m(f"readme_scoring_table_{rid}", RDM, f"| `{rid}` | {level} | {pts} |", f"| `{rid}` | {newlevel} | {newpts} |")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=120).returncode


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
    shown = len(M) if not only else sum(1 for n, _, _ in M if n in only)
    print(f"\n{shown - bad}/{shown} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
