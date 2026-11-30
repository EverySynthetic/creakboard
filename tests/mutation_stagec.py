"""Mutation demonstration for Creakboard stage C: disable ONE guard in a temp copy; the stage C tests must FAIL.
A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
Run: python3 -I tests/mutation_stagec.py"""
import os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_stagec.py"
PKG = "src/sentinel_watch/"
FILES = ["__init__.py", "common.py", "collectors.py", "baseline.py", "scan.py", "evidence.py", "scoring.py", "triage.py", "agent_collectors.py", "knowngood.py"]


def rel(f):
    return f if "/" in f or not f.endswith(".py") else PKG + f

M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


AC, KG, EV, SCN = "agent_collectors.py", "knowngood.py", "evidence.py", "scan.py"

# ------------------------------------------------------------------ redaction and fingerprints
m("redact_url_userinfo", AC, 's = _USERINFO.sub(r"\\1<redacted>@", s)', "s = s")
m("redact_bearer_and_basic", AC, 's = _SCHEME.sub(lambda m: m.group(1) + " <redacted>", s)', "s = s")
m("redact_fish_set", AC, "s = _FISH_SET_SECRET.sub(lambda m: m.group(1) + m.group(2) + \"<redacted>\", s)", "s = s")
m("redact_assignments", AC, "s = _ASSIGN.sub(lambda m: m.group(1) + m.group(2) + \"<redacted>\", s)", "s = s")
m("redact_option_values", AC, "s = _OPTION.sub(lambda m: m.group(1) + m.group(2) + \"<redacted>\", s)", "s = s")
m("redact_known_secret_formats", AC, 'return SECRET_FORMAT.sub("<redacted>", s)', "return s")
m("redact_arg_after_secret_option", AC, "hide = not hide and bool(_SECRET_OPTION_ONLY.match(str(a)))", "hide = False")
m("redact_args_each_element", AC, 'out.append("<redacted>" if hide else _text(a, limit))', 'out.append("<redacted>" if hide else clean(a, limit))')
m("fingerprint_is_a_hash_not_the_value", AC, 'return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:8]', "return str(value)[:8]")
m("fingerprint_is_eight_hex", AC, 'return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:8]', 'return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:20]')
m("names_are_redacted", AC, 'return redact_display(x, CAPS["name_chars"])', 'return clean(x, CAPS["name_chars"])')
m("text_is_redacted", AC, 'return redact_display(x, ACAPS["text"] if limit is None else limit)', 'return clean(x, ACAPS["text"] if limit is None else limit)')
m("text_is_capped", AC, 'return redact_display(x, ACAPS["text"] if limit is None else limit)', "return redact_display(x, 10**6)")
m("text_redacted_before_cap", AC, 'return redact_display(x, ACAPS["text"] if limit is None else limit)', 'return redact_text(clean(x, ACAPS["text"] if limit is None else limit))')
m("names_redacted_before_cap", AC, 'return redact_display(x, CAPS["name_chars"])', 'return redact_text(clean(x, CAPS["name_chars"]))')
m("text_sanitized_before_redact", AC,
  '    red = redact_windows_text if windows else redact_text\n    return clean(red(strip_controls(text)), limit)',
  '    red = redact_windows_text if windows else redact_text\n    return clean(red(text), limit)')
m("controls_are_dropped_not_spaced_before_redact", AC,
  '    red = redact_windows_text if windows else redact_text\n    return clean(red(strip_controls(text)), limit)',
  '    red = redact_windows_text if windows else redact_text\n    return clean(red(clean(text)), limit)')
m("underscore_and_dot_in_flag_names", AC, '_FLAG_NAME = r"[a-z0-9_.-]*"', '_FLAG_NAME = r"[a-z0-9-]*"')
m("api_key_underscore_form", AC, "api[_.-]?key", "api-?key")
m("private_key_is_a_secret_option", AC, "|credential|private[_.-]?key", "|credential")
m("quoted_option_value_is_not_one_word", AC, '_QVAL = _DQ + r"|\'[^\']*\'|\\S+"', '_QVAL = r"\\S+"')

# ------------------------------------------------------------------ safe reading and parsing
# read_size_checked_before_reading: retired. The st_size pre-check was removed on purpose; the read itself is bounded (limit+1) and read_size_checked_after_reading guards it.
m("read_size_checked_after_reading", AC, "    if len(data) > limit:", "    if False:")
m("read_regular_files_only", AC, 'return "not_visible", "not_regular", None', 'return "ok", "", None')
m("read_invalid_utf8_is_unparseable", AC, 'return "ok", decode_text(data), st', 'return "ok", data.decode("utf-8", "replace"), st')
m("parse_rejects_duplicate_keys", AC, "            raise _DuplicateKey()", "            pass")
m("parse_duplicate_key_reason", AC, 'return "unparseable", "duplicate_key"', 'return "unparseable", "syntax"')
m("shape_depth_cap", AC, 'if depth > ACAPS["json_depth"] or nodes > ACAPS["json_nodes"]:', 'if nodes > ACAPS["json_nodes"]:')
m("shape_node_cap", AC, 'if depth > ACAPS["json_depth"] or nodes > ACAPS["json_nodes"]:', 'if depth > ACAPS["json_depth"]:')
m("shape_check_is_applied", AC, "if not _shape_ok(obj):", "if False:")
m("parse_recursion_error_is_a_finding", AC, 'except RecursionError:\n        return "unparseable", "too_deep"', 'except ZeroDivisionError:\n        return "unparseable", "too_deep"')
m("parse_syntax_error_is_not_clean", AC, 'except ValueError:                      # JSONDecodeError and TOMLDecodeError are ValueErrors\n        return "unparseable", "syntax"', 'except ValueError:\n        return "ok", {}')
m("parse_error_message_never_echoed", AC, 'except ValueError:                      # JSONDecodeError and TOMLDecodeError are ValueErrors\n        return "unparseable", "syntax"', 'except ValueError as e:\n        return "unparseable", str(e)')
m("parse_only_objects", AC, 'if not isinstance(obj, dict):\n        return "unparseable", "not_an_object"', "if False:\n        return \"unparseable\", \"not_an_object\"")
m("toml_chosen_by_extension", AC, '"toml" if rel.endswith(".toml") else "json"', '"json"')
m("unparseable_config_is_a_finding", AC, 'if pstatus != "ok":\n        return _unparseable(rel, client, obj, digest), None, st', "if pstatus != \"ok\":\n        return None, None, st")
m("oversize_config_is_a_finding", AC, 'if status == "unparseable":\n        return _unparseable(rel, client, text, digest), None, st', 'if status == "unparseable":\n        return None, None, st')
m("unreadable_config_is_not_visible", AC, 'if status == "not_visible":\n        return _nv("agent_config", rel, text), None, None', 'if status == "not_visible":\n        return None, None, None')
m("config_file_is_read_with_the_byte_cap", AC, 'status, text, st, digest = _read(root, rel, ACAPS["config_bytes"])\n    if status == "absent":\n        return None, None, None', 'status, text, st, digest = _read(root, rel, 10**9)\n    if status == "absent":\n        return None, None, None')

# ------------------------------------------------------------------ MCP
m("pinned_double_equals", AC, 'if "==" in spec:\n        return True', 'if "==" in spec:\n        return False')
m("pinned_latest_is_not_pinned", AC, 'ver not in ("latest", "next", "*")', "True")
m("pinned_ranges_are_not_pinned", AC, 'not ver[0] in "^~<>*"', "True")
m("pinned_bare_name_is_not_pinned", AC, 'if "@" not in body:\n        return False', 'if "@" not in body:\n        return True')
m("mcp_shell_command", AC, "if base in SHELLS or (base in", "if False or (base in")
m("mcp_env_or_sudo_wrapping_a_shell", AC, 'or (base in ("env", "sudo") and any(os.path.basename(a).lower() in SHELLS for a in args)):', "or False:")
m("mcp_text_risks_from_the_whole_command", AC, 'risk.update(r for r in risk_of_text(joined) if r != "remote_fetch")', "risk.update([])")
m("mcp_curl_pipe_implies_shell", AC, 'if "curl_pipe_sh" in risk:\n        risk.add("shell")', 'if False:\n        risk.add("shell")')
m("mcp_remote_fetch_alone_is_not_a_flag", AC, 'risk.update(r for r in risk_of_text(joined) if r != "remote_fetch")', "risk.update(r for r in risk_of_text(joined))")
m("mcp_npx_dash_y", AC, 'if any(a in ("-y", "--yes") for a in pkg_args):', "if False:")
m("mcp_npx_unpinned", AC, "if not _pinned(_first_package(pkg_args)):", "if False:")
m("mcp_pnpm_dlx_is_a_runner", AC, '(base in ("pnpm", "yarn", "bun") and args[:1] in (["dlx"], ["x"]))', "False")
m("mcp_uvx_unpinned", AC, 'if not _pinned(_first_package([a for a in args if a not in ("run", "tool")])):', "if False:")
m("mcp_docker_unpinned_image", AC, 'if image and "@sha256:" not in image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):', "if False:")
m("mcp_docker_skips_option_values", AC, "elif a in DOCKER_VALUE_OPTS:", "elif False:")
m("mcp_http_url", AC, 'if scheme == "http" or scheme == "ws":', "if False:")
m("mcp_ws_url", AC, 'if scheme == "http" or scheme == "ws":', 'if scheme == "http":')
m("mcp_non_local_url", AC, "        if not _is_local(host):", "        if False:")
m("mcp_url_userinfo", AC, 'if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@", url):', "if False:")
m("local_host_127", AC, "return ipaddress.ip_address(host).is_loopback", "return False")      # 0.6.4: a real loopback address, not a name that starts with 127.
m("local_host_dot_localhost", AC, 'or host.endswith(".localhost")', "")
m("local_host_ipv6_loopback", AC, "return ipaddress.ip_address(host).is_loopback", "a = ipaddress.ip_address(host)\n        return a.version == 4 and a.is_loopback")
m("mcp_env_reported_as_key_names_only", AC, '"env_keys": sorted({name(k) for k in list(env)[: ACAPS["env_keys"]]}', '"env_keys": sorted({name(k + "=" + str(env[k])) for k in list(env)[: ACAPS["env_keys"]]}')
m("mcp_header_names_not_values", AC, '"header:" + name(k) for k in list(headers)', '"header:" + name(k + "=" + str(headers[k])) for k in list(headers)')
m("mcp_env_keys_capped", AC, 'for k in list(env)[: ACAPS["env_keys"]]}', "for k in list(env)}")
m("mcp_args_capped", AC, 'args = [str(a) for a in _str_list(spec.get("args"))][: ACAPS["args"]]', 'args = [str(a) for a in _str_list(spec.get("args"))]')
m("mcp_servers_capped", AC, 'for scope, n, spec in _servers_in(obj, client, rel)[: ACAPS["servers"]]:', "for scope, n, spec in _servers_in(obj, client, rel):")
m("mcp_malformed_server_is_a_finding", AC, "def mcp_fact(file, client, scope, server_name, spec):\n    if not isinstance(spec, dict):", "def mcp_fact(file, client, scope, server_name, spec):\n    if False:")
m("mcp_command_redacted", AC, '"command": _text(command), "args"', '"command": clean(command, 300), "args"')
m("mcp_args_redacted", AC, '"args": redact_args(args, ACAPS["arg_chars"]),', '"args": [clean(a, ACAPS["arg_chars"]) for a in args],')
m("mcp_project_scoped_servers", AC, 'if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):', "if False:")
m("mcp_server_table_names", AC, 'for key in ("mcpServers", "mcp_servers", "servers"):', 'for key in ("mcpServers",):')

# ------------------------------------------------------------------ hooks and permissions
m("perm_broad_allow", AC, 'risk = ["broad_allow"] if setting == "allow" and BROAD_TOOL.match(rule.strip()) else []', "risk = []")
m("perm_broad_allow_only_for_allow", AC, 'risk = ["broad_allow"] if setting == "allow" and BROAD_TOOL.match(rule.strip()) else []', 'risk = ["broad_allow"] if BROAD_TOOL.match(rule.strip()) else []')
m("perm_allow_rule_curl_pipe_sh", AC, 'if setting == "allow" and risk_of_text(rule) and "curl_pipe_sh" in risk_of_text(rule):', "if False:")
m("perm_rules_capped", AC, "for rule in [str(r) for r in rules][: ACAPS[\"rules\"]]:", "for rule in [str(r) for r in rules]:")
m("perm_deny_and_ask_rules_collected", AC, 'for setting in ("allow", "deny", "ask"):', 'for setting in ("allow",):')
m("perm_dangerous_boolean_keys", AC, "if tbl.get(key) is bad:", "if False:")
m("perm_dangerous_modes", AC, '["dangerous"] if (key, v) in DANGEROUS_VALUES else []', "[]")
m("perm_codex_profiles", AC, 'scopes += [(f"profile {name(pn)} ", pv) for pn, pv in list(prof.items())[:20] if isinstance(pv, dict)]', "scopes += []")
m("perm_mode_values_collected", AC, 'for key in ("defaultMode", "approval_policy", "sandbox_mode", "approvalMode", "permission_mode"):', "for key in ():")
m("perm_ui_nested_table", AC, '    nested = obj.get("ui")\n    if isinstance(nested, dict):\n        scopes.append(("", nested))', "    nested = None")
m("perm_value_redacted", AC, '"value": _text(value), "risk": sorted(risk)}', '"value": clean(value, 300), "risk": sorted(risk)}')
m("perm_name_redacted", AC, '"name": _nm(f"{setting}: {value}")', '"name": name(f"{setting}: {value}")')
m("hook_only_command_hooks", AC, "if cmd is None:\n                    continue", "if cmd is None:\n                    cmd = ''")
m("hook_project_scope", AC, 'if not ((parts[0] == "home" and len(parts) <= 4) or (parts[0] == "root" and len(parts) <= 3)):', "if False:")
m("hook_command_redacted", AC, '"command": _text(cmd), "risk"', '"command": clean(cmd, 300), "risk"')
m("hook_name_redacted", AC, 'name(f"{event}: {_text(cmd, 60)}")', 'name(f"{event}: {cmd[:60]}")')
m("hook_text_risks", AC, "risk = set(risk_of_text(cmd))", "risk = set()")
m("hooks_capped", AC, 'return facts[: ACAPS["hooks"]]', "return facts")
for key in re.findall(r'"(\w+)": True', (SRC / rel(AC)).read_text().split("DANGEROUS_KEYS = ")[1].split("DANGEROUS_VALUES")[0]):
    m(f"perm_dangerous_key_{key}", AC, f'"{key}": True', f'"{key}_": True')
for k, v in re.findall(r'\("(\w+)", "([\w-]+)"\)', (SRC / rel(AC)).read_text().split("DANGEROUS_VALUES = ")[1].split("\n\n")[0]):
    m(f"perm_dangerous_value_{k}_{v}", AC, f'("{k}", "{v}")', f'("{k}", "{v}_")')

# ------------------------------------------------------------------ secrets
m("secret_placeholders_are_not_secrets", AC, "if PLACEHOLDER.match(cur):\n                continue", "if False:\n                continue")
m("secret_by_key_name", AC, "by_name = (bool(SECRET_KEY.search(leaf)) and", "by_name = (False and")
m("secret_reference_keys_are_not_secrets", AC, "and not REFERENCE_KEY.search(leaf) and", "and True and")
m("secret_min_length", AC, "and len(cur) >= 8\n", "and True\n")
# secret_booleans_are_not_secrets: retired. true/false/none/null are shorter than the 8-char floor, so secret_min_length guards them.
m("secret_dates_and_versions_are_not_secrets", AC, "and not NOT_A_SECRET.match(cur))", "and True)")
m("secret_by_known_format", AC, "if by_name or SECRET_FORMAT.search(cur):", "if by_name:")
m("secret_scan_capped", AC, 'while stack and len(out) < ACAPS["rules"]:', "while stack:")
m("secret_fingerprint_not_value", AC, "out.append((p, fingerprint(cur), ", "out.append((p, cur[:8], ")
m("secret_world_readable_file", AC, "        if mode & 0o004:\n            risk.append", "        if False:\n            risk.append")
m("secret_group_readable_file", AC, "        elif mode & 0o040:", "        elif False:")
m("secret_fact_carries_the_fingerprint", AC, '"fingerprint": fp, "mode": "%04o" % (mode & 0o7777), "risk": sorted(risk)}', '"fingerprint": "", "mode": "%04o" % (mode & 0o7777), "risk": sorted(risk)}')
m("secret_facts_per_config_file", AC, "secrets += _secret_facts(rel, client, obj, st.st_mode)", "secrets += []")
m("secret_key_path_capped", AC, 'return clean(".".join(path), ACAPS["key_chars"])', 'return ".".join(path)')
m("rc_secret_assignments", AC, "secrets_found.extend(find_secrets(item))", "secrets_found.extend([])")
m("rc_secret_world_readable", AC, '(["world_readable"] if st.st_mode & 0o004 else [])', "[]")
m("rc_secrets_join_the_secrets_source", AC, 'out["secrets"] += [f for f in rc if f.get("kind") == "config_secret"]', 'out["secrets"] += []')
m("rc_fish_assignments", AC, "m = _SH_ASSIGN.match(line) or _FISH_SET.match(line)", "m = _SH_ASSIGN.match(line)")

# ------------------------------------------------------------------ repos, git hooks, git config
m("repo_walk_dir_cap", AC, 'if visited > ACAPS["repo_dirs"] or len(repos) >= ACAPS["repos"]:', 'if len(repos) >= ACAPS["repos"]:')
m("repo_walk_repo_cap", AC, 'if visited > ACAPS["repo_dirs"] or len(repos) >= ACAPS["repos"]:', 'if visited > ACAPS["repo_dirs"]:')
m("repo_walk_depth_cap", AC, 'elif depth < ACAPS["repo_depth"] and e.is_dir', "elif e.is_dir")
m("repo_walk_no_symlink_follow", AC, 'elif depth < ACAPS["repo_depth"] and e.is_dir(follow_symlinks=False) and e.name not in SKIP_DIRS:', 'elif depth < ACAPS["repo_depth"] and e.is_dir() and e.name not in SKIP_DIRS:')
m("repo_walk_skips_heavy_dirs", AC, "and e.name not in SKIP_DIRS:", ":")
m("repo_git_dir_no_symlink_follow", AC, 'if e.name == ".git" and e.is_dir(follow_symlinks=False):', 'if e.name == ".git" and e.is_dir():')
m("repo_walk_entry_cap", AC, 'entries = entries[: ACAPS["repo_entries"]]', "entries = entries")
m("repo_walk_dir_list_cap", AC, 'if len(subdirs) >= CAPS["items_per_source"]:', "if False:")
m("repo_walk_cap_is_reported_mcp", AC, 'if truncated:\n            notes.append(_nv("mcp_server", home, "repo_walk_cap"))', "if False:\n            notes.append(_nv(\"mcp_server\", home, \"repo_walk_cap\"))")
m("repo_walk_cap_is_reported_git", AC, 'if truncated:\n            hooks.append(_nv("git_hook", home, "repo_walk_cap"))', 'if False:\n            hooks.append(_nv("git_hook", home, "repo_walk_cap"))')
m("repo_project_config_files", AC, 'out += [(f"{repo}/{sub}", client) for client, sub in REPO_FILES if not is_conversation_store(sub)]', "out += []")
m("git_hooks_samples_skipped", AC, 'if e.name.endswith(".sample"):\n            continue', "if False:\n            continue")
m("git_hook_symlink_not_followed", AC, 's = e.stat(follow_symlinks=False)\n        except OSError:\n            continue\n        fact = {"kind": "git_hook"', 's = e.stat()\n        except OSError:\n            continue\n        fact = {"kind": "git_hook"')
m("git_hook_non_regular_is_flagged", AC, "elif not stat.S_ISREG(s.st_mode):", "elif False:")
m("git_hook_symlink_is_flagged", AC, 'out.append({**fact, "type": "symlink", "executable": False, "size": 0, "sha256": "", "risk": ["symlink"]})', 'out.append({**fact, "type": "symlink", "executable": False, "size": 0, "sha256": "", "risk": []})')
m("git_hook_text_risks", AC, 'risk = set(risk_of_text(data.decode("utf-8", "replace")))', "risk = set()")
m("git_hook_read_cap", AC, "_hash_file(e.path, ACAPS[\"hook_bytes\"])", "_hash_file(e.path, 10**9)")
m("git_hook_executable_bit", AC, "executable = bool(s.st_mode & 0o111)", "executable = False")
m("git_hooks_dir_must_be_a_directory", AC, "if status != \"ok\" or not stat.S_ISDIR(st.st_mode):\n        return nvs + [_nv(\"git_hook\"", "if False:\n        return nvs + [_nv(\"git_hook\"")
m("git_hooks_path_external", AC, 'if n.startswith(("/", "~")) or ".." in n.split("/") or (len(n) >= 2 and n[0].isalpha() and n[1] == ":"):', "if False:")
m("git_hooks_path_dotdot", AC, 'if n.startswith(("/", "~")) or ".." in n.split("/") or (len(n) >= 2 and n[0].isalpha() and n[1] == ":"):', 'if n.startswith(("/", "~")) or (len(n) >= 2 and n[0].isalpha() and n[1] == ":"):')
m("git_hooks_path_absolute", AC, 'if n.startswith(("/", "~")) or ".." in n.split("/") or (len(n) >= 2 and n[0].isalpha() and n[1] == ":"):', 'if ".." in n.split("/"):')
m("git_hooks_path_global", AC, 'risk = ["global_hooks_path"] if scope == "global" else []', "risk = []")
m("git_config_core_section_only", AC, 'elif section == "core" and "=" in line:', 'elif "=" in line:')
m("git_config_unparseable_is_flagged", AC, '"value": "", "scope": scope, "sha256": digest or "", "risk": ["unparseable"]}]', '"value": "", "scope": scope, "sha256": digest or "", "risk": []}]')
m("git_config_global_files", AC, "for rel in GIT_GLOBAL:\n            cfgs += _git_config_facts", "for rel in ():\n            cfgs += _git_config_facts")
m("git_repo_config_files", AC, 'cfgs += _git_config_facts(root, f"{gitdir}/config", "repo")', "cfgs += []")

# ------------------------------------------------------------------ component directories
m("tree_entry_cap", AC, 'if seen > ACAPS["tree_entries"]:', "if False:")
m("tree_depth_cap", AC, 'if depth < ACAPS["tree_depth"]:', "if True:")
m("tree_symlinks_counted_not_followed", AC, "            if is_reparse(s):\n                stats[\"symlink_count\"] += 1", "            if False:\n                stats[\"symlink_count\"] += 1")
m("tree_no_follow_stat", AC, 's = e.stat(follow_symlinks=False)\n            except OSError:\n                continue\n            stats["mtime"]', 's = e.stat()\n            except OSError:\n                continue\n            stats["mtime"]')
m("tree_hash_file_cap", AC, "if hashed < ACAPS[\"hash_files\"]:", "if True:")
m("tree_hash_byte_cap", AC, "h, _ = _hash_file(e.path, ACAPS[\"hash_bytes\"])", "h, _ = _hash_file(e.path, 10**9)")
m("tree_executables_are_scripts", AC, "if e.name.endswith(SCRIPT_EXT) or is_exec:", "if e.name.endswith(SCRIPT_EXT):")
m("tree_scripts_listed_cap", AC, 'if len(stats["scripts"]) < ACAPS["scripts_listed"]:', "if True:")
m("tree_executable_bit", AC, "is_exec = bool(s.st_mode & 0o111)\n                stats[\"exec_count\"]", "is_exec = False\n                stats[\"exec_count\"]")
m("tree_mtime_is_the_newest", AC, 'stats["mtime"] = max(stats["mtime"], int(s.st_mtime))', 'stats["mtime"] = stats["mtime"]')
m("tree_content_hash_includes_the_file_name", AC, 'digest.update(f"{prefix}{e.name}:{h}\\n".encode("utf-8", "replace"))', 'digest.update(f"{h}\\n".encode("utf-8", "replace"))')
m("tree_unreadable_dir_is_truncated", AC, "        except OSError:\n            stats[\"truncated\"] = True\n            continue", "        except OSError:\n            continue")
m("component_symlinks_not_followed", AC, "                    if is_link:\n                        out.append({\"kind\": \"agent_component\"", "                    if False:\n                        out.append({\"kind\": \"agent_component\"")
m("component_unreadable_dir_is_not_visible", AC, 'if st == "not_visible":\n                    out.append(_nv("agent_component", base, entries))', 'if st == "not_visible":\n                    pass')
m("component_has_executables_flag", AC, '("has_executables", stats["exec_count"] > 0)', '("has_executables", False)')
m("component_has_scripts_flag", AC, '("has_scripts", stats["script_count"] > 0)', '("has_scripts", False)')
m("component_contains_symlinks_flag", AC, '("contains_symlinks", stats["symlink_count"] > 0)', '("contains_symlinks", False)')
m("component_vanished_is_not_visible", AC, "if stats is None:\n                        out.append", "if False:\n                        out.append")

# ------------------------------------------------------------------ shell rc, packages, caps, annotate
m("rc_comments_are_not_active_lines", AC, 'active = [ln for ln in raw_lines if ln and not ln.startswith("#")]', "active = [ln for ln in raw_lines if ln]")
m("rc_remote_fetch_alone_is_not_a_flag", AC, 'risk = sorted({r for ln in active for r in risk_of_text(ln) if r != "remote_fetch"})', "risk = sorted({r for ln in active for r in risk_of_text(ln)})")
m("rc_lines_capped", AC, 'for ln in active[: ACAPS["rc_lines"]]]', "for ln in active]")
m("rc_lines_redacted", AC, '"rc_lines": [_text(ln, ACAPS["rc_line_chars"]) for ln in', '"rc_lines": [clean(ln, ACAPS["rc_line_chars"]) for ln in')
m("rc_file_byte_cap", AC, 'status, text, st, digest = _read(root, rel, ACAPS["rc_bytes"])', "status, text, st, digest = _read(root, rel, 10**9)")
m("rc_hash_reported", AC, '"sha256": hashlib.sha256(text.encode()).hexdigest(),', '"sha256": "",')
m("rc_oversize_is_unparseable_finding", AC, '"line_count": 0, "rc_lines": [], "rc_active": [], "risk": ["unparseable"]})', '"line_count": 0, "rc_lines": [], "rc_active": [], "risk": []})')
m("rc_unreadable_is_not_visible", AC, 'if status == "not_visible":\n                out.append(_nv("shell_rc", rel, text))\n                continue', 'if status == "not_visible":\n                continue')
m("annotate_added_lines_only", AC, 'added = [ln for ln in now if ln not in before]', 'added = [ln for ln in now]')
m("annotate_added_risk", AC, 'f["added_risk"] = sorted({r for ln in added for r in risk_of_text(ln) if r != "remote_fetch"})', 'f["added_risk"] = []')
m("annotate_remote_fetch_alone_is_not_a_flag", AC, 'f["added_risk"] = sorted({r for ln in added for r in risk_of_text(ln) if r != "remote_fetch"})', 'f["added_risk"] = sorted({r for ln in added for r in risk_of_text(ln)})')
m("annotate_added_lines_capped", AC, 'for ln in added[:20]]', "for ln in added]")
m("annotate_only_changed_rc", AC, 'if f.get("kind") != "shell_rc" or f.get("status") != "changed" or not isinstance(fact, dict):', 'if f.get("kind") != "shell_rc" or not isinstance(fact, dict):')
m("annotate_counts_removed_lines", AC, 'f["removed_line_count"] = len([ln for ln in before if ln not in now])', 'f["removed_line_count"] = 0')
m("npm_symlinked_package_is_flagged", AC, "            if is_link:                        # npm link", "            if False:                        # npm link")
m("npm_scoped_packages", AC, 'if n.startswith("@") and is_dir and not is_link:', "if False:")
m("npm_lifecycle_scripts_flagged", AC, 'if life:\n                risk.add("lifecycle_script")', 'if life:\n                pass')
m("npm_lifecycle_remote_fetch_flagged", AC, 'if "remote_fetch" in risk_of_text(item):\n                    risk.add("lifecycle_fetches")', 'if "remote_fetch" in risk_of_text(item):\n                    pass')
m("npm_lifecycle_text_risks", AC, 'risk.update(r for r in risk_of_text(item) if r != "remote_fetch")', "risk.update([])")
m("npm_lifecycle_text_redacted_and_capped", AC, "{_text(scripts[k], 120)}", "{scripts[k]}")
m("npm_package_cap", AC, 'for n, is_link in pkgs[: ACAPS["packages"]]:', "for n, is_link in pkgs:")
m("npm_unparseable_package_json_is_flagged", AC, '"lifecycle": [], "bins": [], "sha256": digest or "", "risk": ["unparseable"]})', '"lifecycle": [], "bins": [], "sha256": digest or "", "risk": []})')
m("npm_unreadable_is_not_visible", AC, 'if status == "not_visible":\n                npm.append(_nv("npm_global", rel, text))\n                continue', 'if status == "not_visible":\n                continue')
m("npm_only_lifecycle_names", AC, 'LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")', 'LIFECYCLE = ("preinstall",)')
m("pip_entry_points_flag", AC, '"risk": ["entry_points"] if consoles else []', '"risk": []')
m("pip_only_console_and_gui_scripts", AC, 'elif section in ("console_scripts", "gui_scripts") and "=" in ln:', 'elif "=" in ln:')
m("pip_only_dist_info_directories", AC, "if not (n.endswith(\".dist-info\") and is_dir2 and not is_link2):", "if False:")
m("pip_only_real_python_lib_dirs", AC, 'if not (lib.startswith("python3") and is_dir and not is_link):', "if False:")
m("global_packages_per_user_pip", AC, "        pip += _pip_user(root, home)", "        pass")
m("item_cap_is_reported", AC, '    return kept + [_nv(kind, "collector", "item_cap")]', "    return kept")
m("item_cap_truncates", AC, "        elif n < cap:", "        elif True:")
m("config_not_visible_goes_to_mcp_list", AC, '(mcp if fact.get("status") == "not_visible" else unp).append(fact)', "unp.append(fact)")
m("config_unparseable_goes_to_settings_list", AC, '(mcp if fact.get("status") == "not_visible" else unp).append(fact)', "mcp.append(fact)")
m("config_each_file_once", AC, "        if rel in done:\n            continue", "        if False:\n            continue")
m("collect_agents_has_components", AC, 'out["agent_components"] = components(root)', 'out["agent_components"] = []')
m("conversation_stores_not_collected", AC,
  '(".claude", ("skills", "plugins", "agents", "commands"))',
  '(".claude", ("skills", "plugins", "agents", "commands", "projects"))')
m("collect_agents_has_git", AC, 'out["git"] = git(root)', 'out["git"] = []')
m("collect_agents_has_global_packages", AC, 'out["global_packages"] = global_packages(root)', 'out["global_packages"] = []')

# ------------------------------------------------------------------ known-good list
m("kg_regular_file_only", KG, "if not stat.S_ISREG(st.st_mode):", "if False:")
m("kg_owned_by_the_user", KG, "if st.st_uid != _euid():", "if False:")
m("kg_not_group_or_world_writable", KG, "if st.st_mode & 0o022:", "if False:")
m("kg_not_group_writable", KG, "if st.st_mode & 0o022:", "if st.st_mode & 0o002:")
m("kg_not_world_writable", KG, "if st.st_mode & 0o022:", "if st.st_mode & 0o020:")
# kg_directory_is_a_directory: retired. A symlinked parent has lstat mode 0777, so the 0o022 test already refuses it; the S_ISDIR check is defence in depth that no input can isolate.
m("kg_directory_owned_by_the_user", KG, "if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != _euid() or dst.st_mode & 0o022:", "if not stat.S_ISDIR(dst.st_mode) or dst.st_mode & 0o022:")
m("kg_directory_not_writable_by_others", KG, "if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != _euid() or dst.st_mode & 0o022:", "if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != _euid():")
m("kg_directory_not_group_writable", KG, "dst.st_uid != _euid() or dst.st_mode & 0o022:", "dst.st_uid != _euid() or dst.st_mode & 0o002:")
m("kg_directory_not_world_writable", KG, "dst.st_uid != _euid() or dst.st_mode & 0o022:", "dst.st_uid != _euid() or dst.st_mode & 0o020:")
m("kg_size_cap", KG, 'if st.st_size > LIMITS["file_bytes"]:', "if False:")
m("kg_read_cap", KG, 'os.read(fd, LIMITS["file_bytes"])', "os.read(fd, 10**9)")
m("kg_lstat_not_stat", KG, "        st = os.lstat(path)\n    except FileNotFoundError:", "        st = os.stat(path)\n    except FileNotFoundError:")
m("kg_duplicate_keys_rejected", KG, 'object_pairs_hook=_no_dups', "object_pairs_hook=None")
m("kg_version_is_checked", KG, 'data.get("version") == 1', "True")
m("kg_accepted_must_be_a_list", KG, "if not isinstance(rows, list):", "if False:")
m("kg_ids_are_validated", KG, 'isinstance(row.get("id"), str) and ID.match(row["id"])', 'isinstance(row.get("id"), str)')
m("kg_entry_cap", KG, "for row in rows[: LIMITS[\"entries\"]]:", "for row in rows:")
m("kg_overflow_counted_invalid", KG, 'invalid += max(0, len(rows) - LIMITS["entries"])', "pass")
m("kg_notes_cleaned", KG, 'clean(row.get("note", ""), LIMITS["note"])', 'str(row.get("note", ""))')
m("kg_absent_is_not_ignored", KG, 'if why == "absent":', "if False:")
m("kg_untrusted_is_ignored_not_trusted", KG, "    if why:\n        return {}, {\"status\": \"ignored\"", "    if False:\n        return {}, {\"status\": \"ignored\"")
m("kg_id_binds_status", KG, '"s": finding.get("status"), ', '"s": None, ')
m("kg_id_binds_kind", KG, '"k": finding.get("kind"), ', '"k": None, ')
m("kg_id_binds_the_whole_fact", KG, '"f": fact if isinstance(fact, dict) else', '"f": {} if isinstance(fact, dict) else')
m("kg_id_length", KG, ".hexdigest()[:16]", ".hexdigest()[:12]")
m("kg_apply_drops_accepted", KG, "        if entry is None:\n            kept.append(f)", "        if True:\n            kept.append(f)")
m("kg_apply_all_keeps_accepted", KG, "        elif show_all:", "        elif False:")
m("kg_apply_counts_hidden", KG, "            hidden += 1", "            pass")
m("kg_apply_marks_accepted", KG, '            f["accepted"] = True\n', "            pass\n")
m("kg_apply_marks_the_note", KG, '            f["accepted_note"] = entry["note"]', '            f["accepted_note"] = ""')
m("kg_apply_gives_every_finding_an_id", KG, '        f["id"] = finding_id(f)\n', "")

# ------------------------------------------------------------------ scan.py
m("scan_agents_flag_collects", SCN, "        data.update(agent_collectors.collect_agents(a.root))", "        pass")
m("scan_not_baselined_reported", SCN, 'extra["not_baselined"] = [k for k in AGENT_SOURCES if k not in old] if warning is None else []', 'extra["not_baselined"] = []')
m("scan_not_baselined_sources_not_diffed", SCN, 'data = {k: v for k, v in data.items() if k not in extra["not_baselined"]}', "data = data")
m("scan_without_agents_ignores_agent_baseline", SCN, "old = {k: v for k, v in old.items() if k not in AGENT_SOURCES}", "old = old")
m("scan_loads_the_known_good_list", SCN, "accepted, kg = knowngood.load(a.known_good)", 'accepted, kg = {}, {"status": "absent"}')
m("scan_known_good_applied", SCN, 'findings, kg["hidden"] = knowngood.apply(findings, accepted, a.all)', 'findings, kg["hidden"] = knowngood.apply(findings, {}, a.all)')
m("scan_all_flag_keeps_accepted", SCN, 'knowngood.apply(findings, accepted, a.all)', 'knowngood.apply(findings, accepted, False)')
m("scan_all_flag_is_not_always_on", SCN, 'knowngood.apply(findings, accepted, a.all)', 'knowngood.apply(findings, accepted, True)')
m("scan_known_good_status_reported", SCN, 'if kg["status"] != "absent":\n        extra["known_good"] = kg', 'if False:\n        extra["known_good"] = kg')
m("scan_annotates_rc_changes", SCN, "            agent_collectors.annotate(findings, old)", "            pass")
m("scan_ids_flag_gives_ids", SCN, 'use_facts = a.evidence or a.agents or a.ids or kg["status"] == "ok"', 'use_facts = a.evidence or a.agents or kg["status"] == "ok"')
m("scan_known_good_applies_without_other_flags", SCN, 'use_facts = a.evidence or a.agents or a.ids or kg["status"] == "ok"', "use_facts = a.evidence or a.agents or a.ids")
m("scan_default_known_good_path", SCN, 'DEFAULT_CONFIG = "~/.config/creakboard"', 'DEFAULT_CONFIG = "~/.local/share/creakboard"')
m("scan_score_parts_reported", SCN, 'f["score_parts"] = {k: parts[k] for k in ("base", "novelty", "unusual", "floor", "routine")}', 'f["score_parts"] = {}')

# ------------------------------------------------------------------ baseline.py: identity and sources
src_b = (SRC / rel("baseline.py")).read_text()
for kind, key in re.findall(r'^    "(\w+)": \((".+?)\),$', src_b, re.M):
    if kind in ("mcp_server", "agent_config", "agent_permission", "agent_hook", "agent_component", "git_hook", "git_config", "shell_rc", "config_secret", "npm_global", "pip_user"):
        parts = key.split(", ")
        if len(parts) > 1:
            m(f"identity_{kind}_uses_{parts[-1].strip(chr(34))}", "baseline.py", f'    "{kind}": ({key}),', f'    "{kind}": ({", ".join(parts[:-1])}),')
        else:
            m(f"identity_{kind}_uses_{parts[0].strip(chr(34))}", "baseline.py", f'    "{kind}": ({key}),', f'    "{kind}": (),')
m("agent_sources_are_all_listed", "baseline.py", '"shell_rc", "global_packages")', '"shell_rc")')

# ------------------------------------------------------------------ scoring.py: tables, floors, parts
src_s = (SRC / rel("scoring.py")).read_text()
for kind, pts in re.findall(r'"(mcp_server|agent_hook|agent_permission|agent_component|git_hook|git_config|shell_rc|npm_global|pip_user|config_secret|agent_config)": (\d+)', src_s.split("BASE_UNKNOWN_KIND")[0]):
    m(f"base_{kind}", "scoring.py", f'"{kind}": {pts}', f'"{kind}": {int(pts) + 1}')
block = src_s.split("RULES += (", 1)[1].split("# (id, kinds, floor, predicate)", 1)[0]
for line in ("_REMOTE = " + src_s.split("_REMOTE = ", 1)[1].split("\n", 1)[0],) + tuple(block.splitlines()):
    for mm in re.finditer(r'\("(\w+)", (-?\d+)\)', line):
        flag, pts = mm.groups()
        if "def " in line:
            continue
        tag = re.search(r'_flag_rules\("(\w+)"', line)
        m(f"table_{tag.group(1) if tag else 'remote'}_{flag}", "scoring.py", line, line[:mm.start(2)] + "0" + line[mm.end(2):])
    mm = re.match(r'^    \+ \(\("(\w+)", \(.+?\), (-?\d+), None, ', line)
    if mm:
        m(f"rule_{mm.group(1)}", "scoring.py", line, line[:mm.start(2)] + "0" + line[mm.end(2):])
for line in src_s.splitlines():
    mm = re.match(r'^    \("(floor_(?:mcp|hook|rc|deny)\w*)", \(.+?\), (\d+), lambda', line)
    if mm:
        m(f"floor_{mm.group(1)}_points", "scoring.py", line, line[:mm.start(2)] + "0" + line[mm.end(2):])
        if ' or "dev_tcp" in c.risk' in line:
            m(f"floor_{mm.group(1)}_dev_tcp", "scoring.py", line, line.replace(' or "dev_tcp" in c.risk', ""))
            m(f"floor_{mm.group(1)}_curl_pipe_sh", "scoring.py", line, line.replace('"curl_pipe_sh" in c.risk or ', ""))
m("floor_hook_remote_exec_covers_git_hooks", "scoring.py", '("floor_hook_remote_exec", ("agent_hook", "git_hook"),', '("floor_hook_remote_exec", ("agent_hook",),')
m("gone_floors_are_applied", "scoring.py", 'else GONE_FLOORS if c.status == "gone" else ()', "else ()")
m("gone_floor_covers_ask_rules", "scoring.py", 'c.fact.get("setting") in ("deny", "ask")', 'c.fact.get("setting") in ("deny",)')
m("changed_rc_uses_the_added_lines", "scoring.py", 'risk = added if self.kind == "shell_rc" and self.status == "changed" and isinstance(added, list) else self.fact.get("risk")', 'risk = self.fact.get("risk")')
m("added_risk_only_for_changed", "scoring.py", 'self.kind == "shell_rc" and self.status == "changed" and isinstance(added, list)', 'self.kind == "shell_rc" and isinstance(added, list)')
m("added_risk_must_be_a_list", "scoring.py", 'self.kind == "shell_rc" and self.status == "changed" and isinstance(added, list)', 'self.kind == "shell_rc" and self.status == "changed"')
m("added_risk_only_for_shell_rc", "scoring.py", 'self.kind == "shell_rc" and self.status == "changed" and isinstance(added, list)', 'self.status == "changed" and isinstance(added, list)')
m("parts_unusual_is_not_scored_for_gone", "scoring.py", 'unusual = _group_points(c)[0] if _has_rules(c) else 0', "unusual = _group_points(c)[0]")
m("parts_routine_needs_no_unusual", "scoring.py", '"routine": unusual <= 0 and floor is None}', '"routine": floor is None}')
m("parts_routine_needs_no_floor", "scoring.py", '"routine": unusual <= 0 and floor is None}', '"routine": unusual <= 0}')
m("parts_novelty_is_the_status_adjustment", "scoring.py", 'novelty = 0 if exact else BASE.get(c.kind, BASE_UNKNOWN_KIND), _novelty(c)', 'novelty = 0 if exact else BASE.get(c.kind, BASE_UNKNOWN_KIND), 0')
m("score_delegates_to_parts", "scoring.py", "    return score_parts(finding)[\"score\"]", "    return 50")
m("gone_trace_has_no_rules", "scoring.py", 'if _has_rules(c):\n        trace += _group_points(c)[1]', "if True:\n        trace += _group_points(c)[1]")

# ------------------------------------------------------------------ evidence.py: batching and the private-file list
m("evidence_agent_files_withheld", EV, "if SECRET.search(p) or folded.endswith(\".env\") or AGENT_PRIVATE.search(folded):", "if SECRET.search(p) or folded.endswith(\".env\"):")
m("evidence_agent_kinds_name_their_file", EV, "elif kind in AGENT_FILE_KINDS and _s(fact, \"file\"):", "elif False:")
m("batch_uses_the_larger_output_cap", EV, 'cap = EV["pacman_batch_out"] if len(argv) > 4 else EV["pacman_out"]', 'cap = EV["pacman_out"]')
m("batch_single_calls_keep_the_small_cap", EV, 'cap = EV["pacman_batch_out"] if len(argv) > 4 else EV["pacman_out"]', 'cap = EV["pacman_batch_out"]')
m("batch_planning_pass_records_paths", EV, 'if "record" in cache:', "if False:")
m("batch_planning_pass_answers_nothing", EV, 'cache["record"].add(path)\n        return ("not_visible", None)', 'cache["record"].add(path)\n        return ("unowned", None)')
m("batch_prefetch_runs", EV, 'prefetch_packages(cache.pop("record"), root, runner, cache)', 'cache.pop("record")')
m("batch_fake_root_never_asks", EV, 'if runner is None and root != "/":\n        return', 'if False:\n        return')
m("batch_nothing_asked_twice", EV, "todo = sorted({p for p in paths if p not in memo})", "todo = sorted({p for p in paths})")
m("batch_only_clean_paths", EV, 'return isinstance(path, str) and path.startswith("/") and path == path.strip() and not any(c.isspace() or ord(c) < 32 for c in path)', "return isinstance(path, str)")
m("batch_absolute_paths_only", EV, 'path.startswith("/") and path == path.strip()', "path == path.strip()")
m("batch_no_whitespace_paths", EV, "and not any(c.isspace() or ord(c) < 32 for c in path)", "and not any(ord(c) < 32 for c in path)")
m("batch_no_control_char_paths", EV, "and not any(c.isspace() or ord(c) < 32 for c in path)", "and not any(c.isspace() for c in path)")
m("batch_chunked", EV, 'for i in range(0, len(batch), EV["pacman_batch"]):\n        chunk = batch[i:i + EV["pacman_batch"]]', 'for i in range(0, len(batch), 10**9):\n        chunk = batch[i:i + 10**9]')
m("batch_failure_is_not_visible_never_unowned", EV, '        except Exception:\n            for p in chunk:\n                memo[p] = ("not_visible", None)', '        except Exception:\n            for p in chunk:\n                memo[p] = ("unowned", None)')
m("batch_failure_is_one_call", EV, '        except Exception:\n            for p in chunk:\n                memo[p] = ("not_visible", None)\n            continue', '        except Exception:\n            continue')
m("batch_truncated_output_not_trusted", EV, 'if len(str(out)) >= EV["pacman_batch_out"] or len(str(err)) >= EV["pacman_batch_out"]:', "if False:")
m("batch_truncated_errors_not_trusted", EV, 'if len(str(out)) >= EV["pacman_batch_out"] or len(str(err)) >= EV["pacman_batch_out"]:', 'if len(str(out)) >= EV["pacman_batch_out"]:')
m("batch_answers_are_applied", EV, "memo.update(_batch_answers(chunk, out, err))", "pass")
m("batch_unanswered_paths_asked_alone", EV, "    for p in todo:\n        if p not in memo:\n            package_of(p, root, runner, cache)", "    for p in todo:\n        if p not in memo:\n            memo[p] = ('not_visible', None)")
m("batch_owned_exactly_once", EV, "if len(pk) == 1 and p not in unowned and PKG_NAME.match(pk[0]):", "if pk and p not in unowned and PKG_NAME.match(pk[0]):")
m("batch_owned_and_unowned_is_contradiction", EV, "if len(pk) == 1 and p not in unowned and PKG_NAME.match(pk[0]):", "if len(pk) == 1 and PKG_NAME.match(pk[0]):")
m("batch_package_name_validated", EV, "if len(pk) == 1 and p not in unowned and PKG_NAME.match(pk[0]):", "if len(pk) == 1 and p not in unowned:")
m("batch_unowned_only_when_never_owned", EV, "elif not pk and p in unowned:", "elif p in unowned:")
m("batch_owned_line_format", EV, 'OWNED_LINE = re.compile(r"^(/.*) is owned by (\\S+) \\S+$")', 'OWNED_LINE = re.compile(r"(/.*) is owned by (\\S+) .*")')
m("batch_unowned_line_format", EV, 'UNOWNED_LINE = re.compile(r"^error: No package owns (/.*)$")', 'UNOWNED_LINE = re.compile(r"No package owns (/.*)")')
m("batch_timeout_is_set", EV, '(runner or default_runner)(["pacman", "-Qo"] + chunk, EV["pacman_batch_timeout"])', '(runner or default_runner)(["pacman", "-Qo"] + chunk, None)')
m("batch_argv_has_no_shell_text", EV, '(runner or default_runner)(["pacman", "-Qo"] + chunk,', '(runner or default_runner)(["pacman -Qo " + " ".join(chunk)],')


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=300).returncode


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    print("=== BASELINE: passes ===")
    names = [x[0] for x in M]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    bad = 0
    only = set(sys.argv[1:])                    # optional: run only the named guards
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
            for g in FILES:
                _w(Path(d), g, text if g == f else base[g])
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


m("repo_tree_not_walked", AC, "if not is_repo or depth == 0:", "if True:")
m("home_repo_still_walked", AC, "if not is_repo or depth == 0:", "if not is_repo:")
m("cap_keeps_not_visible_markers", AC, '''        if f.get("status") == "not_visible":
            kept.append(f)''', '''        if False:
            kept.append(f)''')
m("fish_confd_files", AC, 'subs.append(f".config/fish/conf.d/{n}")', "pass")
m("continue_mcp_file", AC, '("continue", ".continue/config.json"), ', "")
m("vscode_user_mcp_file", AC, '("vscode", ".config/Code/User/mcp.json"),', "")
m("repo_cursor_mcp", AC, '("vscode", ".vscode/mcp.json"), ("cursor", ".cursor/mcp.json"),', '("vscode", ".vscode/mcp.json"),')
m("file_key_is_a_hash_of_the_full_path", "common.py", 'return hashlib.sha256(clean(str(rel), CAPS["text_bytes"]).encode("utf-8", "replace")).hexdigest()', "return name(rel)")
m("identity_uses_file_key_not_truncated_file", "baseline.py", '"mcp_server": ("file_key", "scope", "name"),', '"mcp_server": ("file", "scope", "name"),')
m("rc_active_is_the_full_file", AC, '"rc_active": [_text(ln, ACAPS["rc_line_chars"]) for ln in active[: ACAPS["rc_lines"] * 5]],', '"rc_active": [],')
m("rc_active_is_capped", AC, 'for ln in active[: ACAPS["rc_lines"] * 5]]', "for ln in active]")
m("rc_later_assignment_does_not_hide_a_secret", AC, "secrets_found.extend(find_secrets(item))", "secrets_found = find_secrets(item)")
m("rc_secret_fingerprint_deduped", AC, "if (p, fp) in seen:\n                    continue", "if False:\n                    continue")
m("redact_escaped_quote_keeps_the_tail", AC, r"""_DQ = r'"(?:\\.|[^"\\])*"'""", r"""_DQ = r'"[^"]*"'""")
m("gitfile_is_a_repo", AC, 'elif e.name == ".git" and e.is_file(follow_symlinks=False):', "elif False:")
m("gitfile_gitdir_in_tree", AC, "gitdir_rel = rel_join(repo, target)", "gitdir_rel = None")
m("git_include_path", AC, "for inc in _git_include_paths(text)[:10]:", "for inc in ():")
m("separate_cap_hooks_vs_permissions", AC, '"agent_settings": _capped(perms, "agent_permission") + _capped(hooks, "agent_hook") + _capped(unp, "agent_config"),', '"agent_settings": _capped(perms + hooks, "agent_permission") + _capped(unp, "agent_config"),')
m("separate_cap_git_hook_vs_config", AC, 'return _capped(hooks, "git_hook") + _capped(cfgs, "git_config")', 'return _capped(hooks + cfgs, "git_hook")')
m("separate_cap_npm_vs_pip", AC, 'return _capped(npm, "npm_global") + _capped(pip, "pip_user")', 'return _capped(npm + pip, "npm_global")')
m("unparseable_rc_is_hashed", AC, '"sha256": digest or "", "size": st.st_size if st else 0, "line_count": 0, "rc_lines": [], "rc_active": [], "risk": ["unparseable"]})', '"sha256": "", "size": st.st_size if st else 0, "line_count": 0, "rc_lines": [], "rc_active": [], "risk": ["unparseable"]})')
m("rel_join_refuses_dotdot_escape", "common.py", 'if p == "..":\n            if not parts:\n                return None\n            parts.pop()\n            continue', 'if p == "..":\n            if parts:\n                parts.pop()\n            continue')


if __name__ == "__main__":
    main()
