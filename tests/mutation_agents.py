"""Mutation demonstration for the AI agents view. Disable ONE guard in a temp copy; tests/test_agents.py must FAIL.
Run: python3 -I tests/mutation_agents.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_agents.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


AV, AC, SCN, PAGE, UI, MCP = "agents_view.py", "agent_collectors.py", "scan.py", "ui_page.py", "ui.py", "mcp.py"

m("full_trust_wording", AV,
  'FULL_TRUST = ("YOU\'VE GIVEN THIS AGENT FULL TRUST: IT CAN ACT WITHOUT ASKING. "\n'
  '              "Here is what it did with it.")',
  'FULL_TRUST = "this agent is dangerous"')
m("one_liner_is_footprints_not_words", AV,
  'ONE_LINER = "Creakboard sees what this agent left on the machine, not what it said."',
  'ONE_LINER = "Creakboard reads what this agent said."')
m("npx_y_is_loud", AV, '            if "npx_y" in risk:\n                _add_loud(c, "NPX -Y")', "            if False:\n                _add_loud(c, \"NPX -Y\")")
m("skip_permissions_token", AV,
  '    if "skip" in s.lower() or "bypass" in v or v == "dontask" or "skip-permissions" in v or "skip_permissions" in v:\n        return "SKIP-PERMISSIONS"',
  '    if False:\n        return "SKIP-PERMISSIONS"')
m("always_approve_token", AV,
  '    if "always-approve" in v or "always_approve" in v:\n        return "ALWAYS-APPROVE"',
  '    if False:\n        return "ALWAYS-APPROVE"')
m("open_listener_is_loud", AV, '            _add_loud(c, "LISTENS ON 0.0.0.0")', "            pass")
m("key_presence_not_value", AV, '            c["key_set"] = True\n            _add_loud(c, "A KEY IS SET")',
  '            c["key_set"] = True\n            _add_loud(c, str(fact.get("fingerprint") or fact.get("value") or "A KEY IS SET"))')
m("agents_command_runs", SCN, "        return agents_view.cli(a, state)", "        return 0")
m("grok_config_is_collected", AC, '("grok", ".grok/config.toml"), ("grok", ".grok/auth.json"),', "")
m("conversation_stores_include_grok_sessions", AC, '    ".grok/sessions",\n    ".grok/memory",\n    ".grok/memory-v2",', "")


# ---- 0.6.4: gateways, instructions that came with a downloaded project, attack-tool footprints
SCO = "scoring.py"
m("gateway_lookalike_host_is_not_own", AC, r'''if host == own or host.endswith("." + own):''', r'''if own in host:''')
m("gateway_only_the_host_is_kept", AC, r'''f = _perm(rel, client, f"env {key}", host, risk)''', r'''f = _perm(rel, client, f"env {key}", env[key], risk)''')
m("gateway_in_a_project_file_is_marked", AC, r'''risk = _gateway_risk(cls) + (["project_scope"] if project and cls in ("third", "proxy") else [])''', r'''risk = _gateway_risk(cls)''')
m("gateway_proxy_is_the_lesser_flag", AC, r'''return {"third": ["gateway_redirect"], "proxy": ["proxy_set"]}.get(cls, [])''', r'''return {"third": ["gateway_redirect"], "proxy": ["gateway_redirect"]}.get(cls, [])''')
m("local_means_a_real_loopback_address", AC, r'''    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False''', r'''    return host.startswith("127.")''')
m("rc_gateways_field_only_when_present", AC, r'''            if gws:       # only when there is something to say, so existing baselines do not all show a change''', r'''            if True:''')
m("repo_instruction_files_only_in_git_projects", AC, r'''        for repo in repos:
            rname = os.path.basename''', r'''        for repo in repos + [f"{home}/notes"]:
            rname = os.path.basename''')
m("repo_instruction_text_never_kept", AC, r'''["repo_instructions"], st, digest, status == "unparseable"))''', r'''["repo_instructions"], st, digest, status == "unparseable"))
                out[-1]["name"] = name(f"{rname}: {sub} {text}")''')
m("score_gateway_redirect", SCO, r'''("gateway_redirect", 50), ("proxy_set", 15), ("project_scope", 10)''', r'''("gateway_redirect", 5), ("proxy_set", 15), ("project_scope", 10)''')
m("score_attack_harness_is_an_alert", SCO, r'''("repo_instructions", 8), ("attack_harness", 60)''', r'''("repo_instructions", 8), ("attack_harness", 5)''')
m("score_repo_instructions_stay_below_watch", SCO, r'''("repo_instructions", 8), ("attack_harness", 60)''', r'''("repo_instructions", 40), ("attack_harness", 60)''')
m("card_loud_for_third_party_gateway", AV, r'''                _add_loud(c, "SENDS TO ANOTHER SERVER")''', r'''                pass''')
m("card_loud_for_attack_tool", AV, r'''                _add_loud(c, "ATTACK TOOL FOUND")''', r'''                pass''')
m("card_one_summary_line_for_many_projects", AV, r'''                repo_notes.setdefault(cid, []).append(name)       # one summary line per card, not one per project''', r'''                c["can_do"].append(f"Instructions from downloaded projects (1): {name}")''')


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    try:
        return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=180).returncode
    except subprocess.TimeoutExpired:
        return -9


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)

# ---- 0.6.4 after Gem's review (2026-11-04)
m("host_authority_ends_at_query_fragment_backslash", AC, r'''([^/?#\\]*)", s)''', r'''([^/]*)", s)''')
m("host_userinfo_ends_at_the_last_at_sign", AC, r'''auth = m.group(2).rsplit("@", 1)[-1]''', r'''auth = m.group(2).split("@", 1)[-1]''')
m("host_tabs_and_newlines_are_ignored", AC, r'''s = re.sub(r"[\t\r\n]", "", str(url))''', r'''s = str(url)''')
m("no_host_at_all_is_not_this_computer", AC, r'''    host = (host or "").rstrip(".")
    if not host:
        return False''', r'''    host = (host or "").rstrip(".")
    if not host:
        return True''')
m("azure_openai_is_an_own_host", AC, r'''"OPENAI_BASE_URL": ("api.openai.com", "openai.azure.com")''', r'''"OPENAI_BASE_URL": ("api.openai.com",)''')
m("vertex_is_an_own_host", AC, r'''"GOOGLE_GEMINI_BASE_URL": ("googleapis.com",)''', r'''"GOOGLE_GEMINI_BASE_URL": ("generativelanguage.googleapis.com",)''')
m("env_keys_that_are_not_text_do_not_crash", AC, r'''sorted(k for k in env if isinstance(k, str))''', r'''sorted(env)''')
m("windows_style_paths_are_user_level", AC, r'''parts, facts = rel.replace("\\", "/").split("/"), []''', r'''parts, facts = rel.split("/"), []''')
m("rc_files_report_base_urls_only", AC, r'''if a and a[0] in GATEWAY_KEYS and a[1]:''', r'''if a and (a[0] in GATEWAY_KEYS or a[0] in PROXY_KEYS) and a[1]:''')
m("attack_tool_store_needs_the_harness_files", AC, r''' and any(_walk(root, f"{repo}/{HARNESS_DIR}/{m}")[0] == "ok" for m in HARNESS_MARKERS):''', r''':''')
m("attack_tool_command_must_link_to_the_harness", AC, r'''if target.endswith("/" + HARNESS_COMMAND[1]):''', r'''if True:''')
m("attack_tool_skill_folder_by_exact_name", AC, r'''.rsplit("/", 1)[-1].lower() in HARNESS_SKILLS and "attack_harness"''', r'''.rsplit("/", 1)[-1].lower().startswith("sapper") and "attack_harness"''')
m("attack_tool_has_its_own_card", AC, r'''ATTACK_CLIENT = "attack-tool"''', r'''ATTACK_CLIENT = "claude-code"''')
m("attack_tool_store_is_found", AC, r'''out.append(_component(f"{repo}/{HARNESS_DIR}", ATTACK_CLIENT''', r'''pass; (lambda *a, **k: None)(f"{repo}/{HARNESS_DIR}", ATTACK_CLIENT''')
m("attack_tool_skill_folder_is_found", AC, r'''if f.get("status") != "not_visible" and f.get("category") == "skills"''', r'''if False and f.get("category") == "skills"''')

# ---- 0.6.4 after Opus's review (2026-11-04)
m("two_readings_of_an_address_must_agree", AC, r'''    if rfc != host:
        return (m.group(1).lower(), AMBIGUOUS_HOST)''', r'''    if False:
        return (m.group(1).lower(), AMBIGUOUS_HOST)''')
m("an_address_python_cannot_parse_is_ambiguous", AC, r'''    except ValueError:
        rfc = None''', r'''    except ValueError:
        rfc = host''')
m("only_host_shaped_hosts_are_shown", AC, r'''    if not host or not _host_shaped(host):''', r'''    if not host:''')
m("a_shown_host_is_redacted", AC, r'''    shown = _text(host, 80)''', r'''    shown = host''')
m("command_substitution_in_a_shell_file_is_third_party", AC, r'''        return ("(set by a command)", third) if shell else ("(set by a variable)", "unknown")''', r'''        return ("(set by a variable)", "unknown")''')
m("a_variable_in_a_shell_file_is_unverified", AC, r'''| ({"gateway_unverified"} if any(c == "unknown" for _, _, c in gws) else set()))''', r'''| set())''')
m("unverified_gateway_is_a_watch_not_an_alert", SCO, r'''("gateway_unverified", 25)''', r'''("gateway_unverified", 45)''')
m("unverified_gateway_counts_at_all", SCO, r'''("gateway_unverified", 25)''', r'''("gateway_unverified", 0)''')
m("host_trailing_dot_is_the_same_host", AC, r'''else auth.split(":", 1)[0]).lower().rstrip(".")''', r'''else auth.split(":", 1)[0]).lower()''')
m("variable_values_are_not_judged", AC, r'''    if s.startswith("$") or "${" in s:
        return "(set by a variable)", "unknown"''', r'''    if False:
        return "(set by a variable)", "unknown"''')
m("gateway_other_host_is_third_party", AC, r'''    return shown, "third"


def _gateway_risk''', r'''    return shown, "own"


def _gateway_risk''')
m("gateway_this_computer_is_not_flagged", AC, r'''    if _is_local(host):
        return shown, "local"
    for own in''', r'''    for own in''')
m("rc_gateway_risk_is_set", AC, r'''{r for _, _, c in gws for r in _gateway_risk(c)}''', r'''set()''')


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
        print(f"GUARD {name}: " + ("test failed as required" + (" (tests hung and were stopped)" if rc == -9 else "") if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
