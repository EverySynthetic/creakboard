"""Mutation demonstration for the Creakboard UI (`creakboard ui`): disable ONE protection or rule in a temp copy; the UI tests
(tests/test_ui.py) must FAIL. A guard whose removal the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero.
The copy holds every module, advisories.json and the README, and an UNMUTATED copy must pass first (so a failure can only come
from the mutation). The server in each run listens on 127.0.0.1 only (one mutation removes that guard; it binds for a moment in
a test, answers 403 to anything without the random token, and is stopped by the test).
Run: python3 -I tests/mutation_ui.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_ui.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


UI, PAGE, TXT, SCN = "ui.py", "ui_page.py", "ui_text.py", "scan.py"

# ------------------------------------------------------------------ the plan card (2026-10-30)
m("windows_update_words", UI, 'if os.name == "nt"\n               else', 'if False\n               else')
m("idle_exit_waits_for_a_running_check", UI, 'if not app.status()["running"] and clock() - srv.last_seen > idle_s:', 'if clock() - srv.last_seen > idle_s:')
m("idle_counts_only_allowed_requests", UI, [("        self.server.last_seen = time.monotonic()     # only an allowed", "        pass  # only an allowed"),
  ("        url = urllib.parse.urlsplit(self.path)\n", "        url = urllib.parse.urlsplit(self.path)\n        self.server.last_seen = time.monotonic()\n")])
m("cancel_button_on_free_and_paid", PAGE, "portal.hidden = p.tier === 'seat';", "portal.hidden = p.tier === 'free' || p.tier === 'seat';")
m("open_only_fixed_addresses", UI, 'url = OPEN_URLS.get(body.get("where")) if isinstance(body.get("where"), str) else None',
  'url = OPEN_URLS.get(body.get("where"), body.get("where") or body.get("url"))')
m("page_gets_only_the_masked_key", UI, 'out["key"] = licence.mask(lic["key"])', 'out["key"] = lic["key"]')
m("key_turns_update_checks_on", UI, "            feed.save_setting(cfg, True)    # a key is useless", "            pass  # feed.save_setting(cfg, True)    # a key is useless")
m("key_forces_one_feed_fetch", UI, "feed.check(self.state_dir, cfg, force=self.force_feed)", "feed.check(self.state_dir, cfg, force=False)")
m("bad_key_is_reported_not_accepted", UI, '        got = licence.save(app.state_dir, key)\n        if got != "ok":', '        got = licence.save(app.state_dir, key)\n        if False:')

# ------------------------------------------------------------------ who may connect
m("bind_loopback_only", UI, [("    if host != BIND:", "    if False:"), ("    if srv.server_address[0] != BIND:", "    if False:")])
m("host_header_is_checked", UI, "        if not self._host_ok():", "        if False:")
m("host_port_must_match", UI, 'return isinstance(host, str) and host.lower() in (f"127.0.0.1:{port}", f"localhost:{port}")',
  'return isinstance(host, str) and host.lower().split(":")[0] in ("127.0.0.1", "localhost")')
m("host_must_be_a_loopback_name", UI, 'return isinstance(host, str) and host.lower() in (f"127.0.0.1:{port}", f"localhost:{port}")',
  'return isinstance(host, str) and host.lower().endswith(f":{port}")')
m("token_is_required", UI, "        if not (self._cookie_ok() or via_query or self._header_token_ok()):", "        if False:")
m("token_is_compared", UI, 'return isinstance(got, str) and secrets.compare_digest(got.encode("utf-8", "replace"), want.encode("utf-8"))', "return isinstance(got, str)")
m("token_comparison_constant_time", UI, 'secrets.compare_digest(got.encode("utf-8", "replace"), want.encode("utf-8"))',
  'got.encode("utf-8", "replace") == want.encode("utf-8")')
m("cookie_value_is_checked", UI, "return m is not None and self._same(m.value, self.server.token)", "return m is not None")
m("query_token_is_checked", UI, "return any(self._same(v, self.server.token) for v in vals)", "return bool(vals)")
m("cookie_is_httponly", UI, "; HttpOnly; SameSite=Strict; Path=/", "; SameSite=Strict; Path=/")
m("cookie_is_samesite_strict", UI, "; HttpOnly; SameSite=Strict; Path=/", "; HttpOnly; Path=/")
m("cookie_name_depends_on_port", UI, 'self.cookie_name = f"creakboard_{self.port}"', 'self.cookie_name = "creakboard"')
m("token_leaves_the_address_bar", UI, "            if via_query:       # drop the token from the address bar and history", "            if False:")
m("token_is_random", UI, "token or secrets.token_urlsafe(32)", 'token or "fixed-token-fixed-token-fixed-token-fixed-token"')
m("token_is_long", UI, "secrets.token_urlsafe(32)", "secrets.token_urlsafe(4)")
m("server_name_hides_python", UI, '        return "Creakboard"', '        return "BaseHTTP/0.6 Python/3.14"')

# ------------------------------------------------------------------ POST: header token, Origin, confirmation, method
m("post_needs_the_token_header", UI, "if not self._header_token_ok() or not self._origin_ok():", "if not self._origin_ok():")
m("post_needs_an_origin", UI, "if not self._header_token_ok() or not self._origin_ok():", "if not self._header_token_ok():")
m("origin_must_be_the_page", UI, 'origin.lower() == "http://" + host.lower()', 'origin.lower().startswith("http://")')
m("origin_may_not_be_missing", UI, 'return isinstance(origin, str) and isinstance(host, str) and origin.lower() == "http://" + host.lower()',
  'return origin is None or (isinstance(host, str) and origin.lower() == "http://" + host.lower())')
m("accept_baseline_needs_confirmation", UI, 'if not isinstance(body, dict) or body.get("confirm") is not True:', "if False:")
m("confirmation_must_be_exactly_true", UI, 'body.get("confirm") is not True', 'not body.get("confirm")')
m("get_can_never_start_a_job", UI, '        if self.command == "POST":\n            if not self._header_token_ok()',
  '        if self.command == "POST" or url.path in ("/api/check", "/api/baseline"):\n            if not self._header_token_ok()')
m("other_methods_are_refused", UI, '        if self.command not in ("GET", "HEAD"):', "        if False:")
m("request_body_is_capped", UI, "        if length > MAX_BODY:", "        if False:")

# ------------------------------------------------------------------ one check at a time
m("only_one_check_at_a_time", UI, "            if self.running:\n                return False", "            if False:\n                return False")
m("running_flag_is_set", UI, "            self.running, self.job = True, job", "            self.running, self.job = False, job")
m("running_flag_is_cleared", UI, "            self.running, self.job = False, None\n            self.finished = self.clock()",
  "            self.running, self.job = True, None\n            self.finished = self.clock()")
m("a_failing_check_does_not_kill_the_worker", UI, "        except Exception as e:  # the page must show a sentence, not die", "        except ZeroDivisionError as e:")
m("error_text_is_cleaned", UI, 'clean(type(e).__name__ + ": " + str(e), 160)', 'type(e).__name__ + ": " + str(e)')
m("baseline_is_followed_by_a_check", UI, "            rep = self.check_fn()", '            rep = self.check_fn() if job != "baseline" else None')

# ------------------------------------------------------------------ same code, same state, same options as the command line
m("check_uses_the_state_folder", UI, "payload, _code = scan._scan(ns, self.state_dir)", 'payload, _code = scan._scan(ns, self.state_dir + "_other")')
m("options_reach_the_check", UI, "ns = copy.copy(self.args)", "ns = copy.copy(self.args); ns.no_posture = False")
m("agent_footprints_are_collected", UI, "        ns.agents = True\n", "        ns.agents = False\n")
m("threshold_reaches_the_report", UI, "report_mod.build(payload, threshold=thr if thr is not None else scoring.ALERT_AT)", "report_mod.build(payload)")
m("ui_never_starts_a_program", UI, "import secrets\n", "import secrets\nimport subprocess\n")
m("fake_root_needs_a_state_folder", SCN, "    if state_given or _is_real_root(a.root):\n        return True", "    if True:\n        return True")
m("ui_command_runs_the_ui", SCN, "        return ui_mod.run(a, state)", "        return 0")

# ------------------------------------------------------------------ run(): the link, the browser, the exit codes
m("run_prints_the_link", UI, 'print(f"Creakboard UI: {srv.url}")', 'print("Creakboard UI")')
m("run_opens_the_browser_only_when_asked", UI, "    if open_browser:", "    if True:")
m("run_bind_error_is_exit_2", UI, 'print(f"creakboard ui: {e}", file=sys.stderr)\n        return 2', 'print(f"creakboard ui: {e}", file=sys.stderr)\n        return 0')
m("run_port_error_is_exit_2", UI, "{e.strerror or e}\", file=sys.stderr)\n        return 2", "{e.strerror or e}\", file=sys.stderr)\n        return 0")

# ------------------------------------------------------------------ headers and the page itself
m("page_has_a_content_security_policy", UI, '(("Content-Security-Policy", ui_page.page_csp()),) + extra', "extra")
m("csp_allows_only_the_pages_script", PAGE, "script-src \" + _hash(SCRIPT)", "script-src 'unsafe-inline'\" + _hash(SCRIPT)")
m("responses_are_not_cached", UI, '        self.send_header("Cache-Control", "no-store")', "        pass")
m("responses_are_not_sniffed", UI, '        self.send_header("X-Content-Type-Options", "nosniff")', "        pass")
m("referrer_is_not_sent", UI, '        self.send_header("Referrer-Policy", "no-referrer")', "        pass")
m("cross_origin_reads_refused", UI, '        self.send_header("Cross-Origin-Resource-Policy", "same-origin")', "        pass")
m("page_loads_nothing_from_elsewhere", PAGE, '<link rel="icon" href="data:,">', '<link rel="icon" href="https://example.com/i.png">')
m("page_text_is_never_markup", PAGE, "if (text !== undefined && text !== null) e.textContent = text;", "if (text !== undefined && text !== null) e.innerHTML = text;")
m("page_token_must_be_url_safe", PAGE, 'if not isinstance(token, str) or not token.replace("-", "").replace("_", "").isalnum():', "if False:")
m("dialog_says_what_accepting_does", PAGE, "will no longer be reported", "will be reported")
m("page_sends_the_confirmation", PAGE, "start('/api/baseline', { confirm: true })", "start('/api/baseline', { confirm: false })")
m("page_is_called_creakboard", PAGE, "<title>Creakboard</title>", "<title>Sentinel</title>")
m("page_shows_agents_section", PAGE, "renderAgents(st); renderFindings(st);", "renderFindings(st);")
m("page_has_agents_landmark", PAGE, '<section id="agents" aria-label="AI agents"></section>', "")
m("state_includes_agents_cards", UI, '        out["agents"] = self.agents_cards(rep)\n', '        out["agents"] = {}\n')

# ------------------------------------------------------------------ the words
m("no_changes_headline_is_an_observation", UI, 'headline = "No changes since your baseline"', 'headline = "Your computer is safe"')
m("reports_own_limits_text_is_not_passed_on", UI, '"version": 1, "generated": rep.get("generated", 0), "status": status,',
  '"version": 1, "limits": rep.get("limits"), "generated": rep.get("generated", 0), "status": status,')
m("a_meaning_never_claims_the_computer_is_fine", TXT, '"agent_config": "A settings file of an AI coding tool changed."', '"agent_config": "A settings file of an AI coding tool changed, and the rest is safe."')
m("an_advice_never_claims_protection", TXT, '"machine": "If you did not make this change, look at the item before you accept the current state as the new baseline."',
  '"machine": "If you did not make this change, look at the item. Your computer is protected."')
m("critical_is_shown_with_high", TXT, 'return "high" if label in ("critical", "high")', 'return "high" if label in ("high",)')
m("every_rule_has_plain_text", TXT, '"location_tmp": "Runs from a temporary folder", ', "")

# ------------------------------------------------------------------ fixes: shown only when the function exists and returns a list
m("no_fix_function_means_no_fixes", UI, "        if not callable(fn):\n            return []", '        if not callable(fn):\n            return [{"id": "x", "title": "x", "description": ""}]')
m("a_failing_fix_function_means_no_fixes", UI, "    except Exception:\n        return []", "    except ZeroDivisionError:\n        return []")
m("fix_text_is_cleaned", UI, '"title": clean(item["title"], 200),', '"title": item["title"],')
m("fix_list_is_capped", UI, "(got if isinstance(got, (list, tuple)) else [])[:20]", "(got if isinstance(got, (list, tuple)) else [])[:2000]")
m("fix_items_carry_only_text", UI, 'out.append({"id": clean(item.get("id", ""), 64),', 'out.append({**item, "id": clean(item.get("id", ""), 64),')

# ------------------------------------------------------------------ merge wiring (2026-10-22): own socket, fix list, new families
CO, FXA = "collectors.py", "fix.py"
m("own_listener_needs_this_process", CO, "return (proto, address, port) in OWN_LISTENERS and inode in own_inodes", "return (proto, address, port) in OWN_LISTENERS")
m("own_listener_needs_registration", CO, "return (proto, address, port) in OWN_LISTENERS and inode in own_inodes", "return inode in own_inodes")
m("own_listener_is_actually_skipped", CO, "            if _own(proto, _addr(host), p, x[9], own_inodes):\n                continue\n", "")
m("f12_own_fds_read_past_the_cap", CO, 'st, fds = list_dir(root, f"proc/{me}/fd", 1_000_000)', 'st, fds = list_dir(root, f"proc/{me}/fd", 2000)')
m("ui_registers_its_port", UI, "    collectors.OWN_LISTENERS.add(own)", "    pass")
m("ui_unregisters_its_port", UI, "        collectors.OWN_LISTENERS.discard(own)\n", "")
m("fix_list_once_per_check", UI, "            fix_rows = list(self.fixes)\n        out[", "            fix_rows = list(self.fixes_fn(rep) or []) if rep is not None else []\n        out[")
m("fix_list_gets_root_and_state", UI, "state=state_dir))", "state=None))")
m("fix_list_honours_a_missing_module", UI, 'importlib.import_module(__package__ + ".fix")', '(__import__(__package__).__dict__.get("fix") or importlib.import_module(__package__ + ".fix"))')   # the package attribute first, like `from . import fix`
m("fix_adapter_needs_state", FXA, "    if not state:\n        return []", "    if False:\n        return []")
m("fix_adapter_skips_unknown_remedies", FXA, "        if ident and title:", "        if ident:")
m("fix_adapter_says_needs_root", FXA, '("Needs root. " if offer.get("needs_root") else "")', '""')
m("fix_adapter_only_offers_the_command_when_it_acts", FXA, '    if offer.get("acts"):', '    if True:')
m("connection_rules_have_page_text", TXT, "    for rid, _level, text in scoring.CONNECTION_RULES + scoring.NEIGHBOR_RULES:\n        out[rid] = text\n", "")
m("neighbors_are_the_network_family", TXT, 'if kind in ("posture", "neighbor"):', 'if kind == "posture":')
m("kind_advice_is_used", TXT, 'return KIND_ADVICE.get(finding.get("kind", "")) or ADVICE[family(finding)]', "return ADVICE[family(finding)]")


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
