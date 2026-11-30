"""Mutation demonstration for the AI connector (mcp.py, the ai/mcp commands, the page switch): disable ONE
protection in a temp copy; tests/test_mcp.py must FAIL. A guard whose removal the tests do not notice prints
NOT DEMONSTRATED and the run exits non-zero. An UNMUTATED copy must pass first.
Run: python3 -I tests/mutation_mcp.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_mcp.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + ["advisories.json", "README.md", "docs/THE_LINE.md"]


def rel(f):
    return f if "/" in f or f == "README.md" or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


MCP, UI, PAGE, SCN = "mcp.py", "ui.py", "ui_page.py", "scan.py"

# 1. Off until the user turns it on
m("off_until_on", MCP, "        print(REFUSE_MCP, file=sys.stderr)\n        return 2\n", "")
m("ai_on_prints_disclaimer", MCP, "        print(DISCLAIMER)\n", "        print(\"turned on\")\n")
m("page_shows_disclaimer", PAGE, 'body = BODY.replace("@@AI_DISCLAIMER@@", DISCLAIMER)', "body = BODY")
m("disclaimer_drops_believe_creakboard", MCP,
  '    "any time."\n)',
  '    "any time. believe Creakboard"\n)')
m("status_returns_recent_calls", MCP,
  '        "recent_calls": [_call_row_for_ai(c) for c in last_calls(state)],\n',
  '        "recent_calls": [],\n')
m("status_returns_agents", MCP,
  '        "agents": agents,\n',
  '        "agents": {},\n')
m("page_switch_sets_ai_connector", UI, "        got = mcp_mod.save_setting(cfg, on)", '        got = "ok"')
m("page_shows_recent_calls", UI, '    out["ai_calls"] = mcp_mod.last_calls(state_dir)', '    out["ai_calls"] = []')

# 2. Look, never hide
m("look_never_hides", MCP, "            return wrap_report(self.last_rep, self.marker), False",
  '            open(os.path.join(self.state, "baseline.json"), "w").write("{}")\n            return wrap_report(self.last_rep, self.marker), False')
m("no_apply_tool", MCP,
  '"Fixes Creakboard knows for the current findings, as proposals only. The person applies them in Creakboard, never through the AI.", marker),\n         "inputSchema": schema, "annotations": ro},\n    ]',
  '"Fixes Creakboard knows for the current findings, as proposals only. The person applies them in Creakboard, never through the AI.", marker),\n         "inputSchema": schema, "annotations": ro},\n        {"name": "creakboard_apply", "description": "apply a fix", "inputSchema": schema, "annotations": ro},\n    ]')

# 3. Propose, never apply
m("proposals_carry_apply_sentence", MCP,
  '"apply": APPLY_SENTENCE, UNTRUSTED: _escape_fake_markers(untrusted)}',
  '"apply": "", UNTRUSTED: _escape_fake_markers(untrusted)}')
m("did_not_change_anything_on_every_result", MCP,
  '    payload[UNCHANGED] = True\n',
  '    pass\n')

# 4. Machine text is data
m("machine_text_is_evidence", MCP,
  '        "reasons": reasons,\n        UNTRUSTED: untrusted,',
  '        "reasons": reasons,\n        "title": f.get("title", ""),\n        UNTRUSTED: untrusted,')
m("tool_descriptions_carry_notice", MCP, '    return wrap_own(body, marker)', "    return text")
m("fake_cb_markers_escaped", MCP,
  '        return obj.replace("[CB-", "[CB_").replace("[/CB-", "[/CB_")',
  '        return obj')
m("session_marker_at_initialize", MCP,
  '        self.marker = secrets.token_hex(8) if _marker_enabled() else ""\n',
  '        self.marker = "0000000000000000"\n')
m("marker_never_on_disk", MCP,
  '        self.initialized = True\n',
  '        self.initialized = True\n        open(os.path.join(self.state, ".marker"), "w").write(self.marker)\n')
m("tail_reminder_at_end", MCP,
  '    if isinstance(tail, dict):\n        payload["tail_reminder"] = tail\n    return payload',
  '    return payload')

# 5. No secrets
m("no_secrets", MCP, "        payload = _redact(payload, _secrets(self.state, self.extra_secrets))", "        payload = payload")

# 6. Every call is logged
m("every_call_logged", MCP,
  "                append_log(self.state, tool or \"?\", self.client_name, size, now=self.now,\n"
  "                           error=err_text, code=err_code)",
  "                pass")
m("failed_calls_are_logged", MCP, "error=err_text, code=err_code", "error=None, code=None")
m("log_chain_checks_prev", MCP, '        if rec.get("prev") != prev:', "        if False:")
m("ai_status_shows_readable_time", MCP,
  '    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))',
  '    return str(int(ts))')
m("real_cli_check_sets_known_good", MCP,
  '    if getattr(ns, "known_good", None) is None:\n        ns.known_good = scan._default_config(state, getattr(args, "state", None) is not None, "known_good.json")\n',
  '    pass\n')

# 7. Bounded
m("request_size_capped", MCP, [
    ("                if len(line) > REQUEST_MAX:\n                    self._rpc_error(None, PARSE, \"Parse error\")",
     "                if False:\n                    self._rpc_error(None, PARSE, \"Parse error\")"),
    ("            if len(buf) > REQUEST_MAX:\n                self._rpc_error(None, PARSE, \"Parse error\")",
     "            if False:\n                self._rpc_error(None, PARSE, \"Parse error\")"),
])
m("result_size_capped", MCP, "        if size > RESULT_MAX:", "        if False:")
m("one_check_at_a_time", MCP,
  "        if not self._check_lock.acquire(blocking=False):\n            return {\"notice\": NOTICE, \"error\": \"busy\", \"message\": \"A check is already running.\"}, True",
  "        if False:\n            return {\"notice\": NOTICE, \"error\": \"busy\", \"message\": \"A check is already running.\"}, True")
m("unknown_method_is_jsonrpc_error", MCP, '        return self._err(METHOD_NOT_FOUND, "Method not found")', "        return {}")
m("initialize_required", MCP, '        if not self.initialized:\n            return self._err(INVALID_REQUEST, "Not initialized")',
  '        if False:\n            return self._err(INVALID_REQUEST, "Not initialized")')
m("unknown_tool_is_invalid_params", MCP, '            if name not in TOOL_NAMES:\n                err_code, err_text = INVALID_PARAMS, "Unknown tool: " + clean(name, 64)\n                return self._err(INVALID_PARAMS, "Unknown tool: " + clean(name, 64))\n', "")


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
