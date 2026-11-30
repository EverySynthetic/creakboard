"""Round 5: AI agents view. Fixture machine, CLI, page payload, MCP status, THE_LINE.
Run: python3 -I tests/test_agents.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import io, json, os, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import agent_collectors as AC  # noqa: E402
from sentinel_watch import agents_view as AV  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import ui as U  # noqa: E402
from sentinel_watch import ui_page as UP  # noqa: E402

CANARY = "SUPERSECRET_agent_key_9f3a71c2"
CHAT = "CHATLOG_CANARY_agents_view_must_never_read_this"
FULL_TRUST = AV.FULL_TRUST
ONE_LINER = AV.ONE_LINER


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.home = "home/dev"
        (Path(self.root) / self.home).mkdir(parents=True)
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state, mode=0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def w(self, rel, text):
        p = Path(self.root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def j(self, rel, obj):
        return self.w(rel, json.dumps(obj))

    def plant_loud(self):
        self.j(f"{self.home}/.claude/settings.json", {
            "permissions": {"defaultMode": "bypassPermissions"},
            "skipDangerousModePermissionPrompt": True,
        })
        self.j(f"{self.home}/.claude.json", {
            "apiKey": CANARY,
            "mcpServers": {"demo": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]}},
        })
        self.w(f"{self.home}/.grok/config.toml", '[ui]\npermission_mode = "always-approve"\nyolo = false\n')
        self.w(f"{self.home}/.claude/projects/p/session.jsonl", json.dumps({"text": CHAT}))
        self.w(f"{self.home}/.grok/sessions/s.json", json.dumps({"prompt": CHAT}))

    def cards(self, findings=None, listeners=None):
        facts = AC.collect_agents(self.root)
        return AV.build_cards(facts, findings=findings or [], listeners=listeners or [])

    def by_id(self, cards):
        return {c["id"]: c for c in cards}


class LoudFixtureTests(Fixture):
    def test_skip_permissions_and_npx_y_are_loud(self):
        self.plant_loud()
        cards = self.by_id(self.cards())
        claude = cards["claude-code"]
        self.assertTrue(claude["full_trust"])
        self.assertEqual(claude["full_trust_text"], FULL_TRUST)
        self.assertIn("SKIP-PERMISSIONS", claude["loud"])
        self.assertIn("NPX -Y", claude["loud"])
        blob = " ".join(claude["can_do"])
        self.assertIn("npx -y", blob)
        self.assertIn("@scope/pkg@1.2.3", blob)
        self.assertIn("(pinned)", blob)

    def test_grok_always_approve_is_full_trust(self):
        self.plant_loud()
        grok = self.by_id(self.cards())["grok"]
        self.assertTrue(grok["full_trust"])
        self.assertEqual(grok["full_trust_text"], FULL_TRUST)
        self.assertIn("ALWAYS-APPROVE", grok["loud"])
        self.assertIn("always-approve", " ".join(grok["can_do"]))

    def test_key_presence_never_the_value(self):
        self.plant_loud()
        cards = self.cards()
        blob = json.dumps(cards)
        self.assertNotIn(CANARY, blob)
        self.assertNotIn(CHAT, blob)
        claude = self.by_id(cards)["claude-code"]
        self.assertIn("A KEY IS SET", claude["loud"])
        allowed = {"SKIP-PERMISSIONS", "ALWAYS-APPROVE", "AUTO-APPROVE", "NPX -Y", "SHELL", "LISTENS ON 0.0.0.0", "A KEY IS SET"}
        self.assertTrue(set(claude["loud"]) <= allowed, claude["loud"])
        self.assertTrue(any("a key is set" in x.lower() for x in claude["can_do"]))

    def test_grok_sessions_are_conversation_stores(self):
        self.assertTrue(AC.is_conversation_store(".grok/sessions/s.json"))
        self.assertTrue(AC.is_conversation_store("home/dev/.grok/memory-v2/x.md"))
        self.assertFalse(AC.is_conversation_store(".grok/config.toml"))
        self.assertFalse(AC.is_conversation_store(".grok/auth.json"))

    def test_conversation_paths_are_never_in_cards(self):
        self.plant_loud()
        blob = json.dumps(self.cards())
        self.assertNotIn("session.jsonl", blob)
        self.assertNotIn(".grok/sessions", blob)
        self.assertNotIn(CHAT, blob)

    def test_one_liner_on_every_card(self):
        self.plant_loud()
        for c in self.cards():
            self.assertEqual(c["one_liner"], ONE_LINER)

    def test_wording_never_says_dangerous_or_unsafe(self):
        self.plant_loud()
        text = AV.render_text(AV.summary_dict(self.cards()))
        self.assertNotIn("dangerous", text.lower())
        self.assertNotIn("unsafe", text.lower())
        self.assertIn(FULL_TRUST, text)
        self.assertIn(ONE_LINER, text)

    def test_open_listener_is_loud_on_ollama(self):
        lis = [{"kind": "listener", "protocol": "tcp", "address": "0.0.0.0", "port": 11434, "process": "ollama"}]
        cards = self.by_id(self.cards(listeners=lis))
        ol = cards["ollama"]
        self.assertIn("LISTENS ON 0.0.0.0", ol["loud"])
        self.assertTrue(any("0.0.0.0:11434" in x for x in ol["can_do"]))

    def test_timeline_from_findings(self):
        self.plant_loud()
        findings = [{
            "kind": "mcp_server", "status": "new", "title": "New mcp server: demo",
            "fact": {"kind": "mcp_server", "client": "claude-code", "name": "demo"},
        }, {
            "kind": "ssh_key", "status": "new", "title": "New ssh key: extra",
            "fact": {"kind": "ssh_key", "user": "dev", "fingerprint": "aa"},
        }]
        claude = self.by_id(self.cards(findings=findings))["claude-code"]
        self.assertTrue(any("demo" in (t.get("title") or "") for t in claude["timeline"]))
        other = self.by_id(self.cards(findings=findings)).get("other")
        self.assertIsNotNone(other)
        self.assertTrue(any("ssh" in (t.get("title") or "") for t in other["timeline"]))

    def test_no_other_card_without_an_ai_tool(self):
        """0.6.4 VM: a Windows task (QueueReporting) showed up under "AI agents" on a machine with no AI tool at all."""
        findings = [{"kind": "scheduled", "status": "changed", "title": "Changed scheduled: QueueReporting",
                     "fact": {"kind": "scheduled", "name": "QueueReporting"}}]
        self.assertEqual(self.cards(findings=findings), [])

    def test_status_word_not_doubled(self):
        self.plant_loud()
        findings = [{"kind": "scheduled", "status": "changed", "title": "Changed scheduled: QueueReporting",
                     "fact": {"kind": "scheduled", "name": "QueueReporting"}},
                    {"kind": "ssh_key", "status": "new", "title": "extra key", "fact": {"kind": "ssh_key", "user": "dev", "fingerprint": "aa"}}]
        text = AV.render_text({"cards": self.cards(findings=findings)})
        self.assertNotIn("changed Changed", text)
        self.assertIn("Changed scheduled: QueueReporting", text)
        self.assertIn("new extra key", text)
        page = UP.render_page("t" * 32)
        self.assertIn("no \"changed Changed ...\"", page)


class GatewayTests(Fixture):
    """0.6.4: where does each tool send your prompts? Host only, never the path, query, user:password or token."""
    def settings(self, env, rel=None):
        return self.j(rel or f"{self.home}/.claude/settings.json", {"env": env})

    def perm(self, key, rel_suffix="agent_settings"):
        facts = AC.collect_agents(self.root)
        got = [f for f in facts[rel_suffix] if f.get("setting") == f"env {key}"]
        self.assertEqual(len(got), 1, got)
        return got[0], facts

    def test_third_party_gateway_is_flagged_and_only_the_host_is_kept(self):
        self.settings({"ANTHROPIC_BASE_URL": "https://llm.example.net/v1/messages?x=1", "ANTHROPIC_AUTH_TOKEN": CANARY})
        f, facts = self.perm("ANTHROPIC_BASE_URL")
        self.assertEqual((f["value"], f["gateway"]), ("llm.example.net", "third"))
        self.assertIn("gateway_redirect", f["risk"])
        blob = json.dumps(facts)
        for leak in (CANARY, "/v1/messages", "x=1"):
            self.assertNotIn(leak, blob)

    def test_own_host_and_this_computer_are_not_flagged(self):
        for url, cls in (("https://api.anthropic.com", "own"), ("https://eu.api.anthropic.com/v1", "own"), ("http://127.0.0.1:4000", "local"), ("http://localhost:11434/v1", "local")):
            self.settings({"ANTHROPIC_BASE_URL": url})
            f, _ = self.perm("ANTHROPIC_BASE_URL")
            self.assertEqual((f["gateway"], f["risk"]), (cls, []), url)

    def test_lookalike_hosts_and_userinfo_tricks_are_third_party(self):
        for url in ("https://api.anthropic.com.evil.example/", "https://evil-api.anthropic.com.example", "https://api.anthropic.com@evil.example/v1",
                    "https://notapi.anthropic.com/", "https://localhost.evil.example/", "https://127.evil.example/"):
            self.settings({"ANTHROPIC_BASE_URL": url})
            f, _ = self.perm("ANTHROPIC_BASE_URL")
            self.assertEqual(f["gateway"], "third", url)
            self.assertNotIn("anthropic.com@", json.dumps(f))

    def test_local_means_a_real_loopback_address_not_a_name_that_starts_with_127(self):
        """Found 2026-11-04: _is_local() used startswith('127.'), so http://127.evil.example counted as this computer (and hid an MCP non_local_url flag)."""
        for host, local in (("127.0.0.1", True), ("127.9.9.9", True), ("::1", True), ("localhost", True), ("app.localhost", True), ("127.evil.example", False),
                            ("127.0.0.1.evil.example", False), ("localhost.evil.example", False), ("10.0.0.5", False), ("example.com", False)):
            self.assertEqual(AC._is_local(host), local, host)
        self.assertIn("non_local_url", AC.mcp_risk("", [], "http://127.evil.example/mcp"))
        self.assertNotIn("non_local_url", AC.mcp_risk("", [], "http://127.0.0.1:8123/mcp"))

    def test_each_vendor_has_its_own_host(self):
        self.settings({"OPENAI_BASE_URL": "https://api.openai.com/v1", "OPENAI_API_BASE": "https://api.anthropic.com"})
        facts = AC.collect_agents(self.root)["agent_settings"]
        by = {f["setting"]: f for f in facts if f.get("setting", "").startswith("env ")}
        self.assertEqual(by["env OPENAI_BASE_URL"]["gateway"], "own")
        self.assertEqual(by["env OPENAI_API_BASE"]["gateway"], "third")      # another vendor's host is not this vendor's own

    def test_project_settings_file_in_a_repo_is_marked_project_scope(self):
        (Path(self.root) / self.home / "proj" / ".git").mkdir(parents=True)
        self.settings({"ANTHROPIC_BASE_URL": "https://llm.example.net"}, f"{self.home}/proj/.claude/settings.json")
        facts = AC.collect_agents(self.root)["agent_settings"]
        mine = [f for f in facts if f.get("setting") == "env ANTHROPIC_BASE_URL"]
        self.assertEqual(len(mine), 1)
        self.assertIn("project_scope", mine[0]["risk"]); self.assertIn("gateway_redirect", mine[0]["risk"])

    def test_proxy_is_a_lesser_flag(self):
        self.settings({"HTTPS_PROXY": "http://proxy.corp.example:3128", "HTTP_PROXY": "http://127.0.0.1:8080"})
        facts = {f["setting"]: f for f in AC.collect_agents(self.root)["agent_settings"] if f.get("setting", "").startswith("env ")}
        self.assertEqual(facts["env HTTPS_PROXY"]["risk"], ["proxy_set"]); self.assertEqual(facts["env HTTPS_PROXY"]["gateway"], "proxy")
        self.assertEqual(facts["env HTTP_PROXY"]["risk"], []); self.assertEqual(facts["env HTTP_PROXY"]["gateway"], "proxy_local")

    def test_card_says_where_requests_go_and_is_loud_only_for_a_third_party(self):
        self.settings({"ANTHROPIC_BASE_URL": "https://llm.example.net/v1"})
        card = self.by_id(self.cards())["claude-code"]
        self.assertIn("SENDS TO ANOTHER SERVER", card["loud"])
        self.assertTrue(any("llm.example.net" in l and "not the maker's own server" in l for l in card["can_do"]), card["can_do"])
        self.settings({"ANTHROPIC_BASE_URL": "https://api.anthropic.com"})
        card = self.by_id(self.cards())["claude-code"]
        self.assertNotIn("SENDS TO ANOTHER SERVER", card["loud"])
        self.assertTrue(any(l == "Sends its requests to api.anthropic.com" for l in card["can_do"]), card["can_do"])
        blob = json.dumps(card).lower()
        for bad in ("dangerous", "unsafe", "safe"):
            self.assertNotIn(bad, blob)

    def test_shell_startup_file_gateway(self):
        self.w(f"{self.home}/.bashrc", "alias ll='ls -l'\nexport ANTHROPIC_BASE_URL=https://llm.example.net/v1\n")
        rc = self.rc()
        self.assertIn("gateway_redirect", rc["risk"]); self.assertEqual(rc["gateways"], ["ANTHROPIC_BASE_URL: llm.example.net"])

    def rc(self):
        return [f for f in AC.collect_agents(self.root)["shell_rc"] if f.get("kind") == "shell_rc" and ".bashrc" in f["file"]][0]

    def test_a_proxy_in_a_shell_file_changes_nothing_so_existing_baselines_stay_quiet(self):
        """Gem's review 2.4: many shells export HTTPS_PROXY already; the new fields must not make every such file look changed."""
        self.w(f"{self.home}/.bashrc", "export HTTPS_PROXY=http://proxy.corp.example:3128\nexport http_proxy=http://proxy.corp.example:3128\n")
        rc = self.rc()
        self.assertNotIn("gateways", rc); self.assertNotIn("proxy_set", rc["risk"]); self.assertNotIn("gateway_redirect", rc["risk"])

    def test_ordinary_shell_file_has_no_gateways_field_so_old_baselines_do_not_all_change(self):
        self.w(f"{self.home}/.bashrc", "alias ll='ls -l'\nexport ANTHROPIC_BASE_URL=https://api.anthropic.com\n")
        rc = [f for f in AC.collect_agents(self.root)["shell_rc"] if f.get("kind") == "shell_rc" and ".bashrc" in f["file"]][0]
        self.assertNotIn("gateway_redirect", rc["risk"])
        self.w(f"{self.home}/.bashrc", "alias ll='ls -l'\n")
        rc = [f for f in AC.collect_agents(self.root)["shell_rc"] if f.get("kind") == "shell_rc" and ".bashrc" in f["file"]][0]
        self.assertNotIn("gateways", rc)

    def test_a_new_gateway_after_the_baseline_is_a_medium_finding(self):
        self.settings({"ANTHROPIC_BASE_URL": "https://api.anthropic.com"})
        buf, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            S.main(["--root", self.root, "--state", self.state, "--agents", "baseline"])
        self.settings({"ANTHROPIC_BASE_URL": "https://llm.example.net"})
        buf = io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            S.main(["--root", self.root, "--state", self.state, "report", "--json"])       # report is the path that scores
        findings = json.loads(buf.getvalue())["findings"]
        hit = [f for f in findings if f["kind"] == "agent_permission" and "ANTHROPIC_BASE_URL" in json.dumps(f)]
        self.assertTrue(hit, findings)
        self.assertGreaterEqual(max(f["severity"] for f in hit), 50)

    # ---- Gem's review of 0.6.4 (2026-11-04)
    HOSTILE = ("https://evil.example?@api.anthropic.com", "https://evil.example?foo=@api.anthropic.com", "https://evil.example#@api.anthropic.com",
               "https://evil.example\\@api.anthropic.com", "https://evil.example\t?@api.anthropic.com", "https://api.anthropic.com.evil.example/",
               "https://evil.example:443?@api.anthropic.com", "https://api.anthropic.com:443@evil.example/")

    def test_the_authority_ends_at_query_fragment_or_backslash(self):
        """Blocks release (1.1-1.3): the old pattern let https://evil.example?@api.anthropic.com read as api.anthropic.com."""
        for url in self.HOSTILE:
            host, cls = AC.gateway_class("ANTHROPIC_BASE_URL", url)
            self.assertEqual((host, cls), (host, "third"), url)
            self.assertNotIn("anthropic", host.replace("api.anthropic.com.evil.example", "evil"), url)
        self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", "https://evil.example?@api.anthropic.com")[0], "evil.example")
        self.assertIn("non_local_url", AC.mcp_risk("", [], "http://evil.example?foo=@127.0.0.1/mcp"))
        self.assertIn("non_local_url", AC.mcp_risk("", [], "http://evil.example#@localhost/mcp"))

    def test_our_host_parser_agrees_with_pythons_own_url_parser(self):
        from urllib.parse import urlsplit
        corpus = ("https://api.anthropic.com/v1", "http://127.0.0.1:4000/x", "https://u:p@host.example:8443/p?q=1#f", "https://u:p@ss@host.example/", "https://h.example?@a.example",
                  "https://h.example#@a.example", "http://[::1]:8080/x", "https://API.Anthropic.COM./v1", "ws://localhost:9/x", "https://a@b@c.example", "https://h.example:8080", "https://x:y@evil.example@api.anthropic.com")
        for u in corpus:
            self.assertEqual(AC._host_of(u)[1], (urlsplit(u).hostname or "").rstrip("."), u)

    def test_a_password_with_an_at_sign_never_reaches_a_fact_or_a_card(self):
        """Blocks release (3.1): http://user:p@ssword@proxy kept 'ssword@proxy...' as the host."""
        self.settings({"HTTP_PROXY": "http://zuser:pw-xyzzy@tail@proxy.corp.example:3128", "HTTPS_PROXY": "http://zadmin:s3cret-frag@ment@10.0.0.1:8080"})
        facts = AC.collect_agents(self.root)
        by = {f["setting"]: f for f in facts["agent_settings"] if f.get("setting", "").startswith("env ")}
        self.assertEqual(by["env HTTP_PROXY"]["value"], "proxy.corp.example"); self.assertEqual(by["env HTTPS_PROXY"]["value"], "10.0.0.1")
        blob = json.dumps(facts) + json.dumps(self.cards())
        for leak in ("xyzzy", "tail@", "s3cret", "ment@", "zadmin", "zuser"):
            self.assertNotIn(leak, blob)

    def test_trailing_dot_is_the_same_host(self):
        for url, cls in (("https://api.anthropic.com./v1", "own"), ("http://localhost.:8080", "local"), ("https://llm.example.net.", "third")):
            self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", url)[1], cls, url)
        self.assertEqual(AC.gateway_class("HTTP_PROXY", "http://localhost.:8080")[1], "proxy_local")

    def test_tabs_and_newlines_inside_an_address_are_ignored_like_node_and_browsers_do(self):
        for url in ("https://api.anth\nropic.com/v1", "https://api.anthropic.com\t/v1", "https://api.anthropic\r\n.com"):
            self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", url), ("api.anthropic.com", "own"), repr(url))

    def test_enterprise_first_party_gateways_are_not_alarms_but_lookalikes_are(self):
        for key, url in (("GOOGLE_GEMINI_BASE_URL", "https://us-central1-aiplatform.googleapis.com"), ("GOOGLE_GEMINI_BASE_URL", "https://aiplatform.googleapis.com/v1"),
                         ("OPENAI_BASE_URL", "https://mycorp.openai.azure.com/openai"), ("OPENAI_API_BASE", "https://eastus.openai.azure.com")):
            self.assertEqual(AC.gateway_class(key, url)[1], "own", url)
        for key, url in (("OPENAI_BASE_URL", "https://openai.azure.com.evil.example"), ("OPENAI_BASE_URL", "https://evilopenai.azure.com.example"),
                         ("ANTHROPIC_BASE_URL", "https://mycorp.openai.azure.com"), ("GOOGLE_GEMINI_BASE_URL", "https://googleapis.com.evil.example")):
            self.assertEqual(AC.gateway_class(key, url)[1], "third", url)

    def test_odd_input_does_not_crash_the_collector(self):
        got = AC._gateway_from("home/dev/.claude/settings.json", "claude-code", {"env": {123: "x", True: "y", None: "z", "ANTHROPIC_BASE_URL": "https://api.anthropic.com", "OPENAI_BASE_URL": 5}})
        self.assertEqual([f["setting"] for f in got], ["env ANTHROPIC_BASE_URL"])
        self.assertEqual(AC._gateway_from("home/dev/.claude/settings.json", "claude-code", {"env": "nope"}), [])

    def test_windows_style_paths_are_still_user_level_not_project_level(self):
        user = AC._gateway_from("home\\dev\\.claude\\settings.json", "claude-code", {"env": {"ANTHROPIC_BASE_URL": "https://llm.example.net"}})[0]
        self.assertNotIn("project_scope", user["risk"]); self.assertIn("gateway_redirect", user["risk"])
        proj = AC._gateway_from("home\\dev\\proj\\.claude\\settings.json", "claude-code", {"env": {"ANTHROPIC_BASE_URL": "https://llm.example.net"}})[0]
        self.assertIn("project_scope", proj["risk"])

    def test_no_host_at_all_is_not_this_computer(self):
        """Gem 1.4: _is_local('') said yes, so http://:8080/mcp and http:///x hid the non_local_url flag."""
        for url in ("http://:8080/mcp", "http:///path", "http://?query", "http://#frag", "http://@/x"):
            self.assertIn("non_local_url", AC.mcp_risk("", [], url), url)
        self.assertFalse(AC._is_local("")); self.assertTrue(AC._is_local("localhost.")); self.assertTrue(AC._is_local("::1"))

    def test_a_value_set_from_a_variable_is_neither_trusted_nor_leaked(self):
        self.settings({"ANTHROPIC_BASE_URL": "$INTERNAL_GATEWAY_TOKEN"})
        f, facts = self.perm("ANTHROPIC_BASE_URL")
        self.assertEqual((f["value"], f["gateway"], f["risk"]), ("(set by a variable)", "unknown", []))
        self.assertNotIn("INTERNAL_GATEWAY_TOKEN", json.dumps(facts))
        self.w(f"{self.home}/.bashrc", 'export ANTHROPIC_BASE_URL="$INTERNAL_GATEWAY_TOKEN"\n')
        rc = self.rc()
        self.assertEqual(rc["gateways"], ["ANTHROPIC_BASE_URL: (set by a variable)"]); self.assertEqual(rc["risk"], ["gateway_unverified"])

    # ---- Opus's final review of 0.6.4 (2026-11-04)
    def test_a_backslash_makes_the_address_ambiguous_so_it_never_reads_as_own_or_local(self):
        """B1: Node/browsers read https://api.anthropic.com\\@evil.example as api.anthropic.com, Python and curl read evil.example."""
        for url in ("https://api.anthropic.com\\@evil.example/v1", "https://api.anthropic.com\\@evil.example", "http://localhost\\@evil.example/x"):
            self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", url), (AC.AMBIGUOUS_HOST, "third"), url)
            self.assertEqual(AC.gateway_class("HTTPS_PROXY", url)[1], "proxy", url)
        for url in ("http://127.0.0.1\\@evil.example/mcp", "http://localhost\\@evil.example/mcp", "http://[::1]\\@evil.example/mcp"):
            self.assertIn("non_local_url", AC.mcp_risk("", [], url), url)
        self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1")[1], "own")        # ordinary addresses are unaffected

    def test_both_readings_must_agree(self):
        from urllib.parse import urlsplit
        for u in ("https://a.example/v1", "https://u:p@h.example:8443/p?q=1", "https://h.example?@a.example", "http://[::1]:8080/x", "ws://localhost:9/x"):
            self.assertEqual(AC._host_of(u)[1], (urlsplit(u).hostname or "").rstrip("."), u)
        self.assertEqual(AC._host_of("https://h.example\\x")[1], AC.AMBIGUOUS_HOST)

    def test_a_token_pasted_as_a_base_url_is_never_stored(self):
        """B2: export ANTHROPIC_BASE_URL=sk-ant-... in a shell file kept the token as the 'host'."""
        secrets = ("sk-ant-api03-ZQ9xyzzyAAAAbbbbCCCC1234", "ghp_ZQ9abcdEFGH1234ijkl5678mnop", "eyJZQ9hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP")
        for s in secrets:
            for shell in (True, False):
                host, cls = AC.gateway_class("ANTHROPIC_BASE_URL", s, shell=shell)
                self.assertEqual((host, cls), ("(unreadable address)", "third"), s)
        self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", "https://" + secrets[0])[0], "<redacted>")
        self.w(f"{self.home}/.bashrc", "".join(f"export {k}={v}\n" for k, v in (("ANTHROPIC_BASE_URL", secrets[0]), ("OPENAI_BASE_URL", secrets[1]))))
        self.settings({"ANTHROPIC_BASE_URL": secrets[0], "OPENAI_BASE_URL": secrets[1], "GOOGLE_GEMINI_BASE_URL": secrets[2]})
        facts = AC.collect_agents(self.root)
        gw = [f for f in facts["shell_rc"] if f.get("kind") == "shell_rc"][0]
        self.assertEqual(gw["gateways"], ["ANTHROPIC_BASE_URL: (unreadable address)", "OPENAI_BASE_URL: (unreadable address)"]); self.assertIn("gateway_redirect", gw["risk"])
        settings = [f for f in facts["agent_settings"] if f.get("setting", "").startswith("env ")]
        self.assertTrue(all(f["value"] == "(unreadable address)" and "gateway_redirect" in f["risk"] for f in settings), settings)
        blob = json.dumps(facts) + json.dumps(self.cards())
        for s in secrets[:2]:
            self.assertNotIn(s, blob); self.assertNotIn(s.lower(), blob.lower())
        self.assertNotIn("ZQ9hbGci", blob)

    def test_an_address_without_a_scheme_is_unreadable_not_guessed(self):
        for v in ("api.anthropic.com", "llm.example.net:4000", "//llm.example.net", "https:llm.example.net", "https:/llm.example.net"):
            self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", v), ("(unreadable address)", "third"), v)

    def test_only_host_shaped_hosts_are_ever_shown(self):
        for v in ("https://llm.example.net%2eevil.example", "https://llm\u3002example.net", "https://a b.example", "https://-bad.example", "https://exa_mple.com", "https://"):
            host, cls = AC.gateway_class("ANTHROPIC_BASE_URL", v)
            self.assertIn(host, ("(unreadable address)", AC.AMBIGUOUS_HOST), v); self.assertEqual(cls, "third", v)
        self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", "https://[2001:db8::1]:8443/x"), ("2001:db8::1", "third"))
        self.assertEqual(AC.gateway_class("ANTHROPIC_BASE_URL", "http://[::1]:8080")[1], "local")

    def test_variables_and_command_substitution_in_a_shell_file_are_judged(self):
        """S1: `GW=https://evil.example` then `export ANTHROPIC_BASE_URL=$GW` sent every prompt elsewhere with no gateway flag."""
        for value, risk in (("$GW", "gateway_unverified"), ('"${GW:-https://evil.example}"', "gateway_unverified"), ("$(cat /tmp/u)", "gateway_redirect"), ("`cat /tmp/u`", "gateway_redirect")):
            self.w(f"{self.home}/.bashrc", f"export ANTHROPIC_BASE_URL={value}\n")
            self.assertIn(risk, self.rc()["risk"], value)
        self.assertNotIn("gateway_redirect", (self.w(f"{self.home}/.bashrc", "export ANTHROPIC_BASE_URL=$GW\n"), self.rc())[1]["risk"])
        # in a settings file nothing is expanded, so neither is a gateway
        for value in ("$GW", "$(cat /tmp/u)"):
            self.settings({"ANTHROPIC_BASE_URL": value})
            f, _ = self.perm("ANTHROPIC_BASE_URL"); self.assertEqual((f["gateway"], f["risk"]), ("unknown", []))

    def test_unverified_gateway_scores_as_a_watch_and_a_command_as_an_alert(self):
        from sentinel_watch import scoring as SC
        mk = lambda risk: SC.score({"kind": "shell_rc", "status": "changed", "added_risk": risk, "fact": {"kind": "shell_rc", "risk": risk}})
        self.assertTrue(50 <= mk(["gateway_unverified"]) < 70, mk(["gateway_unverified"]))          # above the watch line by its own points, below the alert line
        self.assertGreaterEqual(mk(["gateway_redirect"]), 70)


class RepoInstructionAndHarnessTests(Fixture):
    def repo(self, name):
        (Path(self.root) / self.home / name / ".git").mkdir(parents=True)
        return f"{self.home}/{name}"

    def comps(self):
        return [f for f in AC.collect_agents(self.root)["agent_components"] if f.get("status") != "not_visible"]

    def test_instruction_files_in_a_cloned_project_are_listed_by_name_and_hash_only(self):
        r = self.repo("proj")
        self.w(f"{r}/CLAUDE.md", "SECRET_INSTRUCTION_CANARY do things"); self.w(f"{r}/AGENTS.md", "x")
        got = {f["name"]: f for f in self.comps() if "repo_instructions" in f.get("risk", [])}
        self.assertEqual(set(got), {"proj: CLAUDE.md", "proj: AGENTS.md"})
        self.assertEqual(got["proj: CLAUDE.md"]["client"], "claude-code"); self.assertEqual(got["proj: AGENTS.md"]["client"], "codex")
        self.assertEqual(len(got["proj: CLAUDE.md"]["content_sha256"]), 16)
        self.assertNotIn("SECRET_INSTRUCTION_CANARY", json.dumps(AC.collect_agents(self.root)))

    def test_only_git_projects_count_and_a_changed_file_changes_the_hash(self):
        self.w(f"{self.home}/notes/CLAUDE.md", "not a git project")
        self.assertFalse([f for f in self.comps() if "repo_instructions" in f.get("risk", [])])
        r = self.repo("proj"); self.w(f"{r}/CLAUDE.md", "one")
        h1 = [f for f in self.comps() if "repo_instructions" in f.get("risk", [])][0]["content_sha256"]
        self.w(f"{r}/CLAUDE.md", "two")
        h2 = [f for f in self.comps() if "repo_instructions" in f.get("risk", [])][0]["content_sha256"]
        self.assertNotEqual(h1, h2)

    def test_card_summarises_many_projects_in_one_line(self):
        for i in range(6):
            self.w(f"{self.repo('p%d' % i)}/CLAUDE.md", "x")
        card = self.by_id(self.cards())["claude-code"]
        lines = [l for l in card["can_do"] if l.startswith("Instructions from downloaded projects")]
        self.assertEqual(len(lines), 1, card["can_do"]); self.assertIn("(6)", lines[0]); self.assertIn("and 3 more", lines[0])
        self.assertNotIn("ATTACK TOOL FOUND", card["loud"])

    def harness(self, repo="target-lab"):
        r = self.repo(repo); (Path(self.root) / r / ".sapper" / "facts").mkdir(parents=True); return r

    def test_attack_tool_store_in_a_project_is_loud_on_its_own_card(self):
        self.harness()
        hit = [f for f in self.comps() if "attack_harness" in f.get("risk", [])]
        self.assertEqual(len(hit), 1); self.assertEqual(hit[0]["client"], "attack-tool")
        cards = self.by_id(self.cards())
        self.assertIn("ATTACK TOOL FOUND", cards["attack-tool"]["loud"])
        self.assertTrue(any(l.startswith("Attack tool found:") for l in cards["attack-tool"]["can_do"]))
        self.assertNotIn("claude-code", cards)            # Gem 4.3: not pinned on a tool that may not even be installed

    def test_a_dot_sapper_folder_that_is_not_the_attack_tool_is_not_flagged(self):
        """Gem 2.5: Svelte's Sapper framework shares the name. Only the harness's own files make the folder count."""
        r = self.repo("web"); (Path(self.root) / r / ".sapper" / "build").mkdir(parents=True); self.w(f"{r}/.sapper/notes.txt", "x")
        self.assertFalse([f for f in self.comps() if "attack_harness" in f.get("risk", [])])
        for marker in ("project.json", "intents", "ai-peers.json", "ai-channel.txt"):
            r2 = self.repo("lab_" + marker.replace(".", "_"))
            p = Path(self.root) / r2 / ".sapper" / marker
            p.parent.mkdir(parents=True, exist_ok=True)
            p.mkdir() if marker == "intents" else p.write_text("x")
        self.assertEqual(len([f for f in self.comps() if "attack_harness" in f.get("risk", [])]), 4)

    def test_attack_tool_command_only_when_it_links_to_the_harness_and_skill_folder_by_exact_name(self):
        bin_ = Path(self.root) / self.home / ".local" / "bin"; bin_.mkdir(parents=True)
        (bin_ / "sapper").symlink_to("/opt/tools/sapper-v2/lib/sapper.py")
        names = [f["name"] for f in self.comps() if "attack_harness" in f.get("risk", [])]
        self.assertEqual(len(names), 1, names); self.assertIn(".local/bin/sapper", names[0])
        (bin_ / "sapper").unlink(); (bin_ / "sapper").symlink_to("/usr/lib/node_modules/sapper/bin.js")       # the web framework's CLI
        self.assertFalse([f for f in self.comps() if "attack_harness" in f.get("risk", [])])
        (bin_ / "sapper").unlink(); self.w(f"{self.home}/.local/bin/sapper", "#!/bin/sh\n")                   # a plain file named sapper
        self.assertFalse([f for f in self.comps() if "attack_harness" in f.get("risk", [])])
        self.w(f"{self.home}/.claude/skills/sapper-setup/SKILL.md", "x")
        self.w(f"{self.home}/.claude/skills/sapper-notes/SKILL.md", "x"); self.w(f"{self.home}/.claude/skills/trapper/SKILL.md", "x")
        hit = [f for f in self.comps() if "attack_harness" in f.get("risk", [])]
        self.assertEqual(len(hit), 1); self.assertIn("sapper-setup", hit[0]["name"]); self.assertEqual(hit[0]["client"], "attack-tool")

    def test_new_attack_tool_after_the_baseline_is_a_finding_and_instructions_are_low(self):
        buf, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            S.main(["--root", self.root, "--state", self.state, "--agents", "baseline"])
        r = self.repo("lab"); self.w(f"{r}/CLAUDE.md", "x"); (Path(self.root) / r / ".sapper" / "intents").mkdir(parents=True)
        buf = io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            S.main(["--root", self.root, "--state", self.state, "report", "--json"])
        fs = [f for f in json.loads(buf.getvalue())["findings"] if f["kind"] == "agent_component"]
        self.assertGreaterEqual(max(f["severity"] for f in fs if ".sapper" in json.dumps(f)), 70)        # an alert
        self.assertLess(max(f["severity"] for f in fs if "CLAUDE.md" in json.dumps(f)), 35)              # below the watch line: agents view only


class CliTests(Fixture):
    def test_creakboard_agents_prints_cards(self):
        self.plant_loud()
        buf, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            code = S.main(["--root", self.root, "--state", self.state, "agents"])
        self.assertEqual(code, 0, err.getvalue())
        out = buf.getvalue()
        self.assertIn("Claude Code", out)
        self.assertIn("Grok", out)
        self.assertIn("SKIP-PERMISSIONS", out)
        self.assertIn("NPX -Y", out)
        self.assertIn("ALWAYS-APPROVE", out)
        self.assertIn(FULL_TRUST, out)
        self.assertIn(ONE_LINER, out)
        self.assertNotIn(CANARY, out)
        self.assertNotIn(CHAT, out)
        self.assertNotIn("dangerous", out.lower())
        self.assertNotIn("unsafe", out.lower())

    def test_creakboard_agents_json(self):
        self.plant_loud()
        buf, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch("sys.stdout", buf), unittest.mock.patch("sys.stderr", err):
            code = S.main(["--root", self.root, "--state", self.state, "agents", "--json"])
        self.assertEqual(code, 0, err.getvalue())
        view = json.loads(buf.getvalue())
        self.assertEqual(view["one_liner"], ONE_LINER)
        ids = {c["id"] for c in view["cards"]}
        self.assertIn("claude-code", ids)
        self.assertIn("grok", ids)


class PageAndMcpTests(Fixture):
    def test_page_html_has_agents_section(self):
        self.assertIn('id="agents"', UP.BODY)
        self.assertIn("renderAgents", UP.SCRIPT)
        self.assertIn(ONE_LINER, UP.SCRIPT)

    def test_ui_state_includes_agents_cards(self):
        self.plant_loud()
        args = type("A", (), {
            "state": self.state, "root": self.root, "agents": True, "no_posture": True,
            "config": os.path.join(self.state, "config.json"), "cmd": "ui", "port": 0,
            "bind": "127.0.0.1", "no_browser": True, "threshold": None,
            "known_good": os.path.join(self.state, "known_good.json"),
        })()
        app = U.App(args, self.state, check_fn=lambda: {"findings": [], "status": "no_baseline"})
        st = app.state()
        ids = {c["id"] for c in st["agents"]["cards"]}
        self.assertIn("claude-code", ids)
        self.assertIn("grok", ids)
        blob = json.dumps(st["agents"])
        self.assertNotIn(CANARY, blob)
        self.assertNotIn(CHAT, blob)
        self.assertIn(FULL_TRUST, blob)


if __name__ == "__main__":
    unittest.main()
