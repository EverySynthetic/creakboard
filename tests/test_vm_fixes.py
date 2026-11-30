"""Fixes from the 0.6.4 Windows VM run (Opus, 2026-11-04): the page froze on "Taking a new baseline", the setup's plans
text was cut off, and Creakboard was missing from Settings > Installed apps.
Run: python3 -I tests/test_vm_fixes.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import os, re, shutil, subprocess, sys, unittest
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import ui_page as UP  # noqa: E402

WIN = Path(SRC) / "packaging" / "windows"
ARP = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Creakboard"


def page_js():
    return "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", UP.render_page("t" * 32), re.S))


class PageNeverFreezes(unittest.TestCase):
    def test_requests_time_out(self):
        js = page_js()
        self.assertIn("AbortController", js)
        self.assertRegex(js, r"ctl\.abort\(\);\s*\},\s*60000\)")
        self.assertIn("e.name === 'AbortError') ? -1", js)

    def test_slow_status_is_retried_not_an_error(self):
        self.assertRegex(page_js(), r"if \(r\.status === -1\) \{ poll\(\); return; \}")

    def test_backstop_and_refocus(self):
        js = page_js()
        self.assertIn("if (ST && ST.running && !timer) poll(); }, 3000)", js)
        self.assertIn("visibilitychange", js)
        self.assertIn("window.addEventListener('focus'", js)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_js_parses(self):
        p = Path(os.environ.get("TMPDIR", "/tmp")) / f"cb_page_{os.getpid()}.js"
        p.write_text(page_js())
        try:
            r = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            p.unlink()


class Setup(unittest.TestCase):
    def setUp(self):
        self.ins = (WIN / "install.ps1").read_text(encoding="utf-8")
        self.uni = (WIN / "uninstall.ps1").read_text(encoding="utf-8")

    def test_plans_scroll(self):
        self.assertIn("$plans = New-Object System.Windows.Forms.TextBox", self.ins)
        self.assertIn('$plans.ScrollBars = "Vertical"', self.ins)
        self.assertIn("$plans.ReadOnly = $true", self.ins)
        self.assertNotIn("$plans = New-Label", self.ins)

    def test_installed_apps_entry(self):
        self.assertIn(ARP.replace("\\", "\\\\"), self.ins.replace("\\", "\\\\"))
        for name in ("DisplayName", "DisplayVersion", "Publisher", "UninstallString", "NoModify", "NoRepair"):
            self.assertIn(name, self.ins)
        self.assertIn('UninstallString = "`"$setupCopy`" --uninstall"', self.ins)
        self.assertIn('Publisher = "Donald Mellinger (EverySynthetic)"', self.ins)
        self.assertNotIn("HKLM:", self.ins)            # per user, never machine-wide

    def test_uninstall_removes_entry(self):
        self.assertIn(ARP, self.uni)
        self.assertRegex(self.uni, r"Remove-Item -LiteralPath \$arp -Recurse -Force")

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed")
    def test_scripts_parse(self):
        for f in ("install.ps1", "uninstall.ps1"):
            cmd = ("$e=$null; [System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e) | Out-Null; "
                   "if ($e) { $e | %% { $_.Message }; exit 1 }" % (WIN / f))
            r = subprocess.run(["pwsh", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f + ": " + r.stdout + r.stderr)


class PageHtml(unittest.TestCase):
    """0.6.3-0.6.4: `</section` without its `>` swallowed the next tag, so the Network and radios box never existed, the
    script stopped at renderPosture, and Advisories and Fixes were never drawn either (found on the 0.6.4 VM run)."""
    def test_every_section_the_script_fills_exists(self):
        from html.parser import HTMLParser
        page = UP.render_page("t" * 32)
        ids, open_sections = [], []

        class P(HTMLParser):
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if "id" in a:
                    ids.append(a["id"])
                if tag == "section":
                    open_sections.append(a.get("id"))

            def handle_endtag(self, tag):
                if tag == "section":
                    open_sections.pop()
        P().feed(page)
        for want in re.findall(r"\$\('([a-z0-9-]+)'\)", page_js()):
            self.assertIn(want, ids, f"the script fills #{want} but the page has no element with that id")
        for want in ("agents", "findings", "posture", "advisories", "fixes"):
            self.assertIn(want, ids)
        self.assertEqual(open_sections, [], "a <section> was never closed")

    def test_no_cut_off_end_tags(self):
        body = UP.render_page("t" * 32)
        self.assertIsNone(re.search(r"</[a-z]+\s*\n", body), "an end tag without its >")


class AgentsBuiltInTheWorker(unittest.TestCase):
    """0.6.4 VM: the next /api/state after each check scanned for AI tools inline; on Windows that took minutes, so the
    page showed the old state ("Taking a new baseline...") long after the check had finished."""
    def make_app(self, tmp):
        import unittest.mock as um
        from sentinel_watch import ui as U
        args = type("A", (), {"state": tmp, "root": tmp, "agents": True, "no_posture": True, "config": os.path.join(tmp, "config.json"),
                              "cmd": "ui", "port": 0, "bind": "127.0.0.1", "no_browser": True, "threshold": None,
                              "known_good": os.path.join(tmp, "known_good.json")})()
        return U.App(args, tmp, check_fn=lambda: {"findings": [], "status": "no_baseline"}), um

    def test_state_after_a_check_does_not_scan_again(self):
        import tempfile
        from sentinel_watch import agents_view
        with tempfile.TemporaryDirectory() as tmp:
            app, um = self.make_app(tmp)
            real = agents_view.collect_view
            calls = []
            with um.patch.object(agents_view, "collect_view", side_effect=lambda *a, **k: calls.append(1) or real(*a, **k)):
                app._work("check")
                self.assertEqual(len(calls), 1, "the worker builds the cards once")
                self.assertIsNotNone(app.agents)
                app.state(); app.state()
                self.assertEqual(len(calls), 1, "/api/state must not scan again after a check")

    def test_page_retries_slow_answers_quietly(self):
        js = page_js()
        self.assertIn("if (r.status === -1) { setTimeout(load, 1500); return null; }", js)
        self.assertIn("if (r.status === -1) return;", js)


if __name__ == "__main__":
    unittest.main()
