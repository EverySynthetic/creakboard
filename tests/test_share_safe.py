"""R-03: scan --json and report --json must not print a secret kept in a raw ExecStart= or cron line; the baseline keeps raw text."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from sentinel_watch import scan

SECRET = "sk-live-9f8e7d6c5b4a39281706f5e4d3c2b1a0"


class ShareSafe(unittest.TestCase):
    def facts(self):
        return {"changes": [
            {"fact": {"kind": "systemd_unit", "name": "x.service", "exec": [f"/usr/bin/curl -H 'Authorization: Bearer {SECRET}' https://e.example", f"/usr/bin/env API_KEY={SECRET} /opt/app"]}},
            {"fact": {"kind": "scheduled", "name": "job", "lines": [f"*/5 * * * * root /opt/push --token={SECRET}"]}},
            {"fact": {"kind": "listener", "name": "plain", "exec": [f"left alone API_KEY={SECRET}"]}}]}

    def test_redacts_exec_and_cron_lines(self):
        out = json.dumps(scan.share_safe(self.facts()))
        self.assertEqual(out.count(SECRET), 1)            # only the unrelated listener fact is untouched
        self.assertIn("<redacted>", out)
        c = scan.share_safe(self.facts())["changes"]
        self.assertNotIn(SECRET, json.dumps(c[0])); self.assertNotIn(SECRET, json.dumps(c[1]))

    def test_finding_detail_string_is_redacted(self):
        f = {"findings": [{"kind": "systemd_unit", "title": "New systemd unit: x", "detail": json.dumps({"exec": [f"/usr/bin/env API_KEY={SECRET} /opt/app"], "name": "x.service"})}]}
        out = json.dumps(scan.share_safe(f)); self.assertNotIn(SECRET, out); self.assertIn("x.service", out)

    def test_original_is_not_mutated(self):
        f = self.facts(); scan.share_safe(f)
        self.assertIn(SECRET, json.dumps(f))               # baseline-side data keeps the raw text

    def test_cli_scan_json_has_no_secret(self):
        root = tempfile.mkdtemp(); etc = Path(root, "etc/systemd/system"); etc.mkdir(parents=True); state = tempfile.mkdtemp()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent / "src"))
        base = lambda *a: subprocess.run([sys.executable, "-m", "sentinel_watch", "--root", root, "--state", state, "--no-posture", *a], capture_output=True, text=True, env=env, timeout=120)
        base("baseline")                                   # empty machine first, then the leaky unit appears as a change
        (etc / "leaky.service").write_text(f"[Service]\nExecStart=/usr/bin/env API_KEY={SECRET} /opt/app\n")
        out = base("scan", "--json").stdout
        self.assertIn("leaky.service", out); self.assertNotIn(SECRET, out)


if __name__ == "__main__":
    unittest.main()
