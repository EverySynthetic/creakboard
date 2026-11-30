"""Argon re-audit of the Windows fixes (RA-01..RA-07). Copied from the audit worktree.

Each test keeps Argon's RA id in the name. Run: python3 -I tests/test_audit_argon_windows_reaudit.py
"""
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from sentinel_watch import agent_collectors as ac, collectors, common, evidence, winwatch as w


class ReAudit(unittest.TestCase):
    def test_ra01_redaction_runs_before_control_char_stripping(self):
        """RA-01: redact_text sees ZWSP/NUL/ESC/NEL inside the keyword or value; clean() then strips them and the secret appears."""
        for bad in ("\u200b", "\x00", "\x1b[0m", "\x85"):
            line = f"svc.exe --pass{bad}word hunter2zzz"
            rows = json.dumps([{"Name": "s", "StartMode": "Auto", "PathName": line, "StartName": "LocalSystem"}])
            got = w.services("/", runner=lambda a, t: (0, rows, ""))[0]["path"]
            self.assertNotIn("hunter2zzz", got, f"secret leaked via {bad!r}: {got!r}")
        tail = json.dumps([{"Name": "s", "StartMode": "Auto", "PathName": "svc.exe --password abc\x85TAILSECRET", "StartName": "x"}])
        got = w.services("/", runner=lambda a, t: (0, tail, ""))[0]["path"]
        self.assertNotIn("TAILSECRET", got, f"value tail leaked: {got!r}")

    def test_ra02_utf16_bom_hides_authorized_key_on_linux(self):
        """RA-02: decode_text honours a UTF-16 BOM everywhere. sshd skips the junk first line and honours line 2; the audit now sees nothing."""
        root = tempfile.mkdtemp(); os.makedirs(root + "/etc"); os.makedirs(root + "/home/u/.ssh")
        open(root + "/etc/passwd", "w").write("u:x:1000:1000::/home/u:/bin/bash\n")
        key = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHdhc2hlcmV2ZXJ5dGhpbmdkdW1teWtleWZvcnRlc3Q attacker@evil"
        open(root + "/home/u/.ssh/authorized_keys", "wb").write(b"\xff\xfe\n" + key + b"\n")
        n = len([k for k in collectors.ssh(root) if k.get("kind") == "ssh_key"])
        self.assertEqual(n, 1, "authorized key after a \\xff\\xfe first line is invisible to the audit (false all-clear)")

    def test_ra03_child_env_is_allowlist_not_blocklist(self):
        """RA-03: _runner_env removes a short name list; PATH, COMPLUS_InstallRoot, __COMPAT_LAYER, TEMP, COMSPEC... still reach powershell."""
        evil = {"PATH": "X:\\evil", "COMPLUS_InstallRoot": "X:\\e", "COMPlus_Version": "v9", "DOTNET_ROOT": "X:\\d",
                "__COMPAT_LAYER": "RunAsInvoker", "COMSPEC": "X:\\cmd.exe", "TEMP": "X:\\t", "TMP": "X:\\t",
                "PSModuleAnalysisCachePath": "X:\\c", "__PSLockdownPolicy": "0", "PATHEXT": ".EVIL"}
        old = dict(os.environ); os.environ.update(evil)
        try:
            env = w._runner_env()
        finally:
            os.environ.clear(); os.environ.update(old)
        leaked = sorted(k for k, v in evil.items() if env.get(k) == v)
        self.assertEqual(leaked, [], f"attacker-set variables still inherited by the child: {leaked}")

    def test_ra04_linux_redaction_output_unchanged(self):
        """RA-04: the widened _OPTION (pass|key|pwd and a '/' prefix) now rewrites ordinary Linux command lines."""
        for s in ("/usr/bin/gnome-keyring-daemon start", "node server.js --bypass fast", "/opt/passwd-sync run now",
                  "tool /key abc", "tool --keyfile /home/u/k.pem"):
            self.assertEqual(ac.redact_text(s), s, "Linux text changed by the Windows fix")

    @unittest.skipIf(os.name == "nt", "posix behavior")
    def test_ra05_rel_join_posix_names_with_colon_or_backslash(self):
        """RA-05: rel_join now returns None for the legal posix names 'a:b/c' and '\\\\foo'."""
        self.assertEqual(common.rel_join("home/u", "a:b/c"), "home/u/a:b/c")

    def test_ra06_withheld_ntfs_aliases(self):
        """RA-06: withheld() folds case but not trailing dot/space, ::$DATA, :stream, or 8.3 short names (all open the same NTFS file)."""
        miss = [p for p in ("home/u/.claude/mcp.json.", "home/u/.claude/mcp.json ", "home/u/.claude/mcp.json::$DATA",
                            "home/u/.claude/mcp.json:s", "home/u/.claude/MCP~1.JSO", "home/u/.aws/CREDEN~1") if not evidence.withheld(p)]
        self.assertEqual(miss, [], f"secret-file aliases not withheld: {miss}")

    def test_ra07_system_root_exactness_nits(self):
        """RA-07: casefold + isalpha accept 'C:\\\\Window\\u017f' (long s) and non-ASCII drive letters."""
        for v in ("C:\\Window\u017f", "\u00e9:\\Windows"):
            self.assertFalse(w._valid_system_root(v), repr(v))


if __name__ == "__main__":
    unittest.main()
