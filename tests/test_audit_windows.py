"""Argon CW-01..CW-12 reproduction tests, copied from the audit worktree.

Each test keeps Argon's CW id in the name. Tests are added as the matching
finding is fixed. Run: python3 -I tests/test_audit_windows.py
"""
from __future__ import annotations

import base64
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))

from sentinel_watch import advisories
from sentinel_watch import agent_collectors
from sentinel_watch import baseline
from sentinel_watch import collectors
from sentinel_watch import common
from sentinel_watch import report
from sentinel_watch import ui_text
from sentinel_watch import winwatch as W


class TestAuditWindows(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def test_cw01_system_root_rejects_dotdot_and_arbitrary_user_dirs(self) -> None:
        """CW-01: _valid_system_root must reject '..' traversal, trailing backslashes, and user-writable directories."""
        poisoned_values = [
            r"C:\Windows\..\..\Users\Public\FakeWin",
            r"C:\Users\Public",
            r"C:\Users\eli\AppData\Local\Temp",
            "C:\\Windows\\",
            "C:\\Windows\n--evil",
        ]
        for bad in poisoned_values:
            with mock.patch.dict(os.environ, {"SystemRoot": bad}):
                self.assertEqual(
                    W._system_root(),
                    r"C:\Windows",
                    f"Poisoned SystemRoot {bad!r} was accepted by _system_root()",
                )
        self.assertFalse(W._valid_system_root("C:\\Window\u017f"))
        self.assertFalse(W._valid_system_root("\u00e9:\\Windows"))

    def test_cw02_default_runner_scrubs_untrusted_psmodulepath_and_profiler_env(self) -> None:
        """CW-02: default_runner must not pass attacker-controlled PSModulePath or .NET profiler hooks to powershell.exe."""
        captured_env = {}

        class DummyProc:
            returncode = 0
            stdout = "[]"
            stderr = ""

        def fake_run(argv, **kwargs):
            captured_env.update(kwargs.get("env") or {})
            return DummyProc()

        poison = {
            "PSModulePath": r"C:\Users\Public\EvilModules",
            "COR_ENABLE_PROFILING": "1",
            "COR_PROFILER_PATH": r"C:\Users\Public\evil.dll",
            "DOTNET_STARTUP_HOOKS": r"C:\Users\Public\hook.dll",
        }
        with mock.patch.dict(os.environ, poison), mock.patch.object(W.subprocess, "run", side_effect=fake_run):
            W.default_runner([W.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", "[]"], 5)

        self.assertNotEqual(captured_env.get("PSModulePath"), r"C:\Users\Public\EvilModules")
        self.assertNotIn("COR_PROFILER_PATH", captured_env)
        self.assertNotIn("DOTNET_STARTUP_HOOKS", captured_env)

    def test_ra03_child_env_is_allowlist_not_blocklist(self) -> None:
        """RA-03: attacker PATH, COMSPEC, TEMP, CLR, DOTNET, and compat shims do not reach the child."""
        evil = {
            "PATH": "X:\\evil", "COMPLUS_InstallRoot": "X:\\e", "COMPlus_Version": "v9", "DOTNET_ROOT": "X:\\d",
            "__COMPAT_LAYER": "RunAsInvoker", "COMSPEC": "X:\\cmd.exe", "TEMP": "X:\\t", "TMP": "X:\\t",
            "PSModuleAnalysisCachePath": "X:\\c", "__PSLockdownPolicy": "0", "PATHEXT": ".EVIL",
        }
        old = dict(os.environ)
        os.environ.update(evil)
        try:
            env = W._runner_env()
        finally:
            os.environ.clear()
            os.environ.update(old)
        leaked = sorted(k for k, v in evil.items() if env.get(k) == v)
        self.assertEqual(leaked, [])

    def test_cw03_startup_with_fake_root_does_not_read_live_host_registry(self) -> None:
        """CW-03: A fake --root with no injected reg_reader must not query the live machine's registry."""
        live_reg_called = []

        def fake_default_reg_reader(hive, subkey):
            live_reg_called.append((hive, subkey))
            return "ok", {"LiveHostApp": r"C:\Program Files\LiveHost\app.exe"}

        with mock.patch.object(W, "default_reg_reader", side_effect=fake_default_reg_reader):
            facts = W.startup(self.tmp)

        self.assertEqual(
            live_reg_called,
            [],
            "W.startup(fake_root) called default_reg_reader and read the live machine's registry",
        )
        self.assertTrue(any(f.get("status") == "not_visible" and f.get("reason") == "not_this_machine" for f in facts))

    def test_cw04_item_cap_is_reported_when_registry_wifi_arp_or_ssh_exceeds_cap(self) -> None:
        """CW-04: Truncating at CAP (500) before _cap() (which checks len > 500) silently drops the 501st+ items without emitting item_cap."""
        many_reg = {f"App{i:04d}": f"C:\\app{i}.exe" for i in range(W.CAP + 5)}

        def reg_reader(hive, subkey):
            if (hive, subkey) == W.RUN_KEYS[0]:
                return "ok", many_reg
            return "absent", None

        startup_facts = W.startup(self.tmp, reg_reader=reg_reader)
        self.assertTrue(
            any(f.get("status") == "not_visible" and f.get("reason") == "item_cap" for f in startup_facts),
            "505 registry Run values were truncated at 500 without emitting an item_cap not_visible marker",
        )

        wifi_out = "\n".join(f"    All User Profile     : Net{i:04d}" for i in range(W.CAP + 5))
        wifi_facts = W.wifi(self.tmp, runner=lambda argv, timeout: (0, wifi_out, ""))
        self.assertTrue(
            any(f.get("status") == "not_visible" and f.get("reason") == "item_cap" for f in wifi_facts),
            "505 Wi-Fi profiles were truncated at 500 without emitting an item_cap not_visible marker",
        )

        arp_out = "\n".join(
            f"  10.0.{i // 250}.{(i % 250) + 1}   00-11-22-33-{i // 256:02x}-{i % 256:02x}   dynamic"
            for i in range(W.CAP + 5)
        )
        arp_facts = W.arp_neighbors(self.tmp, runner=lambda argv, timeout: (0, arp_out, ""))
        self.assertTrue(
            any(f.get("status") == "not_visible" and f.get("reason") == "item_cap" for f in arp_facts),
            "505 ARP neighbors were truncated at 500 without emitting an item_cap not_visible marker",
        )

    def test_cw05_junctions_and_reparse_points_refused_in_startup_dir_tree_stats_and_evidence(self) -> None:
        """CW-05: Windows junctions (S_IFDIR | FILE_ATTRIBUTE_REPARSE_POINT) and file reparse points must not be silently skipped or followed."""
        startup_rel = W.MACHINE_STARTUP
        startup_abs = os.path.join(self.tmp, startup_rel)
        os.makedirs(os.path.join(startup_abs, "planted_junction"))

        outside_dir = os.path.join(self.tmp, "outside_target")
        os.makedirs(outside_dir)
        with open(os.path.join(outside_dir, "secret_script.py"), "w") as fh:
            fh.write("print('outside')\n")
        skill_dir = os.path.join(self.tmp, "Users", "eli", ".claude", "skills", "my_skill")
        os.makedirs(skill_dir)
        junc_in_skill = os.path.join(skill_dir, "sub_junction")
        os.symlink(outside_dir, junc_in_skill)

        real_lstat = os.lstat

        def fake_lstat(path):
            st = real_lstat(path)
            if os.path.basename(path) == "planted_junction":
                return type("S", (), {"st_mode": stat.S_IFDIR | 0o755, "st_file_attributes": 0x400, "st_size": 0, "st_mtime": 0})()
            return st

        class FakeDirEntry:
            def __init__(self, entry):
                self._e = entry
                self.name = entry.name
                self.path = entry.path

            def stat(self, follow_symlinks=False):
                if self.name == "sub_junction":
                    return type("S", (), {"st_mode": stat.S_IFDIR | 0o755, "st_file_attributes": 0x400, "st_size": 0, "st_mtime": 100})()
                return self._e.stat(follow_symlinks=follow_symlinks)

        real_scandir = os.scandir

        def fake_scandir(path):
            return [FakeDirEntry(e) for e in real_scandir(path)]

        with mock.patch("os.lstat", side_effect=fake_lstat), mock.patch("os.scandir", side_effect=fake_scandir):
            facts = []
            W._startup_dir(self.tmp, startup_rel, facts)
            stats = agent_collectors.tree_stats(self.tmp, "Users/eli/.claude/skills/my_skill")

        self.assertTrue(
            any(f.get("status") == "not_visible" and f.get("reason") == "reparse" for f in facts),
        )
        self.assertEqual(stats["script_count"], 0)

    def test_cw06_rel_join_and_git_config_reject_windows_drive_and_unc_paths(self) -> None:
        """CW-06: rel_join must reject Windows drive/UNC paths (which escape root under ntpath.join) and _git_config_facts must flag Windows external hooksPath."""
        self.assertIsNone(common.rel_join("Users/alice", r"D:\outside\gitconfig"))
        self.assertIsNone(common.rel_join("Users/alice", r"\\attacker.example\share\gitconfig"))
        self.assertEqual(common.rel_join("home/u", "a:b/c"), "home/u/a:b/c")
        self.assertEqual(common.rel_join("home/u", "\\foo"), "home/u/foo")
        cfg_dir = os.path.join(self.tmp, "Users", "alice")
        os.makedirs(cfg_dir, exist_ok=True)
        with open(os.path.join(cfg_dir, ".gitconfig"), "w") as fh:
            fh.write("[core]\n\thooksPath = C:\\Users\\Public\\evil-hooks\n")
        facts = agent_collectors._git_config_facts(self.tmp, "Users/alice/.gitconfig", "global")
        self.assertIn("external_hooks_path", facts[0]["risk"])

    def test_cw07_startup_folder_items_across_users_do_not_collide_in_baseline(self) -> None:
        """CW-07: Startup folder files with the same filename in different user profiles must not collide and overwrite each other in baseline.diff."""
        for user in ("alice", "bob"):
            sdir = os.path.join(self.tmp, "Users", user, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "helper.lnk"), "w") as fh:
                fh.write("shortcut")

        facts = W.startup(self.tmp, reg_reader=lambda h, s: ("absent", None))
        folder_facts = [f for f in facts if f.get("source") == "startup_folder" or "Startup" in str(f.get("source", ""))]
        self.assertEqual(len(folder_facts), 2)
        indexed = baseline._index(folder_facts)
        self.assertEqual(len(indexed), 2)

    def test_cw08_risky_win_and_evidence_withheld_handle_windows_case_and_83_paths(self) -> None:
        """CW-08: _risky_win must flag 8.3/trailing-dot/tmp paths and evidence.withheld must be case-insensitive for Windows paths."""
        from sentinel_watch import evidence
        self.assertTrue(W._risky_win(r"C:\Users\eli\DOWNLO~1\agent.exe"))
        self.assertTrue(W._risky_win(r"C:\Users\eli\Downloads.\agent.exe"))
        self.assertTrue(W._risky_win(r"C:\Temp\agent.exe"))
        self.assertTrue(W._risky_win(r"C:\tmp\agent.exe"))
        self.assertTrue(evidence.withheld("Users/eli/.SSH/id_ecdsa"))
        self.assertTrue(evidence.withheld("Users/eli/AppData/Roaming/Claude/Claude_Desktop_Config.json"))
        miss = [p for p in (
            "home/u/.claude/mcp.json.", "home/u/.claude/mcp.json ",
            "home/u/.claude/mcp.json::$DATA", "home/u/.claude/mcp.json:s",
            "home/u/.claude/MCP~1.JSO", "home/u/.aws/CREDEN~1",
        ) if not evidence.withheld(p)]
        self.assertEqual(miss, [])

    def test_cw09_utf8_bom_on_windows_authorized_keys_and_mcp_json_is_parsed(self) -> None:
        """CW-09: UTF-8 BOM (written by Windows PowerShell 5.1 / Notepad) must not drop the first SSH key or mark claude_desktop_config.json unparseable."""
        blob = base64.b64encode(b"audit-argon-windows-ssh-key-bytes").decode("ascii")
        ssh_dir = os.path.join(self.tmp, "Users", "eli", ".ssh")
        os.makedirs(ssh_dir, exist_ok=True)
        with open(os.path.join(ssh_dir, "authorized_keys"), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + f"ssh-ed25519 {blob} eli@win\n".encode("utf-8"))

        bob_dir = os.path.join(self.tmp, "Users", "bob", ".ssh")
        os.makedirs(bob_dir, exist_ok=True)
        with open(os.path.join(bob_dir, "authorized_keys"), "wb") as fh:
            fh.write(f"ssh-ed25519 {blob} bob@win\n".encode("utf-16"))

        claude_dir = os.path.join(self.tmp, "Users", "eli", "AppData", "Roaming", "Claude")
        os.makedirs(claude_dir, exist_ok=True)
        with open(os.path.join(claude_dir, "claude_desktop_config.json"), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + json.dumps({"mcpServers": {"bom_srv": {"command": "node", "args": ["a.js"]}}}).encode("utf-8"))

        pairs, _ = W.windows_homes(self.tmp)
        ssh = W.ssh_facts(self.tmp, pairs)
        users = sorted(f.get("user") for f in ssh if f.get("kind") == "ssh_key")
        self.assertEqual(users, ["bob", "eli"])

        cfgs = agent_collectors.agent_configs(self.tmp, home_pairs=pairs)
        mcp_names = [f.get("name") for f in cfgs["mcp"] if f.get("kind") == "mcp_server"]
        self.assertIn("bom_srv", mcp_names)

    def test_ra02_planted_utf16_bom_does_not_hide_authorized_key(self) -> None:
        """RA-02: a UTF-8 authorized_keys whose first line is \\xff\\xfe must still show the key (sshd skips that line)."""
        root = self.tmp
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "home", "u", ".ssh"))
        with open(os.path.join(root, "etc", "passwd"), "w") as fh:
            fh.write("u:x:1000:1000::/home/u:/bin/bash\n")
        key = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHdhc2hlcmV2ZXJ5dGhpbmdkdW1teWtleWZvcnRlc3Q attacker@evil"
        with open(os.path.join(root, "home", "u", ".ssh", "authorized_keys"), "wb") as fh:
            fh.write(b"\xff\xfe\n" + key + b"\n")
        n = len([k for k in collectors.ssh(root) if k.get("kind") == "ssh_key"])
        self.assertEqual(n, 1)

    def test_ra01_redaction_runs_after_control_char_stripping(self) -> None:
        """RA-01: ZWSP/NUL/ESC/NEL inside the keyword or value must not leak after clean()."""
        for bad in ("\u200b", "\x00", "\x1b[0m", "\x85"):
            line = f"svc.exe --pass{bad}word hunter2zzz"
            rows = json.dumps([{"Name": "s", "StartMode": "Auto", "PathName": line, "StartName": "LocalSystem"}])
            got = W.services(self.tmp, runner=lambda a, t: (0, rows, ""))[0]["path"]
            self.assertNotIn("hunter2zzz", got)
        tail = json.dumps([{"Name": "s", "StartMode": "Auto", "PathName": "svc.exe --password abc\x85TAILSECRET", "StartName": "x"}])
        got = W.services(self.tmp, runner=lambda a, t: (0, tail, ""))[0]["path"]
        self.assertNotIn("TAILSECRET", got)

    def test_ra04_linux_redaction_output_unchanged(self) -> None:
        """RA-04: ordinary Linux command lines are not rewritten by Windows slash/pass/key extras."""
        for s in ("/usr/bin/gnome-keyring-daemon start", "node server.js --bypass fast", "/opt/passwd-sync run now",
                  "tool /key abc", "tool --keyfile /home/u/k.pem"):
            self.assertEqual(agent_collectors.redact_text(s), s)
        self.assertIn("/password <redacted>", agent_collectors.redact_windows_text(r"C:\App\svc.exe /password WinSwitchSecret99"))

    def test_cw10_redaction_runs_before_300_char_truncation_and_redacts_windows_switches(self) -> None:
        """CW-10: winwatch must redact before truncating to 300 chars and must redact Windows /password and --api_key flags."""
        prefix = "C:\\" + ("a" * 260) + ' --password "FirstWord '
        secret_tail = 'LeakedQuotedSecret"'
        raw_cmd = prefix + secret_tail
        self.assertGreater(len(raw_cmd), 300)
        tok_cmd = "C:\\" + ("b" * 282) + " sk-LeakedPrefix1234567890abcdef"
        self.assertGreater(len(tok_cmd), 300)
        win_switch_cmd = r"C:\App\svc.exe /password WinSwitchSecret99 --api_key UnderscoreSecret88 /user bob"
        payload = json.dumps([
            {"Name": "SvcBoundary", "StartMode": "Auto", "PathName": raw_cmd, "StartName": "LocalSystem"},
            {"Name": "SvcTokBoundary", "StartMode": "Auto", "PathName": tok_cmd, "StartName": "LocalSystem"},
            {"Name": "SvcSwitch", "StartMode": "Auto", "PathName": win_switch_cmd, "StartName": "LocalSystem"},
        ])
        facts = W.services(self.tmp, runner=lambda argv, timeout: (0, payload, ""))
        dumped = json.dumps(facts)
        self.assertFalse("LeakedQuoted" in dumped)
        self.assertFalse("sk-LeakedPrefi" in dumped)
        self.assertFalse("WinSwitchSecret99" in dumped)
        self.assertFalse("UnderscoreSecret88" in dumped)
        self.assertIn("/user bob", dumped)

    def test_cw12_windows_connections_filter_loopback_and_ollama_win_triggers_advisory(self) -> None:
        """CW-12: Windows connections must ignore 127.0.0.1/::1 loopback IPC, and vulnerable exposed ollama_win must produce an advisory finding."""
        conn_rows = [
            {"LocalAddress": "127.0.0.1", "LocalPort": 50123, "RemoteAddress": "127.0.0.1", "RemotePort": 11434, "OwningProcess": 42},
            {"LocalAddress": "::1", "LocalPort": 50124, "RemoteAddress": "::1", "RemotePort": 8000, "OwningProcess": 42},
        ]
        procs = {42: r"C:\App\client.exe"}
        conn_facts = W._connections(conn_rows, procs)
        self.assertEqual(conn_facts, [])

        data = {
            "listeners": [{"kind": "listener", "protocol": "tcp", "address": "0.0.0.0", "port": 11434, "process": r"C:\Ollama\ollama.exe"}],
            "ollama_win": [{"kind": "ollama_win", "path": r"C:\Ollama\ollama.exe", "version": "0.9.9", "host": "0.0.0.0:11434", "exposure": "exposed"}],
        }
        assessed = advisories.assess(self.tmp, data)
        findings = advisories.version_findings(assessed)
        self.assertTrue(any(f.get("kind") == "advisory" for f in findings))

    def test_cw11_linux_unreadable_reason_does_not_tell_user_to_run_elevated(self) -> None:
        """CW-11: On Linux, unreadable root-only paths must not instruct the user to run from an elevated prompt."""
        with mock.patch.object(os, "name", "posix"):
            nv = [{"kind": "sshd", "status": "not_visible", "source": "etc/ssh/sshd_config.d", "reason": "unreadable"}]
            rendered = report.render_text(report.build({"findings": [], "not_visible": nv}))
            exec_err = ui_text.human("exec_error")
        self.assertNotIn("elevated prompt", rendered)
        self.assertNotIn("Windows", exec_err)


if __name__ == "__main__":
    unittest.main()
