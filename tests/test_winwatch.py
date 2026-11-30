"""Windows read-only beta. Saved command output only. Run: python3 -I tests/test_winwatch.py
(SENTINEL_ROOT points the mutation runner at a mutated copy)."""
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
import sys
sys.path.insert(0, os.path.join(SRC, "src"))

from sentinel_watch import baseline
from sentinel_watch import common
from sentinel_watch import doctor
from sentinel_watch import explain
from sentinel_watch import feed
from sentinel_watch import fixes
from sentinel_watch import knowngood
from sentinel_watch import neighbors
from sentinel_watch import notify
from sentinel_watch import posture
from sentinel_watch import report as Rpt
from sentinel_watch import scan
from sentinel_watch import ui_text as UT
from sentinel_watch import winwatch as W

TOKEN = "sk-" + "FAKE" * 4 + "99"


def dumped(obj):
    return json.dumps(obj)


class WindowsName:
    def __enter__(self):
        self.old = os.name
        os.name = "nt"
        return self

    def __exit__(self, *args):
        os.name = self.old


def write_mode(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)


class TestCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_fake_root_does_not_run_a_command(self):
        def boom(argv, timeout):
            raise AssertionError("runner")
        real = W.default_runner
        W.default_runner = boom
        try:
            facts = W.services(self.tmp)
        finally:
            W.default_runner = real
        self.assertEqual(facts[0]["reason"], "not_this_machine")
        self.assertEqual(facts[0]["status"], "not_visible")

    def test_argv_outside_the_allow_list_is_refused(self):
        called = []
        real = W.ALLOWED

        def run(argv, timeout):
            called.append(1)
            return 0, "[]", ""

        W.ALLOWED = frozenset()
        try:
            facts = W.services(self.tmp, runner=run)
        finally:
            W.ALLOWED = real
        self.assertEqual(called, [])
        self.assertEqual(facts[0]["reason"], "command_refused")

    def test_allowed_programs_are_not_bare_names(self):
        for argv in W.ALLOWED:
            head = argv[0]
            leaf = head.replace("\\", "/").rsplit("/", 1)[-1]
            self.assertNotEqual(head, leaf, head)
            self.assertTrue(head.lower().endswith(".exe"), head)
        self.assertTrue(W.POWERSHELL.lower().endswith("\\system32\\windowspowershell\\v1.0\\powershell.exe"))
        self.assertTrue(W.NETSH.lower().endswith("\\system32\\netsh.exe"))
        self.assertTrue(W.ARP.lower().endswith("\\system32\\arp.exe"))
        self.assertEqual(W._timeout([W.POWERSHELL]), W.PS_TIMEOUT)
        self.assertEqual(W._timeout([W.NETSH]), W.SHORT_TIMEOUT)
        self.assertEqual(W._timeout([W.ARP]), W.SHORT_TIMEOUT)

    def test_poisoned_system_root_is_refused(self):
        real = os.environ.get("SystemRoot")
        try:
            for bad in ("Windows", "\\\\server\\share\\Windows", "", 'C:\\Win"dows'):
                os.environ["SystemRoot"] = bad
                self.assertEqual(W._system_root(), "C:\\Windows", repr(bad))
            os.environ.pop("SystemRoot", None)
            self.assertEqual(W._system_root(), "C:\\Windows")
            os.environ["SystemRoot"] = "D:\\Windows"
            self.assertEqual(W._system_root(), "D:\\Windows")
            os.environ["SystemRoot"] = "C:\\Windows"
            self.assertEqual(W._system_root(), "C:\\Windows")
        finally:
            if real is None:
                os.environ.pop("SystemRoot", None)
            else:
                os.environ["SystemRoot"] = real

    def test_powershell_does_not_bypass_execution_policy(self):
        self.assertNotIn("-ExecutionPolicy", W.PS_ARGV_HEAD)
        self.assertNotIn("Bypass", W.PS_ARGV_HEAD)
        self.assertIn("-NoProfile", W.PS_ARGV_HEAD)
        self.assertIn("-NonInteractive", W.PS_ARGV_HEAD)
        self.assertIn("-Command", W.PS_ARGV_HEAD)
        for argv in W.ALLOWED:
            self.assertNotIn("Bypass", argv)

    def test_runner_does_not_use_a_shell(self):
        seen = {}

        class Done:
            returncode = 0
            stdout = "[]"
            stderr = ""

        def fake_run(argv, **kwargs):
            seen.update(kwargs)
            return Done()

        real = W.subprocess.run
        W.subprocess.run = fake_run
        try:
            W.default_runner(["powershell"], 1)
        finally:
            W.subprocess.run = real
        self.assertIs(seen.get("shell"), False)

    def test_services_parse_and_redact(self):
        payload = json.dumps([{
            "Name": "Spooler", "StartMode": "Auto", "StartName": "LocalSystem",
            "PathName": "C:\\Windows\\spoolsv.exe --token " + TOKEN,
        }])

        def run(argv, timeout):
            return 0, payload, ""

        facts = W.services(self.tmp, runner=run)
        self.assertEqual(facts[0]["name"], "Spooler")
        self.assertEqual(facts[0]["start_mode"], "Auto")
        self.assertEqual(facts[0]["account"], "LocalSystem")
        self.assertFalse(TOKEN in dumped(facts))

    def test_services_bad_json_is_not_visible(self):
        facts = W.services(self.tmp, runner=lambda argv, timeout: (0, "nope", ""))
        self.assertEqual(facts[0]["reason"], "bad_json")

    def test_scheduled_tasks(self):
        payload = json.dumps([{"TaskName": "Nightly", "TaskPath": "\\", "State": "Ready", "UserId": "eli"}])
        facts = W.scheduled_tasks(self.tmp, runner=lambda argv, timeout: (0, payload, ""))
        self.assertEqual((facts[0]["kind"], facts[0]["source"], facts[0]["user"], facts[0]["name"]),
                         ("scheduled", "windows_task", "eli", "Nightly"))

    def test_listener_maps_pid_to_exe(self):
        listen = json.dumps([
            {"LocalAddress": "0.0.0.0", "LocalPort": 11434, "OwningProcess": 40},
            {"LocalAddress": "127.0.0.1", "LocalPort": 22, "OwningProcess": 9},
        ])
        procs = json.dumps([{"ProcessId": 40, "ExecutablePath": "C:\\Ollama\\ollama.exe"}])

        def run(argv, timeout):
            if argv[-1] == W.PROC_COMMAND:
                return 0, procs, ""
            if argv[-1] == W.LISTEN_COMMAND:
                return 0, listen, ""
            return 0, "[]", ""

        listeners, _conns = W.net(self.tmp, runner=run)
        by_port = {row["port"]: row for row in listeners if row.get("status") != "not_visible"}
        self.assertEqual(by_port[11434]["process"], "C:\\Ollama\\ollama.exe")
        self.assertEqual(by_port[22]["process"], "not_visible")

    def test_connection_marks_a_temp_exe(self):
        rows = [{"RemoteAddress": "203.0.113.5", "RemotePort": 443, "OwningProcess": 9}]
        procs = W._procs([{"ProcessId": 9, "ExecutablePath": "C:\\Users\\eli\\AppData\\Local\\Temp\\tool.exe"}])
        facts = W._connections(rows, procs)
        self.assertEqual(facts[0]["ports"], [443])
        self.assertTrue(facts[0]["risky_dir"])
        self.assertIn("tmp", facts[0]["risky_why"])

    def test_own_feed_fetch_is_not_a_new_connection(self):
        """Eli's buddy, 11-01: 34 s after the baseline the page said "Outbound connection from python.exe was not in the
        baseline" = Creakboard fetching its own signed feed. Baseline, then a check right after a feed fetch: 0 findings."""
        me, other = 4242, 5151
        py = "C:\\Program Files\\Creakboard\\venv\\Scripts\\python.exe"
        procs = json.dumps([{"ProcessId": me, "ExecutablePath": py}, {"ProcessId": other, "ExecutablePath": py},
                            {"ProcessId": 77, "ExecutablePath": "C:\\Windows\\System32\\svchost.exe"}])
        page = [{"LocalAddress": "127.0.0.1", "LocalPort": 51234, "OwningProcess": me}]
        before = [{"RemoteAddress": "20.1.2.3", "RemotePort": 443, "OwningProcess": 77}]
        feed_conn = {"RemoteAddress": "104.21.9.9", "RemotePort": 443, "OwningProcess": me}

        def runner(conns, listen):
            def run(argv, timeout):
                if argv[-1] == W.PROC_COMMAND:
                    return 0, procs, ""
                if argv[-1] == W.CONN_COMMAND:
                    return 0, json.dumps(conns), ""
                if argv[-1] == W.LISTEN_COMMAND:
                    return 0, json.dumps(listen), ""
                return 0, "[]", ""
            return run

        old_pid, W._own_pid = W._own_pid, lambda: me
        from sentinel_watch import collectors
        collectors.OWN_LISTENERS.add(("tcp", "127.0.0.1", 51234))
        try:
            l0, c0 = W.net(self.tmp, runner=runner(before, []))                      # baseline: page not open yet
            l1, c1 = W.net(self.tmp, runner=runner(before + [feed_conn], page))      # check: page open, feed just fetched
            from sentinel_watch import connections as C
            self.assertEqual(baseline.diff({"listeners": l0}, {"listeners": l1}), [])
            self.assertEqual(C.compare(c0, c1), [])
            # the same python.exe under ANOTHER process id is still seen: nothing can hide behind Creakboard's interpreter
            _l2, c2 = W.net(self.tmp, runner=runner(before + [dict(feed_conn, OwningProcess=other)], []))
            self.assertEqual([x.get("rule") for x in C.compare(c0, c2)], ["connection_new_program"])
            # a socket of ours on a port the page did NOT register is still a listener
            l3, _c3 = W.net(self.tmp, runner=runner(before, [{"LocalAddress": "0.0.0.0", "LocalPort": 8080, "OwningProcess": me}]))
            self.assertEqual([r["port"] for r in l3], [8080])
            # another program on the page's port is never hidden
            l4, _c4 = W.net(self.tmp, runner=runner(before, [{"LocalAddress": "127.0.0.1", "LocalPort": 51234, "OwningProcess": 77}]))
            self.assertEqual([r["port"] for r in l4], [51234])
        finally:
            W._own_pid = old_pid
            collectors.OWN_LISTENERS.discard(("tcp", "127.0.0.1", 51234))

    def test_users_and_administrators(self):
        users = json.dumps([{"Name": "eli", "Enabled": True}, {"Name": "guest", "Enabled": False}])
        admins = json.dumps([{"Name": "DESKTOP\\eli", "ObjectClass": "User"}])

        def run(argv, timeout):
            if argv[-1] == W.USER_COMMAND:
                return 0, users, ""
            if argv[-1] == W.ADMIN_COMMAND:
                return 0, admins, ""
            return 0, "[]", ""

        facts = W.accounts(self.tmp, runner=run)
        names = {row["name"]: row for row in facts}
        self.assertEqual(names["eli"]["enabled"], "true")
        self.assertEqual(names["guest"]["enabled"], "false")
        self.assertEqual(names["Administrators"]["members"], "DESKTOP\\eli")

    def test_wifi_names_only(self):
        text = "\n".join([
            "    All User Profile     : Cafe",
            "    Key Content            : not-the-profile-name",
            "    All User Profile     : Lab",
        ])
        facts = W.wifi(self.tmp, runner=lambda argv, timeout: (0, text, ""))
        self.assertEqual([row["name"] for row in facts], ["Cafe", "Lab"])
        self.assertFalse(any(row.get("name") == "not-the-profile-name" for row in facts))

    def test_wifi_locale_fixtures_yield_profile_names(self):
        here = Path(SRC) / "tests" / "fixtures" / "winwatch"
        for name in (
            "netsh_wlan_profiles_en.txt",
            "netsh_wlan_profiles_fr.txt",
            "netsh_wlan_profiles_de.txt",
            "netsh_wlan_profiles_es.txt",
            "netsh_wlan_profiles_it.txt",
            "netsh_wlan_profiles_ja.txt",
        ):
            text = (here / name).read_text(encoding="utf-8")
            facts = W.wifi(self.tmp, runner=lambda argv, timeout, t=text: (0, t, ""))
            got = [row.get("name") for row in facts if row.get("status") != "not_visible"]
            self.assertEqual(got, ["Cafe", "Lab"], name)
        es = (here / "netsh_wlan_profiles_es.txt").read_text(encoding="utf-8")
        it = (here / "netsh_wlan_profiles_it.txt").read_text(encoding="utf-8")
        ja = (here / "netsh_wlan_profiles_ja.txt").read_text(encoding="utf-8")
        self.assertTrue(es.lstrip().startswith("# Constructed sample, not captured"), "es")
        self.assertTrue(it.lstrip().startswith("# Constructed sample, not captured"), "it")
        self.assertTrue(ja.lstrip().startswith("# Constructed sample, not captured"), "ja")

    def test_wifi_english_none_is_empty_not_unparsed(self):
        here = Path(SRC) / "tests" / "fixtures" / "winwatch"
        text = (here / "netsh_wlan_profiles_en_none.txt").read_text(encoding="utf-8")
        facts = W.wifi(self.tmp, runner=lambda argv, timeout: (0, text, ""))
        self.assertEqual(facts, [])

    def test_wifi_unparsed_output_is_not_visible(self):
        text = "\n".join([
            "Profiles on interface Wi-Fi:",
            "    Key Content            : not-a-profile",
            "    Key Index              : 1",
        ])
        facts = W.wifi(self.tmp, runner=lambda argv, timeout: (0, text, ""))
        self.assertTrue(facts)
        self.assertEqual(facts[0]["status"], "not_visible")
        self.assertEqual(facts[0]["reason"], "unparsed_output")
        self.assertEqual(W.wifi(self.tmp, runner=lambda argv, timeout: (0, "", "")), [])
        header_only = "Profiles on interface Wi-Fi:\nUser profiles\n-------------\n    <None>\n"
        self.assertEqual(W.wifi(self.tmp, runner=lambda argv, timeout: (0, header_only, "")), [])

    def test_wifi_argv_that_asks_for_a_key_is_refused(self):
        bad = (W.NETSH, "wlan", "show", "profiles", "key=clear")
        called = []
        real_argv, real_allowed = W.WIFI_ARGV, W.ALLOWED
        W.WIFI_ARGV = bad
        W.ALLOWED = frozenset(set(W.ALLOWED) | {bad})

        def run(argv, timeout):
            called.append(tuple(argv))
            return 0, "", ""

        try:
            facts = W.wifi(self.tmp, runner=run)
        finally:
            W.WIFI_ARGV = real_argv
            W.ALLOWED = real_allowed
        self.assertEqual(called, [])
        self.assertEqual(facts[0]["reason"], "command_refused")

    def test_arp_keeps_a_mac_and_drops_a_bad_one(self):
        text = "\n".join([
            "Interface: 192.0.2.10 --- 0x4",
            "  192.0.2.1             aa-bb-cc-dd-ee-ff     dynamic",
            "  192.0.2.9             incomplete            dynamic",
            "  192.0.2.255           ff-ff-ff-ff-ff-ff     static",
        ])
        facts = W.parse_arp(text)
        self.assertEqual([(row["ip"], row["mac"]) for row in facts], [("192.0.2.1", "aa:bb:cc:dd:ee:ff")])

    def test_arp_fact_compares_as_a_neighbor(self):
        old = [{"kind": "neighbor", "status": "ok", "dev": "arp", "ip": "192.0.2.1", "mac": "aa:bb:cc:dd:ee:01", "state": "dynamic"}]
        new = [{"kind": "neighbor", "status": "ok", "dev": "arp", "ip": "192.0.2.1", "mac": "aa:bb:cc:dd:ee:02", "state": "dynamic"}]
        changes = neighbors.compare(old, new)
        self.assertEqual(changes[0]["rule"], "neighbor_ip_mac_changed")

    def test_ollama_host_on_every_interface_is_exposed(self):
        payload = json.dumps({
            "Rows": [{"Path": "C:\\Ollama\\ollama.exe", "Version": "0.9.9"}],
            "Host": "0.0.0.0:11434",
        })
        listeners = [{"kind": "listener", "protocol": "tcp", "address": "0.0.0.0", "port": 11434, "process": "ollama.exe"}]
        facts = W.ollama(self.tmp, runner=lambda argv, timeout: (0, payload, ""), listeners=listeners)
        self.assertEqual(facts[0]["version"], "0.9.9")
        self.assertEqual(facts[0]["exposure"], "exposed")

    def test_ollama_missing_is_not_visible(self):
        payload = json.dumps({"Rows": [], "Host": ""})
        facts = W.ollama(self.tmp, runner=lambda argv, timeout: (0, payload, ""))
        self.assertEqual(facts[0]["reason"], "ollama_not_found")
        self.assertEqual(facts[0]["status"], "not_visible")

    def test_startup_value_is_redacted_and_other_hives_refused(self):
        def reader(hive, subkey):
            if subkey.endswith("RunOnce"):
                return "absent", None
            return "ok", {"Desk": "C:\\app.exe --token " + TOKEN}

        facts = W.startup(self.tmp, reg_reader=reader)
        names = [row.get("name") for row in facts if row.get("status") != "not_visible"]
        self.assertIn("Desk", names)
        self.assertFalse(TOKEN in dumped(facts))
        self.assertEqual(W.default_reg_reader("HKCU", "Software\\Nope"), ("not_visible", "hive_refused"))

    def test_startup_reads_wow64_policies_and_winlogon_only(self):
        extra = (
            ("HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
            ("HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            ("HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
            ("HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"),
            W.WINLOGON,
        )
        for key in extra:
            self.assertIn(key, W.RUN_KEYS)
            self.assertEqual(W.default_reg_reader(*key)[1], "winreg_unavailable")
        self.assertEqual(W.default_reg_reader("HKLM", "Software\\Nope"), ("not_visible", "hive_refused"))

        def reader(hive, subkey):
            if (hive, subkey) == W.WINLOGON:
                return "ok", {"Shell": "explorer.exe", "Userinit": "userinit.exe", "LegalNoticeCaption": "drop-me"}
            if subkey.endswith("Policies\\Explorer\\Run"):
                return "ok", {"PolicyApp": "C:\\policy.exe"}
            if "WOW6432Node" in subkey and subkey.endswith("\\Run"):
                return "ok", {"WowApp": "C:\\wow.exe"}
            return "absent", None

        facts = W.startup(self.tmp, reg_reader=reader)
        names = {row.get("name") for row in facts if row.get("status") != "not_visible"}
        self.assertIn("Shell", names)
        self.assertIn("Userinit", names)
        self.assertIn("PolicyApp", names)
        self.assertIn("WowApp", names)
        self.assertNotIn("LegalNoticeCaption", names)

    def test_winlogon_reader_asks_for_named_values_only(self):
        store = {
            W.WINLOGON[1]: {
                "Shell": "explorer.exe",
                "Userinit": "C:\\Windows\\system32\\userinit.exe",
                "DefaultPassword": TOKEN,
            }
        }
        queried = []
        enummed = []

        class FakeWinreg:
            HKEY_CURRENT_USER = 1
            HKEY_LOCAL_MACHINE = 2
            KEY_READ = 0x20019

            @staticmethod
            def OpenKey(root, subkey, reserved=0, access=0):
                if subkey not in store:
                    raise FileNotFoundError
                return subkey

            @staticmethod
            def CloseKey(key):
                return None

            @staticmethod
            def EnumValue(key, index):
                enummed.append((key, index))
                items = list(store[key].items())
                if index >= len(items):
                    raise OSError("no more")
                value_name, value = items[index]
                return value_name, value, 1

            @staticmethod
            def QueryValueEx(key, name):
                queried.append(name)
                values = store[key]
                if name not in values:
                    raise FileNotFoundError
                return values[name], 1

        old = sys.modules.get("winreg")
        sys.modules["winreg"] = FakeWinreg
        try:
            with WindowsName():
                status, found = W.default_reg_reader(*W.WINLOGON)
        finally:
            if old is None:
                sys.modules.pop("winreg", None)
            else:
                sys.modules["winreg"] = old
        self.assertEqual(status, "ok")
        self.assertEqual(found.get("Shell"), "explorer.exe")
        self.assertIn("Userinit", found)
        blob = dumped((status, found))
        self.assertFalse(TOKEN in blob)
        self.assertEqual(enummed, [])
        self.assertEqual(queried, list(W.WINLOGON_NAMES))

    def test_startup_folder_records_the_file_name(self):
        folder = os.path.join(self.tmp, "Users", "eli", "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
        os.makedirs(folder)
        with open(os.path.join(folder, "tray.lnk"), "w") as handle:
            handle.write("not read")
        facts = W.startup(self.tmp, reg_reader=lambda hive, subkey: ("absent", None))
        names = [row.get("name") for row in facts if row.get("source") == "startup_folder"]
        self.assertIn("tray.lnk", names)

    def test_ssh_key_stores_a_fingerprint(self):
        import base64
        # 0.6.6: the blob must be key-shaped (type inside matches the line), as OpenSSH requires
        blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"E" * 32).decode()
        home = os.path.join(self.tmp, "Users", "eli", ".ssh")
        os.makedirs(home)
        with open(os.path.join(home, "authorized_keys"), "w") as handle:
            handle.write(f"ssh-ed25519 {blob} eli\n")
        pairs, _gaps = W.windows_homes(self.tmp)
        facts = W.ssh_facts(self.tmp, pairs)
        self.assertEqual(facts[0]["user"], "eli")
        self.assertTrue(str(facts[0]["fingerprint"]).startswith("SHA256:"))
        self.assertFalse(blob in dumped(facts))

    def test_homes_skip_public_and_a_junction(self):
        os.makedirs(os.path.join(self.tmp, "Users", "Public"))
        os.makedirs(os.path.join(self.tmp, "Users", "Eli"))
        real = common.os.lstat

        def fake(path):
            st = real(path)
            if os.path.basename(path) == "Eli":
                return type("S", (), {"st_mode": stat.S_IFDIR, "st_file_attributes": 0x400, "st_size": 0})()
            return st

        common.os.lstat = fake
        try:
            pairs, gaps = W.windows_homes(self.tmp)
        finally:
            common.os.lstat = real
        self.assertEqual(pairs, [])
        self.assertEqual(gaps[0]["reason"], "reparse")

    def test_agent_config_under_appdata(self):
        folder = os.path.join(self.tmp, "Users", "eli", "AppData", "Roaming", "Claude")
        os.makedirs(folder)
        with open(os.path.join(folder, "claude_desktop_config.json"), "w") as handle:
            json.dump({"mcpServers": {"desk": {"command": "node", "args": ["c.js"]}}}, handle)
        got = W.collect(self.tmp, runner=lambda argv, timeout: (0, "[]", ""), reg_reader=lambda hive, subkey: ("absent", None), agents=True)
        names = [row.get("name") for row in got["mcp"] if row.get("kind") == "mcp_server"]
        self.assertIn("desk", names)

    def test_item_cap_is_said(self):
        rows = [{"Name": f"svc{i}", "StartMode": "Auto", "PathName": "C:\\a.exe", "StartName": "LocalSystem"} for i in range(W.CAP + 1)]
        facts = W.services(self.tmp, runner=lambda argv, timeout: (0, json.dumps(rows), ""))
        self.assertTrue(any(row.get("reason") == "item_cap" for row in facts))
        self.assertEqual(len([row for row in facts if row.get("status") != "not_visible"]), W.CAP)


class TestPlatform(unittest.TestCase):
    def test_walk_refuses_a_reparse_point(self):
        root = tempfile.mkdtemp()
        os.mkdir(os.path.join(root, "junction"))
        real = common.os.lstat

        def fake(path):
            if os.path.basename(path) == "junction":
                return type("S", (), {"st_mode": stat.S_IFDIR, "st_file_attributes": 0x400, "st_size": 0})()
            return real(path)

        common.os.lstat = fake
        try:
            status, reason, _st = common._walk(root, "junction")
        finally:
            common.os.lstat = real
        self.assertEqual((status, reason), ("not_visible", "reparse"))

    def test_is_reparse_on_a_plain_file_is_false(self):
        self.assertFalse(common.is_reparse(type("S", (), {"st_mode": stat.S_IFREG, "st_size": 1})()))
        self.assertTrue(common.is_reparse(type("S", (), {"st_mode": stat.S_IFDIR, "st_file_attributes": 0x400})()))

    def test_doctor_says_mode_bits_are_not_checked(self):
        def boom():
            raise AssertionError("euid")
        real = os.geteuid
        os.geteuid = boom
        try:
            folder = tempfile.mkdtemp()
            result = doctor.run(folder, known_good=os.path.join(folder, "kg.json"),
                                notify_config=os.path.join(folder, "notify.json"),
                                unit_dir=os.path.join(folder, "units"), platform="nt")
        finally:
            os.geteuid = real
        details = {row["name"]: row["detail"] for row in result["checks"]}
        self.assertIn("mode bits are not checked", details["state_dir"])
        self.assertIn("does not read ACLs", details["state_dir"])
        self.assertIn("no user-id check", details["not_root"])
        self.assertIn("elevated prompt", details["windows_read"])
        self.assertIn("does not change the registry or services", details["windows_read"])

    def test_notify_ignores_mode_bits(self):
        path = os.path.join(tempfile.mkdtemp(), "notify.json")
        write_mode(path, "hello\n", 0o644)
        with WindowsName():
            text = notify._read_small(path, 100)
        self.assertEqual(text, "hello\n")

    def test_feed_setting_ignores_mode_bits(self):
        path = os.path.join(tempfile.mkdtemp(), "config.json")
        write_mode(path, '{"update_check": false}\n', 0o644)
        with WindowsName():
            value, status = feed.load_setting(path)
        self.assertEqual((value, status), (False, "ok"))

    def test_feed_save_ignores_mode_bits(self):
        path = os.path.join(tempfile.mkdtemp(), "config.json")
        write_mode(path, '{"kept": true}\n', 0o644)

        def boom():
            raise AssertionError("euid")

        real = os.geteuid
        os.geteuid = boom
        try:
            with WindowsName():
                status = feed.save_setting(path, True)
        finally:
            os.geteuid = real
        self.assertEqual(status, "ok")

    def test_posture_config_ignores_mode_bits(self):
        path = os.path.join(tempfile.mkdtemp(), "config.json")
        write_mode(path, '{"posture": false}\n', 0o644)
        with WindowsName():
            value, status = posture.load_config(path)
        self.assertEqual((value, status), (False, "ok"))

    def test_explain_config_ignores_mode_bits(self):
        path = os.path.join(tempfile.mkdtemp(), "config.json")
        write_mode(path, '{"explain": {"url": "http://127.0.0.1:9", "model": "llama"}}\n', 0o644)
        with WindowsName():
            _cfg, status = explain.load_config(path)
        self.assertEqual(status, "ok")

    def test_known_good_ignores_mode_bits_and_refuses_a_reparse(self):
        path = os.path.join(tempfile.mkdtemp(), "known_good.json")
        # 0666 is writable by others. The posix branch refuses that. Mode bits are not a check here.
        write_mode(path, '{"version": 1, "accepted": []}\n', 0o666)
        with WindowsName():
            _rows, info = knowngood.load(path)
        self.assertEqual(info["status"], "ok")
        link = os.path.join(tempfile.mkdtemp(), "known_good.json")
        os.symlink(path, link)
        with WindowsName():
            _rows, info = knowngood.load(link)
        self.assertEqual(info.get("reason"), "not_regular_file")

    def test_fix_refuses_on_windows(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = fixes.cli(self_tmp(), self_tmp(), platform="nt")
        text = buf.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("does not run on Windows", text)
        self.assertNotIn("safe", text.lower())
        self.assertNotIn("secure", text.lower())
        self.assertNotIn("protected", text.lower())

    def test_every_winwatch_reason_has_a_human_sentence(self):
        required = (
            "unparsed_output", "reparse", "command_missing", "timeout", "exec_error",
            "not_this_machine", "winreg_unavailable", "hive_refused", "unreadable", "item_cap",
        )
        for reason in required:
            self.assertIn(reason, W.NV_REASONS, reason)
        for reason in sorted(W.NV_REASONS):
            text = UT.human(reason)
            self.assertNotEqual(text, reason.replace("_", " "), reason)
            self.assertIn(".", text, reason)
            self.assertGreater(len(text.split()), 4, reason)
        nv = [{"kind": "startup", "status": "not_visible", "source": "HKLM\\Run", "reason": "unreadable"}]
        shown = Rpt.render_text(Rpt.build({"findings": [], "not_visible": nv}))
        self.assertIn(UT.human("unreadable"), shown)
        with WindowsName():
            shown_win = Rpt.render_text(Rpt.build({"findings": [], "not_visible": nv}))
            self.assertIn("elevated prompt", shown_win)
            self.assertIn(UT.human("unreadable"), shown_win)
        explained = explain.attach(Rpt.build({"findings": [], "not_visible": nv}),
                                   {"url": "http://127.0.0.1:9", "model": "x"})
        self.assertIn(UT.human("unreadable"), Rpt.render_text(explained))

    def test_readme_windows_section(self):
        text = (Path(SRC) / "README.md").read_text()
        self.assertIn("Creakboard does not change the registry, services, scheduled tasks, files, or Wi-Fi.", text)
        self.assertIn("WOW6432Node", text)
        self.assertIn("Policies\\Explorer\\Run", text)
        self.assertIn("Winlogon", text)
        self.assertIn("Shell", text)
        self.assertIn("Userinit", text)
        self.assertIn("Wi-Fi profile names", text)
        self.assertIn("Run from an elevated prompt to read those", text)
        self.assertIn("UDP sockets", text)
        self.assertIn("Shortcut targets are not opened", text)

    def test_windows_state_paths(self):
        state, config = scan.windows_paths("nt", {
            "LOCALAPPDATA": "C:\\Users\\eli\\AppData\\Local",
            "APPDATA": "C:\\Users\\eli\\AppData\\Roaming",
        })
        self.assertEqual(state, os.path.join("C:\\Users\\eli\\AppData\\Local", "Creakboard"))
        self.assertEqual(config, os.path.join("C:\\Users\\eli\\AppData\\Roaming", "Creakboard"))
        self.assertEqual(scan.windows_paths("posix", {"LOCALAPPDATA": "X"}), (scan.DEFAULT_STATE, scan.DEFAULT_CONFIG))

    def test_windows_drive_root_is_this_machine(self):
        self.assertTrue(scan._is_real_root("/", platform="nt"))
        self.assertFalse(scan._is_real_root(tempfile.mkdtemp(), platform="nt"))
        self.assertTrue(scan._is_real_root("/"))
        self.assertFalse(scan._is_real_root(tempfile.mkdtemp()))

    def test_new_facts_do_not_collapse(self):
        services = [
            {"kind": "win_service", "name": "A", "start_mode": "Auto", "path": "a", "account": "LocalSystem"},
            {"kind": "win_service", "name": "B", "start_mode": "Manual", "path": "b", "account": "LocalSystem"},
        ]
        startup = [
            {"kind": "startup", "source": "HKLM", "name": "One", "value": "a"},
            {"kind": "startup", "source": "HKLM", "name": "Two", "value": "b"},
        ]
        wifi = [{"kind": "wifi_profile", "name": "Cafe"}, {"kind": "wifi_profile", "name": "Lab"}]
        ollama = [
            {"kind": "ollama_win", "path": "C:\\a\\ollama.exe", "version": "0.1.0", "host": "", "exposure": "not_visible"},
            {"kind": "ollama_win", "path": "C:\\b\\ollama.exe", "version": "0.1.0", "host": "", "exposure": "not_visible"},
        ]
        found = baseline.diff({}, {"services": services, "startup": startup, "wifi": wifi, "ollama_win": ollama})
        titles = [row["title"] for row in found]
        self.assertEqual(len(titles), 8)

    def test_apply_windows_is_a_no_op_off_windows(self):
        data = {"services": [{"kind": "marker"}]}

        def boom(argv, timeout):
            raise AssertionError("runner")

        scan._apply_windows(data, tempfile.mkdtemp(), platform="posix", runner=boom)
        self.assertEqual(data, {"services": [{"kind": "marker"}]})

    def test_apply_windows_merges_service_facts(self):
        payload = json.dumps([{"Name": "Spooler", "StartMode": "Auto", "PathName": "C:\\spool.exe", "StartName": "LocalSystem"}])

        def run(argv, timeout):
            if argv[-1] == W.SVC_COMMAND:
                return 0, payload, ""
            if argv[-1] == W.OLLAMA_COMMAND:
                return 0, '{"Rows":[],"Host":""}', ""
            return 0, "[]", ""

        data = {}
        scan._apply_windows(data, tempfile.mkdtemp(), platform="nt", runner=run,
                            reg_reader=lambda hive, subkey: ("absent", None), agents=False)
        self.assertEqual(data["services"][0]["name"], "Spooler")
        self.assertNotIn("mcp", data)


FIX = Path(__file__).resolve().parent / "fixtures" / "winwatch"


def fixture(name):
    return (FIX / name).read_text(encoding="utf-8")


class TestWindowsPosture(unittest.TestCase):
    """11-02, a real Windows first run: the network section listed firewalld/ufw/nftables, nmcli and bluetoothctl as
    'not installed' and counted 11 places it could not look. Windows now reads Windows' own answers, read-only."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def runner(self, posture_out=None, wlan_out=None, posture_rc=0, wlan_rc=0, seen=None, boom=None):
        posture_out = fixture("posture_win_ok.json") if posture_out is None else posture_out
        wlan_out = fixture("netsh_wlan_interfaces_en.txt") if wlan_out is None else wlan_out

        def run(argv, timeout):
            if seen is not None:
                seen.append(tuple(argv))
            if boom is not None:
                raise boom
            if tuple(argv) == W._ps(W.POSTURE_COMMAND):
                return posture_rc, posture_out, ""
            if tuple(argv) == W.WLAN_IF_ARGV:
                return wlan_rc, wlan_out, ""
            raise AssertionError(f"unexpected command {argv}")
        return run

    def facts(self, **kw):
        return {f["check"]: f for f in posture.collect(self.tmp, runner=self.runner(**kw), platform="nt")}

    def test_reads_windows_and_never_runs_a_linux_tool(self):
        seen = []
        got = {f["check"]: f for f in posture.collect(self.tmp, runner=self.runner(seen=seen), platform="nt")}
        self.assertEqual(sorted(got), sorted(c for _p, c in posture.WIN_CHECKS))
        self.assertTrue(all(a in W.ALLOWED for a in seen) and len(seen) == 2, seen)
        self.assertFalse(any(os.path.basename(a[0]) in ("ip", "systemctl", "nmcli", "bluetoothctl", "resolvectl") for a in seen))
        gw = got["gateway"]["routes"][0]
        self.assertEqual((gw["gateway"], gw["dev"], gw["mac"], gw["mac_status"], gw["operstate"]),
                         ("192.168.1.1", "Wi-Fi", "a4:2b:b0:11:22:33", "ok", "up"))
        self.assertEqual(got["dns"]["resolvers"], ["192.168.1.1", "1.1.1.1"])
        self.assertEqual(got["tunnels"]["interfaces"], [{"name": "Tailscale", "state": "up"}])
        for p in ("domain", "private", "public"):
            self.assertEqual(got["firewall_win_" + p]["state"], "active")
        w = got["wifi_active"]
        self.assertEqual((w["state"], w["ssid"], w["bssid"], w["security"], w["security_rank"], w["band"], w["channel"]),
                         ("connected", "HomeNet", "a4:2b:b0:44:55:66", "WPA2", 3, "5GHz", 36))
        self.assertTrue(all(f["status"] == "ok" for f in got.values()))

    def test_the_changes_an_attacker_makes_are_findings(self):
        base = posture.collect(self.tmp, runner=self.runner(), platform="nt")
        same = posture.compare(base, posture.collect(self.tmp, runner=self.runner(), platform="nt"))
        self.assertEqual(sorted(same["parts"]), ["wifi", "wired"])
        self.assertEqual(same["not_applicable"], ["bluetooth"])
        self.assertEqual({p["verdict"] for p in same["parts"].values()}, {"unchanged"})
        bad = json.loads(fixture("posture_win_ok.json").lstrip("\ufeff"))
        bad["Firewall"][2]["Enabled"] = "False"
        bad["Dns"][0]["ServerAddresses"] = ["203.0.113.66"]
        bad["Neigh"][0]["LinkLayerAddress"] = "DE-AD-BE-EF-00-01"
        cmp = posture.compare(base, posture.collect(self.tmp, runner=self.runner(posture_out=json.dumps(bad)), platform="nt"))
        rules = sorted(c["rule"] for c in cmp["changes"])
        self.assertEqual(rules, ["dns_changed", "firewall_inactive", "gateway_mac_changed"])
        f = [posture.to_finding(c) for c in cmp["changes"] if c["rule"] == "firewall_inactive"][0]
        self.assertIn("Windows Firewall (Public networks)", f["title"])

    def test_a_missing_or_failing_tool_is_not_visible_never_an_exception(self):
        for kw, want in ((dict(boom=FileNotFoundError("x")), "command_missing"), (dict(posture_rc=1), "command_failed"),
                         (dict(posture_out="not json"), "unparsable_output"), (dict(posture_out="[]"), "unparsable_output")):
            got = self.facts(**kw)
            wired = [f for f in got.values() if f["part"] == "wired"]
            self.assertEqual(len(wired), 6)
            self.assertEqual({(f["status"], f["reason"]) for f in wired}, {("not_visible", want)}, kw)
        part = json.loads(fixture("posture_win_ok.json").lstrip("\ufeff"))
        part["Errors"] = ["Firewall"]
        got = self.facts(posture_out=json.dumps(part))
        self.assertEqual(got["firewall_win_public"]["reason"], "command_failed")
        self.assertEqual(got["gateway"]["status"], "ok")

    def test_wifi_none_and_other_languages(self):
        self.assertEqual(self.facts(wlan_out=fixture("netsh_wlan_interfaces_none.txt"), wlan_rc=1)["wifi_active"]["state"], "no_wifi_device")
        fr = self.facts(wlan_out=fixture("netsh_wlan_interfaces_fr.txt"))["wifi_active"]
        self.assertEqual((fr["status"], fr["reason"]), ("not_visible", "unrecognised_output"))
        opened = fixture("netsh_wlan_interfaces_en.txt").replace("WPA2-Personal", "Open")
        self.assertEqual(self.facts(wlan_out=opened)["wifi_active"]["security_rank"], 0)

    def test_not_on_the_live_machine_runs_nothing(self):
        got = posture.collect(self.tmp, runner=None, platform="nt")
        self.assertEqual({f["reason"] for f in got}, {"not_this_machine"})

    def test_bluetooth_is_left_out_not_counted(self):
        from sentinel_watch import ui as U
        base = posture.collect(self.tmp, runner=self.runner(), platform="nt")
        cmp = posture.compare(base, base)
        p = Rpt._posture(scan._posture_status("on", "", "", cmp))
        self.assertEqual(p["not_applicable"], ["bluetooth"])
        view = U._posture_view(p)
        self.assertEqual([x["part"] for x in view["parts"]], ["wired", "wifi"])
        text = "\n".join(Rpt._posture_text(p))
        self.assertIn("Bluetooth: not checked on this operating system", text)
        self.assertNotIn("not_visible", text)
        self.assertNotIn("firewalld", json.dumps(view))

    def test_posture_script_parses_in_powershell(self):
        import shutil, subprocess
        pwsh = shutil.which("pwsh")
        if not pwsh:
            self.skipTest("pwsh not installed")
        code = ("$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($env:CB_SCRIPT,[ref]$t,[ref]$e);"
                "if($e.Count){$e|%{$_.Message};exit 1}")
        r = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True, text=True,
                           env=dict(os.environ, CB_SCRIPT=W.POSTURE_COMMAND), timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class TestWindowsWording(unittest.TestCase):
    def test_the_live_windows_machine_is_the_live_machine(self):
        """os.path.abspath('/') is 'C:\\' on Windows; that root used to read as 'not this machine' (Run without --root)."""
        from sentinel_watch import advisories as A
        old = A.os.path.abspath
        A.os.path.abspath = lambda p: "C:\\"
        try:
            self.assertTrue(A._real_root("/"))
        finally:
            A.os.path.abspath = old

    def test_no_linux_package_tool_is_started_on_windows(self):
        from sentinel_watch import advisories as A
        old = A.subprocess.run
        A.subprocess.run = lambda *a, **k: (_ for _ in ()).throw(AssertionError("started " + str(a[0])))
        try:
            with WindowsName():
                for tool, flag in A.PKG_TOOLS:
                    argv = [tool, flag, A.DPKG_FMT, "php"] if tool == "dpkg-query" else [tool, flag, "php"]
                    self.assertEqual(A._exec("/", None, argv)[0], "command_missing")
        finally:
            A.subprocess.run = old

    def test_not_installed_reads_as_nothing_to_check(self):
        from sentinel_watch import ui as U
        v = U._advisories_view({"products": [{"product": "php", "phrase": "not_visible", "verdict": "not_visible", "reason": "not_installed"}]})
        self.assertEqual(v["products"][0]["text"], "Not installed on this computer, nothing to check.")


def self_tmp():
    return tempfile.mkdtemp()


if __name__ == "__main__":
    unittest.main()
