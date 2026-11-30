"""creakboard fix: every October 2026 remedy, backup/undo, and the refusal paths.

Fixtures and an injected runner only. No real package manager, no service, no network.
Run: python3 -I tests/test_fixes.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)
"""
import contextlib, io, json, os, stat, subprocess, sys, tempfile, time, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import advisories as A  # noqa: E402
from sentinel_watch import baseline  # noqa: E402
from sentinel_watch import collectors  # noqa: E402
from sentinel_watch import fixes as F  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402

BANNED = ("safe", "clean", "protected", "not compromised")
HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def touch(root, rel, data=b"x"):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    return path


def listen(root, addr="00000000", port=11434):
    line = f"   0: {addr}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 111 1 0000000000000000 100 0 0 10 0\n"
    touch(root, "proc/net/tcp", HDR + line)


def snap(root, state):
    data = collectors.collect(root)
    data["advisory_files"] = A.collect_files(root)
    baseline.write(data, state)


class Box:
    """Query and update double. Missing managers raise FileNotFoundError, which the advisory code already treats as absent."""

    def __init__(self, versions=None, tools=("pacman",)):
        self.ver = dict(versions or {})
        self.tools = set(tools)
        self.calls = []
        self.next = {}
        self.garbage = False
        self.fail_update = False
        self.on_restart = None
        self.saw_update_file = None
        self.update_file_existed = None

    def __call__(self, argv, timeout):
        argv = list(argv)
        self.calls.append(argv)
        if argv[:3] == ["pacman", "-S", "--noconfirm"] and self.saw_update_file is not None:
            self.update_file_existed = os.path.isfile(self.saw_update_file)
            if self.fail_update:
                return 1, "", "fail"
        if argv[0] in ("pacman", "dpkg-query", "rpm") and argv[0] not in self.tools and argv[1] in ("-Q", "-W", "-q"):
            raise FileNotFoundError(argv[0])
        if argv[:2] == ["pacman", "-Q"]:
            return self._query(argv[2])
        if argv[:2] == ["dpkg-query", "-W"]:
            rc, out, err = self._query(argv[-1])
            return rc, ("installed " + out.split(" ", 1)[1]) if rc == 0 and " " in out else out, err
        if argv[:2] == ["rpm", "-q"]:
            return self._query(argv[2])
        if argv[:3] == ["pacman", "-S", "--noconfirm"]:
            return self._pacman(argv[3])
        if argv[:3] == ["apt-get", "install", "-y"]:
            return self._apt(argv)
        if argv[0] == "dnf" and argv[1] in ("upgrade", "downgrade"):
            return self._dnf(argv)
        if argv[0] == "systemctl":
            if self.on_restart and "restart" in argv:
                self.on_restart(argv)
            return 0, "", ""
        if argv[-2:] == ["-n", "-v"]:
            return 0, "PHP 8.4.26 (cli)\n", ""
        raise FileNotFoundError(argv[0])

    def _query(self, pkg):
        if self.garbage and pkg in self.next:
            return 0, "nope\n", ""
        if pkg not in self.ver:
            return 1, "", "not found"
        return 0, f"{pkg} {self.ver[pkg]}-1\n", ""

    def _pacman(self, token):
        pkg, sep, ver = token.partition("=")
        if sep:
            self.ver[pkg] = ver
        else:
            self.ver[pkg] = self.next.get(pkg, "0.35.0" if pkg == "ollama" else "8.4.27")
            self.next[pkg] = self.ver[pkg]
        return 0, "", ""

    def _apt(self, argv):
        if "--only-upgrade" in argv:
            pkg = argv[-1]
            self.ver[pkg] = self.next.get(pkg, "0.35.0")
            self.next[pkg] = self.ver[pkg]
        else:
            pkg, ver = argv[-1].split("=", 1)
            self.ver[pkg] = ver
        return 0, "", ""

    def _dnf(self, argv):
        if argv[1] == "upgrade":
            pkg = argv[-1]
            self.ver[pkg] = self.next.get(pkg, "0.35.0")
            self.next[pkg] = self.ver[pkg]
        else:
            pkg, ver = F._split_dnf(argv[-1])
            if not pkg:
                return 1, "", "bad version"
            self.ver[pkg] = ver
        return 0, "", ""


class FixCase(unittest.TestCase):
    def setUp(self):
        self._euid, self._runner, self._arunner, self._now = F.EUID, F.RUNNER, A.RUNNER, F.NOW
        F.EUID, F.RUNNER, A.RUNNER, F.NOW = 0, None, None, "2026-10-21T22:00:00-0500"
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.root)

    def tearDown(self):
        F.EUID, F.RUNNER, A.RUNNER, F.NOW = self._euid, self._runner, self._arunner, self._now
        self.tmp.cleanup()

    def use(self, box):
        F.RUNNER = A.RUNNER = box
        return box

    def offers(self):
        return F.list_offers(self.root, self.state)

    def one(self, prefix):
        rows = [offer for offer in self.offers() if offer["id"] == prefix or offer["id"].startswith(prefix + "-")]
        self.assertEqual(len(rows), 1, [offer["id"] for offer in self.offers()])
        return rows[0]

    def cli(self, *args, **kw):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            code = F.cli(self.root, self.state, *args, **kw)
        text = buf.getvalue()
        for word in BANNED:
            self.assertNotIn(word, text)
            self.assertNotIn(word, err.getvalue())
        return code, text, err.getvalue()

    def unit(self, rel="etc/systemd/system/ollama.service", body="[Service]\nExecStart=/usr/bin/ollama serve\n"):
        touch(self.root, rel, body)


class TestPreviewAndRefusals(FixCase):
    def test_preview_lists_the_package_update_and_does_not_call_the_fix_runner(self):
        self.unit()
        query = Box({"ollama": "0.32.14"})
        trap = Box()
        A.RUNNER, F.RUNNER = query, trap
        code, text, err = self.cli(json_out=True, input_fn=lambda: self.fail("prompted"))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(trap.calls, [])
        self.assertTrue(query.calls)
        # Preview queries every manager. -Q, -W and -q are reads. An update flag is not.
        self.assertTrue(all(len(call) >= 2 and call[1] in ("-Q", "-W", "-q") for call in query.calls))
        self.assertTrue(any(call[:3] == ["pacman", "-Q", "ollama"] for call in query.calls))
        payload = json.loads(text)
        offer = [row for row in payload["offers"] if row["id"] == "ollama_package_update"][0]
        self.assertEqual(offer["commands"][0], ["pacman", "-S", "--noconfirm", "ollama"])
        self.assertEqual(offer["file"], "")
        self.assertIsNone(offer["line"])
        self.assertIn("previous version ollama 0.32.14-1", offer["backup"])
        self.assertEqual(offer["undo"], "creakboard fix --undo ollama_package_update")
        self.assertTrue(offer["needs_root"])
        self.assertIn("does not download a URL", offer["note"])
        self.assertEqual(payload["results"], [])

    def test_binary_ollama_prints_manual_steps_and_does_not_act(self):
        touch(self.root, "usr/local/bin/ollama", b"\x00" * 16 + b"0.32.14\x00release\x00")
        self.use(Box())
        offer = self.one("ollama_manual_upgrade")
        self.assertFalse(offer["acts"])
        self.assertEqual(offer["commands"], [])
        self.assertIn("replace the image and recreate the container", offer["manual"])
        self.assertIn("Do not download or run an installer", offer["manual"])
        self.assertIn("official script", offer["manual"])
        self.assertIn("tarball", offer["manual"])
        code, text, _err = self.cli(only="ollama_manual_upgrade", yes=True)
        self.assertEqual(code, 0)
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in F.RUNNER.calls))
        self.assertNotIn("changed: check now passes", text)
        self.assertTrue(all(call[0] != "ollama" for call in F.RUNNER.calls))

    def test_yes_without_only_exits_2_and_writes_nothing(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        code, text, err = self.cli(yes=True)
        self.assertEqual(code, 2)
        self.assertIn("--only", err)
        self.assertEqual(text, "")
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))
        self.assertFalse(os.path.exists(os.path.join(self.state, "fix.log")))

    def test_undo_with_yes_or_only_exits_2(self):
        code, _text, err = self.cli(undo_id="ollama_package_update", yes=True, only="ollama_package_update")
        self.assertEqual(code, 2)
        self.assertIn("--undo", err)

    def test_empty_answer_and_eof_apply_nothing_and_the_prompt_shows_y_n(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        code, text, _err = self.cli(input_fn=lambda: "")
        self.assertEqual(code, 0)
        self.assertIn("[y/N]", text)
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))
        code, text, _err = self.cli(input_fn=self._eof)
        self.assertEqual(code, 0)
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))

    def _eof(self):
        raise EOFError

    def test_yeah_is_not_yes(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        self.cli(input_fn=lambda: "yeah")
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))

    def test_not_root_refuses_a_package_update_and_does_not_call_the_runner(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        F.EUID = 1000
        code, text, _err = self.cli(only="ollama_package_update", yes=True)
        self.assertEqual(code, 1)
        self.assertIn("needs root", text)
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))
        self.assertFalse(os.path.exists(os.path.join(self.state, "undo", "ollama_package_update.json")))

    def test_fake_root_with_no_runner_does_not_call_subprocess(self):
        with unittest.mock.patch("sentinel_watch.fixes.subprocess.run") as fix_run, \
                unittest.mock.patch("sentinel_watch.advisories.subprocess.run") as adv_run:
            F.RUNNER = A.RUNNER = None
            reason = F._exec(self.root, ["pacman", "-S", "--noconfirm", "ollama"])
            self.offers()
        self.assertEqual(reason[0], "not_this_machine")
        fix_run.assert_not_called()
        adv_run.assert_not_called()

    def test_refused_commands_do_not_call_the_runner(self):
        calls = []
        F.RUNNER = lambda argv, timeout: calls.append(list(argv))
        for argv in (["curl", "http://example"], ["ollama", "serve"], ["pacman", "-S", "--noconfirm", "ollama;id"],
                     ["bash", "-c", "true"]):
            self.assertEqual(F._exec(self.root, argv)[0], "command_refused", argv)
        self.assertEqual(calls, [])

    def test_the_fix_runner_has_no_shell_no_stdin_and_a_scrubbed_environment(self):
        source = Path(SRC, "src/sentinel_watch/fixes.py").read_text()
        self.assertIn("shell=False, check=False, creationflags=procs.NO_WINDOW)", source)
        self.assertIn("stdin=subprocess.DEVNULL, capture_output=True", source)
        self.assertIn("env=dict(FIX_ENV)", source)
        self.assertIn("timeout=timeout, env=dict(FIX_ENV)", source)

        class Dummy:
            returncode, stdout, stderr = 0, "", ""

        with unittest.mock.patch("sentinel_watch.fixes.subprocess.run", return_value=Dummy()) as run:
            F.default_runner(["pacman", "-S", "--noconfirm", "ollama"], 4)
        kw = run.call_args.kwargs
        self.assertIs(kw["shell"], False)
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(kw["env"], F.FIX_ENV)
        self.assertEqual(kw["timeout"], 4)

    def test_a_fake_root_without_state_is_refused_before_a_fix(self):
        parked = os.path.join(self.tmp.name, "not-the-real-state")
        with unittest.mock.patch("sentinel_watch.scan.collect") as col, \
                unittest.mock.patch("sentinel_watch.scan.DEFAULT_STATE", parked):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = S.main(["--root", self.root, "fix"])
        self.assertEqual(code, 2)
        self.assertIn("--state", buf.getvalue())
        col.assert_not_called()

    def test_no_baseline_lists_a_version_remedy_and_does_not_quarantine_existing_files(self):
        touch(self.root, "var/www/index.php", b"<?php\n")
        self.use(Box({"php": "8.4.26"}))
        ident = [offer["id"] for offer in self.offers()]
        self.assertIn("php_package_update", ident)
        self.assertFalse(any(item.startswith("php_web_quarantine") for item in ident))
        self.assertFalse(any(item.startswith("ollama_lib_quarantine") for item in ident))

    def test_readme_describes_fix_as_one_confirmed_remedy(self):
        text = Path(SRC, "README.md").read_text()
        self.assertIn("`creakboard fix` confirms one remedy at a time", text)
        self.assertEqual(len(F.REMEDY_TABLE), 8)


class TestOllamaRemedies(FixCase):
    def test_package_update_restarts_rechecks_logs_and_undo_asks_for_the_old_version(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        code, text, _err = self.cli(only="ollama_package_update", yes=True)
        self.assertEqual(code, 0)
        self.assertIn("changed: check now passes", text)
        self.assertNotIn(F.STILL, text)
        self.assertIn(["pacman", "-S", "--noconfirm", "ollama"], box.calls)
        self.assertIn(["systemctl", "restart", "ollama"], box.calls)
        self.assertEqual(box.ver["ollama"], "0.35.0")
        log = Path(self.state, "fix.log")
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
        row = json.loads(log.read_text().splitlines()[0])
        self.assertEqual(row["action"], "apply")
        self.assertEqual(row["id"], "ollama_package_update")
        self.assertEqual(row["time"], F.NOW)
        self.assertIn("pacman -S --noconfirm ollama", row["what"])
        record = json.loads(Path(self.state, "undo", "ollama_package_update.json").read_text())
        self.assertEqual(stat.S_IMODE(Path(self.state, "undo", "ollama_package_update.json").stat().st_mode), 0o600)
        code, text, _err = self.cli(undo_id="ollama_package_update")
        self.assertEqual(code, 0)
        self.assertIn("restored", text)
        self.assertNotIn(F.PASSES, text)
        self.assertIn(["pacman", "-S", "--noconfirm", "ollama=0.32.14-1"], box.calls)
        self.assertEqual(box.ver["ollama"], "0.32.14-1")
        undo_row = json.loads(log.read_text().splitlines()[-1])
        self.assertEqual(undo_row["action"], "undo")

    def test_the_undo_record_is_written_before_the_package_command(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        box.fail_update = True
        box.saw_update_file = os.path.join(self.state, "undo", "ollama_package_update.json")
        offer = self.one("ollama_package_update")
        result = F.apply_offer(self.root, self.state, offer)
        self.assertIs(box.update_file_existed, True)
        self.assertFalse(result["applied"])
        self.assertEqual(result["recheck"], F.STILL)

    def test_a_not_visible_recheck_is_still_vulnerable(self):
        self.unit()
        box = self.use(Box({"ollama": "0.32.14"}))
        box.garbage = True
        code, text, _err = self.cli(only="ollama_package_update", yes=True)
        self.assertEqual(code, 4)
        self.assertIn(F.STILL, text)
        self.assertIn("not_visible", text)
        self.assertNotIn(F.PASSES, text)

    def test_apt_and_dnf_commands_and_their_undo_shapes(self):
        box = self.use(Box({"ollama": "0.32.14"}, tools=("dpkg-query",)))
        offer = self.one("ollama_package_update")
        self.assertEqual(offer["commands"], [["apt-get", "install", "-y", "--only-upgrade", "ollama"]])
        self.assertEqual(offer["undo_actions"][0]["op"], "apt_undo")
        F.apply_offer(self.root, self.state, offer)
        code, _text, _err = self.cli(undo_id="ollama_package_update")
        self.assertEqual(code, 0)
        self.assertIn(["apt-get", "install", "-y", "ollama=0.32.14-1"], box.calls)
        self.assertFalse(any("--only-upgrade" in call and call[-1].startswith("ollama=") for call in box.calls))

        self.tearDown()
        self.setUp()
        box = self.use(Box({"ollama": "0.32.14"}, tools=("rpm",)))
        offer = self.one("ollama_package_update")
        self.assertEqual(offer["commands"], [["dnf", "upgrade", "-y", "ollama"]])
        F.apply_offer(self.root, self.state, offer)
        self.cli(undo_id="ollama_package_update")
        self.assertIn(["dnf", "downgrade", "-y", "ollama-0.32.14-1"], box.calls)

    def test_bind_drop_in_warns_and_passes_only_when_the_listener_becomes_loopback(self):
        self.unit()
        listen(self.root, "00000000", 11434)
        self.use(Box())
        offer = self.one("ollama_bind_loopback")
        self.assertTrue(offer["acts"])
        self.assertTrue(offer["needs_root"])
        self.assertEqual(offer["warn"], F.WARN_BIND)
        self.assertEqual(offer["line"], 2)
        self.assertEqual(offer["file"], F.SYSTEM_DROPIN)
        self.assertIn(["systemctl", "daemon-reload"], offer["commands"])
        self.assertIn(["systemctl", "restart", "ollama"], offer["commands"])
        F.RUNNER.on_restart = lambda argv: listen(self.root, "0100007F", 11434)
        code, text, _err = self.cli(only="ollama_bind_loopback", yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        body = Path(self.root, F.SYSTEM_DROPIN).read_text()
        self.assertEqual(body, "[Service]\nEnvironment=OLLAMA_HOST=127.0.0.1:11434\n")
        code, _text, _err = self.cli(undo_id="ollama_bind_loopback")
        self.assertEqual(code, 0)
        self.assertFalse(Path(self.root, F.SYSTEM_DROPIN).exists())

    def test_a_listener_that_stays_open_is_still_vulnerable(self):
        self.unit()
        listen(self.root, "00000000", 11434)
        self.use(Box())
        code, text, _err = self.cli(only="ollama_bind_loopback", yes=True)
        self.assertEqual(code, 4)
        self.assertIn(F.STILL, text)
        self.assertIn("exposed", text)
        self.assertNotIn(F.PASSES, text)

    def test_the_drop_in_keeps_the_port_from_the_unit(self):
        self.unit(body="[Service]\nEnvironment=OLLAMA_HOST=0.0.0.0:11435\n")
        self.use(Box())
        offer = self.one("ollama_bind_loopback")
        self.assertIn("127.0.0.1:11435", offer["body"])

    def test_a_user_unit_does_not_need_root(self):
        touch(self.root, "home/don/.config/systemd/user/ollama.service", "[Service]\nExecStart=/usr/bin/ollama serve\n")
        listen(self.root, "00000000", 11434)
        box = self.use(Box())
        F.EUID = 1000
        offer = self.one("ollama_bind_loopback")
        self.assertFalse(offer["needs_root"])
        self.assertIn(["systemctl", "--user", "restart", "ollama"], offer["commands"])
        box.on_restart = lambda argv: listen(self.root, "0100007F", 11434)
        code, text, _err = self.cli(only="ollama_bind_loopback", yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        self.assertTrue(str(Path(self.root, "home/don/.config/systemd/user/ollama.service.d/creakboard-loopback.conf").read_text()).endswith("127.0.0.1:11434\n"))

    def test_bind_is_not_offered_when_exposure_was_not_checked(self):
        touch(self.root, "usr/local/bin/ollama", b"0.32.14\x00release\x00")
        self.use(Box())
        self.assertFalse(any(offer["id"] == "ollama_bind_loopback" for offer in self.offers()))

    def test_a_new_library_file_is_quarantined_and_undo_restores_bytes_and_mode(self):
        self.unit()
        os.makedirs(os.path.join(self.root, "usr/local/lib/ollama"))
        snap(self.root, self.state)
        path = touch(self.root, "usr/local/lib/ollama/evil.so", b"SECRETBYTES")
        os.chmod(path, 0o640)
        self.use(Box())
        offer = self.one("ollama_lib_quarantine")
        self.assertTrue(offer["acts"])
        self.assertTrue(offer["needs_root"])
        self.assertIn(["systemctl", "restart", "ollama"], offer["commands"])
        code, text, _err = self.cli(only=offer["id"], yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        self.assertFalse(path.exists())
        stored = list(Path(self.state, "quarantine", offer["id"]).iterdir())
        self.assertEqual(stored[0].read_bytes(), b"SECRETBYTES")
        self.assertEqual(stat.S_IMODE(stored[0].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(stored[0].parent.stat().st_mode), 0o700)
        self.assertNotIn("SECRETBYTES", Path(self.state, "fix.log").read_text())
        self.cli(undo_id=offer["id"])
        self.assertEqual(path.read_bytes(), b"SECRETBYTES")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        path.write_bytes(b"newer")
        # the record was consumed; recreate the situation by applying again and then blocking undo
        code, text, _err = self.cli(only=offer["id"], yes=True)
        self.assertEqual(code, 0)
        path.write_bytes(b"back")
        code, text, _err = self.cli(undo_id=offer["id"])
        self.assertEqual(code, 1)
        self.assertIn("undo_refused_target_exists", text)
        self.assertEqual(path.read_bytes(), b"back")

    def test_a_symlink_is_not_quarantined_and_a_changed_file_is_not_either(self):
        os.makedirs(os.path.join(self.root, "usr/local/lib/ollama"))
        kept = touch(self.root, "usr/local/lib/ollama/kept.so", b"old")
        snap(self.root, self.state)
        kept.write_bytes(b"new")
        link = Path(self.root, "usr/local/lib/ollama/libcuda.so")
        link.symlink_to("/etc/passwd")
        self.use(Box())
        rows = self.offers()
        self.assertFalse(any(offer["file"].endswith("kept.so") and offer["acts"] for offer in rows))
        symlink = [offer for offer in rows if offer["file"].endswith("libcuda.so")]
        self.assertEqual(len(symlink), 1)
        self.assertFalse(symlink[0]["acts"])
        self.assertIn("not quarantined", symlink[0]["manual"])
        self.assertTrue(link.is_symlink())

    def test_an_oversize_file_is_left_in_place(self):
        os.makedirs(os.path.join(self.root, "usr/local/lib/ollama"))
        snap(self.root, self.state)
        path = touch(self.root, "usr/local/lib/ollama/huge.so", b"")
        with open(path, "wb") as handle:
            handle.truncate(F.QUARANTINE_MAX + 1)
        self.use(Box())
        offer = self.one("ollama_lib_quarantine")
        self.assertFalse(offer["acts"])
        self.assertIn("left in place", offer["manual"])
        offer["acts"] = True
        result = F.apply_offer(self.root, self.state, offer)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "too_large")
        self.assertEqual(path.stat().st_size, F.QUARANTINE_MAX + 1)

    def test_a_hostile_path_outside_the_library_is_not_moved(self):
        path = touch(self.root, "etc/shadow", b"secret")
        offer = F._offer(id="ollama_lib_quarantine-deadbeef", remedy="ollama_lib_quarantine", acts=True,
                         needs_root=True, file="etc/shadow")
        result = F.apply_offer(self.root, self.state, offer)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "outside_prefix")
        self.assertEqual(path.read_bytes(), b"secret")

    def test_unlink_failure_leaves_both_copies(self):
        os.makedirs(os.path.join(self.root, "usr/local/lib/ollama"))
        snap(self.root, self.state)
        path = touch(self.root, "usr/local/lib/ollama/evil.so", b"both")
        self.use(Box())
        offer = self.one("ollama_lib_quarantine")
        with unittest.mock.patch("os.unlink", side_effect=OSError):
            result = F.apply_offer(self.root, self.state, offer)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "unlink_failed")
        self.assertEqual(result["recheck"], F.STILL)
        self.assertEqual(path.read_bytes(), b"both")
        stored = list(Path(self.state, "quarantine", offer["id"]).iterdir())
        self.assertEqual(stored[0].read_bytes(), b"both")


class TestPhpRemedies(FixCase):
    def test_package_update_covers_the_vulnerable_packages_and_restarts_php_fpm(self):
        touch(self.root, "etc/systemd/system/php-fpm.service", "[Service]\nExecStart=/usr/bin/php-fpm\n")
        box = self.use(Box({"php": "8.4.26", "php-fpm": "8.4.26"}))
        offer = self.one("php_package_update")
        self.assertEqual(offer["commands"][0], ["pacman", "-S", "--noconfirm", "php"])
        self.assertEqual(offer["commands"][1], ["pacman", "-S", "--noconfirm", "php-fpm"])
        self.assertIn(["systemctl", "restart", "php-fpm"], offer["commands"])
        code, text, _err = self.cli(only="php_package_update", yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        self.assertEqual(box.ver["php"], "8.4.27")
        self.assertEqual(box.ver["php-fpm"], "8.4.27")
        self.cli(undo_id="php_package_update")
        self.assertIn(["pacman", "-S", "--noconfirm", "php=8.4.26-1"], box.calls)
        self.assertIn(["pacman", "-S", "--noconfirm", "php-fpm=8.4.26-1"], box.calls)

    def test_end_of_life_php_is_not_upgraded(self):
        box = self.use(Box({"php": "8.1.2"}))
        offer = self.one("php_end_of_life")
        self.assertFalse(offer["acts"])
        self.assertIn(A.PHRASE_EOL, offer["manual"])
        self.assertIn("will not upgrade an end-of-life branch", offer["manual"])
        self.assertNotIn("php_package_update", [row["id"] for row in self.offers()])
        self.assertNotIn("php_upload_progress_off", [row["id"] for row in self.offers()])
        code, text, _err = self.cli(only="php_end_of_life", yes=True)
        self.assertEqual(code, 0)
        self.assertIn(A.PHRASE_EOL, text)
        self.assertFalse(any(call[:2] == ["pacman", "-S"] for call in box.calls))
        self.assertNotIn(F.PASSES, text)

    def test_package_undo_keeps_the_distro_epoch_and_revision(self):
        baseline.write({"advisory_files": A.collect_files(self.root)}, self.state)

        def qrunner(argv, timeout):
            if argv[0] != "dpkg-query":
                raise FileNotFoundError
            if argv[-1] == "php8.3-fpm":
                return 0, "installed 2:8.3.6-0ubuntu0.24.04.1\n", ""
            return 1, "", ""

        A.RUNNER = qrunner
        offers = F.list_offers(self.root, self.state)
        pkg_offers = [o for o in offers if o.get("remedy") == "php_package_update"]
        self.assertEqual(len(pkg_offers), 1)
        undo_actions = pkg_offers[0].get("undo_actions") or []
        self.assertTrue(
            any(a.get("version") == "2:8.3.6-0ubuntu0.24.04.1" for a in undo_actions),
            "undo did not keep the distro version with its epoch and revision",
        )
        argv = F._argv_for({"op": "apt_undo", "pkg": "php8.3-fpm", "version": "2:8.3.6-0ubuntu0.24.04.1"})
        self.assertEqual(argv, ["apt-get", "install", "-y", "php8.3-fpm=2:8.3.6-0ubuntu0.24.04.1"])
        self.assertTrue(F._argv_ok(argv))

    def test_a_changelog_without_the_installed_version_still_offers_the_update(self):
        touch(self.root, "usr/share/doc/php8.3-fpm/changelog.Debian.gz", __import__("gzip").compress(
            b"php8.3 (8.3.6-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n  * SECURITY UPDATE\n    - CVE-2026-109618\n"
            b"    - CVE-2026-109619\n\n -- U <u@example.invalid>  Mon, 19 Oct 2026 12:00:00 +0000\n"))
        baseline.write({"advisory_files": A.collect_files(self.root)}, self.state)

        def qrunner(argv, timeout):
            if argv[0] != "dpkg-query":
                raise FileNotFoundError
            if argv[-1] == "php8.3-fpm":
                return 0, "installed 8.3.6-0ubuntu0.24.04.9\n", ""
            return 1, "", ""

        A.RUNNER = qrunner
        pkg_offers = [o for o in F.list_offers(self.root, self.state) if o.get("remedy") == "php_package_update"]
        self.assertEqual(len(pkg_offers), 1)
        self.assertIn("does not describe the installed version", pkg_offers[0].get("note") or "")
        self.assertTrue(any(a.get("version") == "8.3.6-0ubuntu0.24.04.9" for a in pkg_offers[0].get("undo_actions") or []))

    def test_version_package_and_id_checks_are_exact_and_fast(self):
        """Argon R-01: Red Hat style releases are accepted, a trailing newline never is, and a long bad string fails at once."""
        self.assertTrue(F._ver_ok("8.3.6-1.el9_4"))
        self.assertEqual(F._recorded_version({"version": (8, 3, 6), "raw": "php-cli-8.3.6-1.el9_4.x86_64"}, "php-cli"), "8.3.6-1.el9_4")
        self.assertFalse(F._ver_ok("8.3.6\n"))
        self.assertFalse(F._pkg_ok("php8.3-fpm\n"))
        self.assertIsNone(F.ID_RE.match("php_package_update\n"))
        start = time.monotonic()
        self.assertFalse(F._ver_ok("1.2.3+" + "+" * 50 + "!"))
        self.assertLess(time.monotonic() - start, 0.5, "the version check backtracks on a long bad string")

    def test_distro_version_argv_rejects_shell_metacharacters_and_a_leading_dash(self):
        cases = (
            ("apt_undo", "php8.3-fpm", "2:8.3.6-0ubuntu0.24.04.1", ["apt-get", "install", "-y", "php8.3-fpm=2:8.3.6-0ubuntu0.24.04.1"]),
            ("dnf_undo", "php-cli", "8.3.6-1.fc40", ["dnf", "downgrade", "-y", "php-cli-8.3.6-1.fc40"]),
            ("pacman_undo", "php", "8.3.6-1", ["pacman", "-S", "--noconfirm", "php=8.3.6-1"]),
        )
        for op, pkg, ver, argv in cases:
            self.assertEqual(F._argv_for({"op": op, "pkg": pkg, "version": ver}), argv, op)
            self.assertTrue(F._argv_ok(argv), op)
        long = "1.2.3-" + ("a" * 60)
        self.assertGreater(len(long), 64)
        for bad in ("-8.3.6-1", "8.3.6;id", "8.3.6$(id)", "8.3.6 id", "8.3.6`id`", long):
            self.assertIsNone(F._argv_for({"op": "apt_undo", "pkg": "php8.3-fpm", "version": bad}), bad)
        self.assertEqual(F._recorded_version({"version": (8, 3, 6), "raw": "php-cli-8.3.6-1.fc40.x86_64"}, "php-cli"), "8.3.6-1.fc40")
        self.assertEqual(F._recorded_version({"version": (8, 3, 6), "raw": "2:8.3.6-0ubuntu0.24.04.1"}, "php8.3-fpm"), "2:8.3.6-0ubuntu0.24.04.1")
        self.assertEqual(F._recorded_version({"version": (8, 3, 6), "raw": "not a version"}, "php"), "8.3.6")

    def test_php_that_is_not_package_managed_prints_the_fixed_versions(self):
        touch(self.root, "usr/bin/php", b"#!/bin/php\n")
        box = self.use(Box(tools=()))
        offer = self.one("php_manual_upgrade")
        self.assertFalse(offer["acts"])
        self.assertIn("8.5.12, 8.4.27, 8.3.36 and 8.2.35", offer["manual"])
        self.assertIn("Do not download or run an installer", offer["manual"])
        self.cli(only="php_manual_upgrade", yes=True)
        self.assertFalse(any(call[0] in ("pacman", "apt-get", "dnf") and call[1] != "-Q" for call in box.calls))

    def test_upload_progress_drop_in_is_partial_and_undo_removes_it(self):
        touch(self.root, "etc/systemd/system/php-fpm.service", "[Service]\nExecStart=/usr/bin/php-fpm\n")
        self.use(Box({"php": "8.4.26"}))
        offer = self.one("php_upload_progress_off")
        self.assertIn(A.MITIGATION_NOTE, offer["note"])
        self.assertIn(["systemctl", "reload", "php-fpm"], offer["commands"])
        code, text, _err = self.cli(only="php_upload_progress_off", yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        self.assertIn(A.MITIGATION_NOTE, text)
        body = Path(self.root, F.UPLOAD_REL).read_text()
        self.assertIn("session.upload_progress.enabled = Off", body)
        self.assertIn(A.MITIGATION_NOTE, body)
        self.assertEqual(stat.S_IMODE(Path(self.root, F.UPLOAD_REL).stat().st_mode), 0o644)
        self.cli(undo_id="php_upload_progress_off")
        self.assertFalse(Path(self.root, F.UPLOAD_REL).exists())

    def test_on_the_debian_layout_the_upload_drop_in_is_explained_not_written(self):
        touch(self.root, "etc/php/8.3/fpm/php.ini", b";session.upload_progress.enabled = On\n")
        self.use(Box({"php": "8.4.26"}))
        offer = self.one("php_upload_progress_off")
        self.assertFalse(offer["acts"])
        self.assertIn("/etc/php/8.3/fpm/conf.d/", offer["manual"])
        self.assertIn("/" + F.UPLOAD_REL, offer["manual"])
        self.cli(only="php_upload_progress_off", yes=True)
        self.assertFalse(Path(self.root, F.UPLOAD_REL).exists())

    def test_the_upload_drop_in_is_written_only_for_archs_php(self):
        # A PHP no package manager owns (the official Docker image reads /usr/local/etc/php/conf.d): a drop-in in
        # /etc/php/conf.d would change nothing while the re-check read it back and said the check passes.
        touch(self.root, "usr/local/bin/php", b"#!/bin/php\n")             # the fake answers `php -n -v` with 8.4.26
        self.use(Box(tools=()))
        offer = self.one("php_upload_progress_off")
        self.assertFalse(offer["acts"])
        self.assertIn("php --ini", offer["manual"])
        self.cli(only="php_upload_progress_off", yes=True)
        self.assertFalse(Path(self.root, F.UPLOAD_REL).exists())
        os.remove(os.path.join(self.root, "usr/local/bin/php"))              # a separate copy would be checked on its own (F-11)
        self.use(Box({"php": "8.4.26"}, tools=("rpm",)))                     # rpm below the fix is not_visible: no offer at all
        self.assertFalse(any(o["id"] == "php_upload_progress_off" for o in self.offers()))
        self.assertFalse(any(o["id"] == "php_package_update" for o in self.offers()))
        self.use(Box({"php": "8.4.26"}))                                     # pacman: Arch's php reads /etc/php/conf.d
        self.assertTrue(self.one("php_upload_progress_off")["acts"])

    def test_f05_a_planted_auto_prepend_on_the_debian_layout_can_be_commented(self):
        # Argon F-05: the remedy never applied under /etc/php/<X.Y>/ because those paths were not in its prefixes
        touch(self.root, "etc/php/8.3/fpm/php.ini", b"[PHP]\nengine = On\n")
        baseline.write({"advisory_files": A.collect_files(self.root)}, self.state)
        touch(self.root, "etc/php/8.3/fpm/php.ini", b"[PHP]\nengine = On\nauto_prepend_file = /tmp/x.php\n")
        self.use(Box())
        rows = [o for o in self.offers() if o["remedy"] == "php_comment_auto_prepend"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["file"], "etc/php/8.3/fpm/php.ini")
        self.assertTrue(rows[0]["acts"])

    def test_upload_progress_is_not_offered_when_it_is_already_off(self):
        touch(self.root, "etc/php.ini", b"session.upload_progress.enabled = Off\n")
        self.use(Box({"php": "8.4.26"}))
        self.assertFalse(any(offer["id"] == "php_upload_progress_off" for offer in self.offers()))

    def test_an_explicit_on_in_php_ini_stays_vulnerable_after_the_drop_in(self):
        touch(self.root, "etc/php.ini", b"session.upload_progress.enabled = On\n")
        self.use(Box({"php": "8.4.26"}))
        code, text, _err = self.cli(only="php_upload_progress_off", yes=True)
        self.assertEqual(code, 4)
        self.assertIn(F.STILL, text)
        self.assertNotIn(F.PASSES, text)

    def test_auto_prepend_is_commented_backed_up_and_restored(self):
        touch(self.root, "etc/systemd/system/nginx.service", "[Service]\nExecStart=/usr/bin/nginx\n")
        original = b"; keep\nauto_prepend_file=/tmp/a.php\nphp_admin_value auto_append_file /tmp/b.php\nsession.upload_progress.enabled = On\n"
        path = touch(self.root, "etc/php.ini", b"; keep\n")
        snap(self.root, self.state)
        path.write_bytes(original)
        self.use(Box())
        offer = self.one("php_comment_auto_prepend")
        self.assertEqual(offer["line"], 2)
        self.assertEqual(offer["file"], "etc/php.ini")
        self.assertIn(["systemctl", "reload", "nginx"], offer["commands"])
        code, text, _err = self.cli(only=offer["id"], yes=True)
        self.assertEqual(code, 0)
        self.assertIn(F.PASSES, text)
        updated = path.read_bytes()
        self.assertIn(b"; auto_prepend_file=/tmp/a.php\n", updated)
        self.assertIn(b"; php_admin_value auto_append_file /tmp/b.php\n", updated)
        self.assertIn(b"session.upload_progress.enabled = On\n", updated)
        stored = Path(self.state, "undo", offer["id"], "file").read_bytes()
        self.assertEqual(stored, original)
        self.cli(undo_id=offer["id"])
        self.assertEqual(path.read_bytes(), original)

    def test_a_new_web_php_is_quarantined_with_the_site_update_warning_and_only_one_file_moves(self):
        self.unit()
        os.makedirs(os.path.join(self.root, "var/www"))
        snap(self.root, self.state)
        first = touch(self.root, "var/www/a.php", b"<?php one;")
        second = touch(self.root, "var/www/b.php", b"<?php two;")
        self.use(Box())
        rows = [offer for offer in self.offers() if offer["id"].startswith("php_web_quarantine")]
        self.assertEqual(len(rows), 2)
        for offer in rows:
            self.assertEqual(offer["warn"], F.WARN_WEB)
            self.assertEqual(offer["commands"], [])
            self.assertNotIn("systemctl", " ".join(" ".join(cmd) for cmd in offer["commands"]))
        code, text, _err = self.cli(only=rows[0]["id"], yes=True)
        self.assertEqual(code, 0)
        self.assertIn("look before confirming", text)
        self.assertIn(F.PASSES, text)
        self.assertFalse(Path(self.root, rows[0]["file"]).exists())
        self.assertTrue(Path(self.root, rows[1]["file"]).is_file())
        self.assertTrue(first.exists() or second.exists())

    def test_a_changed_web_php_is_not_quarantined(self):
        path = touch(self.root, "var/www/index.php", b"<?php old;")
        snap(self.root, self.state)
        path.write_bytes(b"<?php new;")
        self.use(Box())
        self.assertFalse(any(offer["id"].startswith("php_web_quarantine") for offer in self.offers()))


if __name__ == "__main__":
    unittest.main()
