"""SSH key origin: made here / on your list / not recognized. Tests first (2026-11-10).
Run: python3 -I tests/test_ssh_origin.py   (cwd = worktree; SENTINEL_ROOT for the mutation runner)
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import collectors as K  # noqa: E402
from sentinel_watch import scoring as SC  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import ssh_origin as O  # noqa: E402
from sentinel_watch import report as R  # noqa: E402

BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"K" * 32).decode()
BLOB2 = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"Q" * 32).decode()
PRIV_MARK = "SECRETPRIVKEY_DO_NOT_READ"


def fp_of(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


class Tree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.state = Path(self.root) / "state"
        self.state.mkdir()

    def tearDown(self):
        for dp, dns, fns in os.walk(self.root):
            try:
                os.chmod(dp, 0o755)
            except OSError:
                pass
        self.tmp.cleanup()

    def w(self, rel, text="", mode=None):
        p = Path(self.root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if mode is not None:
            os.chmod(p, mode)
        return p

    def ln(self, rel, target):
        p = Path(self.root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, p)

    def pub_line(self, blob=BLOB, comment="alice@laptop"):
        return f"ssh-ed25519 {blob} {comment}\n"

    def plant_alice_key(self, blob=BLOB, options="", comment="alice@laptop"):
        opt = (options + " ") if options else ""
        self.w("home/alice/.ssh/authorized_keys", f"{opt}ssh-ed25519 {blob} {comment}\n")
        return fp_of(blob)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = S.main(["--root", self.root, "--state", str(self.state), "--no-posture"] + list(args))
        return code, out.getvalue(), err.getvalue()


class TestPubMatch(Tree):
    def test_authorized_key_matching_a_pub_is_made_here(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        pubs = O.pubs_on_machine(self.root)
        self.assertEqual(pubs.get(fp), [("alice", "home/alice/.ssh/id_ed25519.pub")])
        got = O.classify(fp, pubs, {}, user="alice")
        self.assertEqual(got["origin"], "made_here")
        self.assertEqual(got["origin_file"], "home/alice/.ssh/id_ed25519.pub")

    def test_private_key_file_is_never_opened(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519", f"-----BEGIN OPENSSH PRIVATE KEY-----\n{PRIV_MARK}\n" + self.pub_line())
        pubs = O.pubs_on_machine(self.root)
        blob = json.dumps(pubs)
        self.assertNotIn(PRIV_MARK, blob)
        self.assertNotIn(fp, pubs)
        self.assertEqual(O.classify(fp, pubs, {})["origin"], "not_recognized")

    def test_non_pub_file_with_a_key_line_is_not_made_here(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519", self.pub_line())
        self.w("home/alice/.ssh/authorized_keys2", self.pub_line())
        pubs = O.pubs_on_machine(self.root)
        self.assertNotIn(fp, pubs)

    def test_symlinked_pub_is_not_read(self):
        fp = self.plant_alice_key()
        self.w("elsewhere/id_ed25519.pub", self.pub_line())
        self.ln("home/alice/.ssh/id_ed25519.pub", "../../../elsewhere/id_ed25519.pub")
        pubs = O.pubs_on_machine(self.root)
        self.assertNotIn(fp, pubs)

    def test_directory_named_pub_is_skipped(self):
        self.plant_alice_key()
        (Path(self.root) / "home/alice/.ssh/weird.pub").mkdir(parents=True)
        pubs = O.pubs_on_machine(self.root)
        self.assertEqual(pubs, {})


class TestMyKeys(Tree):
    def test_fingerprint_on_the_list_is_on_your_list(self):
        fp = fp_of(BLOB)
        path = self.w("cfg/my_keys.txt", f"{fp} Frosty\n")
        listed = O.load_my_keys(str(path))
        self.assertEqual(listed.get(fp), "Frosty")
        got = O.classify(fp, {}, listed)
        self.assertEqual(got["origin"], "on_your_list")
        self.assertEqual(got["origin_note"], "Frosty")

    def test_pasted_public_key_line_on_the_list(self):
        fp = fp_of(BLOB)
        path = self.w("cfg/my_keys.txt", f"ssh-ed25519 {BLOB} laptop\n")
        listed = O.load_my_keys(str(path))
        self.assertEqual(listed.get(fp), "laptop")
        self.assertEqual(O.classify(fp, {}, listed)["origin"], "on_your_list")

    def test_made_here_wins_over_the_list(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        listed = {fp: "Frosty"}
        got = O.classify(fp, O.pubs_on_machine(self.root), listed, user="alice")
        self.assertEqual(got["origin"], "made_here")

    def test_unknown_is_not_recognized(self):
        fp = fp_of(BLOB)
        got = O.classify(fp, {}, {})
        self.assertEqual(got["origin"], "not_recognized")

    def test_comment_lines_and_blank_lines_are_ignored(self):
        fp = fp_of(BLOB)
        path = self.w("cfg/my_keys.txt", f"# mine\n\n{fp} Frosty\n")
        self.assertEqual(O.load_my_keys(str(path)).get(fp), "Frosty")

    def test_symlink_list_is_refused(self):
        real = self.w("cfg/real.txt", f"{fp_of(BLOB)} Frosty\n")
        link = Path(self.root) / "cfg/my_keys.txt"
        os.symlink(real, link)
        self.assertEqual(O.load_my_keys(str(link)), {})


class TestWording(unittest.TestCase):
    def test_three_sentences_as_a_person_would_see_them(self):
        self.assertEqual(
            O.sentence("made_here", origin_file="home/alice/.ssh/id_ed25519.pub"),
            "This key matches home/alice/.ssh/id_ed25519.pub on this machine. That file can be added like the key itself, so it counts only if you made it.",
        )
        self.assertEqual(
            O.sentence("other_user", origin_user="guest"),
            "This key matches guest's key on this machine.",
        )
        self.assertEqual(
            O.sentence("on_your_list", origin_note="Frosty"),
            "This key is on your own list of keys (Frosty).",
        )
        self.assertEqual(
            O.sentence("on_your_list", origin_note=""),
            "This key is on your own list of keys.",
        )
        text = O.sentence("not_recognized", first_seen=1700000000)
        self.assertIn("Creakboard first saw this key on ", text)
        self.assertIn("It wasn't made on this machine and isn't on your list.", text)
        self.assertIn("If you don't know where it came from, find out before you trust it.", text)
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(1700000000))
        self.assertIn(when, text)
        watching = O.sentence("not_recognized", first_seen=1700000000, since_watching=True)
        self.assertIn("Creakboard has seen this key since it started watching on ", watching)
        self.assertIn(when, watching)
        self.assertNotIn("first saw this key", watching)
        self.assertIn("It wasn't made on this machine and isn't on your list.", watching)

    def test_no_safe_in_origin_copy(self):
        blob = " ".join([
            O.sentence("made_here", origin_file="id_ed25519.pub"),
            O.sentence("other_user", origin_user="guest"),
            O.sentence("on_your_list", origin_note="laptop"),
            O.sentence("not_recognized", first_seen=1700000000),
            O.sentence("not_recognized", first_seen=1700000000, since_watching=True),
            O.options_sentence('command="/usr/bin/backup"'),
        ]).lower()
        for stem in ("safe", "secure", "clean", "protect", "compromis"):
            self.assertNotIn(stem, blob)

    def test_forced_command_is_still_said(self):
        text = O.options_sentence('command="/usr/bin/backup"')
        self.assertIn("command", text.lower())
        self.assertTrue(text)


class TestNeverSilences(Tree):
    def test_made_here_with_command_is_still_a_finding(self):
        fp = self.plant_alice_key(options='command="x"')
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        self.run_cli("baseline")
        self.w("home/bob/.ssh/id_ed25519.pub", self.pub_line())
        self.w("home/bob/.ssh/authorized_keys", f'command="x" ssh-ed25519 {BLOB} bob\n')
        code, out, _ = self.run_cli("scan", "--json", "--evidence")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        keys = [f for f in payload["findings"] if f.get("kind") == "ssh_key"]
        self.assertTrue(keys)
        bob = [f for f in keys if (f.get("fact") or {}).get("user") == "bob"]
        self.assertEqual(len(bob), 1)
        self.assertEqual(bob[0]["origin"], "made_here")
        self.assertIn("command", (bob[0].get("fact") or {}).get("options", ""))
        self.assertGreaterEqual(bob[0]["severity"], 70)
        self.assertIn("command", (bob[0].get("origin_text") or "").lower() + (bob[0].get("options_text") or "").lower())

    def test_origin_does_not_lower_the_score(self):
        fact = {"kind": "ssh_key", "user": "alice", "fingerprint": fp_of(BLOB), "options": "", "origin": "made_here"}
        a = SC.score({"kind": "ssh_key", "status": "new", "fact": fact})
        b = SC.score({"kind": "ssh_key", "status": "new", "fact": {**fact, "origin": "not_recognized"}})
        self.assertEqual(a, b)
        self.assertGreaterEqual(a, 70)


class TestFirstSeen(Tree):
    def test_first_seen_persists_across_annotate(self):
        fp = fp_of(BLOB)
        seen = str(self.state / "ssh_first_seen.json")
        f1 = {"kind": "ssh_key", "status": "new", "title": f"New ssh key: alice {fp}",
              "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp, "options": ""}}
        O.annotate_findings([f1], self.root, my_keys_path=str(self.state / "my_keys.txt"),
                            seen_path=seen, now=1700000000, persist=True)
        self.assertEqual(f1["first_seen"], 1700000000)
        f2 = dict(f1)
        f2.pop("first_seen", None)
        O.annotate_findings([f2], self.root, my_keys_path=str(self.state / "my_keys.txt"),
                            seen_path=seen, now=1700003600, persist=True)
        self.assertEqual(f2["first_seen"], 1700000000)
        self.assertIn("2023-", f2["origin_text"])  # local time of 1700000000

    def test_first_persist_says_started_watching(self):
        fp = fp_of(BLOB)
        f = {"kind": "ssh_key", "status": "new", "title": f"New ssh key: alice {fp}",
             "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp, "options": ""}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "my_keys.txt"),
                            seen_path=str(self.state / "ssh_first_seen.json"), now=1700000000, persist=True)
        self.assertIn("started watching on", f["origin_text"])
        self.assertNotIn("first saw this key", f["origin_text"])

    def test_a_later_key_says_first_saw(self):
        fp = fp_of(BLOB)
        fp2 = fp_of(BLOB2)
        seen = str(self.state / "ssh_first_seen.json")
        f1 = {"kind": "ssh_key", "status": "new", "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp}}
        O.annotate_findings([f1], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=seen, now=1700000000, persist=True)
        f2 = {"kind": "ssh_key", "status": "new", "fact": {"kind": "ssh_key", "user": "bob", "fingerprint": fp2}}
        O.annotate_findings([f1, f2], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=seen, now=1700003600, persist=True)
        self.assertIn("started watching on", f1["origin_text"])
        self.assertIn("first saw this key", f2["origin_text"])
        when1 = time.strftime("%Y-%m-%d %H:%M", time.localtime(1700000000))
        when2 = time.strftime("%Y-%m-%d %H:%M", time.localtime(1700003600))
        self.assertIn(when1, f1["origin_text"])
        self.assertIn(when2, f2["origin_text"])
        self.assertNotIn(when2, f1["origin_text"])

    def _origin_texts(self, payload):
        findings = payload.get("findings") if isinstance(payload, dict) else []
        return [f.get("origin_text") or "" for f in findings if f.get("kind") == "ssh_key"]

    def test_two_runs_keep_the_first_seen_date(self):
        """The blocker: persist must be on for `run`, so the second run still prints the first time."""
        self.plant_alice_key()
        self.run_cli("baseline")
        self.w("home/bob/.ssh/authorized_keys", self.pub_line(BLOB2, comment="bob"))
        t1, t2 = 1700000000, 1700003600
        with unittest.mock.patch("sentinel_watch.ssh_origin.time.time", return_value=t1):
            code, out, err = self.run_cli("run", "--json")
        self.assertIn(code, (0, 4), err or out[:400])
        first = json.loads(out)
        texts1 = self._origin_texts(first)
        self.assertTrue(texts1, first.get("findings"))
        when1 = time.strftime("%Y-%m-%d %H:%M", time.localtime(t1))
        self.assertTrue(any(when1 in t for t in texts1), texts1)
        self.assertTrue((self.state / "ssh_first_seen.json").exists())
        with unittest.mock.patch("sentinel_watch.ssh_origin.time.time", return_value=t2):
            code, out, err = self.run_cli("run", "--json")
        self.assertIn(code, (0, 4), err or out[:400])
        second = json.loads(out)
        texts2 = self._origin_texts(second)
        when2 = time.strftime("%Y-%m-%d %H:%M", time.localtime(t2))
        self.assertTrue(texts2)
        self.assertTrue(any(when1 in t for t in texts2), texts2)
        self.assertFalse(any(when2 in t for t in texts2), texts2)

    def test_check_and_report_do_not_write_first_seen(self):
        """scan stays read-only. report (Check now) persists; that is covered in TestPersistReportAndMode."""
        self.plant_alice_key()
        self.run_cli("baseline")
        seen = self.state / "ssh_first_seen.json"
        if seen.exists():
            seen.unlink()
        before = sorted((p.name, p.stat().st_mtime_ns) for p in self.state.rglob("*"))
        self.run_cli("scan", "--json")
        self.assertEqual(before, sorted((p.name, p.stat().st_mtime_ns) for p in self.state.rglob("*")))
        self.assertFalse(seen.exists())
        self.w("home/bob/.ssh/authorized_keys", self.pub_line(BLOB2, comment="bob"))
        self.run_cli("run", "--json")
        self.assertTrue(seen.exists())


class TestAnnotate(Tree):
    def test_annotate_fills_origin_on_a_finding(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        f = {"kind": "ssh_key", "status": "new", "title": f"New ssh key: alice {fp}",
             "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp, "options": ""}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "missing.txt"),
                            seen_path=str(self.state / "ssh_first_seen.json"), now=1700000000)
        self.assertEqual(f["origin"], "made_here")
        self.assertIn("id_ed25519.pub", f["origin_text"])
        self.assertNotIn("safe", f["origin_text"].lower())

    def test_annotate_does_not_drop_the_finding(self):
        fp = fp_of(BLOB)
        findings = [{"kind": "ssh_key", "status": "new", "fact": {"kind": "ssh_key", "user": "a", "fingerprint": fp}}]
        out = O.annotate_findings(findings, self.root, my_keys_path=str(self.state / "x"),
                                  seen_path=str(self.state / "s.json"), now=1)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["origin"], "not_recognized")


class TestCli(Tree):
    def test_keys_add_file_and_list(self):
        pub = self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        code, out, err = self.run_cli("keys", "add", str(pub), "--note", "Frosty")
        self.assertEqual(code, 0, err)
        self.assertIn(fp_of(BLOB)[:20], out)
        code, out, err = self.run_cli("keys", "list")
        self.assertEqual(code, 0, err)
        self.assertIn("Frosty", out)
        self.assertIn(fp_of(BLOB)[:20], out)

    def test_keys_add_line_with_note(self):
        line = f"ssh-ed25519 {BLOB} alice@laptop"
        code, out, err = self.run_cli("keys", "add", line, "--note", "laptop")
        self.assertEqual(code, 0, err)
        listed = O.load_my_keys(str(self.state / "my_keys.txt"))
        self.assertEqual(listed.get(fp_of(BLOB)), "laptop")

    def test_keys_add_refuses_a_private_key_file(self):
        priv = self.w("home/alice/.ssh/id_ed25519",
                      "-----BEGIN OPENSSH PRIVATE KEY-----\n" + PRIV_MARK + "\n" + self.pub_line())
        code, out, err = self.run_cli("keys", "add", str(priv))
        self.assertEqual(code, 2)
        self.assertTrue(err or out)
        listed = (self.state / "my_keys.txt").read_text() if (self.state / "my_keys.txt").exists() else ""
        self.assertNotIn(PRIV_MARK, listed)
        self.assertNotIn(fp_of(BLOB), listed)

    def test_keys_nothing_is_sent(self):
        text = Path(O.__file__).read_text()
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)
        self.assertNotIn("urllib", text)


class TestReportShowsOrigin(Tree):
    def test_report_text_includes_the_origin_sentence(self):
        self.plant_alice_key()
        self.run_cli("baseline")
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        self.w("home/bob/.ssh/id_ed25519.pub", self.pub_line())
        self.w("home/bob/.ssh/authorized_keys", self.pub_line(comment="bob"))
        code, out, err = self.run_cli("report")
        self.assertEqual(code, 4, err or out[:300])
        self.assertIn("This key matches", out)

    def test_report_document_keeps_origin_text(self):
        finding = {
            "kind": "ssh_key", "status": "new", "severity": 70, "title": "New ssh key: bob SHA256:x",
            "origin_text": "This key matches home/bob/.ssh/id_ed25519.pub on this machine, so it was made here.",
            "options_text": 'It is set to run a specific command when someone uses it (command="x").',
            "fact": {"kind": "ssh_key", "user": "bob", "fingerprint": "SHA256:x", "options": 'command="x"'},
        }
        doc = R.build({"findings": [finding], "not_visible": []})
        self.assertEqual(doc["findings"][0]["origin_text"], finding["origin_text"])
        text = R.render_text(doc)
        self.assertIn("made here", text)
        self.assertIn("command", text.lower())


class TestWindowsLayout(Tree):
    def test_pubs_under_users_when_homes_are_windows_shaped(self):
        fp = fp_of(BLOB)
        self.w("Users/eli/.ssh/authorized_keys", self.pub_line())
        self.w("Users/eli/.ssh/id_ed25519.pub", self.pub_line())
        pubs = O.pubs_on_machine(self.root, homes=[("eli", "Users/eli")])
        self.assertEqual(pubs.get(fp), [("eli", "Users/eli/.ssh/id_ed25519.pub")])


class TestQuotedOptionsParser(Tree):
    """Argon #1 / Opus Round 2: quoted option text must not become the fingerprint."""

    def test_quoted_option_does_not_steal_the_fingerprint(self):
        line = f'command="echo ssh-ed25519 {BLOB} x" ssh-ed25519 {BLOB2} c'
        parsed = K._parse_key_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["fingerprint"], fp_of(BLOB2))
        self.assertNotEqual(parsed["fingerprint"], fp_of(BLOB))
        self.assertEqual(parsed["type"], "ssh-ed25519")
        self.assertEqual(parsed["comment"], "c")
        self.assertIn("command=", parsed["options"])

    def test_escaped_quote_in_options_still_uses_the_real_blob(self):
        line = f'command="echo \\"ssh-ed25519 {BLOB} x\\"" ssh-ed25519 {BLOB2} c'
        parsed = K._parse_key_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["fingerprint"], fp_of(BLOB2))
        self.assertNotEqual(parsed["fingerprint"], fp_of(BLOB))

    def test_collector_hashes_the_login_key_not_the_quoted_owner_blob(self):
        line = f'command="echo ssh-ed25519 {BLOB} x" ssh-ed25519 {BLOB2} c\n'
        self.w("home/alice/.ssh/authorized_keys", line)
        keys = [x for x in K.ssh(self.root) if x.get("kind") == "ssh_key"]
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["fingerprint"], fp_of(BLOB2))
        self.assertNotEqual(keys[0]["fingerprint"], fp_of(BLOB))


class TestEmptyWatchingSince(Tree):
    """Argon #2: empty authorized_keys at baseline still starts the watch clock."""

    def test_empty_baseline_then_first_key_says_first_saw(self):
        seen = str(self.state / "ssh_first_seen.json")
        O.annotate_findings([], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=seen, now=1700000000, persist=True)
        meta = json.loads(Path(seen).read_text())
        self.assertEqual(meta["watching_since"], 1700000000)
        self.assertEqual(meta["keys"], {})
        f = {"kind": "ssh_key", "status": "new",
             "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp_of(BLOB)}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=seen, now=1700003600, persist=True)
        self.assertIn("first saw this key", f["origin_text"])
        self.assertNotIn("started watching", f["origin_text"])
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(1700003600))
        self.assertIn(when, f["origin_text"])


class TestPrivateKeyAdd(Tree):
    """Argon #3: never open a private-key path; catch PuTTY and a late PRIVATE KEY banner."""

    def test_keys_add_refuses_private_filename_before_open(self):
        p = self.w("home/alice/.ssh/id_ed25519", "not even a key")
        opened = []
        real = O._regular_file

        def wrap(path, limit):
            opened.append(path)
            return real(path, limit)

        with unittest.mock.patch.object(O, "_regular_file", side_effect=wrap):
            got, why = O.add_item(str(self.state / "k.txt"), str(p))
        self.assertIsNone(got)
        self.assertEqual(why, "private_key")
        self.assertEqual(opened, [])

    def test_keys_add_refuses_ppk_filename_before_open(self):
        p = self.w("home/alice/.ssh/laptop.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\n")
        opened = []
        real = O._regular_file

        def wrap(path, limit):
            opened.append(path)
            return real(path, limit)

        with unittest.mock.patch.object(O, "_regular_file", side_effect=wrap):
            got, why = O.add_item(str(self.state / "k.txt"), str(p))
        self.assertIsNone(got)
        self.assertEqual(why, "private_key")
        self.assertEqual(opened, [])

    def test_keys_add_refuses_private_banner_after_byte_120(self):
        body = ("x" * 121) + "-----BEGIN OPENSSH PRIVATE KEY-----\n" + self.pub_line()
        p = self.w("home/alice/.ssh/notes.pub", body)
        got, why = O.add_item(str(self.state / "k.txt"), str(p))
        self.assertIsNone(got)
        self.assertEqual(why, "private_key")
        listed = (self.state / "k.txt").read_text() if (self.state / "k.txt").exists() else ""
        self.assertNotIn(fp_of(BLOB), listed)

    def test_keys_add_refuses_putty_banner_in_a_text_file(self):
        p = self.w("home/alice/.ssh/notes.txt",
                   "PuTTY-User-Key-File-3: ssh-ed25519\n" + self.pub_line())
        got, why = O.add_item(str(self.state / "k.txt"), str(p))
        self.assertIsNone(got)
        self.assertEqual(why, "private_key")


class TestRegularFile(Tree):
    """Argon #4: parent-dir symlink refused; FIFO is not a regular file."""

    def test_my_keys_under_symlinked_dir_is_refused(self):
        real = Path(self.root) / "elsewhere" / "keys.txt"
        real.parent.mkdir(parents=True)
        real.write_text(f"{fp_of(BLOB)} Frosty\n")
        linkdir = Path(self.root) / "cfg-link"
        os.symlink(real.parent, linkdir)
        self.assertEqual(O.load_my_keys(str(linkdir / "keys.txt")), {})

    def test_fifo_my_keys_is_refused(self):
        p = Path(self.root) / "cfg" / "my_keys.txt"
        p.parent.mkdir(parents=True)
        os.mkfifo(p)
        self.assertEqual(O.load_my_keys(str(p)), {})


class TestOtherUserPub(Tree):
    """Argon #5 / Opus: made_here only from the same user's ~/.ssh."""

    def test_another_users_pub_is_not_made_here(self):
        fp = self.plant_alice_key()
        self.w("home/guest/.ssh/id_ed25519.pub", self.pub_line())
        f = {"kind": "ssh_key", "status": "new",
             "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=str(self.state / "s.json"), now=1700000000)
        self.assertEqual(f["origin"], "other_user")
        self.assertIn("guest's key on this machine", f["origin_text"])
        self.assertNotIn("made here", f["origin_text"].lower())

    def test_same_users_pub_is_still_made_here(self):
        fp = self.plant_alice_key()
        self.w("home/alice/.ssh/id_ed25519.pub", self.pub_line())
        f = {"kind": "ssh_key", "status": "new",
             "fact": {"kind": "ssh_key", "user": "alice", "fingerprint": fp}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=str(self.state / "s.json"), now=1700000000)
        self.assertEqual(f["origin"], "made_here")
        self.assertIn("id_ed25519.pub on this machine", f["origin_text"])


class TestPersistReportAndMode(Tree):
    """Argon #6 / Opus: Check now (report) saves first_seen; state dir mode 0700."""

    def test_report_persists_first_seen_like_check_now(self):
        self.plant_alice_key()
        self.run_cli("baseline")
        seen = self.state / "ssh_first_seen.json"
        if seen.exists():
            seen.unlink()
        self.run_cli("report")
        self.assertTrue(seen.exists())

    def test_scan_still_does_not_write_first_seen(self):
        self.plant_alice_key()
        self.run_cli("baseline")
        seen = self.state / "ssh_first_seen.json"
        if seen.exists():
            seen.unlink()
        self.run_cli("scan", "--json")
        self.assertFalse(seen.exists())

    def test_save_seen_state_dir_is_0700(self):
        d = Path(self.root) / "newstate"
        O.save_seen(str(d / "ssh_first_seen.json"), {"watching_since": 1, "keys": {}})
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)


class TestFingerprintValidation(Tree):
    """Argon #7: SHA256: must be 43 base64 chars; title text is not a fingerprint."""

    def test_parse_item_rejects_short_or_wrong_length_sha256(self):
        self.assertIsNone(O.parse_item("SHA256:short"))
        self.assertIsNone(O.parse_item("SHA256:" + "A" * 16))
        self.assertIsNone(O.parse_item("SHA256:" + "A" * 42))
        self.assertIsNone(O.parse_item("SHA256:" + "A" * 44))
        fp = "SHA256:" + "A" * 43
        self.assertEqual(O.parse_item(fp)[0], fp)
        self.assertEqual(O.parse_item(fp_of(BLOB))[0], fp_of(BLOB))

    def test_title_sha256_is_not_used_as_fingerprint(self):
        owner = fp_of(BLOB)
        f = {"kind": "ssh_key", "status": "new", "title": f"New ssh key: alice {owner}",
             "fact": {"kind": "ssh_key", "user": "alice", "comment": owner, "options": ""}}
        O.annotate_findings([f], self.root, my_keys_path=str(self.state / "k.txt"),
                            seen_path=str(self.state / "s.json"), now=1700000000)
        self.assertNotIn("origin", f)


if __name__ == "__main__":
    unittest.main()
