"""Paid tier, client side: licence.py (the key file), feed.py's paid fetch with fallback to the free feed, licence status,
the report lines, the `creakboard licence` command, and packaging/feedsplit.py (the free table: 30 days late, actively
exploited sections the same day). No test touches the network: every fetch is injected.
Run: python3 -I tests/test_paid.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import base64, contextlib, datetime as dt, io, json, os, stat, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
sys.path.insert(0, os.path.join(SRC, "packaging"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel_watch import advisories as A  # noqa: E402
from sentinel_watch import feed as F  # noqa: E402
from sentinel_watch import licence as L  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
import feedsplit as FS  # noqa: E402
import test_feed as TF  # noqa: E402  (the reference signer)


def make_key(prefix="CB1-", **payload):
    payload = payload or {"v": 1, "kid": "0" * 16, "email": "shop@example.com", "plan": "personal", "issued": 1}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{prefix}{body}.{'A' * 86}"


KEY = make_key()
BUILTIN = A.load_builtin_table()


def signed_feed(serial, table_serial=None, seed=TF.SEED):
    table = json.loads(json.dumps(BUILTIN))
    table["serial"] = table_serial or BUILTIN["serial"] + 1
    doc = {"format": 1, "serial": serial, "app": {"latest": "0.5.4", "install": F.INSTALL, "notes": ""}, "advisories": table}
    body = json.dumps(doc).encode()
    return body, TF.sign(seed, body).hex().encode() + b"\n"


class Fetcher:
    """fetch(url, headers=None) from a dict url -> bytes | Exception. Records every call."""
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, headers=None):
        self.calls.append((url, dict(headers) if headers else None))
        got = self.answers.get(url)
        if got is None:
            raise OSError("offline")
        if isinstance(got, Exception):
            raise got
        return got


def answers(paid=None, free=None):
    fu, su = F.feed_urls()
    pu, ps, _ = L.paid_urls()
    out = {}
    if paid is not None:
        out[pu], out[ps] = paid if isinstance(paid, tuple) else (paid, paid)
    if free is not None:
        out[fu], out[su] = free
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state, mode=0o700)
        self.config = os.path.join(self.state, "config.json")
        F.save_setting(self.config, True)
        self.env = unittest.mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        os.environ.pop("CREAKBOARD_PAID_BASE", None)
        os.environ.pop("CREAKBOARD_FEED_BASE", None)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()


# ------------------------------------------------------------------ the key file
class LicenceFile(Base):
    def test_save_and_load(self):
        self.assertEqual(L.save(self.state, "  " + KEY + "\n"), "ok")
        lic, why = L.load(self.state)
        self.assertEqual(why, "ok")
        self.assertEqual(lic["key"], KEY)
        self.assertRegex(lic["install_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.state, L.FILE)).st_mode), 0o600)

    def test_bad_keys_refused(self):
        for bad in ("", "hello", "CB2-" + KEY[4:], KEY[:-10], KEY + "A" * 10, KEY.replace(".", "!"), "CB1-a.b"):
            self.assertEqual(L.save(self.state, bad), "bad_key", bad)
        self.assertEqual(L.load(self.state), (None, "absent"))

    def test_shop_seat_prefix_ok(self):
        self.assertEqual(L.save(self.state, make_key("CBS-")), "ok")

    def test_new_key_keeps_the_install_id(self):
        L.save(self.state, KEY)
        first = L.load(self.state)[0]["install_id"]
        L.save(self.state, make_key(plan="shop", kid="1" * 16))
        self.assertEqual(L.load(self.state)[0]["install_id"], first)

    def test_file_others_can_write_is_refused(self):
        L.save(self.state, KEY)
        os.chmod(os.path.join(self.state, L.FILE), 0o620)
        self.assertEqual(L.load(self.state), (None, "untrusted_file"))
        self.assertEqual(L.save(self.state, KEY), "untrusted_file")

    def test_symlink_refused(self):
        real = os.path.join(self.tmp.name, "elsewhere.json")
        Path(real).write_text(json.dumps({"key": KEY, "install_id": "a" * 32}))
        os.chmod(real, 0o600)
        os.symlink(real, os.path.join(self.state, L.FILE))
        self.assertEqual(L.load(self.state), (None, "untrusted_file"))

    def test_folder_in_its_place_refused(self):
        os.mkdir(os.path.join(self.state, L.FILE), 0o700)
        self.assertEqual(L.load(self.state), (None, "untrusted_file"))

    def test_corrupt_file(self):
        p = os.path.join(self.state, L.FILE)
        for text in ("{", "[]", json.dumps({"key": "nope", "install_id": "a" * 32}), json.dumps({"key": KEY, "install_id": "XYZ"})):
            Path(p).write_text(text)
            os.chmod(p, 0o600)
            self.assertEqual(L.load(self.state), (None, "corrupt"), text)

    def test_remove(self):
        self.assertEqual(L.remove(self.state), "absent")
        L.save(self.state, KEY)
        self.assertEqual(L.remove(self.state), "ok")
        self.assertEqual(L.load(self.state), (None, "absent"))

    def test_stated_and_mask(self):
        s = L.stated(make_key(plan="shop", shop="Pop's Shop", email="x@y.z"))
        self.assertEqual((s["plan"], s["shop"], s["kind"]), ("shop", "Pop's Shop", "key"))
        self.assertEqual(L.stated(make_key("CBS-", shop="A"))["kind"], "shop seat")
        self.assertEqual(L.stated("CB1-!!!.x"), {})
        self.assertNotIn(KEY[10:-6], L.mask(KEY))
        self.assertTrue(L.mask(KEY).endswith(KEY[-6:]))

    def test_windows_key_file_loads_without_uid_or_mode_bits(self):
        # Windows has no geteuid and reports mode 0o666; the key must still load there (2026-10-30, Windows GUI)
        # every path is made before os.name is faked: pathlib and tempfile would build Windows-style names meanwhile
        L.save(self.state, KEY)
        os.chmod(os.path.join(self.state, L.FILE), 0o666)
        other = os.path.join(self.tmp.name, "other")
        os.makedirs(other, mode=0o700)
        real = os.path.join(self.tmp.name, "elsewhere.json")
        Path(real).write_text(json.dumps({"key": KEY, "install_id": "a" * 32}))
        os.symlink(real, os.path.join(other, L.FILE))
        fake_nt = lambda: (unittest.mock.patch.object(L.os, "name", "nt"),
                           unittest.mock.patch.object(L.os, "geteuid", side_effect=AttributeError("no geteuid on Windows"), create=True))
        a, b = fake_nt()
        with a, b:
            lic, why = L.load(self.state)
            linked = L.load(other)
        self.assertEqual((why, lic and lic["key"]), ("ok", KEY))
        self.assertEqual(linked, (None, "untrusted_file"))

    def test_paid_base_override_only_https_or_loopback(self):
        os.environ["CREAKBOARD_PAID_BASE"] = "http://evil.example/api"
        self.assertEqual(L.paid_base(), L.PAID_BASE)
        os.environ["CREAKBOARD_PAID_BASE"] = "http://127.0.0.1:9/api/"
        self.assertEqual(L.paid_base(), "http://127.0.0.1:9/api")


# ------------------------------------------------------------------ the update check with a key
class PaidCheck(Base):
    def test_no_licence_never_sends_headers(self):
        f = Fetcher(answers(free=signed_feed(10)))
        got = F.check(self.state, self.config, fetch=f, public=TF.PUB, now=1000)
        self.assertEqual(got["status"], "ok")
        self.assertEqual(got["source"], "free")
        self.assertTrue(all(h is None for _, h in f.calls))
        self.assertFalse(any(u in L.paid_urls() for u, _ in f.calls))

    def test_paid_ok(self):
        L.save(self.state, KEY)
        f = Fetcher(answers(paid=signed_feed(20), free=signed_feed(10)))
        got = F.check(self.state, self.config, fetch=f, public=TF.PUB, now=1000)
        self.assertEqual((got["status"], got["source"], got["paid_status"], got["serial"]), ("ok", "paid", "ok", 20))
        self.assertEqual(len(f.calls), 2)
        lic = L.load(self.state)[0]
        for url, h in f.calls:
            self.assertIn(url, L.paid_urls())
            self.assertEqual(h, {"Authorization": "Bearer " + KEY, "X-Creakboard-Install": lic["install_id"]})
        self.assertEqual(F.summary(self.state, public=TF.PUB)["source"], "paid")

    def test_refused_falls_back_to_free(self):
        L.save(self.state, KEY)
        for why in ("inactive", "seats_full", "expired", "revoked", "bad_key"):
            os.unlink(os.path.join(self.state, F.STATE)) if os.path.exists(os.path.join(self.state, F.STATE)) else None
            f = Fetcher(answers(paid=F.Refused(why), free=signed_feed(10)))
            got = F.check(self.state, self.config, fetch=f, public=TF.PUB, now=1000)
            self.assertEqual((got["status"], got["source"], got["paid_status"]), ("ok", "free", why), why)
            self.assertIsNone(f.calls[-1][1], "the free feed is fetched without the key")

    def test_unreachable_falls_back(self):
        L.save(self.state, KEY)
        got = F.check(self.state, self.config, fetch=Fetcher(answers(free=signed_feed(10))), public=TF.PUB, now=1000)
        self.assertEqual((got["status"], got["source"], got["paid_status"]), ("ok", "free", "unreachable"))

    def test_bad_paid_signature_falls_back_and_is_not_kept(self):
        L.save(self.state, KEY)
        body, _ = signed_feed(20)
        forged = TF.sign(TF.OTHER, body).hex().encode()
        got = F.check(self.state, self.config, fetch=Fetcher(answers(paid=(body, forged), free=signed_feed(10))),
                      public=TF.PUB, now=1000)
        self.assertEqual((got["source"], got["paid_status"], got["serial"]), ("free", "bad_signature", 10))
        self.assertEqual(F.stored(self.state, public=TF.PUB)["serial"], 10)

    def test_older_paid_feed_falls_back(self):
        L.save(self.state, KEY)
        F.check(self.state, self.config, force=True, fetch=Fetcher(answers(paid=signed_feed(30))), public=TF.PUB, now=1000)
        got = F.check(self.state, self.config, force=True, fetch=Fetcher(answers(paid=signed_feed(25), free=signed_feed(31))),
                      public=TF.PUB, now=2000)
        self.assertEqual((got["source"], got["paid_status"], got["serial"]), ("free", "older", 31))

    def test_both_down(self):
        L.save(self.state, KEY)
        got = F.check(self.state, self.config, fetch=Fetcher({}), public=TF.PUB, now=1000)
        self.assertEqual((got["status"], got["paid_status"]), ("fetch_failed", "unreachable"))
        self.assertNotIn("source", got)

    def test_failed_check_keeps_the_stored_source(self):
        L.save(self.state, KEY)
        F.check(self.state, self.config, fetch=Fetcher(answers(paid=signed_feed(20))), public=TF.PUB, now=1000)
        F.check(self.state, self.config, force=True, fetch=Fetcher({}), public=TF.PUB, now=2000)
        self.assertEqual(F.summary(self.state, public=TF.PUB)["source"], "paid")

    def test_paid_checks_twice_a_day(self):
        L.save(self.state, KEY)
        F.check(self.state, self.config, fetch=Fetcher(answers(paid=signed_feed(20))), public=TF.PUB, now=1000)
        self.assertEqual(F.check(self.state, self.config, fetch=Fetcher({}), now=1000 + 11 * 3600)["status"], "recent")
        self.assertNotEqual(F.check(self.state, self.config, fetch=Fetcher({}), now=1000 + 13 * 3600)["status"], "recent")

    def test_free_checks_once_a_day(self):
        F.check(self.state, self.config, fetch=Fetcher(answers(free=signed_feed(10))), public=TF.PUB, now=1000)
        self.assertEqual(F.check(self.state, self.config, fetch=Fetcher({}), now=1000 + 13 * 3600)["status"], "recent")

    def test_off_means_no_fetch_even_with_a_key(self):
        L.save(self.state, KEY)
        F.save_setting(self.config, False)
        f = Fetcher(answers(paid=signed_feed(20)))
        self.assertEqual(F.check(self.state, self.config, fetch=f, now=1000)["status"], "off")
        self.assertEqual(f.calls, [])

    def test_untrusted_licence_file_means_free(self):
        L.save(self.state, KEY)
        os.chmod(os.path.join(self.state, L.FILE), 0o644)
        f = Fetcher(answers(paid=signed_feed(20), free=signed_feed(10)))
        got = F.check(self.state, self.config, fetch=f, public=TF.PUB, now=1000)
        self.assertEqual((got["source"], got["licence"]), ("free", "untrusted_file"))
        self.assertTrue(all(h is None for _, h in f.calls))


class DefaultFetch(Base):
    def test_key_never_sent_to_other_addresses(self):
        for url in (F.FEED_URL, "https://everysynthetic.org/creakboard/other", "https://evil.example/x"):
            with self.assertRaises(ValueError):
                F.default_fetch(url, headers={"Authorization": "Bearer " + KEY})

    def test_paid_urls_allowed(self):
        for url in L.paid_urls():
            self.assertTrue(F._url_ok(url))

    def test_refusal_reason_parsed_and_limited(self):
        class E:
            def __init__(self, body, code=402):
                self.body, self.code = body, code

            def read(self, n):
                return self.body[:n]
        self.assertEqual(F._refusal(E(b'{"reason":"seats_full"}')), "seats_full")
        self.assertEqual(F._refusal(E(b'{"reason":"<script>"}')), "http_402")
        self.assertEqual(F._refusal(E(b"not json", 503)), "http_503")

    def test_http_error_becomes_refused_only_with_a_key(self):
        import urllib.error

        def boom(*a, **k):
            raise urllib.error.HTTPError("u", 402, "x", {}, io.BytesIO(b'{"reason":"inactive"}'))
        opener = unittest.mock.Mock()
        opener.open.side_effect = boom
        with unittest.mock.patch("urllib.request.build_opener", return_value=opener):
            with self.assertRaises(F.Refused) as cm:
                F.default_fetch(L.paid_urls()[0], headers={"Authorization": "Bearer x"})
            self.assertEqual(cm.exception.reason, "inactive")
            with self.assertRaises(urllib.error.HTTPError):
                F.default_fetch(F.FEED_URL)


class Status(Base):
    def test_absent(self):
        self.assertEqual(F.licence_status(self.state, fetch=Fetcher({})), {"status": "absent"})

    def test_ok_filters_fields(self):
        L.save(self.state, KEY)
        reply = json.dumps({"plan": "shop", "active": True, "seats_used": 3, "seats_max": 10, "shop_name": "x" * 500,
                            "extra": "dropped"}).encode()
        f = Fetcher({L.paid_urls()[2]: reply})
        got = F.licence_status(self.state, fetch=f)
        self.assertEqual((got["status"], got["active"], got["seats_used"]), ("ok", True, 3))
        self.assertNotIn("extra", got)
        self.assertNotIn("shop_name", got)
        self.assertIsNotNone(f.calls[0][1])

    def test_refused_unreachable_bad(self):
        L.save(self.state, KEY)
        u = L.paid_urls()[2]
        self.assertEqual(F.licence_status(self.state, fetch=Fetcher({u: F.Refused("revoked")}))["reason"], "revoked")
        self.assertEqual(F.licence_status(self.state, fetch=Fetcher({}))["status"], "unreachable")
        self.assertEqual(F.licence_status(self.state, fetch=Fetcher({u: b"[1]"}))["status"], "bad_reply")
        self.assertEqual(F.licence_status(self.state, fetch=Fetcher({u: b'{"active":"yes"}'}))["status"], "bad_reply")


class Words(Base):
    def test_report_lines(self):
        base = {"current": "0.5.4", "table": "feed", "table_serial": 5, "last_status": "ok"}
        self.assertIn("paid live feed", "\n".join(R.updates_text(dict(base, source="paid", licence="ok", paid_status="ok"))))
        t = "\n".join(R.updates_text(dict(base, source="free", licence="ok", paid_status="seats_full")))
        self.assertIn("every machine on this plan is in use", t)
        self.assertIn("free tier", "\n".join(R.updates_text(dict(base, source="free", licence="absent"))))
        # The free feed's delay is the site's to state: before subscriptions open there is none, so the app never claims one.
        self.assertNotIn("30 days", "\n".join(R.updates_text(dict(base, source="free", licence="absent"))))
        self.assertIn("not usable", "\n".join(R.updates_text(dict(base, licence="corrupt"))))

    def test_licence_text(self):
        self.assertIn("free tier", "\n".join(R.licence_text({"status": "absent"})))
        self.assertNotIn("30 days", "\n".join(R.licence_text({"status": "absent"})))
        t = "\n".join(R.licence_text({"status": "ok", "active": True, "plan": "shop", "seats_used": 2, "seats_max": 10,
                                      "key": "CB1-…abcdef", "stated": {"plan": "shop", "kind": "key"}}))
        self.assertIn("machines 2/10", t)
        self.assertIn("NOT active", "\n".join(R.licence_text({"status": "refused", "reason": "revoked", "stated": {}})))


class Cli(Base):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = S.main(["--state", self.state, *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_linux_only_commands_refuse_plainly_on_windows(self):
        # main() switches scan's module defaults to Windows folders when os.name is nt; put them back afterwards
        with unittest.mock.patch.object(S.os, "name", "nt"), \
                unittest.mock.patch.object(S, "DEFAULT_STATE", S.DEFAULT_STATE), \
                unittest.mock.patch.object(S, "DEFAULT_CONFIG", S.DEFAULT_CONFIG), \
                unittest.mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name, "APPDATA": self.tmp.name}):
            for argv in (("service", "status"), ("tripwire", "status"), ("logbook", "verify")):
                rc, _, err = self.run_cli(*argv)
                self.assertEqual(rc, 2, argv)
                self.assertIn("Linux only for now", err, argv)

    def test_add_status_remove(self):
        rc, out, _ = self.run_cli("licence", "add", KEY)
        self.assertEqual(rc, 0)
        self.assertNotIn(KEY, out, "the whole key is never printed")
        self.assertEqual(L.load(self.state)[0]["key"], KEY)
        with unittest.mock.patch.object(F, "default_fetch", Fetcher({})):
            rc, out, _ = self.run_cli("licence", "status")
        self.assertEqual(rc, 1)
        self.assertIn("could not ask", out)
        rc, out, _ = self.run_cli("licence", "remove")
        self.assertEqual((rc, L.load(self.state)[1]), (0, "absent"))

    def test_add_bad_key(self):
        rc, _, err = self.run_cli("licence", "add", "nonsense")
        self.assertEqual(rc, 2)
        self.assertIn("bad_key", err)

    def test_add_says_when_checks_are_off(self):
        F.save_setting(self.config, False)
        rc, out, _ = self.run_cli("licence", "add", KEY)
        self.assertIn("creakboard updates on", out)
        self.assertFalse(F.load_setting(self.config)[0], "adding a key never turns checks on by itself")


# ------------------------------------------------------------------ the free table
def _no_exploited(n):
    """The live table may mark sections exploited (PHP2Shell, 2026-10-30); these tests set the flags themselves."""
    if isinstance(n, dict):
        return {k: _no_exploited(v) for k, v in n.items() if k not in ("exploited", "exploited_note")}
    if isinstance(n, list):
        return [_no_exploited(v) for v in n]
    return n


def table(serial, **sections):
    t = _no_exploited(json.loads(json.dumps(BUILTIN)))
    t["serial"] = serial
    t.update(sections)
    return t


class FreeTable(unittest.TestCase):
    TODAY = dt.date(2026, 11, 30)

    def test_exploited_anywhere_inside(self):
        self.assertTrue(FS.exploited({"advisories": [{"id": "x"}, {"id": "y", "exploited": True}]}))
        self.assertTrue(FS.exploited({"branches": [{"ranges": [{"exploited": True}]}]}))
        self.assertTrue(FS.exploited({"exploited": True}))
        self.assertFalse(FS.exploited({"advisories": [{"exploited": "yes"}, {"exploited": False}]}))
        self.assertFalse(FS.exploited([1, "exploited"]))

    def test_thirty_days_late(self):
        release = table(100)
        old = table(200, node={"old": True})
        new = table(300, node={"old": False})
        snaps = [(self.TODAY - dt.timedelta(days=31), old), (self.TODAY - dt.timedelta(days=29), new)]
        current = table(400, node={"newest": True})
        free, info = FS.free_table(current, snaps, release, self.TODAY)
        self.assertEqual(free["node"], {"old": True})
        self.assertEqual((info["base"], info["base_serial"], free["serial"]), ("snapshot", 200, 400))

    def test_exactly_thirty_days_counts(self):
        snap = table(200, node={"edge": True})
        free, _ = FS.free_table(table(400), [(self.TODAY - dt.timedelta(days=30), snap)], table(100), self.TODAY)
        self.assertEqual(free["node"], {"edge": True})

    def test_never_older_than_the_release(self):
        release = table(250, node={"release": True})
        snap = table(200, node={"snap": True})
        free, info = FS.free_table(table(400), [(self.TODAY - dt.timedelta(days=40), snap)], release, self.TODAY)
        self.assertEqual((free["node"], info["base"]), ({"release": True}, "release"))

    def test_newest_old_snapshot_wins(self):
        a = table(200, node={"a": 1})
        b = table(210, node={"b": 1})
        free, _ = FS.free_table(table(400), [(self.TODAY - dt.timedelta(days=60), b), (self.TODAY - dt.timedelta(days=35), a)],
                                table(100), self.TODAY)
        self.assertEqual(free["node"], {"b": 1})

    def test_exploited_goes_out_the_same_day(self):
        snap = table(200, ollama={"advisories": []}, node={"old": True})
        cur_ollama = dict(BUILTIN["ollama"], advisories=[{"id": "CVE-X", "exploited": True}])
        current = table(400, ollama=cur_ollama, node={"new": True})
        free, info = FS.free_table(current, [(self.TODAY - dt.timedelta(days=31), snap)], table(100), self.TODAY)
        self.assertEqual(free["ollama"], cur_ollama)
        self.assertEqual(free["node"], {"old": True}, "a non-exploited section stays 30 days late")
        self.assertEqual(info["exploited_sent_now"], ["ollama"])

    def test_no_base_refuses(self):
        with self.assertRaises(ValueError):
            FS.free_table(table(400), [], None, self.TODAY)

    def test_free_table_passes_the_app_check(self):
        cur = table(400)
        cur["ollama"] = dict(cur["ollama"], advisories=[dict(cur["ollama"]["advisories"][0], exploited=True)])
        free, _ = FS.free_table(cur, [], BUILTIN, self.TODAY)
        self.assertIsNotNone(A.check_table(free))

    def test_current_not_changed(self):
        cur = table(400, node={"exploited": True})
        before = json.dumps(cur, sort_keys=True)
        free, _ = FS.free_table(cur, [], table(100), self.TODAY)
        free["node"]["x"] = 1
        self.assertEqual(json.dumps(cur, sort_keys=True), before)

    def test_archive_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = FS.archive(table(400), d, self.TODAY)
            self.assertEqual(p.name, "2026-11-30_400.json")
            p.write_text(json.dumps(table(400, node={"kept": True})))
            FS.archive(table(400, node={"overwrite": True}), d, self.TODAY)
            self.assertEqual(json.loads(p.read_text())["node"], {"kept": True}, "an archive is never overwritten")
            Path(d, "notes.txt").write_text("x")
            got = FS.load_snapshots(d)
            self.assertEqual([(x.isoformat(), t["serial"]) for x, t in got], [("2026-11-30", 400)])


if __name__ == "__main__":
    unittest.main()
