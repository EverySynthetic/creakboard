"""Creakboard update feed (feed.py): the Ed25519 check, what a feed must look like, when it is fetched (only when the owner
said yes, at most once a day, or on `creakboard update-check`), rollback refusal, the table it may replace, and what the
report, the page and the push say. No test touches the network: every fetch is injected, and the real fetcher is only
asked to refuse addresses. A small reference signer (RFC 8032) lives here so the tests need no outside package; it is
itself checked against the RFC's own test vectors.
Run: python3 -I tests/test_feed.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import argparse, contextlib, hashlib, io, json, os, stat, sys, tempfile, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import advisories as A  # noqa: E402
from sentinel_watch import feed as F  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import ui as U  # noqa: E402
from sentinel_watch import __version__  # noqa: E402

# RFC 8032 section 7.1, tests 1-3: (secret, public, message, signature)
RFC = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


# ------------------------------------------------------------------ reference signer (tests only)
def _compress(p):
    zi = pow(p[2], F._P - 2, F._P)
    x, y = p[0] * zi % F._P, p[1] * zi % F._P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:], _compress(F._mul(a, F._G))


def public_of(seed):
    return _expand(seed)[2]


def sign(seed, msg):
    a, prefix, pub = _expand(seed)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % F._L
    rb = _compress(F._mul(r, F._G))
    h = int.from_bytes(hashlib.sha512(rb + pub + msg).digest(), "little") % F._L
    return rb + int.to_bytes((r + h * a) % F._L, 32, "little")


SEED = hashlib.sha256(b"creakboard test key").digest()
PUB = public_of(SEED)
OTHER = hashlib.sha256(b"someone else").digest()


def builtin():
    return A.load_builtin_table()


def make_feed(serial=202610221200, latest=None, table=None, extra=None, seed=SEED, drop_table=False):
    t = json.loads(json.dumps(table if table is not None else builtin()))
    doc = {"format": 1, "serial": serial, "issued": "2026-10-22T12:00:00Z",
           "app": {"latest": latest or __version__, "install": F.INSTALL, "notes": ""}, "advisories": t}
    if drop_table:
        doc.pop("advisories")
    doc.update(extra or {})
    body = json.dumps(doc, sort_keys=True).encode()
    return body, sign(seed, body).hex().encode() + b"\n"


def newer_table(bump=1, **changes):
    t = json.loads(json.dumps(builtin()))
    t["serial"] = t["serial"] + bump
    t.update(changes)
    return t


def fetcher(body, sig, calls=None):
    def fetch(url):
        if calls is not None:
            calls.append(url)
        return sig if url.endswith(".sig") else body
    return fetch


def never(url):
    raise AssertionError("the network was used: " + url)


def owner_config(d, data):
    p = os.path.join(d, "config.json")
    with open(p, "w") as f:
        json.dump(data, f)
    os.chmod(p, 0o600)
    return p


class TestVerify(unittest.TestCase):
    def test_rfc_8032_vectors_verify_and_the_test_signer_reproduces_them(self):
        for sk, pk, msg, sig in RFC:
            self.assertTrue(F.verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)))
            self.assertEqual(public_of(bytes.fromhex(sk)).hex(), pk)
            self.assertEqual(sign(bytes.fromhex(sk), bytes.fromhex(msg)).hex(), sig)

    def test_any_change_fails(self):
        sk, pk, msg, sig = RFC[2]
        pub, m, s = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        self.assertFalse(F.verify(pub, m + b"\x00", s))
        self.assertFalse(F.verify(pub, m, s[:-1] + bytes([s[-1] ^ 1])))
        self.assertFalse(F.verify(pub, m, bytes([s[0] ^ 1]) + s[1:]))
        self.assertFalse(F.verify(bytes.fromhex(RFC[0][1]), m, s))                      # another key
        self.assertFalse(F.verify(pub, m, s[:63]))
        self.assertFalse(F.verify(pub[:31], m, s))
        self.assertFalse(F.verify(pub, m, "x" * 64))
        self.assertFalse(F.verify(pub, m, s + b"\x00"))      # a trailing zero byte would read as the same scalar
        self.assertFalse(F.verify(pub + b"\x00", m, s))

    def test_a_scalar_at_or_above_the_group_order_is_refused(self):
        sk, pk, msg, sig = RFC[1]
        s = bytes.fromhex(sig)
        big = int.from_bytes(s[32:], "little") + F._L                                       # same point, s + L
        self.assertFalse(F.verify(bytes.fromhex(pk), bytes.fromhex(msg), s[:32] + big.to_bytes(32, "little")))

    def test_a_key_that_is_not_a_point_is_refused(self):
        bad = (F._P + 1).to_bytes(32, "little")                                              # y >= p
        self.assertFalse(F.verify(bad, b"", bytes.fromhex(RFC[0][3])))
        self.assertIsNone(F._point(bad))
        y = next(y for y in range(2, 200) if F._recover_x(y, 0) is None)                     # no square root: not on the curve
        self.assertIsNone(F._point(y.to_bytes(32, "little")))
        self.assertFalse(F.verify(y.to_bytes(32, "little"), b"", bytes.fromhex(RFC[0][3])))

    def test_many_signatures_from_the_reference_signer(self):
        for i in range(8):
            seed = hashlib.sha256(bytes([i])).digest()
            msg = os.urandom(i * 37)
            self.assertTrue(F.verify(public_of(seed), msg, sign(seed, msg)))
            self.assertFalse(F.verify(public_of(seed), msg + b"!", sign(seed, msg)))

    def test_agrees_with_an_independent_library_when_one_is_installed(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
            from cryptography.hazmat.primitives import serialization
            from cryptography.exceptions import InvalidSignature
        except ImportError:
            self.skipTest("the cryptography package is not installed")
        import random
        rnd = random.Random(2026)
        for _ in range(150):
            k = Ed25519PrivateKey.generate()
            pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            msg = os.urandom(rnd.randint(0, 300))
            sig = k.sign(msg)
            bad = bytearray(sig)
            bad[rnd.randrange(64)] ^= 1 << rnd.randrange(8)
            for m, sg in ((msg, sig), (msg, bytes(bad)), (msg + b"x", sig)):
                try:
                    Ed25519PublicKey.from_public_bytes(pub).verify(sg, m)
                    want = True
                except InvalidSignature:
                    want = False
                self.assertEqual(F.verify(pub, m, sg), want)

    def test_the_shipped_key_is_a_point(self):
        self.assertEqual(len(F.PUBLIC_KEY), 32)
        self.assertIsNotNone(F._point(F.PUBLIC_KEY))


class TestParse(unittest.TestCase):
    def test_a_signed_feed_is_accepted(self):
        body, sig = make_feed(latest="9.9.9")
        feed, why = F.parse(body, sig, PUB)
        self.assertIsNone(why)
        self.assertEqual(feed["app"]["latest"], "9.9.9")

    def test_the_signature_is_checked_before_anything_is_parsed(self):
        body, sig = make_feed()
        self.assertEqual(F.parse(body + b" ", sig, PUB), (None, "bad_signature"))
        self.assertEqual(F.parse(body, sig, public_of(OTHER)), (None, "bad_signature"))
        _, other_sig = make_feed(seed=OTHER)
        self.assertEqual(F.parse(body, other_sig, PUB), (None, "bad_signature"))
        self.assertEqual(F.parse(body, b"zz" * 64, PUB), (None, "bad_signature"))
        self.assertEqual(F.parse(body, b"", PUB), (None, "bad_signature"))

    def test_no_key_trusts_nothing(self):
        body, sig = make_feed()
        self.assertEqual(F.parse(body, sig, b""), (None, "no_key"))

    def test_size_cap(self):
        body = b"{" + b" " * F.MAX_BYTES + b"}"
        self.assertEqual(F.parse(body, sign(SEED, body).hex().encode(), PUB), (None, "too_large"))

    def test_signed_but_malformed_feeds_are_refused(self):
        for extra in ({"format": 2}, {"serial": 0}, {"serial": "1"}, {"serial": True}, {"app": {"latest": "1.2"}}, {"app": "x"},
                      {"advisories": {"version": 2}}, {"advisories": {"version": 1, "php": {}}},
                      {"advisories": newer_table(serial=-5)}):
            body, sig = make_feed(extra=extra)
            self.assertEqual(F.parse(body, sig, PUB), (None, "bad_feed"), extra)
        body = b"not json"
        self.assertEqual(F.parse(body, sign(SEED, body).hex().encode(), PUB), (None, "bad_feed"))

    def test_a_feed_without_a_table_is_fine(self):
        body, sig = make_feed(drop_table=True)
        self.assertIsNone(F.parse(body, sig, PUB)[1])


class TestCheck(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        self.cfg = owner_config(self.d, {"update_check": True, "posture": True})
        self.addCleanup(setattr, A, "FEED_TABLE", None)

    def test_off_or_absent_means_no_network(self):
        for data in ({}, {"update_check": False}, {"update_check": "yes"}):
            cfg = owner_config(self.d, data)
            self.assertEqual(F.check(self.state, cfg, fetch=never, public=PUB)["status"], "off")
        self.assertEqual(F.check(self.state, os.path.join(self.d, "missing.json"), fetch=never, public=PUB)["status"], "off")

    def test_a_config_others_can_write_is_not_trusted(self):
        os.chmod(self.cfg, 0o666)
        self.assertEqual(F.load_setting(self.cfg), (False, "untrusted_file"))
        self.assertEqual(F.check(self.state, self.cfg, fetch=never, public=PUB)["status"], "off")

    def test_on_fetches_verifies_and_keeps_the_feed(self):
        calls = []
        body, sig = make_feed(serial=5)
        got = F.check(self.state, self.cfg, fetch=fetcher(body, sig, calls), now=1000, public=PUB)
        self.assertEqual(got["status"], "ok")
        self.assertEqual(calls, [F.FEED_URL, F.SIG_URL])
        self.assertEqual(Path(self.state, F.FEED).read_bytes(), body)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.state, F.FEED)).st_mode), 0o600)
        self.assertEqual(F.load_state(self.state)["serial"], 5)

    def test_at_most_once_a_day_unless_the_owner_asks(self):
        body, sig = make_feed()
        F.check(self.state, self.cfg, fetch=fetcher(body, sig), now=1000, public=PUB)
        self.assertEqual(F.check(self.state, self.cfg, fetch=never, now=1000 + F.CHECK_EVERY - 1, public=PUB)["status"], "recent")
        calls = []
        F.check(self.state, self.cfg, fetch=fetcher(body, sig, calls), now=1000 + F.CHECK_EVERY, public=PUB)
        self.assertEqual(len(calls), 2)
        calls.clear()
        F.check(self.state, self.cfg, fetch=fetcher(body, sig, calls), force=True, now=1000 + F.CHECK_EVERY + 5, public=PUB)
        self.assertEqual(len(calls), 2)

    def test_the_owner_typing_update_check_works_even_when_daily_checks_are_off(self):
        cfg = owner_config(self.d, {"update_check": False})
        body, sig = make_feed()
        self.assertEqual(F.check(self.state, cfg, fetch=fetcher(body, sig), force=True, public=PUB)["status"], "ok")

    def test_an_older_feed_is_refused_and_the_newer_one_kept(self):
        b5, s5 = make_feed(serial=5)
        F.check(self.state, self.cfg, fetch=fetcher(b5, s5), now=1, public=PUB)
        b4, s4 = make_feed(serial=4, latest="0.0.1")
        self.assertEqual(F.check(self.state, self.cfg, fetch=fetcher(b4, s4), force=True, now=2, public=PUB)["status"], "older")
        self.assertEqual(Path(self.state, F.FEED).read_bytes(), b5)

    def test_bad_feeds_are_not_kept(self):
        body, sig = make_feed()
        for fetch, want in ((fetcher(body + b"x", sig), "bad_signature"), (fetcher(body, b"00" * 64), "bad_signature")):
            self.assertEqual(F.check(self.state, self.cfg, fetch=fetch, force=True, public=PUB)["status"], want)
            self.assertFalse(os.path.exists(os.path.join(self.state, F.FEED)))
            self.assertEqual(F.load_state(self.state)["last_status"], want)

    def test_a_failed_fetch_is_reported_and_retried_tomorrow(self):
        def boom(url):
            raise OSError("offline")
        got = F.check(self.state, self.cfg, fetch=boom, now=50, public=PUB)
        self.assertEqual(got["status"], "fetch_failed")
        self.assertEqual(F.check(self.state, self.cfg, fetch=never, now=60, public=PUB)["status"], "recent")

    def test_the_real_fetcher_refuses_other_addresses_without_connecting(self):
        with unittest.mock.patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("connected")):
            for url in ("http://everysynthetic.org/creakboard/feed/feed.json", "https://evil.example/feed.json",
                        "https://everysynthetic.org.evil.example/x", "file:///etc/passwd"):
                with self.assertRaises(ValueError):
                    F.default_fetch(url)

    def test_a_mirror_must_be_https_or_this_computer(self):
        for base, ok in (("https://mirror.example/cb", True), ("http://127.0.0.1:8000/cb", True), ("http://localhost:9/x", True),
                         ("http://mirror.example/cb", False), ("ftp://x/y", False), ("", False)):
            with unittest.mock.patch.dict(os.environ, {"CREAKBOARD_FEED_BASE": base}):
                urls = F.feed_urls()
                self.assertEqual(urls[0] != F.FEED_URL, ok, base)


class TestStoredTableAndSummary(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        self.cfg = owner_config(self.d, {"update_check": True})
        self.addCleanup(setattr, A, "FEED_TABLE", None)

    def accept(self, **kw):
        body, sig = make_feed(**kw)
        self.assertEqual(F.check(self.state, self.cfg, fetch=fetcher(body, sig), force=True, public=PUB)["status"], "ok")

    def test_a_newer_signed_table_is_used_and_an_equal_one_is_not(self):
        self.accept(table=newer_table(checked="2026-10-23"))
        self.assertTrue(F.activate(self.state, PUB))
        self.assertEqual(A.load_table()["checked"], "2026-10-23")
        got = A.load_table()
        got["php"]["cves"].append("CVE-0-0")
        self.assertNotIn("CVE-0-0", A.load_table()["php"]["cves"])                             # callers get a copy
        self.assertEqual(F.summary(self.state, PUB)["table"], "feed")
        self.accept(serial=202610221300, table=newer_table(bump=0))
        self.assertFalse(F.activate(self.state, PUB))
        self.assertIsNone(A.FEED_TABLE)
        self.assertEqual(A.load_table()["serial"], builtin()["serial"])
        self.assertEqual(F.summary(self.state, PUB)["table"], "built_in")

    def test_the_stored_feed_is_checked_again_every_time_it_is_read(self):
        self.accept(table=newer_table())
        p = os.path.join(self.state, F.FEED)
        data = Path(p).read_bytes().replace(b'"checked"', b'"checkeD"')
        Path(p).write_bytes(data)
        self.assertIsNone(F.stored(self.state, PUB))
        self.assertFalse(F.activate(self.state, PUB))

    def test_an_explicit_table_path_is_never_replaced(self):
        self.accept(table=newer_table(checked="feed"))
        F.activate(self.state, PUB)
        path = Path(A.__file__).with_name("advisories.json")
        self.assertNotEqual(A.load_table(str(path))["checked"], "feed")

    def test_update_available_only_for_a_newer_version(self):
        self.accept(latest="99.0.0")
        info = F.summary(self.state, PUB)
        self.assertTrue(info["update_available"])
        self.assertEqual((info["latest"], info["current"]), ("99.0.0", __version__))
        self.accept(serial=202610221301, latest=__version__)
        self.assertFalse(F.summary(self.state, PUB)["update_available"])
        self.accept(serial=202610221302, latest="0.0.1")
        self.assertFalse(F.summary(self.state, PUB)["update_available"])

    def test_nothing_stored_means_built_in_and_never_checked(self):
        info = F.summary(self.state, PUB)
        self.assertEqual((info["table"], info["last_status"], info["update_available"]), ("built_in", "never", False))

    def test_the_push_goes_once_per_version(self):
        self.accept(latest="99.0.0")
        sent = []
        ncfg = owner_config(self.d, {"url": "http://127.0.0.1:9/topic"})
        os.rename(ncfg, os.path.join(self.d, "notify.json"))
        ncfg = os.path.join(self.d, "notify.json")
        sender = lambda cfg, msg, token: sent.append(msg) or True                              # noqa: E731
        self.assertEqual(F.notify_update(self.state, ncfg, sender=sender, public=PUB)["status"], "sent")
        self.assertEqual(F.notify_update(self.state, ncfg, sender=sender, public=PUB)["status"], "already")
        self.assertEqual(len(sent), 1)
        self.assertIn("99.0.0 is out", sent[0])
        self.assertIn(F.INSTALL, sent[0])
        self.accept(serial=202610221400, latest="99.0.1")
        F.notify_update(self.state, ncfg, sender=sender, public=PUB)
        self.assertEqual(len(sent), 2)

    def test_a_failed_push_is_tried_again(self):
        self.accept(latest="99.0.0")
        ncfg = owner_config(self.d, {"url": "http://127.0.0.1:9/topic"})
        self.assertEqual(F.notify_update(self.state, ncfg, sender=lambda *a: False, public=PUB)["status"], "send_failed")
        self.assertEqual(F.notify_update(self.state, ncfg, sender=lambda *a: True, public=PUB)["status"], "sent")

    def test_no_update_no_push(self):
        self.accept(latest=__version__)
        self.assertEqual(F.notify_update(self.state, "/nonexistent", sender=never, public=PUB)["status"], "none")


class TestArgonF10(unittest.TestCase):
    def test_a_corrupt_serial_in_the_state_file_never_raises(self):
        # Argon F-10: feed_state.json with "serial": "not-an-int" made check() and stored() raise
        d = tempfile.mkdtemp()
        state = os.path.join(d, "state")
        os.makedirs(state)
        for bad in ('"not-an-int"', "null", "[1]", "1e999", "-5"):
            Path(state, F.STATE).write_text('{"serial": %s, "last_status": "ok"}' % bad)
            body, sig = make_feed(serial=7)
            Path(state, F.FEED).write_bytes(body)
            Path(state, F.SIG).write_bytes(sig)
            self.assertIsNotNone(F.stored(state, PUB), bad)
            got = F.check(state, owner_config(d, {"update_check": True}), force=True, fetch=fetcher(body, sig), public=PUB)
            self.assertEqual(got["status"], "ok", bad)


class TestSetting(unittest.TestCase):
    def test_save_keeps_other_keys_and_is_owner_only(self):
        d = tempfile.mkdtemp()
        cfg = owner_config(d, {"posture": False, "explain": {"url": "http://127.0.0.1:11434", "model": "m"}})
        self.assertEqual(F.save_setting(cfg, True), "ok")
        with open(cfg) as fh:
            data = json.load(fh)
        self.assertEqual((data["update_check"], data["posture"], data["explain"]["model"]), (True, False, "m"))
        self.assertEqual(stat.S_IMODE(os.stat(cfg).st_mode), 0o600)
        self.assertEqual(F.load_setting(cfg), (True, "ok"))
        F.save_setting(cfg, False)
        self.assertEqual(F.load_setting(cfg), (False, "ok"))

    def test_a_config_it_cannot_read_is_never_overwritten(self):
        d = tempfile.mkdtemp()
        cfg = os.path.join(d, "config.json")
        Path(cfg).write_text("{ broken")
        os.chmod(cfg, 0o600)
        self.assertEqual(F.save_setting(cfg, True), "corrupt")
        self.assertEqual(Path(cfg).read_text(), "{ broken")

    def test_a_new_config_folder_is_owner_only(self):
        d = tempfile.mkdtemp()
        cfg = os.path.join(d, "new", "config.json")
        self.assertEqual(F.save_setting(cfg, True), "ok")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(cfg)).st_mode), 0o700)


class TestReportAndPage(unittest.TestCase):
    FORBIDDEN = ("safe", "secure", "clean", "protected", "not compromised")

    def test_report_lines(self):
        u = {"current": "0.5.0", "latest": "0.5.1", "update_available": True, "install": F.INSTALL, "table": "feed",
             "table_serial": 7, "last_check": 1, "last_status": "ok", "setting": True}
        text = "\n".join(R.updates_text(u))
        self.assertIn("Creakboard 0.5.1 is out (you have 0.5.0)", text)
        self.assertIn(F.INSTALL, text)
        self.assertIn("from the signed feed, serial 7", text)
        text = "\n".join(R.updates_text(dict(u, update_available=False, table="built_in", setting=False, last_status="never")))
        self.assertIn("built into this copy", text)
        self.assertIn("creakboard updates on", text)
        self.assertIn("never checked", text)
        bad = "\n".join(R.updates_text(dict(u, last_status="bad_signature")))
        self.assertIn("signature did not check out", bad)
        for word in self.FORBIDDEN:
            self.assertNotIn(word, text.lower())

    def test_page_line(self):
        v = U._updates_view({"current": "0.5.0", "latest": "0.5.1", "update_available": True, "install": F.INSTALL})
        self.assertTrue(v["available"])
        self.assertIn("0.5.1 is out", v["text"])
        v = U._updates_view({"current": "0.5.0", "table": "feed", "setting": True})
        self.assertEqual(v["text"], "Creakboard 0.5.0. Threat table from the signed update feed.")
        v = U._updates_view({"current": "0.5.0", "setting": False})
        self.assertIn("the button under Your plan turns them on", v["text"])
        self.assertEqual(U._updates_view(None), {"text": "", "available": False})


class TestCli(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state")
        os.makedirs(self.state, mode=0o700)
        self.addCleanup(setattr, A, "FEED_TABLE", None)

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = S.main(["--state", self.state, *args])
        return code, out.getvalue()

    def test_updates_on_off_status(self):
        self.assertEqual(self.cli("updates", "on")[0], 0)
        self.assertEqual(F.load_setting(os.path.join(self.state, "config.json")), (True, "ok"))
        self.assertIn("setting: on", self.cli("updates", "status")[1])
        self.cli("updates", "off")
        self.assertEqual(F.load_setting(os.path.join(self.state, "config.json")), (False, "ok"))

    def test_update_check_uses_the_network_only_when_asked(self):
        body, sig = make_feed(latest="99.0.0")
        with unittest.mock.patch.object(F, "default_fetch", fetcher(body, sig)), unittest.mock.patch.object(F, "PUBLIC_KEY", PUB):
            code, out = self.cli("update-check")
        self.assertEqual(code, 0)
        self.assertIn("99.0.0 is out", out)

    def run_counting(self):
        calls = []
        body, sig = make_feed(latest="99.0.0")
        root = os.path.join(self.d, "root")
        os.makedirs(root, exist_ok=True)
        with unittest.mock.patch.object(F, "default_fetch", fetcher(body, sig, calls)), unittest.mock.patch.object(F, "PUBLIC_KEY", PUB):
            code, out = self.cli("--root", root, "--no-posture", "run")
        return calls, out

    def test_run_with_checks_off_never_fetches(self):
        calls, out = self.run_counting()
        self.assertEqual(calls, [])
        self.assertIn("UPDATES:", out)
        self.assertIn("creakboard updates on", out)

    def test_run_with_checks_on_fetches_once_a_day(self):
        self.cli("updates", "on")
        calls, out = self.run_counting()
        self.assertEqual(len(calls), 2)
        self.assertIn("99.0.0 is out", out)
        calls, _ = self.run_counting()
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
