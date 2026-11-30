"""Shop repair seats from the command line (`creakboard licence seat`: feed.request_seat, the only POST Creakboard makes)
and the site page's buy links (packaging/fill_page.py). No test touches the network: every fetch is injected, and the
one real-socket test points at a closed port on this computer.
Run: python3 -I tests/test_seat_page.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import base64, contextlib, io, json, os, sys, tempfile, time, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
sys.path.insert(0, os.path.join(SRC, "packaging"))
from sentinel_watch import feed as F  # noqa: E402
from sentinel_watch import licence as L  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
import fill_page as P  # noqa: E402

PAGE = Path(SRC, "packaging", "site", "index.html").read_text(encoding="utf-8")


def make_key(prefix="CB1-", **payload):
    payload = payload or {"v": 1, "kid": "1" * 16, "email": "bench@example.com", "plan": "shop", "issued": 1,
                          "shop": "Pop's Shop"}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{prefix}{body}.{'A' * 86}"


SHOP = make_key()
PERSONAL = make_key(v=1, kid="2" * 16, email="me@example.com", plan="personal", issued=1)
SEAT = make_key("CBS-", v=1, kid="1" * 16, sid="9" * 16, plan="shop", expires=2_000_000_000)
NOW = 1_900_000_000


class Poster:
    """fetch(url, headers=None, data=None) returning one answer (bytes or Exception). Records every call."""
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, url, headers=None, data=None):
        self.calls.append((url, dict(headers) if headers else None, data))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def reply(seat=SEAT, expires=NOW + 7 * 86400):
    return json.dumps({"seat": seat, "expires": expires}).encode()


class Seat(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def stored(self, key):
        self.assertEqual(L.save(self.state, key), "ok")
        return L.load(self.state)[0]

    def test_ok_posts_to_the_seat_address_with_the_key_and_a_clean_label(self):
        lic = self.stored(SHOP)
        p = Poster(reply())
        got = F.request_seat(self.state, "Mrs. Lee's laptop <script>", fetch=p, now=NOW)
        self.assertEqual(got["status"], "ok")
        self.assertEqual(got["seat"], SEAT)
        self.assertEqual(got["expires"], NOW + 7 * 86400)
        self.assertEqual(len(p.calls), 1)
        url, headers, data = p.calls[0]
        self.assertEqual(url, L.seat_url())
        self.assertEqual(headers, L.headers(lic))
        self.assertEqual(json.loads(data), {"label": "Mrs. Lee's laptop script"})

    def test_label_is_capped(self):
        self.stored(SHOP)
        p = Poster(reply())
        F.request_seat(self.state, "x" * 500, fetch=p, now=NOW)
        self.assertEqual(len(json.loads(p.calls[0][2])["label"]), 60)

    def test_no_key_stored_makes_no_request(self):
        p = Poster(reply())
        self.assertEqual(F.request_seat(self.state, "", fetch=p, now=NOW)["status"], "absent")
        self.assertEqual(p.calls, [])

    def test_personal_key_is_not_a_shop_key_and_makes_no_request(self):
        self.stored(PERSONAL)
        p = Poster(reply())
        self.assertEqual(F.request_seat(self.state, "", fetch=p, now=NOW)["status"], "not_a_shop_key")
        self.assertEqual(p.calls, [])

    def test_a_seat_cannot_mint_seats(self):
        self.stored(SEAT)
        p = Poster(reply())
        self.assertEqual(F.request_seat(self.state, "", fetch=p, now=NOW)["status"], "not_a_shop_key")
        self.assertEqual(p.calls, [])

    def test_refusal_reason_passed_through(self):
        self.stored(SHOP)
        got = F.request_seat(self.state, "", fetch=Poster(F.Refused("rate_limited")), now=NOW)
        self.assertEqual(got, {"status": "refused", "reason": "rate_limited"})

    def test_unreachable(self):
        self.stored(SHOP)
        self.assertEqual(F.request_seat(self.state, "", fetch=Poster(OSError("down")), now=NOW)["status"], "unreachable")

    def test_reply_must_be_a_seat(self):
        self.stored(SHOP)
        for bad in (reply(seat=SHOP), reply(seat=PERSONAL), reply(seat="CBS-short.x"), reply(seat=None),
                    reply(seat="x" + SEAT), reply(seat=SEAT + "!"), reply(seat=SEAT + "\n"),
                    b"not json", b"[1,2]", b'{"expires": 1}'):
            with self.subTest(bad=bad[:30]):
                self.assertEqual(F.request_seat(self.state, "", fetch=Poster(bad), now=NOW)["status"], "bad_reply")

    def test_reply_expiry_must_be_within_eight_days_ahead(self):
        self.stored(SHOP)
        for exp in (NOW, NOW - 1, NOW + 9 * 86400, True, "soon", None, 1.5):
            with self.subTest(exp=exp):
                got = F.request_seat(self.state, "", fetch=Poster(reply(expires=exp)), now=NOW)
                self.assertEqual(got["status"], "bad_reply")
        self.assertEqual(F.request_seat(self.state, "", fetch=Poster(reply(expires=NOW + 8 * 86400)), now=NOW)["status"], "ok")

    def test_nothing_is_saved_by_a_seat_request(self):
        self.stored(SHOP)
        before = sorted(os.listdir(self.state))
        F.request_seat(self.state, "", fetch=Poster(reply()), now=NOW)
        self.assertEqual(sorted(os.listdir(self.state)), before)
        self.assertEqual(L.load(self.state)[0]["key"], SHOP)


class OnlyPost(unittest.TestCase):
    """default_fetch: a body goes only to the seat address and only with the key."""
    def test_body_to_any_other_address_refused(self):
        for url in list(L.paid_urls()) + ["https://everysynthetic.org/creakboard/feed/feed.json", "https://example.com/x"]:
            with self.subTest(url=url):
                with self.assertRaisesRegex(ValueError, "refused_url"):
                    F.default_fetch(url, headers={"Authorization": "Bearer x"}, data=b"{}")

    def test_body_without_the_key_refused(self):
        with self.assertRaisesRegex(ValueError, "refused_url"):
            F.default_fetch(L.seat_url(), data=b"{}")

    def test_key_still_refused_off_the_paid_addresses(self):
        with self.assertRaisesRegex(ValueError, "refused_url"):
            F.default_fetch("https://everysynthetic.org/creakboard/feed/feed.json", headers={"Authorization": "Bearer x"})

    def test_seat_address_allowed_with_key_and_body(self):
        # A closed port on this computer: getting past the address checks means a connection error, not refused_url.
        with unittest.mock.patch.dict(os.environ, {"CREAKBOARD_PAID_BASE": "http://127.0.0.1:9"}):
            self.assertEqual(L.seat_url(), "http://127.0.0.1:9/shop-seat")
            with self.assertRaises(Exception) as cm:
                F.default_fetch(L.seat_url(), headers={"Authorization": "Bearer x"}, data=b"{}")
            self.assertNotEqual(str(cm.exception), "refused_url")

    def test_seat_url_follows_the_paid_base(self):
        self.assertEqual(L.seat_url(), L.PAID_BASE + "/shop-seat")
        with unittest.mock.patch.dict(os.environ, {"CREAKBOARD_PAID_BASE": "http://evil.example"}):
            self.assertEqual(L.seat_url(), L.PAID_BASE + "/shop-seat")


class SeatWords(unittest.TestCase):
    def test_ok_prints_the_whole_seat_and_how_to_use_it(self):
        text = "\n".join(R.seat_text({"status": "ok", "seat": SEAT, "expires": NOW + 7 * 86400, "label": "bench 3"}))
        self.assertIn("creakboard licence add " + SEAT, text)
        self.assertIn("bench 3", text)
        self.assertIn("7 days", text)

    def test_each_failure_says_why(self):
        for st, word in (("absent", "add your shop key"), ("not_a_shop_key", "Shop plan"), ("unreachable", "reach"),
                         ("bad_reply", "did not look right"), ("corrupt", "not readable")):
            with self.subTest(st=st):
                text = "\n".join(R.seat_text({"status": st}))
                self.assertIn(word, text)
                self.assertNotIn("licence add CBS", text)
        self.assertIn(R.PAID_STATUS_TEXT["seats_full"], "\n".join(R.seat_text({"status": "refused", "reason": "seats_full"})))

    def test_command(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with unittest.mock.patch.object(F, "request_seat", return_value={"status": "ok", "seat": SEAT, "expires": NOW,
                                                                        "label": ""}) as rs:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = S.main(["--state", tmp.name, "licence", "seat", "--label", "bench"])
        self.assertEqual(rc, 0)
        self.assertEqual(rs.call_args[0][1], "bench")
        self.assertIn(SEAT, out.getvalue())
        with unittest.mock.patch.object(F, "request_seat", return_value={"status": "not_a_shop_key"}):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(S.main(["--state", tmp.name, "licence", "seat"]), 1)


LINKS = {"BUY_PERSONAL_MONTHLY": "https://buy.stripe.com/aaaaaa1", "BUY_PERSONAL_YEARLY": "https://buy.stripe.com/bbbbbb2",
         "BUY_SHOP": "https://buy.stripe.com/cccccc3", "PORTAL": "https://billing.stripe.com/p/login/dddddd4"}


class Page(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def links_file(self, data):
        p = os.path.join(self.tmp.name, "links.json")
        with open(p, "w") as f:
            json.dump(data, f)
        return p

    def test_no_links_file_builds_the_open_soon_page(self):
        out = P.fill(PAGE, P.load_links(os.path.join(self.tmp.name, "absent.json")))
        self.assertIn("Subscriptions open soon", out)
        self.assertNotIn("stripe.com", out)
        self.assertNotIn('class="btn"', out)
        self.assertNotIn("@", out.split("<body>", 1)[1].replace("don@everysynthetic.org", ""))

    def test_links_fill_the_buttons_and_drop_open_soon(self):
        out = P.fill(PAGE, P.load_links(self.links_file(LINKS)))
        for v in LINKS.values():
            self.assertIn(f'href="{v}"', out)
        self.assertNotIn("Subscriptions open soon", out)
        # 2026-10-30 (Don): subscribe in the first screen too, and cancel loud and up front
        self.assertEqual(out.count('class="btn"'), 6)                       # 3 in the top strip, 3 in Price
        for k in ("BUY_PERSONAL_MONTHLY", "BUY_PERSONAL_YEARLY", "BUY_SHOP"):
            self.assertEqual(out.count(f'href="{LINKS[k]}"'), 2, k)
        self.assertEqual(out.count(f'href="{LINKS["PORTAL"]}"'), 5)        # top strip, cancel box, small print, FAQ, footer
        top = out.index('class="plans-top"')
        self.assertLess(top, out.index('class="limits"'))                   # inside the hero, before the long text
        self.assertLess(out.index(f'href="{LINKS["PORTAL"]}"'), out.index('id="week"'))
        self.assertIn("<details open><summary>How do I cancel?</summary>", out)
        self.assertNotIn("<!--BUY", out)
        self.assertNotIn("<!--/BUY", out)

    def test_test_mode_links_refused_unless_allowed(self):
        bad = dict(LINKS, BUY_SHOP="https://buy.stripe.com/test_cccccc3")
        with self.assertRaisesRegex(P.Refused, "TEST-mode"):
            P.load_links(self.links_file(bad))
        self.assertEqual(P.load_links(self.links_file(bad), allow_test=True)["BUY_SHOP"], bad["BUY_SHOP"])

    def test_only_stripe_addresses_of_the_right_kind(self):
        for k, v in (("BUY_SHOP", "https://evil.example/cccccc3"), ("BUY_SHOP", "http://buy.stripe.com/cccccc3"),
                     ("BUY_SHOP", "javascript:alert(1)"), ("BUY_SHOP", "https://buy.stripe.com.evil.example/x123456"),
                     ("BUY_SHOP", 'https://buy.stripe.com/abc123" onclick="x'), ("PORTAL", "https://buy.stripe.com/dddddd4"),
                     ("BUY_PERSONAL_MONTHLY", "https://billing.stripe.com/p/login/aaaaaa1"), ("BUY_SHOP", 7)):
            with self.subTest(k=k, v=v):
                with self.assertRaises(P.Refused):
                    P.load_links(self.links_file(dict(LINKS, **{k: v})))
        for k in ("BUY_PERSONAL_MONTHLY", "BUY_PERSONAL_YEARLY", "BUY_SHOP"):
            for v in (LINKS[k] + '" onclick="x', LINKS[k] + "/x", "https://buy.stripe.com/abc"):
                with self.subTest(k=k, v=v):
                    with self.assertRaises(P.Refused):
                        P.load_links(self.links_file(dict(LINKS, **{k: v})))

    def test_incomplete_or_unknown_keys_refused(self):
        part = dict(LINKS)
        del part["PORTAL"]
        with self.assertRaises(P.Refused):
            P.load_links(self.links_file(part))
        with self.assertRaises(P.Refused):
            P.load_links(self.links_file(dict(LINKS, EXTRA="https://buy.stripe.com/eeeeee5")))
        with self.assertRaises(P.Refused):
            P.load_links(self.links_file(["https://buy.stripe.com/aaaaaa1"]))
        with self.assertRaises(P.Refused):
            P.load_links(self.links_file(["PORTAL"]))

    def test_a_stray_placeholder_or_marker_stops_the_build(self):
        for src in (PAGE + "@BUY_TEAM@", PAGE.replace("<!--/NOBUY-->", "", 1), PAGE + "<!--BUY-->"):
            with self.subTest(src=src[-20:]):
                with self.assertRaises(P.Refused):
                    P.fill(src, None)
                with self.assertRaises(P.Refused):
                    P.fill(src, LINKS)

    def test_main_writes_the_page_and_fails_closed(self):
        out = os.path.join(self.tmp.name, "index.html")
        src = os.path.join(SRC, "packaging", "site", "index.html")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(P.main([src, out, "--links", self.links_file(LINKS)]), 0)
        self.assertIn(LINKS["BUY_SHOP"], Path(out).read_text())
        os.unlink(out)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(P.main([src, out, "--links", self.links_file(dict(LINKS, BUY_SHOP="https://x.example/a"))]), 1)
        self.assertFalse(os.path.exists(out))

    def test_page_tells_the_truth_about_what_goes_out(self):
        for need in ("random install id", "not a hardware fingerprint", "actively exploited", "30 days",
                     "$5 a month", "$50 a year", "$15 a month", "7-day repair seats", "keep access until the end of the period you paid for"):
            with self.subTest(need=need):
                self.assertIn(need, PAGE)
        self.assertNotIn("it isn't a live tripwire", PAGE)


if __name__ == "__main__":
    unittest.main(verbosity=1)
