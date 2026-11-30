"""Mutation demonstration for shop repair seats (feed.request_seat, the POST rules in default_fetch, the seat words) and
the site page's buy links (packaging/fill_page.py): disable ONE guard in a temp copy; tests/test_seat_page.py must FAIL.
A guard the tests do not notice prints NOT DEMONSTRATED and the run exits non-zero. An unmutated copy must pass first.
Run: python3 -I tests/mutation_seat_page.py [guard names...]"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
TEST = HERE / "test_seat_page.py"
PKG = "src/sentinel_watch/"
FILES = sorted(p.name for p in (SRC / "src" / "sentinel_watch").glob("*.py")) + [
    "advisories.json", "relay_ports.json", "packaging/fill_page.py", "packaging/site/index.html"]


def rel(f):
    return f if "/" in f or not (f.endswith(".py") or f.endswith(".json")) else PKG + f


M = []  # (name, file, [(find, replace), ...]); every find must occur exactly once in its file


def m(name, f, find, repl=None):
    M.append((name, f, find if isinstance(find, list) else [(find, repl)]))


LI, FD, RP, FP, PG = "licence.py", "feed.py", "report.py", "packaging/fill_page.py", "packaging/site/index.html"
LABEL = "    label = re.sub(r\"[^\\w .,'#/-]\", \"\", str(label or \"\"))[:60]"

# ------------------------------------------------------------------ seats
m("seat_needs_a_cb1_key", FD, 'if not lic["key"].startswith("CB1-") or ', "if ")
m("seat_needs_a_shop_plan", FD, ' or licence.stated(lic["key"]).get("plan") != "shop"', "")
m("seat_label_cleaned", FD, LABEL, '    label = str(label or "")[:60]')
m("seat_label_capped", FD, LABEL, LABEL[:-5])
m("seat_reply_shape_checked", FD, "not isinstance(seat, str) or not licence.SEAT_RE.match(seat) or ", "not isinstance(seat, str) or ")
m("seat_re_anchored_start", FD, "not licence.SEAT_RE.match(seat)", "not re.search(licence.SEAT_RE.pattern[1:], seat)")  # ^ and match both anchor; drop both
m("seat_re_anchored_end", LI, '{80,90}\\Z")', '{80,90}")')
m("seat_expiry_in_future", FD, "not t < expires <= t + 8 * 86400", "not expires <= t + 8 * 86400")
m("seat_expiry_capped", FD, "not t < expires <= t + 8 * 86400", "not t < expires")
# (no mutation for the bool check on expires: the range check alone already refuses True, which is 1)
m("seat_refusal_reason_kept", FD, '        return {"status": "refused", "reason": e.reason}\n    except Exception:\n        return {"status": "unreachable"}\n    try:\n        reply',
  '        return {"status": "unreachable"}\n    except Exception:\n        return {"status": "unreachable"}\n    try:\n        reply')
m("post_only_to_seat_url", FD, "        if not headers or url != licence.seat_url():", "        if not headers:")
m("post_needs_the_key", FD, "        if not headers or url != licence.seat_url():", "        if url != licence.seat_url():")
m("key_only_to_paid_or_seat", FD, "        if url not in licence.paid_urls() and url != licence.seat_url():", "        if False:")
m("seat_words_show_the_seat", RP, '        out.append("    creakboard licence add " + r["seat"])', '        out.append("    creakboard licence add <seat>")')
m("seat_words_refusal_reason", RP, '        why = "the server said no: " + PAID_STATUS_TEXT.get(r.get("reason"), clean(str(r.get("reason")), 24))',
  '        why = "the server said no"')

# ------------------------------------------------------------------ buy links on the page
m("links_stripe_buy_only", FP, '"BUY_SHOP": r"^https://buy\\.stripe\\.com/[A-Za-z0-9_]{6,80}$",', '"BUY_SHOP": r"^https://.*$",')
m("links_anchored", FP, '"BUY_PERSONAL_MONTHLY": r"^https://buy\\.stripe\\.com/[A-Za-z0-9_]{6,80}$",', '"BUY_PERSONAL_MONTHLY": r"https://buy\\.stripe\\.com/[A-Za-z0-9_]{6,80}",')
m("portal_is_billing_stripe", FP, '"PORTAL": r"^https://billing\\.stripe\\.com/p/login/[A-Za-z0-9_]{6,80}$",', '"PORTAL": r"^https://(buy|billing)\\.stripe\\.com/.*$",')
m("links_test_mode_refused", FP, '        if "/test_" in v and not allow_test:', "        if False:")
m("links_unknown_keys_refused", FP, "    if extra:\n", "    if False:\n")
m("links_object_required", FP, "    if not isinstance(data, dict):\n        raise Refused", "    if False:\n        raise Refused")
m("stray_marker_stops_build", FP, "    if left:\n", "    if False:\n")
m("unused_block_dropped", FP, '    out = BLOCK[drop].sub("", src)', "    out = src")
m("page_discloses_install_id", PG, "a random install id (made once, not a hardware fingerprint)", "an id")
m("page_keeps_cancel_terms", PG, "<p>Cancel any time; you keep access until the end of the period you paid for.", "<p>Cancel any time.")


def _w(root, f, content):
    p = root / rel(f)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def run(srcdir):
    env = {"PATH": os.environ.get("PATH", ""), "SENTINEL_ROOT": str(srcdir)}
    try:
        return subprocess.run([sys.executable, "-I", str(TEST)], env=env, capture_output=True, text=True, timeout=90).returncode
    except subprocess.TimeoutExpired:
        return -9


def write_tree(d, base, changed=None, text=None):
    for g, content in base.items():
        _w(Path(d), g, text if g == changed else content)


def main():
    base = {f: (SRC / rel(f)).read_text() for f in FILES}
    assert run(SRC) == 0, "baseline must pass first"
    with tempfile.TemporaryDirectory() as d:  # an unmutated COPY must pass too, or every 'failure' below proves nothing
        write_tree(d, base)
        assert run(d) == 0, "the unmutated copy must pass"
    print("=== BASELINE: passes (source and an unmutated copy) ===")
    names = [x[0] for x in M]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    bad = 0
    only = set(sys.argv[1:])
    for name, f, pairs in M:
        if only and name not in only:
            continue
        text = base[f]
        ok = True
        for find, repl in pairs:
            if text.count(find) != 1:
                print(f"GUARD {name}: PATTERN {'NOT FOUND' if text.count(find) == 0 else 'AMBIGUOUS'} (fix the mutation)")
                ok = False
                break
            text = text.replace(find, repl)
        if not ok:
            bad += 1
            continue
        with tempfile.TemporaryDirectory() as d:
            write_tree(d, base, f, text)
            rc = run(d)
        print(f"GUARD {name}: " + ("test failed as required" + (" (tests hung and were stopped)" if rc == -9 else "") if rc != 0 else "NOT DEMONSTRATED"), flush=True)
        bad += 0 if rc != 0 else 1
    print(f"\n{len(M) - bad}/{len(M)} guards demonstrated")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
