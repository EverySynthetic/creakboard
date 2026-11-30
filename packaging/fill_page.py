#!/usr/bin/env python3
"""Fill the site page's buy links at build time: packaging/site/index.html -> the page the site serves.

The page source carries two kinds of block:
  <!--BUY--> ... <!--/BUY-->      shown once the Stripe links exist; holds @BUY_PERSONAL_MONTHLY@, @BUY_PERSONAL_YEARLY@,
                                  @BUY_SHOP@ and @PORTAL@
  <!--NOBUY--> ... <!--/NOBUY-->  shown until then ("Subscriptions open soon")

Links come from a JSON file (default packaging/buy_links.json, or $CREAKBOARD_BUY_LINKS):
  {"BUY_PERSONAL_MONTHLY": "https://buy.stripe.com/...", "BUY_PERSONAL_YEARLY": "...", "BUY_SHOP": "...",
   "PORTAL": "https://billing.stripe.com/p/login/..."}
No file: the NOBUY page is built. A file that is incomplete, or holds anything but Stripe's own payment-link and portal
addresses, stops the build. Stripe test-mode links stop it too, unless --allow-test (for a local test build only).

Usage: fill_page.py SRC OUT [--links FILE] [--allow-test]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

NEED = {
    "BUY_PERSONAL_MONTHLY": r"^https://buy\.stripe\.com/[A-Za-z0-9_]{6,80}$",
    "BUY_PERSONAL_YEARLY": r"^https://buy\.stripe\.com/[A-Za-z0-9_]{6,80}$",
    "BUY_SHOP": r"^https://buy\.stripe\.com/[A-Za-z0-9_]{6,80}$",
    "PORTAL": r"^https://billing\.stripe\.com/p/login/[A-Za-z0-9_]{6,80}$",
}
BLOCK = {name: re.compile(r"<!--%s-->(.*?)<!--/%s-->" % (name, name), re.S) for name in ("BUY", "NOBUY")}
LEFT = re.compile(r"@[A-Z][A-Z0-9_]*@|<!--/?(?:NO)?BUY-->")


class Refused(Exception):
    pass


def load_links(path, allow_test=False):
    """None when there is no file (the page says 'open soon'); otherwise every link, checked."""
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise Refused("links file is not a JSON object")
    extra = set(data) - set(NEED)
    if extra:
        raise Refused("unknown keys in links file: " + ", ".join(sorted(extra)))
    for k, rx in NEED.items():
        v = data.get(k)
        if not isinstance(v, str) or not re.match(rx, v):
            raise Refused(f"{k} is missing or not a Stripe address of the right kind")
        if "/test_" in v and not allow_test:
            raise Refused(f"{k} is a Stripe TEST-mode link; refusing it for a real build (use --allow-test locally)")
    return data


def fill(src, links):
    """The page with one set of blocks kept (markers removed) and the other dropped."""
    keep, drop = ("BUY", "NOBUY") if links else ("NOBUY", "BUY")
    out = BLOCK[drop].sub("", src)
    out = BLOCK[keep].sub(lambda m: m.group(1), out)
    if links:
        for k in NEED:
            out = out.replace("@" + k + "@", links[k])
    left = LEFT.findall(out)
    if left:
        raise Refused("unfilled placeholder or stray marker in the page: " + ", ".join(sorted(set(left))))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("src")
    ap.add_argument("out")
    ap.add_argument("--links", default=os.environ.get("CREAKBOARD_BUY_LINKS",
                                                     os.path.join(os.path.dirname(__file__), "buy_links.json")))
    ap.add_argument("--allow-test", action="store_true")
    a = ap.parse_args(argv)
    try:
        links = load_links(a.links, a.allow_test)
        with open(a.src, encoding="utf-8") as f:
            page = fill(f.read(), links)
    except (Refused, ValueError, OSError) as e:
        print(f"fill_page: {e}", file=sys.stderr)
        return 1
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"fill_page: {'buy links filled' if links else 'no buy links yet: page says subscriptions open soon'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
