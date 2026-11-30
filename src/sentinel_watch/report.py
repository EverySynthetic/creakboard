"""Creakboard stage D report: turns one scan result into a one-page human report and a stable JSON document.

Pure functions, no I/O, no clock unless the caller passes one. The input is the scan.py result dict and is UNTRUSTED (it holds
text from a possibly hostile machine): every string is cleaned and capped, nothing raises on wrong-typed input.

The status words are deliberately narrow. There is no 'clean' and no 'safe': 'no_changes_observed' means only that nothing
Creakboard can see differs from the baseline; 'no_baseline' means nothing was compared at all (scan exit 3).
"""
from __future__ import annotations

import time

from . import scoring
from . import ui_text
from .common import clean

LIMITS = {"findings": 50, "files_per_finding": 5, "reasons": 6, "title": 200, "path": 300, "ids": 20,
          "posture_checks": 12, "posture_changes": 10, "posture_text": 200, "advisory_products": 4}
STATUS_WORDS = ("no_baseline", "changes_found", "no_changes_observed")
LIMITS_TEXT = ("Creakboard reports what differs from your baseline and what it could not see. It cannot show that a machine is "
               "safe or uncompromised; the collectors are read-only; the program writes only into its own state folder, "
               "and sends a push only if you configured one.")


def _int(x, default=0):
    return x if isinstance(x, int) and not isinstance(x, bool) else default


def _one(f):
    """One finding reduced to what a person needs. Anything odd becomes a safe default, never an exception."""
    f = f if isinstance(f, dict) else {}
    sev = _int(f.get("severity"), -1)
    if sev < 0:
        try:
            sev = scoring.score(f)
        except Exception:  # a hostile fact must not take the report down
            sev = 0
    sev = max(0, min(100, sev))
    files = []
    ev = f.get("evidence")
    for x in (ev.get("files") if isinstance(ev, dict) and isinstance(ev.get("files"), list) else [])[:LIMITS["files_per_finding"]]:
        if isinstance(x, dict) and x.get("path") is not None:
            files.append(clean(x.get("path"), LIMITS["path"]))
    reasons = []
    try:
        for rid, pts in scoring.explain(f)[: LIMITS["reasons"] * 2]:
            if pts and len(reasons) < LIMITS["reasons"]:
                reasons.append({"rule": clean(rid, 64), "points": _int(pts)})
    except Exception:
        reasons = []
    return {
        "id": clean(f.get("id", ""), 16),
        "kind": clean(f.get("kind", ""), 64),
        "status": clean(f.get("status", ""), 16),
        "severity": sev,
        "severity_label": scoring.severity_label(sev),
        "verdict": scoring.verdict_for(sev),
        "title": clean(f.get("title", ""), LIMITS["title"]),
        "detail": clean(f.get("detail", ""), 400) if str(f.get("kind") or "") in ("connection", "neighbor") else "",
        "origin_text": clean(f.get("origin_text", ""), 400),
        "options_text": clean(f.get("options_text", ""), 200),
        "files": files,
        "reasons": reasons,
    }


POSTURE_STATUS = ("compared", "off", "skipped", "not_baselined", "no_baseline")
POSTURE_PARTS = ("wired", "wifi", "bluetooth")
POSTURE_VERDICTS = ("unchanged", "changed", "not_visible")   # the only three words; anything else is shown as not_visible
POSTURE_REASONS = {"flag": "--no-posture", "config": "config.json says posture false", "root_not_real": "--root is not /: posture reads the live machine",
                   "watch": "watch compares connections and neighbours only"}


def _posture(p):
    """The posture section, reduced to plain words and capped. Anything unexpected becomes not_visible, never a better word."""
    p = p if isinstance(p, dict) else {}
    status = p.get("status") if p.get("status") in POSTURE_STATUS else "not_visible"
    out = {"status": status, "reason": clean(p.get("reason", ""), 40), "config_ignored": clean(p.get("config_ignored", ""), 40), "parts": {},
           "not_applicable": [x for x in POSTURE_PARTS if x in (p.get("not_applicable") if isinstance(p.get("not_applicable"), list) else [])]}
    parts = p.get("parts") if isinstance(p.get("parts"), dict) else {}
    for part in POSTURE_PARTS:
        pd = parts.get(part) if isinstance(parts.get(part), dict) else None
        if pd is None:
            continue
        checks = []
        for c in (pd.get("checks") if isinstance(pd.get("checks"), list) else [])[: LIMITS["posture_checks"]]:
            c = c if isinstance(c, dict) else {}
            changes = []
            for ch in (c.get("changes") if isinstance(c.get("changes"), list) else [])[: LIMITS["posture_changes"]]:
                ch = ch if isinstance(ch, dict) else {}
                changes.append({"what": clean(ch.get("what", ""), LIMITS["posture_text"]), "rule": clean(ch.get("rule", ""), 40),
                                "status": clean(ch.get("status", ""), 16), "id": clean(ch.get("id", ""), 16),
                                "accepted": ch.get("accepted") is True})
            checks.append({"check": clean(c.get("check", ""), 40), "verdict": c.get("verdict") if c.get("verdict") in POSTURE_VERDICTS else "not_visible",
                           "reason": clean(c.get("reason", ""), 40), "changes": changes})
        verdict = pd.get("verdict") if pd.get("verdict") in POSTURE_VERDICTS else "not_visible"
        out["parts"][part] = {"verdict": verdict, "checks": checks}
    return out


ADV_STATUS = ("compared", "not_baselined", "no_baseline", "recorded")
ADV_EXPOSURE = ("exposed", "not_exposed", "not_visible", "not_a_service")
# A product line is shown only when it is one of these. Anything else, including a nicer word, becomes not_visible.
ADV_PHRASES = ("no Python package folders were found on this computer, so there was no LiteLLM install to check", "vulnerable version installed (fixed in ", "end of life: check your vendor's backport",
               "not affected by these advisories", "reported affected (fixed in ", "patched by your distribution (its changelog lists ",
               "poisoned release 1.82.7 found", "poisoned release 1.82.8 found", "poisoned release 1.107.0 found",
               "poisoned releases named by GHSA-92x9-889m-jgmw found", "present and not this incident",
               "readable site-packages did not contain 1.82.7, 1.82.8, or 1.107.0 (GHSA-92x9-889m-jgmw)",
               "cook.pth found in site-packages",
               "sitecustomize.py next to a LiteLLM footprint", "incident image digest found",
               "vulnerable proxy version named by GHSA-7hp6-4w63-5g45")
ADV_MITIGATION = ("on", "off", "absent", "not_visible")


def _phrase_ok(text):
    return isinstance(text, str) and any(text.startswith(p) for p in ADV_PHRASES)


def _advisories(block):
    """The advisory section, capped. An unexpected phrase or exposure word becomes not_visible, never a better word."""
    block = block if isinstance(block, dict) else {}
    status = block.get("status") if block.get("status") in ADV_STATUS else "not_visible"
    products = []
    raw = block.get("products") if isinstance(block.get("products"), list) else []
    for prod in raw[: LIMITS["advisory_products"]]:
        prod = prod if isinstance(prod, dict) else {}
        phrase = prod.get("phrase") if _phrase_ok(prod.get("phrase")) else "not_visible"
        if prod.get("verdict") == "not_visible":
            phrase = "not_visible"
        exp = prod.get("exposure")
        exposure = exp if exp in ADV_EXPOSURE else "not_visible"
        ver = prod.get("version")
        if isinstance(ver, (list, tuple)) and len(ver) == 3:
            ver = ".".join(str(int(x)) for x in ver if isinstance(x, int) and not isinstance(x, bool))
        products.append({"product": clean(prod.get("product") or "", 16), "version": clean(ver or "", 32),
                         "phrase": clean(phrase, 240), "exposure": exposure,
                         "reason": clean(prod.get("reason") or "", 40),
                         "note": clean(prod.get("note") or "", 160),
                         "cves": [clean(x, 24) for x in (prod.get("cves") or []) if isinstance(x, str)][:6]})
    mit = block.get("mitigation") if isinstance(block.get("mitigation"), dict) else {}
    mstatus = mit.get("status") if mit.get("status") in ADV_MITIGATION else "not_visible"
    return {"status": status, "products": products, "mitigation": {"status": mstatus, "reason": clean(mit.get("reason") or "", 40),
            "note": clean(mit.get("note") or "", 120)}}


def build(result, now=None, threshold=scoring.ALERT_AT):
    """The report document. now: epoch seconds (default: the clock). threshold: severity at which a finding is an alert."""
    result = result if isinstance(result, dict) else {}
    raw = result.get("findings") if isinstance(result.get("findings"), list) else []
    nv = result.get("not_visible") if isinstance(result.get("not_visible"), list) else []
    nv_items = []
    for f in nv:
        if not isinstance(f, dict):
            continue
        nv_items.append({
            "kind": clean(f.get("kind", ""), 40),
            "source": clean(f.get("source", ""), 80),
            "reason": clean(f.get("reason", ""), 40),
        })
        if len(nv_items) >= 20:
            break
    findings = sorted((_one(f) for f in raw), key=lambda r: (-r["severity"], r["id"], r["title"]))
    if result.get("warning"):
        status = "no_baseline"
    elif findings:
        status = "changes_found"
    else:
        status = "no_changes_observed"
    by_band = {label: 0 for _, label in scoring.BANDS}
    for r in findings:
        by_band[r["severity_label"]] += 1
    threshold = threshold if isinstance(threshold, int) and not isinstance(threshold, bool) else scoring.ALERT_AT
    alerts = [r for r in findings if r["severity"] >= threshold]
    nb = result.get("not_baselined") if isinstance(result.get("not_baselined"), list) else []
    extra = {}
    if isinstance(result.get("newly_visible"), list):    # never alerts: not a change on the machine (scan._fold_after_update)
        newly = sorted((_one(f) for f in result["newly_visible"] if isinstance(f, dict)), key=lambda r: (-r["severity"], r["id"], r["title"]))
        extra["newly_visible"] = {"count": len(newly), "findings": newly[: LIMITS["findings"]], "saved": result.get("newly_visible_saved") is True}
    return {
        "version": 1,
        "generated": int(time.time() if now is None else now),
        "status": status,
        "warning": clean(result.get("warning"), 64) if result.get("warning") else None,
        "counts": {"findings": len(findings), "alerts": len(alerts), "not_visible": len(nv), "by_severity": by_band},
        "not_visible_items": nv_items,
        "alert_threshold": threshold,
        "alert_ids": [r["id"] for r in alerts][: LIMITS["ids"]],
        "findings": findings[: LIMITS["findings"]],
        "omitted": max(0, len(findings) - LIMITS["findings"]),
        "not_baselined": [clean(x, 32) for x in nb[:20]],
        "posture": _posture(result.get("posture")),
        "advisories": _advisories(result.get("advisories")),
        "limits": LIMITS_TEXT,
        "partial": result.get("partial") is True,
        "scope": "watch" if result.get("scope") == "watch" else "scan",
        **extra,
    }


def _posture_text(p):
    """The posture block: one line per part, then only the checks that changed or could not be seen. No word other than
    unchanged / changed / not_visible is ever used as a verdict."""
    names = {"wired": "wired/routing", "wifi": "Wi-Fi", "bluetooth": "Bluetooth"}
    if p["status"] != "compared":
        why = POSTURE_REASONS.get(p["reason"], p["reason"])
        return [f"POSTURE (wired, Wi-Fi, Bluetooth): {p['status']}" + (f" ({why})" if why else "") + (
            "  Nothing was compared." if p["status"] in ("not_baselined", "no_baseline") else "")]
    out = ["POSTURE (this machine's own links and radios, compared with your baseline):"]
    for part in POSTURE_PARTS:
        pd = p["parts"].get(part)
        if pd is None and part in p.get("not_applicable", []):
            out.append(f"  {names[part]}: not checked on this operating system")
            continue
        if pd is None:
            out.append(f"  {names[part]}: not_visible (not collected)")
            continue
        out.append(f"  {names[part]}: {pd['verdict']}")
        for c in pd["checks"]:
            if c["verdict"] == "not_visible":
                out.append(f"    - {c['check']}: not_visible ({c['reason'] or 'unknown'})")
            for ch in c["changes"]:
                tag = f" [{ch['rule']}]" if ch["rule"] and ch["rule"] != "unscored_change" else ""
                acc = " (accepted by your known-good list)" if ch["accepted"] else ""
                out.append(f"    - {ch['what']}{tag}{acc}" + (f"  (id {ch['id']})" if ch["id"] else ""))
    if p["config_ignored"]:
        out.append(f"  note: config.json was ignored ({p['config_ignored']}); posture stays on")
    return out


def _advisories_text(block):
    """Version lines are current state. Footprints that became findings already say 'changed since your baseline'."""
    status = block.get("status") or "not_visible"
    out = ["ADVISORIES (October 2026 PHP, Ollama, Node.js and LiteLLM checks; footprints are changed since your baseline):"]
    if status in ("not_baselined", "no_baseline"):
        out.append(f"  footprints: {status} (nothing compared)")
    elif status == "recorded":
        out.append("  footprints: recorded in the baseline")
    else:
        out.append(f"  footprints: {status}")
    for prod in block.get("products") or []:
        label = {"php": "PHP", "ollama": "Ollama", "litellm": "LiteLLM", "node": "Node.js"}.get(prod.get("product"), prod.get("product") or "product")
        extra = f"; {prod['note']}" if prod.get("note") else ""
        if prod.get("phrase") == "not_visible":
            why = prod.get("reason") or "unknown"
            out.append(f"  {label}: not_visible ({why}){extra}")
            continue
        ver = f" {prod['version']}" if prod.get("version") else ""
        exp = prod.get("exposure") or "not_visible"
        if exp == "not_a_service":
            out.append(f"  {label}{ver}: {prod.get('phrase')}; not checked as a network service{extra}")
        else:
            out.append(f"  {label}{ver}: {prod.get('phrase')}; exposure: {exp}{extra}")
    mit = block.get("mitigation") or {}
    note = mit.get("note") or "partial mitigation for CVE-2026-109619, not a full fix"
    if mit.get("status") == "not_visible":
        out.append(f"  session.upload_progress.enabled: not_visible ({mit.get('reason') or 'unknown'}). {note}")
    else:
        out.append(f"  session.upload_progress.enabled: {mit.get('status')}. {note}")
    return out


def render_text(rep):
    """One page, evidence first: what changed and where, then why it scored, then what was not visible."""
    out = []
    st = rep["status"]
    head = {"no_baseline": "NO BASELINE: nothing was compared. This is not a clean result. Run: creakboard --agents baseline",
            "changes_found": f"{rep['counts']['findings']} change(s) from baseline, {rep['counts']['alerts']} at or above {rep['alert_threshold']} (score 0-100; 70 and up is an alert, 35 and up is worth a look)",
            "no_changes_observed": "No changes observed from baseline (this is not a statement that the machine is safe)"}[st]
    out.append("CREAKBOARD REPORT: " + head)
    if rep.get("warning"):
        out.append("warning: " + rep["warning"])
    tw = rep.get("tripwires")
    if isinstance(tw, dict) and tw.get("attention"):
        out.append("")
        out += tripwire_text(tw)
    for r in rep["findings"]:
        out.append("")
        out.append(f"[{r['severity_label'].upper()} {r['severity']}] {r['title']}  (id {r['id']}, {r['kind']}, {r['status']})")
        for p in r["files"]:
            out.append("  file: " + p)
        if r.get("origin_text"):
            out.append("  " + r["origin_text"])
        if r.get("options_text"):
            out.append("  " + r["options_text"])
        if r.get("detail") and r.get("kind") in ("connection", "neighbor"):
            out.append("  " + r["detail"])
        if r["reasons"]:
            out.append("  scored: " + ", ".join(f"{x['rule']} {x['points']:+d}" for x in r["reasons"]))
        if r.get("explanation"):
            out.append("  explanation: " + r["explanation"])
    if rep["omitted"]:
        out.append(f"\n... {rep['omitted']} more finding(s) not shown; use --json for the capped list and re-run after review.")
    nv = rep.get("newly_visible")
    if isinstance(nv, dict) and nv.get("count"):
        out.append("")
        out.append(f"Newly visible after updating Creakboard (not changes on your machine): {nv['count']}")
        out.append("  This version reads more, or reads differently, than the one that wrote your baseline. These were already")
        out.append("  there, so they are not alerts and are not sent to your phone. " + (
            "They are part of your baseline now and will not show again." if nv.get("saved") else
            "They show here until a report or run on this machine adds them to your baseline."))
        for r in nv.get("findings") or []:
            out.append(f"  [{r['severity']}] {r['title']}")
        if nv["count"] > len(nv.get("findings") or []):
            out.append(f"  ... {nv['count'] - len(nv.get('findings') or [])} more")
    out.append("")
    if rep.get("scope") != "watch":
        out += _posture_text(rep["posture"])
        out.append("")
        out += _advisories_text(rep.get("advisories") or {"status": "not_visible", "products": [], "mitigation": {"status": "not_visible"}})
        out.append("")
    if isinstance(rep.get("updates"), dict):
        out += updates_text(rep["updates"])
        out.append("")
    if isinstance(tw, dict) and not tw.get("attention"):
        out.append(f"Tripwires: {len(tw.get('baits') or [])} bait(s) in place, watcher running, logbook chain intact, no touches")
        out.append("")
    if rep.get("partial"):
        out.append("partial: stopped early")
    if rep.get("explain_note"):
        out.append(rep["explain_note"])
    if rep["not_baselined"]:
        out.append("Not baselined yet (nothing compared): " + ", ".join(rep["not_baselined"]))
    out.append(f"Could not see: {rep['counts']['not_visible']} source(s)")
    for item in rep.get("not_visible_items") or []:
        why = ui_text.human(item.get("reason") or "unknown")
        kind = item.get("kind") or "item"
        src = item.get("source") or ""
        out.append(f"  {kind}" + (f" ({src})" if src else "") + f": {why}")
    out.append(rep["limits"])
    return "\n".join(out) + "\n"


UPDATE_STATUS_TEXT = {"ok": "checked", "never": "never checked", "off": "update checks are off", "recent": "checked",
                      "fetch_failed": "could not reach everysynthetic.org", "too_large": "the feed was too large and was ignored",
                      "bad_signature": "the feed's signature did not check out, so it was ignored",
                      "bad_feed": "the feed could not be read, so it was ignored",
                      "older": "the feed was older than one already accepted, so it was ignored", "no_key": "no feed key"}


def updates_text(u):
    """The UPDATES section: the version, a newer release if the signed feed names one, where the threat table came from."""
    out = ["UPDATES:"]
    cur = clean(u.get("current") or "", 16)
    if u.get("update_available") and u.get("latest"):
        out.append(f"  Creakboard {clean(u['latest'], 16)} is out (you have {cur}). Update: {clean(u.get('install') or '', 120)}")
    else:
        out.append(f"  Creakboard {cur}" + (" (the newest the feed names)" if u.get("latest") else ""))
    if u.get("table") == "feed":
        tier = {"paid": "paid live feed", "free": "free feed"}.get(u.get("source"), "signed feed")
        out.append(f"  threat table: from the {tier}, serial {clean(str(u.get('table_serial')), 16)}")
    else:
        out.append("  threat table: the one built into this copy")
    last = u.get("last_check")
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(last)) if isinstance(last, (int, float)) and last > 0 else ""
    word = UPDATE_STATUS_TEXT.get(u.get("last_status"), "unknown")
    out.append(f"  last feed check: {word}" + (f" ({when})" if when and u.get("last_status") not in ("never", "off") else ""))
    if u.get("setting") is False:
        out.append("  daily checks are off; turn them on with: creakboard updates on")
    ps = u.get("paid_status")
    if u.get("licence") == "ok" and ps not in (None, "ok"):
        out.append(f"  paid feed: {PAID_STATUS_TEXT.get(ps, clean(str(ps), 24))}; using the free feed meanwhile")
    elif u.get("licence") in ("untrusted_file", "corrupt"):
        out.append("  licence file is not usable (" + u["licence"] + "); add the key again: creakboard licence add KEY")
    elif u.get("licence") == "absent" and u.get("source") != "paid":
        out.append("  free tier. Subscribers get every new check the day it's verified: everysynthetic.org/creakboard")
    return out


WATCHER_TEXT = {"running": "running", "stopped": "STOPPED (it wrote a clean stop line)",
                "silent": "SILENT: no heartbeat for over two hours (stopped, crashed, or killed)",
                "never_started": "never started: run systemctl --user enable --now creakboard-tripwire"}
BAIT_TEXT = {"missing": "MISSING (deleted or moved)", "replaced": "REPLACED (no longer a plain file)",
             "changed": "CHANGED (different file or size)"}


def tripwire_text(tw):
    """The TRIPWIRES block. Hits come first, because nobody has a reason to open those files."""
    n = tw.get("open_hit_count") or 0
    head = (f"TRIPWIRES: {n} touch(es) not marked OK" if n else "TRIPWIRES: needs a look")
    out = [head]
    for h in tw.get("open_hits") or []:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["time"])) if isinstance(h.get("time"), int) else "?"
        by = f", held open by {', '.join(h['holding_it'])}" if h.get("holding_it") else ""
        out.append(f"  #{h.get('seq')} {when}: {clean(str(h.get('bait')).replace('_', ' '), 32)} bait "
                   f"{', '.join(h.get('events') or []) or 'touched'}{by}")
    if n:
        out.append("  If one was your own backup or search: creakboard tripwire ok <#>. Otherwise do not wipe the machine; "
                   "run: creakboard logbook export")
    for b in tw.get("baits") or []:
        if b.get("state") != "ok":
            out.append(f"  bait {clean(str(b.get('path')), 200)}: {BAIT_TEXT.get(b.get('state'), clean(str(b.get('state')), 16))}")
    if tw.get("chain") in ("broken", "unreadable"):
        out.append(f"  LOGBOOK CHAIN {str(tw['chain']).upper()}: {clean(str(tw.get('chain_problem') or ''), 80)} "
                   "(someone may have edited it; compare with the numbers on your phone)")
    if tw.get("gaps"):
        out.append(f"  {tw['gaps']} gap(s) in the watcher's heartbeat: times nothing was watching")
    if tw.get("watcher") != "running":
        out.append("  watcher: " + WATCHER_TEXT.get(tw.get("watcher"), "?"))
    return out


PAID_STATUS_TEXT = {
    "bad_key": "the key was not accepted", "bad_install": "this install's id was refused",
    "inactive": "the subscription is not active", "revoked": "the key was revoked", "expired": "the key or shop seat expired",
    "seats_full": "every machine on this plan is in use", "rate_limited": "too many requests, it will try again",
    "feed_unavailable": "the paid feed is down for a moment", "unreachable": "could not reach the licence server",
    "bad_signature": "the paid feed failed its signature check", "bad_feed": "the paid feed was not readable",
    "older": "the paid feed was older than the one kept here"}


def licence_text(r):
    """`creakboard licence status` in plain words."""
    out = ["LICENCE:"]
    st = r.get("status")
    if st in ("absent", "untrusted_file", "corrupt"):
        out.append({"absent": "  no key stored: free tier. Subscriptions: everysynthetic.org/creakboard",
                    "untrusted_file": "  licence.json is not owner-only or not a plain file; refusing it",
                    "corrupt": "  licence.json is not readable; add the key again"}[st])
        return out
    s = r.get("stated") or {}
    out.append(f"  key {clean(r.get('key') or '?', 16)} ({clean(str(s.get('kind', 'key')), 12)}), "
               f"plan as stated: {clean(str(s.get('plan', '?')), 20)}" +
               (f", shop: {clean(str(s['shop']), 60)}" if s.get("shop") else ""))
    if st == "ok":
        if r.get("active"):
            seats = f", machines {r.get('seats_used')}/{r.get('seats_max')}" if r.get("seats_max") else ""
            out.append(f"  active: {clean(str(r.get('plan') or '?'), 20)}{seats}")
            if r.get("expires"):
                out.append("  until " + time.strftime("%Y-%m-%d", time.localtime(int(r["expires"]))))
        else:
            out.append("  NOT active: " + PAID_STATUS_TEXT.get(r.get("reason"), clean(str(r.get("reason")), 24)))
    elif st == "refused":
        out.append("  NOT active: " + PAID_STATUS_TEXT.get(r.get("reason"), clean(str(r.get("reason")), 24)))
    else:
        out.append("  could not ask the licence server (" + clean(str(st), 16) + "); the key is kept")
    return out


def seat_text(r):
    """`creakboard licence seat` in plain words. The seat itself is printed whole: it is meant to be pasted."""
    st = r.get("status")
    out = ["REPAIR SEAT:"]
    if st == "ok":
        until = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(r["expires"])))
        out.append(f"  good for 7 days, until {until}" + (f" ({clean(r['label'], 60)})" if r.get("label") else ""))
        out.append("  On the customer's machine, run:")
        out.append("    creakboard licence add " + r["seat"])
        out.append("    creakboard update-check")
        out.append("  It lapses on its own and does not use one of your shop's machines.")
        return out
    why = {
        "absent": "no key stored here; add your shop key first (creakboard licence add CB1-...)",
        "untrusted_file": "licence.json is not owner-only or not a plain file; refusing it",
        "corrupt": "licence.json is not readable; add the key again",
        "not_a_shop_key": "seats come from a Shop plan key; the key stored here is not one",
        "unreachable": "could not reach the licence server; try again",
        "bad_reply": "the licence server's reply did not look right; nothing was saved",
    }.get(st)
    if why is None:
        why = "the server said no: " + PAID_STATUS_TEXT.get(r.get("reason"), clean(str(r.get("reason")), 24))
    out.append("  no seat: " + why)
    return out
