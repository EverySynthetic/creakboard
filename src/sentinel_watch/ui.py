"""Creakboard UI: `creakboard ui` serves one local page that shows what changed since the baseline. Standard library only.

Security model (every item has a test in tests/test_ui.py and a guard in tests/mutation_ui.py):
  * it binds to 127.0.0.1 and nothing else (make_server refuses any other address);
  * a random token is made at start; the first visit with ?t=TOKEN sets an HttpOnly, SameSite=Strict cookie and redirects to /;
  * every request must carry the token (cookie, ?t= or the X-Creakboard-Token header), else 403;
  * the Host header must be 127.0.0.1:PORT or localhost:PORT (a DNS-rebinding page has another Host), else 403;
  * every POST must also carry the token in the X-Creakboard-Token header and an Origin that is the page's own origin;
  * the page loads nothing from anywhere, and a Content-Security-Policy allows only its own inline script and style by hash.

It calls the same scan/report/baseline code as the command line, in this process. One check runs at a time, in a thread.
It writes only: what `baseline` writes (a new baseline.json, when the owner confirms); ssh_first_seen.json when Check now
first sees an SSH key; once after a Creakboard update, the baseline with what this version newly reads folded in (legacy.py);
the licence key the owner pastes
(licence.json, the same file `creakboard licence add` writes); the daily-update setting and the AI-connector switch the owner
turns (config.json); and what an update check stores. The page holds no URL: the Subscribe and Manage buttons ask this server to open one of two fixed
everysynthetic.org / Stripe addresses (OPEN_URLS) in the browser; nothing in a request can name another address.
"""
from __future__ import annotations

import copy
import importlib
import http.cookies
import http.server
import json
import os
import secrets
import threading
import time
import urllib.parse
import webbrowser

from . import __version__, report as report_mod, scan, scoring, ui_page, ui_text as T
from .common import clean

BIND = "127.0.0.1"
MAX_BODY = 4096
TOKEN_HEADER = "X-Creakboard-Token"
GROUPS = ("high", "medium", "low", "info")
OPEN_URLS = {"subscribe": "https://everysynthetic.org/creakboard/#price",
             "portal": "https://billing.stripe.com/p/login/9B67sMfdY8PGdJFaBB6oo00"}
PLAN_NAME = {"personal": "Personal", "shop": "Shop"}


# ------------------------------------------------------------------ the view: the report, in the words the page shows
def _plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def _finding_view(f):
    sev_label = f.get("severity_label", "info")
    group = T.group_of(sev_label)
    return {
        "id": f.get("id", ""), "title": f.get("title", ""), "kind": f.get("kind", ""),
        "kind_label": T.KIND_LABEL.get(f.get("kind", ""), T.human(f.get("kind", "")).capitalize() or "Item"),
        "status": f.get("status", ""), "status_label": T.STATUS_LABEL.get(f.get("status", ""), T.human(f.get("status", "")).capitalize()),
        "severity": f.get("severity", 0), "severity_label": sev_label, "group": group,
        "group_label": "Critical" if sev_label == "critical" else T.CATEGORY_LABEL[group],
        "files": list(f.get("files") or []),
        "reasons": [{"text": T.reason_text(r.get("rule", "")), "points": r.get("points", 0)} for r in (f.get("reasons") or [])],
        "meaning": T.meaning(f), "advice": T.advice(f),
        "origin_text": f.get("origin_text") or "",
        "options_text": f.get("options_text") or "",
    }


def _posture_view(p):
    status = p.get("status", "not_visible")
    out = {"status": status, "status_text": "", "parts": [], "note": ""}
    if status != "compared":
        why = T.POSTURE_REASON_TEXT.get(p.get("reason", ""), T.human(p.get("reason", "")))
        out["status_text"] = T.POSTURE_STATUS_TEXT.get(status, T.POSTURE_STATUS_TEXT["not_visible"]) + (f" ({why})" if why else "")
        return out
    for part in ("wired", "wifi", "bluetooth"):
        pd = (p.get("parts") or {}).get(part)
        if pd is None and part in (p.get("not_applicable") or []):
            continue                 # e.g. Bluetooth on Windows: not a place Creakboard failed to look, so not shown
        if pd is None:
            out["parts"].append({"part": part, "label": T.PART_LABEL[part], "verdict": "not_visible",
                                 "verdict_label": T.VERDICT_LABEL["not_visible"], "checks": []})
            continue
        checks = []
        for c in pd.get("checks") or []:
            checks.append({"check": c.get("check", ""), "label": T.POSTURE_CHECK_LABEL.get(c.get("check", ""), T.human(c.get("check", ""))),
                           "verdict": c.get("verdict", "not_visible"), "reason": T.human(c.get("reason") or "unknown"),
                           "changes": [{"what": ch.get("what", ""), "accepted": bool(ch.get("accepted"))} for ch in c.get("changes") or []]})
        out["parts"].append({"part": part, "label": T.PART_LABEL[part], "verdict": pd.get("verdict", "not_visible"),
                             "verdict_label": T.VERDICT_LABEL.get(pd.get("verdict"), T.VERDICT_LABEL["not_visible"]), "checks": checks})
    if p.get("config_ignored"):
        out["note"] = f"config.json was ignored ({T.human(p['config_ignored'])}); the network check stays on."
    return out


def _advisories_view(a):
    products = []
    for pr in a.get("products") or []:
        label = {"php": "PHP", "ollama": "Ollama", "litellm": "LiteLLM", "node": "Node.js"}.get(pr.get("product"), T.human(pr.get("product")).capitalize() or "Product")
        phrase = pr.get("phrase", "not_visible")
        if phrase == "not_visible" or pr.get("verdict") == "not_visible":
            reason = pr.get("reason") or (phrase if phrase != "not_visible" else "unknown")
            text = "Not installed on this computer, nothing to check." if reason == "not_installed" else f"Could not be checked: {T.human(reason)}."
            exp = ""
        else:
            text = phrase[:1].upper() + phrase[1:]
            exp = T.EXPOSURE_TEXT.get(pr.get("exposure"), T.EXPOSURE_TEXT["not_visible"])
        if pr.get("note"):
            text = f"{text} {pr['note']}"
        products.append({"product": pr.get("product", ""), "label": label, "version": pr.get("version", ""), "text": text,
                         "exposure": pr.get("exposure", "not_visible"), "exposure_text": exp, "cves": list(pr.get("cves") or [])})
    mit = a.get("mitigation") or {}
    mstatus = mit.get("status", "not_visible")
    word = T.UPLOAD_PROGRESS_TEXT.get(mstatus, T.UPLOAD_PROGRESS_TEXT["not_visible"])
    if mstatus == "not_visible":
        word += f" ({T.human(mit.get('reason') or 'unknown')})"
    note = mit.get("note") or ""
    mtext = f"PHP setting session.upload_progress.enabled: {word}." + (f" {note[:1].upper() + note[1:]}." if note else "")
    return {"status": a.get("status", "not_visible"), "products": products,
            "footprints_text": T.ADV_STATUS_TEXT.get(a.get("status"), T.ADV_STATUS_TEXT["not_visible"]), "mitigation_text": mtext}


def _updates_view(u):
    """One line for the status card: a newer release if the signed feed names one, else the version and the table's source."""
    if not isinstance(u, dict):
        return {"text": "", "available": False}
    cur = clean(u.get("current") or "", 16)
    if u.get("update_available") and u.get("latest"):
        how = ("download and run the new CreakboardSetup.exe from everysynthetic.org/creakboard/windows" if os.name == "nt"
               else "run the install line again: " + clean(u.get('install') or '', 120))
        return {"text": f"Creakboard {clean(u['latest'], 16)} is out (you have {cur}). To update, {how}", "available": True}
    src = "the signed update feed" if u.get("table") == "feed" else "this copy"
    tail = "" if u.get("setting") else " Daily update checks are off (the button under Your plan turns them on)."
    return {"text": f"Creakboard {cur}. Threat table from {src}.{tail}", "available": False}


def plan_view(state_dir, config_path):
    """The plan card. Local only (no network): the stored key and what the last update check said."""
    from . import feed, licence
    lic, why = licence.load(state_dir)
    on = feed.load_setting(config_path)[0] if config_path else False
    out = {"tier": "free", "title": "Free plan", "key": "", "lines": [], "updates_on": bool(on), "problem": ""}
    if why in ("untrusted_file", "corrupt"):
        out["problem"] = "The stored key file is not usable (" + why.replace("_", " ") + "). Paste your key again."
    if lic:
        st = licence.stated(lic["key"])
        kind = st.get("kind") or "key"
        out["tier"] = "seat" if kind == "shop seat" else (st.get("plan") if st.get("plan") in PLAN_NAME else "paid")
        out["title"] = "Repair seat" if out["tier"] == "seat" else PLAN_NAME.get(out["tier"], "Paid") + " plan"
        out["key"] = licence.mask(lic["key"])
        if st.get("shop"):
            out["lines"].append("Shop: " + clean(st["shop"], 80))
        ps = feed.load_state(state_dir).get("paid_status")
        if ps == "ok":
            out["lines"].append("Paid feed: working. New checks arrive the day they're verified.")
        elif ps:
            out["lines"].append("Paid feed: " + report_mod.PAID_STATUS_TEXT.get(ps, clean(str(ps), 24)) + ". Using the free feed meanwhile.")
        else:
            out["lines"].append("Paid feed: not fetched yet. Press \"Check now\".")
    if not on:
        out["lines"].append("Daily update checks are off, so no new checks arrive.")
    from . import mcp as mcp_mod
    ai_on, _ai_why = mcp_mod.load_setting(config_path) if config_path else (False, "absent")
    out["ai_connector"] = bool(ai_on)
    out["ai_disclaimer"] = mcp_mod.DISCLAIMER
    chk = mcp_mod.verify_log(state_dir)
    out["ai_log"] = chk.get("status")
    out["ai_calls"] = mcp_mod.last_calls(state_dir)
    return out


def _tripwires_view(tw):
    """The tripwire block for the page: the report's own lines, so the page and the report never say different things."""
    if not isinstance(tw, dict):
        return {"show": False, "alarm": False, "lines": []}
    if not tw.get("attention"):
        return {"show": True, "alarm": False,
                "lines": [f"Tripwires: {len(tw.get('baits') or [])} bait(s) in place, watcher running, no touches."]}
    return {"show": True, "alarm": bool(tw.get("alarm")), "lines": report_mod.tripwire_text(tw)}


def _newly_visible_text(nv):
    n = nv.get("count") if isinstance(nv, dict) else 0
    if not isinstance(n, int) or n <= 0:
        return ""
    return (f"Newly visible after updating Creakboard (not changes on your machine): {n}. This version reads more than the one "
            "that wrote your baseline; these were already there, so they are not alerts."
            + (" They are part of your baseline now." if nv.get("saved") else ""))


def build_view(rep):
    """The report (report.build output) reduced to what the page renders. No 'limits' text: the page has its own wording."""
    rep = rep if isinstance(rep, dict) else {}
    counts = rep.get("counts") if isinstance(rep.get("counts"), dict) else {}
    findings = [_finding_view(f) for f in rep.get("findings") or [] if isinstance(f, dict)]
    alerts = counts.get("alerts", 0)
    total = counts.get("findings", len(findings))
    others = max(0, total - alerts)
    status = rep.get("status", "no_baseline")
    if status == "changes_found":
        headline = f"{_plural(alerts, 'alert')}, {_plural(others, 'other change')}"
    elif status == "no_changes_observed":
        headline = "No changes since your baseline"
    else:
        headline = "No baseline yet"
    nb = [T.NOT_BASELINED_TEXT.get(x, T.human(x)) for x in rep.get("not_baselined") or []]
    groups = [{"key": g, "label": T.CATEGORY_LABEL[g], "findings": [f for f in findings if f["group"] == g]} for g in GROUPS]
    worst = next((g["key"] for g in groups if g["findings"]), "")
    return {
        "version": 1, "generated": rep.get("generated", 0), "status": status, "warning": rep.get("warning"),
        "counts": {"findings": total, "alerts": alerts, "not_visible": counts.get("not_visible", 0)},
        "alert_threshold": rep.get("alert_threshold", scoring.ALERT_AT), "omitted": rep.get("omitted", 0),
        "summary": {"headline": headline, "alerts": alerts, "others": others, "worst": worst,
                    "not_baselined": ("Not in your baseline yet, so not compared: " + ", ".join(nb) + ".") if nb else "",
                    "newly_visible": _newly_visible_text(rep.get("newly_visible"))},
        "groups": groups,
        "posture": _posture_view(rep.get("posture") if isinstance(rep.get("posture"), dict) else {}),
        "advisories": _advisories_view(rep.get("advisories") if isinstance(rep.get("advisories"), dict) else {}),
        "updates": _updates_view(rep.get("updates")),
        "tripwires": _tripwires_view(rep.get("tripwires")),
    }


# ------------------------------------------------------------------ fixes: the page only ASKS; it never runs one
def available_fixes(rep, root="/", state=None):
    """The list of fixes `creakboard fix` offers (fix.available_fixes, which reads only), or [] when that module or function
    does not exist, fails, or returns nothing usable. The UI only shows the list; it has no way to run a fix. Expected:
    fix.available_fixes(report, root=, state=) returning [{"id", "title", "description"}]."""
    try:
        fix_mod = importlib.import_module(__package__ + ".fix")     # sys.modules first, so a stand-in or a missing module is honoured
        fn = getattr(fix_mod, "available_fixes", None)
        if not callable(fn):
            return []
        try:
            got = fn(rep, root=root, state=state)
        except TypeError:
            try:
                got = fn(rep)
            except TypeError:
                got = fn()
        out = []
        for item in (got if isinstance(got, (list, tuple)) else [])[:20]:
            if isinstance(item, dict) and isinstance(item.get("title"), str) and item["title"]:
                out.append({"id": clean(item.get("id", ""), 64), "title": clean(item["title"], 200),
                            "description": clean(item.get("description", "") if isinstance(item.get("description"), str) else "", 400)})
        return out
    except Exception:
        return []


# ------------------------------------------------------------------ the app: one check at a time, in a thread
class App:
    """State of the UI. check_fn() -> report dict (report.build output); baseline_fn() -> None. Both default to the real thing and
    can be replaced (the tests do)."""

    def __init__(self, args, state_dir, check_fn=None, baseline_fn=None, fixes_fn=None, clock=time.time):
        self.args, self.state_dir, self.clock = args, state_dir, clock
        self.check_fn = check_fn or self._real_check
        self.baseline_fn = baseline_fn or self._real_baseline
        self.fixes_fn = fixes_fn or (lambda rep: available_fixes(rep, root=getattr(args, "root", "/") or "/", state=state_dir))
        self.fixes = []          # worked out once per check, in the worker thread (a fix list reads the machine again)
        self.lock = threading.Lock()
        self.running, self.job = False, None
        self.check_no = 0
        self.started = self.finished = None
        self.error = self.notice = ""
        self.rep = None          # the raw report
        self.view = None         # what the page gets
        self.agents = None       # AI-agents cards (rebuilt after each check)
        self.force_feed = False  # set after a key is added: fetch the paid feed on the next check, not tomorrow

    # --- the real work, in this process (no shelling out)
    def _ns(self, cmd):
        ns = copy.copy(self.args)
        ns.cmd = cmd
        ns.agents = True
        ns.evidence, ns.ids, ns.all = cmd == "report", cmd == "report", False
        return ns

    def _real_check(self):
        from . import feed
        cfg = getattr(self.args, "config", None)
        if cfg:
            try:   # at most once a day unless forced, and only when the owner said yes; a dead network must not stop the check
                feed.check(self.state_dir, cfg, force=self.force_feed)
            except Exception:
                pass
            self.force_feed = False
        try:
            feed.activate(self.state_dir)
        except Exception:
            pass
        ns = self._ns("report")
        ns.fold_migration = scan._is_real_root(ns.root) or getattr(ns, "state", None) is not None   # as `report`
        payload, _code = scan._scan(ns, self.state_dir)
        thr = getattr(ns, "threshold", None)
        rep = report_mod.build(payload, threshold=thr if thr is not None else scoring.ALERT_AT)
        rep["updates"] = dict(feed.summary(self.state_dir), setting=feed.load_setting(cfg)[0] if cfg else False)
        from . import tripwire
        rep["tripwires"] = tripwire.summary(self.state_dir)
        return rep

    def _real_baseline(self):
        scan._scan(self._ns("baseline"), self.state_dir)

    # --- jobs
    def start(self, job):
        """True if a job was started, False if one is already running."""
        with self.lock:
            if self.running:
                return False
            self.running, self.job = True, job
            self.started, self.finished = self.clock(), None
            self.error = self.notice = ""
        t = threading.Thread(target=self._work, args=(job,), name="creakboard-" + job, daemon=True)
        try:
            t.start()
        except RuntimeError:
            with self.lock:
                self.running, self.job = False, None
            raise
        return True

    def _work(self, job):
        error, notice, rep, stage = "", "", None, "baseline" if job == "baseline" else "check"
        try:
            if job == "baseline":
                self.baseline_fn()
                notice, stage = "The current state is now your baseline.", "check"
            rep = self.check_fn()
        except Exception as e:  # the page must show a sentence, not die
            error = ("The baseline could not be taken: " if stage == "baseline" else "The check could not finish: ") + clean(type(e).__name__ + ": " + str(e), 160)
        fix_rows = []
        if rep is not None:
            try:
                fix_rows = list(self.fixes_fn(rep) or [])
            except Exception:  # no list is better than a dead page
                fix_rows = []
        # Build the AI-agents cards here, in the worker, not in the next /api/state request: on Windows that scan takes
        # minutes, and the page sat on "Taking a new baseline, then checking..." the whole time (0.6.4 VM run).
        agents_view_now = None
        if rep is not None:
            try:
                agents_view_now = self._build_agents(rep)
            except Exception:  # the cards are rebuilt on the next request instead
                agents_view_now = None
        with self.lock:
            if rep is not None:
                self.rep, self.view = rep, build_view(rep)
                self.fixes = fix_rows
                self.check_no += 1
                self.agents = agents_view_now
            self.error, self.notice = error, notice
            self.running, self.job = False, None
            self.finished = self.clock()

    # --- what the endpoints return
    def baseline_info(self):
        try:
            st = os.stat(os.path.join(self.state_dir, "baseline.json"))
            return {"exists": True, "time": int(st.st_mtime)}
        except OSError:
            return {"exists": False, "time": None}

    def status(self):
        with self.lock:
            return {"running": self.running, "job": self.job, "check_no": self.check_no, "started": self.started,
                    "finished": self.finished, "error": self.error, "notice": self.notice}

    def state(self):
        with self.lock:
            out = {"app": "Creakboard", "version": __version__, "running": self.running, "job": self.job, "check_no": self.check_no,
                   "started": self.started, "finished": self.finished, "error": self.error, "notice": self.notice,
                   "report": self.view}
            rep = self.rep
            fix_rows = list(self.fixes)
        out["baseline"] = self.baseline_info()
        out["plan"] = plan_view(self.state_dir, getattr(self.args, "config", None))
        out["fixes"] = fix_rows if rep is not None else []
        out["agents"] = self.agents_cards(rep)
        return out

    def agents_cards(self, rep=None):
        """The same cards `creakboard agents` prints. Cached until the next check finishes."""
        with self.lock:
            cached = self.agents
            if cached is not None:
                return cached
            if rep is None:
                rep = self.rep
        view = self._build_agents(rep)
        with self.lock:
            self.agents = view
        return view

    def _build_agents(self, rep):
        from . import agents_view
        findings = (rep or {}).get("findings") or []
        return agents_view.collect_view(getattr(self.args, "root", "/") or "/", findings=findings)


# ------------------------------------------------------------------ the HTTP side
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Creakboard"
    sys_version = ""
    timeout = 15

    def version_string(self):
        return "Creakboard"

    def log_message(self, fmt, *args):  # quiet: the token is in the first URL
        pass

    # --- helpers
    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, headers=()):
        self._send(code, json.dumps(obj), "application/json; charset=utf-8", headers)

    def _forbidden(self):
        self._send(403, "Forbidden\n")

    def _same(self, got, want):
        return isinstance(got, str) and secrets.compare_digest(got.encode("utf-8", "replace"), want.encode("utf-8"))

    def _host_ok(self):
        host = self.headers.get("Host")
        port = self.server.port
        return isinstance(host, str) and host.lower() in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _cookie_ok(self):
        try:
            jar = http.cookies.SimpleCookie()
            jar.load(self.headers.get("Cookie") or "")
            m = jar.get(self.server.cookie_name)
            return m is not None and self._same(m.value, self.server.token)
        except (http.cookies.CookieError, ValueError):
            return False

    def _query_token_ok(self, query):
        vals = urllib.parse.parse_qs(query).get("t") or []
        return any(self._same(v, self.server.token) for v in vals)

    def _header_token_ok(self):
        return self._same(self.headers.get(TOKEN_HEADER), self.server.token)

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        return isinstance(origin, str) and isinstance(host, str) and origin.lower() == "http://" + host.lower()

    def _cookie_header(self):
        return ("Set-Cookie", f"{self.server.cookie_name}={self.server.token}; HttpOnly; SameSite=Strict; Path=/")

    # --- dispatch: Host, then the token, then (POST only) header token + Origin, then the route
    def _read_body(self):
        """Read (and so drain) the request body, at most MAX_BODY bytes, before any answer: closing a connection with unread
        data would reset it and could hide the answer. Returns (bytes, error code or 0)."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return b"", 400
        if length < 0:
            return b"", 400
        if length > MAX_BODY:
            self.rfile.read(MAX_BODY)
            self.close_connection = True
            return b"", 413
        return (self.rfile.read(length) if length else b""), 0

    def _handle(self):
        url = urllib.parse.urlsplit(self.path)
        self._body, self._body_err = self._read_body() if self.command in ("POST", "PUT", "PATCH", "DELETE") else (b"", 0)
        if not self._host_ok():
            return self._forbidden()
        via_query = self._query_token_ok(url.query)
        if not (self._cookie_ok() or via_query or self._header_token_ok()):
            return self._forbidden()
        extra = (self._cookie_header(),) if via_query else ()
        self.server.last_seen = time.monotonic()     # only an allowed request keeps an --exit-when-idle server alive
        app = self.server.app
        if self.command == "POST":
            if not self._header_token_ok() or not self._origin_ok():
                return self._forbidden()
            return self._post(url.path, app, extra)
        if self.command not in ("GET", "HEAD"):
            return self._send(405, "Method not allowed\n", headers=(("Allow", "GET, POST"),))
        if url.path == "/":
            if via_query:       # drop the token from the address bar and history
                return self._send(303, "", headers=(("Location", "/"),) + extra)
            return self._send(200, ui_page.render_page(self.server.token), "text/html; charset=utf-8",
                              (("Content-Security-Policy", ui_page.page_csp()),) + extra)
        if url.path == "/api/status":
            return self._json(200, app.status(), extra)
        if url.path == "/api/state":
            return self._json(200, app.state(), extra)
        return self._json(404, {"error": "Not found"}, extra)

    def _post(self, path, app, extra):
        if self._body_err:
            return self._json(self._body_err, {"error": "Bad request" if self._body_err == 400 else "Request too large"}, extra)
        raw = self._body
        if path == "/api/check":
            return self._start("check", app, extra)
        if path == "/api/baseline":
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                body = None
            if not isinstance(body, dict) or body.get("confirm") is not True:
                return self._json(400, {"error": "Confirmation is missing."}, extra)
            return self._start("baseline", app, extra)
        if path == "/api/ai":
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                body = None
            if not isinstance(body, dict):
                return self._json(400, {"error": "Bad request"}, extra)
            return self._post_ai(body, app, extra)
        if path in ("/api/licence", "/api/updates", "/api/open"):
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                body = None
            if not isinstance(body, dict):
                return self._json(400, {"error": "Bad request"}, extra)
            return getattr(self, "_post_" + path.rsplit("/", 1)[1])(body, app, extra)
        return self._json(404, {"error": "Not found"}, extra)

    def _post_licence(self, body, app, extra):
        from . import feed, licence
        key = body.get("key")
        if not isinstance(key, str) or len(key) > 4096:
            return self._json(400, {"error": "Paste the whole key from the email. It starts with CB1-."}, extra)
        got = licence.save(app.state_dir, key)
        if got != "ok":
            msg = {"bad_key": "That is not a Creakboard key. Paste the whole key from the email; it starts with CB1-.",
                   "untrusted_file": "The key file on this computer is not safe to write (a link or a folder is in its place)."}
            return self._json(400, {"error": msg.get(got, "The key could not be stored (" + clean(got, 24) + ").")}, extra)
        cfg = getattr(app.args, "config", None)
        if cfg and not feed.load_setting(cfg)[0]:
            feed.save_setting(cfg, True)    # a key is useless without update checks; the page says so
        app.force_feed = True
        started = app.start("check")
        return self._json(200, {"ok": True, "started": started,
                                "notice": "Key added (" + licence.mask(key.strip()) + "). Daily update checks are on. Fetching the paid feed now."}, extra)

    def _post_updates(self, body, app, extra):
        from . import feed
        on, cfg = body.get("on"), getattr(app.args, "config", None)
        if not isinstance(on, bool) or not cfg:
            return self._json(400, {"error": "Bad request"}, extra)
        got = feed.save_setting(cfg, on)
        if got != "ok":
            return self._json(400, {"error": "The setting could not be saved (" + clean(got, 24) + ")."}, extra)
        return self._json(200, {"ok": True, "on": on}, extra)

    def _post_ai(self, body, app, extra):
        from . import mcp as mcp_mod
        on, cfg = body.get("on"), getattr(app.args, "config", None)
        if not isinstance(on, bool) or not cfg:
            return self._json(400, {"error": "Bad request"}, extra)
        got = mcp_mod.save_setting(cfg, on)
        if got != "ok":
            return self._json(400, {"error": "The setting could not be saved (" + clean(got, 24) + ")."}, extra)
        return self._json(200, {"ok": True, "on": on}, extra)

    def _post_open(self, body, app, extra):
        url = OPEN_URLS.get(body.get("where")) if isinstance(body.get("where"), str) else None
        if url is None:
            return self._json(400, {"error": "Bad request"}, extra)
        try:
            opened = bool(webbrowser.open(url, new=2))
        except Exception:
            opened = False
        return self._json(200, {"ok": True, "opened": opened}, extra)

    def _start(self, job, app, extra):
        if app.start(job):
            return self._json(202, {"started": True, "job": job}, extra)
        return self._json(409, {"error": "A check is already running."}, extra)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, app, token):
        super().__init__(addr, Handler)
        self.app, self.token = app, token
        self.port = self.server_address[1]
        self.cookie_name = f"creakboard_{self.port}"
        self.last_seen = time.monotonic()

    @property
    def url(self):
        return f"http://{BIND}:{self.port}/?t={self.token}"


def make_server(app, host=BIND, port=0, token=None):
    """A bound (not yet serving) server. Refuses any address but 127.0.0.1."""
    if host != BIND:
        raise ValueError(f"Creakboard only listens on {BIND}, not {host!r}")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError("port must be 0-65535")
    srv = Server((host, port), app, token or secrets.token_urlsafe(32))
    if srv.server_address[0] != BIND:          # belt and braces: never serve on anything else
        srv.server_close()
        raise ValueError(f"Creakboard only listens on {BIND}")
    return srv


def idle_watch(srv, app, idle_s, clock=time.monotonic, sleep=time.sleep, tick=5.0):
    """Stop the server once nobody has used the page for idle_s seconds (the open page asks every 60 s, so this means
    the page was closed). Never while a check is running. Used by the Windows Start-menu shortcut, which has no console
    and so no Ctrl+C. Returns when it has asked the server to stop."""
    while True:
        sleep(tick)
        if not app.status()["running"] and clock() - srv.last_seen > idle_s:
            srv.shutdown()
            return


def run(a, state, open_browser=None):
    """`creakboard ui`: serve until Ctrl+C. Returns an exit code (0 normal stop, 2 usage/bind error)."""
    import sys
    open_browser = (not getattr(a, "no_browser", False)) if open_browser is None else open_browser
    try:
        srv = make_server(App(a, state), getattr(a, "bind", BIND), getattr(a, "port", 0) or 0)
    except ValueError as e:
        print(f"creakboard ui: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"creakboard ui: could not listen on {BIND}:{getattr(a, 'port', 0)}: {e.strerror or e}", file=sys.stderr)
        return 2
    from . import collectors
    own = ("tcp", BIND, srv.port)
    collectors.OWN_LISTENERS.add(own)         # this page's own socket is not a change on the machine
    print(f"Creakboard UI: {srv.url}")
    print("It listens on this computer only. Anyone who has this link can use it while this program runs; press Ctrl+C to stop.", flush=True)
    if open_browser:
        def _open():
            try:
                webbrowser.open(srv.url)
            except Exception:
                pass
        threading.Thread(target=_open, daemon=True).start()
    idle = getattr(a, "exit_when_idle", 0) or 0
    if idle > 0:
        threading.Thread(target=idle_watch, args=(srv, srv.app, idle * 60), daemon=True, name="creakboard-idle").start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        collectors.OWN_LISTENERS.discard(own)
        srv.server_close()
    return 0
