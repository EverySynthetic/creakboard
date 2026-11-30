"""Opt-in plain-English lines for findings already in the report.

Off unless the caller passes settings from config.json. The URL must be loopback. The call is display-only: it does not
change a score, a level, which findings are shown, or an exit code. A forbidden word, an empty reply, a timeout or a
failed call leaves that finding with no explanation. No model is downloaded.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import stat
import urllib.parse

from .common import clean, nt_regular

MEDIUM_AT = 50
CAP = 10
TIMEOUT = 20
CONFIG_BYTES = 4096
INSTRUCTION = (
    "Explain for a non-technical owner what this change might mean and what to look at next, "
    "in at most 3 sentences. Never say safe, secure, clean, protected or not compromised. "
    "Never tell them to ignore it."
)
MODEL = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_WORDS = re.compile(r"[A-Za-z]+")
_FORBIDDEN = {"safe", "secure", "clean", "protected", "ignore"}
POSTER = None
_REDIRECTS = {301, 302, 303, 307, 308}


def loopback_error(url):
    """None when url is http(s) to 127.0.0.0/8, ::1 or the literal hostname localhost. Other names are not resolved."""
    try:
        parts = urllib.parse.urlsplit(str(url))
    except ValueError:
        return "not_loopback"
    if parts.scheme not in ("http", "https"):
        return "scheme"
    if parts.username or parts.password:
        return "userinfo"
    if parts.query or parts.fragment:
        return "not_loopback"
    host = parts.hostname
    if not host:
        return "not_loopback"
    if host.lower() == "localhost":
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "not_loopback"
    loop = ipaddress.ip_network("127.0.0.0/8")
    if isinstance(ip, ipaddress.IPv4Address) and ip in loop:
        return None
    if ip == ipaddress.ip_address("::1"):
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and mapped in loop:
        return None
    return "not_loopback"


def endpoint(url):
    parts = urllib.parse.urlsplit(url)
    path = parts.path if parts.path not in ("", "/") else "/api/generate"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def load_config(path):
    """({"url", "model"} or None, status). The file must be a regular file the owner can alone read, under 4 KB."""
    path = os.path.expanduser(str(path))
    if not os.path.lexists(path):
        return None, "absent"
    try:
        st = os.lstat(path)
        if os.name != "posix":
            if not nt_regular(st, CONFIG_BYTES):
                return None, "untrusted_file"
        elif not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > CONFIG_BYTES:
            return None, "untrusted_file"
        with open(path, "rb") as f:
            data = json.loads(f.read(CONFIG_BYTES + 1).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None, "corrupt"
    if not isinstance(data, dict):
        return None, "corrupt"
    block = data.get("explain")
    if block is None:
        return None, "absent"
    if not isinstance(block, dict):
        return None, "bad_value"
    url, model = block.get("url"), block.get("model")
    if not isinstance(url, str):
        return None, "not_loopback"
    err = loopback_error(url)
    if err:
        return None, err
    if not isinstance(model, str) or not MODEL.match(model):
        return None, "no_model"
    return {"url": url, "model": model}, "ok"


def _forbidden(text):
    """Whole words only, so a reply that says 'unsafe' is kept. The phrase 'not compromised' is still dropped."""
    if "not compromised" in text.lower():
        return True
    return bool({w.lower() for w in _WORDS.findall(text)} & _FORBIDDEN)


def _post(url, payload, timeout):
    """POST JSON. Redirects are not followed. Returns (status, body)."""
    parts = urllib.parse.urlsplit(url)
    host, port = parts.hostname, parts.port
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(host, port or 443, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port or 80, timeout=timeout)
    body = json.dumps(payload).encode("utf-8")
    try:
        conn.request("POST", parts.path or "/", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        status = resp.status
        data = resp.read(65536)
        if status in _REDIRECTS:
            return status, ""
        return status, data.decode("utf-8", "replace")
    finally:
        conn.close()


def _ask(post, url, model, title, detail, timeout):
    payload = {
        "model": model,
        "prompt": INSTRUCTION + "\nTitle: " + title + "\nDetail: " + detail,
        "stream": False,
        "options": {"temperature": 0},
    }
    status, body = post(endpoint(url), payload, timeout)
    if status in _REDIRECTS:
        return ("fail",)
    if status == 404:
        return ("missing",)
    if status != 200:
        return ("fail",)
    try:
        data = json.loads(body)
    except ValueError:
        return ("fail",)
    if isinstance(data, dict) and isinstance(data.get("error"), str) and "not found" in data["error"].lower():
        return ("missing",)
    text = data.get("response") if isinstance(data, dict) else None
    if not isinstance(text, str) or not text.strip():
        return ("empty",)
    if _forbidden(text):
        return ("forbidden",)
    return ("text", clean(text.strip(), 600))


def attach(rep, settings, poster=None, timeout=None):
    """Copy of the report with explanation text on at most CAP findings at or above medium. Scores are not written."""
    rep = dict(rep) if isinstance(rep, dict) else {}
    findings = [dict(f) if isinstance(f, dict) else {} for f in (rep.get("findings") if isinstance(rep.get("findings"), list) else [])]
    rep["findings"] = findings
    url = settings.get("url") if isinstance(settings, dict) else ""
    if not isinstance(url, str) or loopback_error(url):
        rep["explain_note"] = ""
        return rep
    post = poster if poster is not None else (POSTER or _post)
    timeout = TIMEOUT if timeout is None else timeout
    model = settings.get("model") if isinstance(settings.get("model"), str) else ""
    asked, failed, missing = 0, False, False
    for f in findings:
        sev = f.get("severity")
        if not isinstance(sev, int) or isinstance(sev, bool) or sev < MEDIUM_AT:
            continue
        if asked >= CAP:  # the first ten only; a failure does not explain a later finding instead
            break
        asked += 1
        try:
            answered = _ask(post, url, model, str(f.get("title") or ""), str(f.get("detail") or ""), timeout)  # timeout, empty and failure show nothing
        except Exception:
            answered = ("fail",)
        if answered[:1] == ("missing",):
            missing = True
            break
        if not answered or answered[0] != "text":
            failed = True
            continue
        f["explanation"] = answered[1]
    rep["explain_note"] = "model missing" if missing else ("no explanation" if failed else "")
    return rep
