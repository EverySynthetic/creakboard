"""October 2026 PHP, Ollama and Node.js advisory checks, plus LiteLLM exact releases and the proxy range.

Versions are current state (a vulnerable install that has not changed since the baseline is still reported).
Footprints are compared with the baseline. A check that cannot be read is not_visible, never fine.

Nothing here runs an exploit, sends a request (not even to localhost), or changes a setting. The ollama binary
is never executed: `ollama -v` talks to the local server. PHP is asked for its version only after the package
manager, and only as `<binary> -n -v` so php.ini (and a planted auto_prepend_file) is not loaded.
Node is never executed: `node -v` is not on the allow list. The version is the package-manager record, then
marks in the file. The LiteLLM check reads site-packages names and, when a file is already readable, container
image metadata. It does not run pip, docker, node, or the litellm package. Project trees, conda, pyenv, pipx
and uv are not walked.
"""
from __future__ import annotations

import errno
import hashlib
import inspect
import json
import os
import re
import stat
import subprocess
import time
import zlib
from pathlib import Path

from .common import CAPS, clean, home_gaps, homes, list_dir, name, open_read, read_text, readlink_name
from .common import _walk
from . import procs

ACAPS = {"files": 200, "hash_bytes": 1048576, "ini_bytes": 65536, "out_bytes": 8192, "timeout": 4,
         "depth": 6, "binary_cap": 268435456, "conf_files": 30, "text": 160,
         "scan_bytes": 1073741824, "scan_seconds": 30}  # 256 MiB file cap; 1 GiB / 30 s per scan (RW-20)
CMD_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C", "TERM": "dumb", "NO_COLOR": "1"}
RUNNER = None
NV = "not_visible"
BIN_DIRS = ("usr/bin", "usr/sbin", "usr/local/bin")
PHP_EXT = (".php", ".phtml", ".phar")
UPLOAD_PARTS = {"upload", "uploads", "cache", "caches", "tmp", "temp", "temporary"}
MODEL_OK = {"blobs", "manifests"}
UNIT_RELS = ("etc/systemd/system/ollama.service", "usr/lib/systemd/system/ollama.service")
PKG_TOOLS = (("pacman", "-Q"), ("dpkg-query", "-W"), ("rpm", "-q"))
# dpkg also prints a version for a package that was removed but kept its config files, so ask for the status with it.
DPKG_FMT = "-f=${db:Status-Status} ${Version}\n"
# Debian/Ubuntu PHP: versioned package names, and the changelog that lists the CVEs a distribution backported.
PHP_DEB = re.compile(r"^(?:php|libapache2-mod-php)(\d\.\d)(?:-[a-z]+)?$")
# An RPM release tag like 1.fc42: Fedora, which ships upstream PHP versions (RHEL, Alma and Rocky backport into old ones).
FEDORA_RELEASE = re.compile(r"-[0-9][^-\s]*\.fc[0-9]{2,3}(?:\.[a-z0-9_]+)?$")
CHANGELOG_BYTES = 4 * 1024 * 1024         # compressed bytes read from one changelog
CHANGELOG_TEXT = 16 * 1024 * 1024         # decompressed bytes kept
PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,40}$")
VER = re.compile(r"(?<![0-9])(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?![0-9])")
# After X.Y.Z: rc/alpha/beta/dev/pre/nightly (glued, dotted, dashed, or tilde). Distro -1 / +dfsg / .fc43 are not this.
_PRERELEASE = re.compile(r"(?i)\A(?:[-~._]?(?:rc|alpha|beta|dev|pre|nightly)(?:[.\-]?\d+)?)")
RELEASE_MARK = re.compile(br"(\d{1,4})\.(\d{1,4})\.(\d{1,4})\x00release\x00")
# Ollama's version is set at build time (-X=github.com/ollama/ollama/version.Version=...). Three layouts are known, found by
# reading real binaries on 2026-10-22 (none of them is executed):
#   distribution packages keep the build flags:  ".../ollama/version.Version=0.34.2"  (Arch 0.34.2)
#   older official builds:                       "0.32.14\0release\0"               (0.32.14, 0.32.15)
#   newer official builds:                       "0.40.7" + 1-8 NULs + b"$a\xcdc\x01"  (0.24.0, 0.34.2, 0.40.7)
# Every match in the file is collected; one version is "ok", two different ones are "version_ambiguous", none is
# "version_not_in_binary". A build with none of these layouts stays not_visible: never a guess.
VERSION_MARKS = (
    re.compile(br"ollama/version\.Version=(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?![\d.])"),
    RELEASE_MARK,
    re.compile(br"(?<![\d.])(\d{1,4})\.(\d{1,4})\.(\d{1,4})\x00{1,8}\$a\xcdc\x01"),
)
# Node.js is never executed. These two marks were read from /usr/bin/node 26.12.1 (Arch, 2026-10-23) without running it:
#   inspector protocol:  "node.js/v26.12.1\0"
#   official tarball URL: "https://nodejs.org/download/release/v26.12.1/"
NODE_VERSION_MARKS = (
    re.compile(br"node\.js/v(\d{1,4})\.(\d{1,4})\.(\d{1,4})\x00"),
    re.compile(br"https://nodejs\.org/download/release/v(\d{1,4})\.(\d{1,4})\.(\d{1,4})/"),
)
NODE_DIR_VER = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
NODE_DIR_CAP = 32
PROXY_VER = re.compile(
    r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})"
    r"(?:[-._]?(?:rc|alpha|beta|dev|pre|a|b)\.?(\d{1,4})|\.post(\d{1,4}))?$",
    re.I,
)
MARK_OVERLAP = 128
BINARY_CHUNK = 1024 * 1024  # bounded read; never allocate the whole binary
# The leading [;#]? is so a commented-out directive still matches the pattern. _parse_ini drops those lines first;
# if that drop is removed, a comment becomes a setting.
INI_LINE = re.compile(r"^[;#]?\s*(auto_prepend_file|auto_append_file|session\.upload_progress\.enabled)\s*=\s*(.*)$", re.I)
POOL_LINE = re.compile(r"^\s*php_(?:admin_)?value\s+(auto_prepend_file|auto_append_file|session\.upload_progress\.enabled)\s+(\S+)", re.I)
HOST_RE = re.compile(r"OLLAMA_HOST=(?:\"([^\"]*)\"|(\S+))")
MODELS_RE = re.compile(r"OLLAMA_MODELS=(?:\"([^\"]*)\"|(\S+))")
LOAD_PHP = re.compile(r"^\s*LoadModule\s+\S*php\S*\s+\S+", re.I)
PHRASE_VULN = "vulnerable version installed (fixed in {fixed})"
PHRASE_EOL = "end of life: check your vendor's backport"
PHRASE_OK = "not affected by these advisories"
PHRASE_REPORTED = "reported affected (fixed in {fixed}); range below 0.34.0 is unclear"
MITIGATION_NOTE = "partial mitigation for CVE-2026-109619, not a full fix"
PHRASE_DISTRO_PATCHED = "patched by your distribution (its changelog lists {cves})"
PHRASE_DISTRO_MISSING = "; the package changelog does not list {cves}"
PHRASE_LITELLM_POISON_187 = "poisoned release 1.82.7 found"
PHRASE_LITELLM_POISON_188 = "poisoned release 1.82.8 found"
PHRASE_LITELLM_POISON = "poisoned release 1.107.0 found"
PHRASE_LITELLM_NAMED = (PHRASE_LITELLM_POISON_187, PHRASE_LITELLM_POISON_188, PHRASE_LITELLM_POISON)
PHRASE_LITELLM_SEVERAL = "poisoned releases named by GHSA-92x9-889m-jgmw found"
PHRASE_LITELLM_OTHER = "present and not this incident"
PHRASE_LITELLM_ABSENT = "readable site-packages did not contain 1.82.7, 1.82.8, or 1.107.0 (GHSA-92x9-889m-jgmw)"
PHRASE_LITELLM_COOK = "cook.pth found in site-packages"
PHRASE_LITELLM_SITE = "sitecustomize.py next to a LiteLLM footprint"
PHRASE_LITELLM_IMAGE = "incident image digest found"
PHRASE_LITELLM_PROXY = "vulnerable proxy version named by GHSA-7hp6-4w63-5g45"
PHRASE_LITELLM_NONE = "no Python package folders were found on this computer, so there was no LiteLLM install to check"
IMAGE_CLEAR_SUFFIX = "; container image metadata did not contain the incident digest"
ALLOWED_PHRASES = (PHRASE_VULN.split("{")[0], PHRASE_EOL, PHRASE_OK, PHRASE_REPORTED.split("{")[0], PHRASE_DISTRO_PATCHED.split("{")[0],
                   *PHRASE_LITELLM_NAMED, PHRASE_LITELLM_SEVERAL, PHRASE_LITELLM_OTHER, PHRASE_LITELLM_ABSENT, PHRASE_LITELLM_NONE,
                   PHRASE_LITELLM_COOK, PHRASE_LITELLM_SITE, PHRASE_LITELLM_IMAGE, PHRASE_LITELLM_PROXY)
LOOPBACK = re.compile(r"^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# A newer table from the signed update feed (feed.activate sets it for this process after checking the signature).
FEED_TABLE = None


# Where each path list in the table may point (Argon F-06). Fixes quarantine and edit files under these lists, so even a
# validly signed table (a stolen key) cannot aim them at /etc, a home folder or anything else.
TABLE_PATHS = {
    "web_roots": ("var/www", "srv/http", "srv/www", "usr/share/nginx/html"),
    "ollama_lib_dirs": ("usr/lib/ollama", "usr/local/lib/ollama"),
    "ollama_model_dirs": ("usr/share/ollama/.ollama/models", "var/lib/ollama/models"),
    "php_ini": ("etc/php.ini", "etc/php.d", "etc/php", "usr/local/etc/php.ini", "usr/local/etc/php"),
    "php_ini_versioned": ("etc/php/{v}",),
    "apache_conf": ("etc/httpd", "etc/apache2"),
}
SAFE_REL = re.compile(r"^[A-Za-z0-9._{}-]+(?:/[A-Za-z0-9._{}-]+)*$")


def _path_ok(rel, allowed):
    if not isinstance(rel, str) or not SAFE_REL.match(rel) or any(p in ("", ".", "..") for p in rel.split("/")):
        return False
    return any(rel == a or rel.startswith(a + "/") for a in allowed)


def check_table(data):
    """The table if it has the shape the checks need and every path list stays where it belongs, else None."""
    if not isinstance(data, dict) or data.get("version") != 1:
        return None
    if not isinstance(data.get("php"), dict) or not isinstance(data.get("ollama"), dict):
        return None
    serial = data.get("serial")
    if serial is not None and (not isinstance(serial, int) or isinstance(serial, bool) or serial < 0):
        return None
    for key, allowed in TABLE_PATHS.items():
        paths = data.get(key)
        if paths is None:
            continue
        if not isinstance(paths, list) or not all(_path_ok(p, allowed) for p in paths):
            return None
    return data


def load_builtin_table():
    """The table shipped inside this copy of Creakboard, or None."""
    p = Path(__file__).resolve().with_name("advisories.json")
    try:
        return check_table(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def load_table(path=None):
    """The one data table, or None when it cannot be read. A missing table is not_visible, never 'none affected'.
    With no path: the feed's table when feed.activate() accepted a newer one, else the built-in table."""
    if path:
        try:
            return check_table(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return None
    if FEED_TABLE is not None:
        return json.loads(json.dumps(FEED_TABLE))       # a copy: no caller can change the accepted table
    return load_builtin_table()


def fmt_ver(ver):
    return ".".join(str(int(x)) for x in ver)


def parse_version(text):
    """The first X.Y.Z in text, or None. '2:8.4.26-1' and 'ollama 0.32.14-1' both yield a triple.
    A prerelease suffix (26.12.1rc1, 8.4.27~rc1) still yields the triple; is_prerelease says so."""
    m = VER.search(str(text or ""))
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def is_prerelease(text):
    """True when the first X.Y.Z is followed by a prerelease suffix. Distro revisions are not."""
    m = VER.search(str(text or ""))
    if not m:
        return False
    return _PRERELEASE.match(str(text or "")[m.end():]) is not None


def _triple(value):
    if isinstance(value, (list, tuple)) and len(value) == 3 and all(isinstance(x, int) and not isinstance(x, bool) for x in value):
        return tuple(value)
    return None


def _hit_103663(ver, row):
    """CVE-2026-103663: affected_from inclusive, fixed exclusive."""
    start, fixed = _triple(row.get("affected_from")), _triple(row.get("fixed"))
    if start is None or fixed is None:
        return None
    if start <= ver < fixed:
        return "vulnerable"
    return None


def _hit_108836(ver, row):
    """CVE-2026-108836: stated range up to 0.34.1 is vulnerable; below unclear_below say reported; fixed is not affected."""
    fixed, below, up_to = _triple(row.get("fixed")), _triple(row.get("unclear_below")), _triple(row.get("up_to"))
    if fixed is None or below is None or up_to is None:
        return None
    if ver >= fixed:
        return None
    if ver < below:
        return "reported"
    if ver <= up_to:
        return "vulnerable"
    return None


def _hit_7482(ver, row):
    """CVE-2026-7482: affected before fixed (0.17.1 is not affected)."""
    before = _triple(row.get("affected_before"))
    if before is None:
        return None
    if ver < before:
        return "vulnerable"
    return None


_HITS = {"CVE-2026-103663": _hit_103663, "CVE-2026-108836": _hit_108836, "CVE-2026-7482": _hit_7482}


def ollama_hits(ver, table):
    """[{id, verdict, fixed}] for one Ollama version. Empty means this version is not in the affected ranges."""
    hits = []
    for row in table.get("ollama", {}).get("advisories", []):
        if not isinstance(row, dict):
            continue
        fn = _HITS.get(row.get("id"))
        if fn is None:
            continue
        verdict = fn(ver, row)
        fixed = _triple(row.get("fixed"))
        if verdict and fixed is not None:
            hits.append({"id": row["id"], "verdict": verdict, "fixed": fmt_ver(fixed)})
    return hits


def _php_eol(ver, eol_below):
    """8.1 and older: end of life. Not a claim that the build is vulnerable-for-certain."""
    bound = _triple(eol_below)
    if bound is None:
        return False
    return ver < bound


def _php_branch(ver, branch, prerelease=False):
    """'vulnerable' | 'not_affected' | None when ver is not on this branch.
    A prerelease of the fixed triple is still before the final (NL-02)."""
    prefix, fixed = branch.get("prefix"), _triple(branch.get("fixed"))
    if not isinstance(prefix, list) or fixed is None or ver[:len(prefix)] != tuple(prefix):
        return None
    if ver < fixed or (prerelease and ver == fixed):
        return "vulnerable"
    return "not_affected"


def php_class(ver, table, prerelease=False):
    """(verdict, phrase, cves). verdict: vulnerable | end_of_life | not_affected | not_visible."""
    spec = table.get("php", {})
    if _php_eol(ver, spec.get("eol_below")):
        return "end_of_life", PHRASE_EOL, list(spec.get("cves") or [])
    fixed_for = None
    for branch in spec.get("branches") or []:
        if not isinstance(branch, dict):
            continue
        got = _php_branch(ver, branch, prerelease)
        if got is None:
            continue
        fixed_for = _triple(branch.get("fixed"))
        if got == "vulnerable" and fixed_for is not None:
            return "vulnerable", PHRASE_VULN.format(fixed=fmt_ver(fixed_for)), list(spec.get("cves") or [])
        if got == "not_affected":
            return "not_affected", PHRASE_OK, []
    return NV, "version_not_in_table", []


def _node_eol(ver, eol_below):
    """Node 20 and older (eol 30 April 2026), and odd current lines below 26, which had no 21 Oct 2026 security release."""
    bound = _triple(eol_below)
    if bound is not None and ver < bound:
        return True
    return bool(ver) and ver[0] % 2 == 1 and ver[0] < 26


def node_class(ver, table, prerelease=False):
    """(verdict, phrase, cves) for one Node.js version. Same shape as php_class."""
    spec = table.get("node", {})
    if _node_eol(ver, spec.get("eol_below")):
        return "end_of_life", PHRASE_EOL, list(spec.get("cves") or [])
    for branch in spec.get("branches") or []:
        if not isinstance(branch, dict):
            continue
        got = _php_branch(ver, branch, prerelease)
        if got is None:
            continue
        fixed_for = _triple(branch.get("fixed"))
        if got == "vulnerable" and fixed_for is not None:
            cves = list(branch.get("cves") or spec.get("cves") or [])
            return "vulnerable", PHRASE_VULN.format(fixed=fmt_ver(fixed_for)), cves
        if got == "not_affected":
            return "not_affected", PHRASE_OK, []
    return NV, "version_not_in_table", list()


def product_phrase(hits):
    """One phrase for every Ollama hit on one version. Certain vulnerable wins over reported."""
    vuln = [h for h in hits if h["verdict"] == "vulnerable"]
    reported = [h for h in hits if h["verdict"] == "reported"]
    if vuln:
        phrase = PHRASE_VULN.format(fixed=", ".join(sorted({h["fixed"] for h in vuln})))
        if reported:
            extra = PHRASE_REPORTED.format(fixed=", ".join(sorted({h["fixed"] for h in reported})))
            phrase = phrase + "; also " + extra
        return "vulnerable", phrase
    if reported:
        return "reported", PHRASE_REPORTED.format(fixed=", ".join(sorted({h["fixed"] for h in reported})))
    return "not_affected", PHRASE_OK


def classify_version(product, ver, table, raw=""):
    """{verdict, phrase, cves}. verdict is vulnerable, reported, end_of_life, not_affected, or not_visible.
    raw, when set, is the package string: a prerelease of a patched triple is still vulnerable (NL-02)."""
    pre = is_prerelease(raw)
    if product == "php":
        verdict, phrase, cves = php_class(ver, table, pre)
        return {"verdict": verdict, "phrase": phrase, "cves": cves}
    if product == "ollama":
        hits = ollama_hits(ver, table)
        verdict, phrase = product_phrase(hits)
        return {"verdict": verdict, "phrase": phrase, "cves": [h["id"] for h in hits]}
    if product == "node":
        verdict, phrase, cves = node_class(ver, table, pre)
        return {"verdict": verdict, "phrase": phrase, "cves": cves}
    return {"verdict": NV, "phrase": "unknown_product", "cves": []}


def home_gap_versions(root, copy_rel=""):
    """not_visible rows for every home_gaps() entry. Product collectors must use apply_home_gaps()."""
    out = []
    for rel, reason in home_gaps(root):
        src = rel if reason == "homes_not_listed" else (f"{rel}/{copy_rel}" if copy_rel else rel)
        out.append({"source": src, "version": None, "verdict": NV,
                    "phrase": reason, "cves": [], "reason": reason})
    return out


def apply_home_gaps(result, root, copy_rel=""):
    """Merge home gaps into a product result. not_affected and absent cannot survive a gap."""
    gaps = home_gap_versions(root, copy_rel)
    if not gaps or not isinstance(result, dict):
        return result
    nested = isinstance(result.get("product"), dict)
    prod = result["product"] if nested else result
    keep = ("vulnerable", "incident", "reported", "end_of_life")
    if nested:
        if prod.get("verdict") not in keep:
            prod["verdict"] = NV
            prod["phrase"] = gaps[0]["reason"]
            prod["reason"] = gaps[0]["reason"]
        return result
    versions = prod.get("versions")
    if isinstance(versions, list):
        prod["versions"] = list(versions) + gaps
        if prod.get("verdict") not in keep:
            best = worst(prod["versions"])
            if best:
                prod["verdict"] = best["verdict"]
                prod["phrase"] = best.get("phrase") or best.get("reason") or prod.get("phrase")
                if best["verdict"] == NV:
                    prod["reason"] = best.get("reason") or best.get("phrase")
                    prod["cves"] = []
    elif prod.get("verdict") not in keep:
        prod["verdict"] = NV
        prod["phrase"] = gaps[0]["reason"]
        prod["reason"] = gaps[0]["reason"]
    return result


def iter_product_collectors():
    """Every product collector. Discovers collect_* (except collect_files) and assess()'s _collect_product loop."""
    mod = inspect.getmodule(home_gap_versions)
    seen = {"collect_files"}
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if not name.startswith("collect_") or name in seen:
            continue
        seen.add(name)
        if name == "collect_litellm":
            yield name, lambda root, run, table, budget=None, _fn=fn: _fn(root, table)
        else:
            yield name, lambda root, run, table, budget=None, _fn=fn: _fn(root, run, table, budget=budget)
    src = inspect.getsource(assess)
    m = re.search(r"for product in \(([^)]+)\)", src)
    if not m:
        return
    for product in ast_names(m.group(1)):
        yield f"_collect_product:{product}", (
            lambda root, run, table, budget=None, p=product: _collect_product(root, run, table, p, budget=budget)
        )


def ast_names(blob):
    out = []
    for part in blob.split(","):
        part = part.strip().strip("\"'")
        if part:
            out.append(part)
    return out


def worst(rows):
    """The highest-priority classification in rows of {verdict, phrase, cves, version, source}."""
    # not_visible outranks not_affected: a part that could not be checked never hides behind one that could (Argon F-01)
    rank = {"vulnerable": 4, "incident": 4, "reported": 3, "end_of_life": 2, NV: 1, "not_affected": 0, "absent": 0}
    best = None
    for row in rows:
        if best is None or rank.get(row.get("verdict"), 0) > rank.get(best.get("verdict"), 0):
            best = row
    return best


# ------------------------------------------------------------------ exposure (pure: listeners and unit text the collectors can already read)
def _loopback(addr):
    """True loopback, False a literal we can judge that is not loopback, None a hostname or junk.
    Hostnames are not resolved: that would be a network lookup, and 'localhost' must not be called exposed."""
    if not isinstance(addr, str) or not addr or addr == "unparsable":
        return None
    a = addr.lower()
    if a == "::1" or a.startswith("::ffff:127."):
        return True
    if LOOPBACK.match(a):
        return True
    if a in ("::", "0.0.0.0") or IPV4.match(a) or ":" in a:
        return False
    return None


def _nonloop(addr):
    """True, False, or None when the address itself is not a host we can judge."""
    loop = _loopback(addr)
    if loop is None:
        return None
    return not loop


def parse_ollama_host(text):
    """(exposed True/False/None, port or None). None means the value was missing or not a host we can judge."""
    m = HOST_RE.search(str(text or ""))
    if not m:
        return None, None
    raw = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip().strip('"')
    if not raw:
        return None, None
    host, port = raw, None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None, None
        host = raw[1:end]
        rest = raw[end + 1:]
        if rest.startswith(":"):
            port = rest[1:]
    elif raw.count(":") == 1:
        host, port = raw.split(":", 1)
    elif raw.startswith(":"):
        host, port = "", raw[1:]
    try:
        port_n = int(port) if port else 11434
    except ValueError:
        return None, None
    if port_n < 1 or port_n > 65535:
        return None, None
    if host in ("", "0.0.0.0", "::"):
        return True, port_n
    loop = _loopback(host)
    if loop is None:
        return None, port_n
    return (not loop), port_n


def _listeners_readable(listeners):
    """An empty list was read and held nothing. None, or a list that is only not_visible, was not read."""
    if not isinstance(listeners, list):
        return False
    rows = [f for f in listeners if isinstance(f, dict)]
    if any(f.get("status") == NV for f in rows) and not any(f.get("status") != NV and "port" in f for f in rows):
        return False
    return True


def exposure_ollama(listeners, unit_text, port=11434):
    """True exposed, False checked-and-not, or None when the listeners could not be read and the unit did not say."""
    unit_exposed, _ = parse_ollama_host(unit_text)
    if unit_exposed is True:
        return True
    if not _listeners_readable(listeners):
        return None
    for f in listeners:
        if not isinstance(f, dict) or f.get("status") == NV or "port" not in f:
            continue
        proc = str(f.get("process") or "").lower()
        try:
            on_port = int(f.get("port")) == int(port)
        except (TypeError, ValueError):
            on_port = False
        if not on_port and "ollama" not in proc:
            continue
        if _nonloop(f.get("address")) is True:
            return True
    return False


def exposure_php(listeners, mod_php):
    """True when a PHP handler is listening, or Apache is listening and a config loads mod_php.
    mod_php is True, False, or None (configs unreadable). None from this function means could not tell."""
    if not _listeners_readable(listeners):
        return None
    rows = [f for f in listeners if isinstance(f, dict)]
    apache = False
    for f in rows:
        if f.get("status") == NV:
            continue
        proc = str(f.get("process") or "").lower()
        if proc.startswith("php-fpm") or proc.startswith("php-cgi") or proc in ("php-fpm", "php-cgi"):
            return True
        if proc in ("httpd", "apache2", "apache"):
            apache = True
    if apache and mod_php is True:
        return True
    if apache and mod_php is None:
        return None
    return False


def version_rule(verdict, exposure):
    """The scoring-table id, or None when this is not a finding (not affected, or not visible)."""
    if verdict == "end_of_life":
        return "advisory_end_of_life"
    if verdict == "vulnerable":
        if exposure is True:
            return "advisory_vulnerable_exposed"
        if exposure is False:
            return "advisory_vulnerable_unexposed"
        return "advisory_vulnerable_exposure_not_visible"
    if verdict == "reported":
        if exposure is True:
            return "advisory_reported_exposed"
        if exposure is False:
            return "advisory_reported_unexposed"
        return "advisory_reported_exposure_not_visible"
    return None


# ------------------------------------------------------------------ commands: no shell, no stdin, scrubbed, capped. Never ollama, never a URL.
def _real_root(root):
    """'/' on Linux; on Windows abspath('/') is the drive root (C:\\), which is the live machine too (11-02: a real Windows
    first run said 'not available for this folder. Run on the live machine without --root' when no --root was given)."""
    a = os.path.abspath(root)
    return a.strip("/") == "" or a == os.path.abspath(os.sep)


def _argv_ok(argv):
    """True only for the package-manager queries and `<php-binary> -n -v`. Anything else is refused."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(x, str) for x in argv):
        return False
    cmd, rest = argv[0], list(argv[1:])
    base = os.path.basename(cmd)
    if any(x.startswith("-") and x not in ("-Q", "-W", "-q", "-n", "-v", DPKG_FMT) for x in rest):
        return False
    if base == "dpkg-query":
        return len(rest) == 3 and rest[0] == "-W" and rest[1] == DPKG_FMT and PKG_NAME.match(rest[2]) is not None
    if (base, tuple(rest[:1])) in {("pacman", ("-Q",)), ("rpm", ("-q",))}:
        return len(rest) == 2 and rest[0] in ("-Q", "-q") and PKG_NAME.match(rest[1]) is not None
    phpish = base == "php" or base == "frankenphp" or base.startswith("php-fpm") or base.startswith("php-cgi")
    if phpish:
        return rest == ["-n", "-v"] and "ollama" not in base
    return False


def default_runner(argv, timeout):
    """(returncode, stdout, stderr). argv list, no shell, no stdin, scrubbed environment, hard timeout, capped output."""
    p = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=dict(CMD_ENV), shell=False, check=False, creationflags=procs.NO_WINDOW)
    return p.returncode, p.stdout[: ACAPS["out_bytes"]], p.stderr[: ACAPS["out_bytes"]]


def _exec(root, run, argv, timeout=None):
    """(reason, rc, out, err). reason is None when the command ran. A fake root with no injected runner does not ask this machine."""
    if not _argv_ok(argv):
        return "command_refused", None, "", ""
    if run is None and not _real_root(root):
        return "not_this_machine", None, "", ""
    if run is None and os.name == "nt" and argv[0] in [t for t, _ in PKG_TOOLS]:
        return "command_missing", None, "", ""   # no Linux package manager on Windows; never search the PATH or current folder for one
    fn = run or default_runner
    try:
        rc, out, err = fn(list(argv), timeout or ACAPS["timeout"])
    except FileNotFoundError:
        return "command_missing", None, "", ""
    except subprocess.TimeoutExpired:
        return "timeout", None, "", ""
    except Exception:                  # PermissionError, OSError, a broken injected runner: never echo the exception text
        return "exec_error", None, "", ""
    if not isinstance(rc, int) or isinstance(rc, bool):
        return "exec_error", None, "", ""
    return None, rc, str(out)[: ACAPS["out_bytes"]], str(err)[: ACAPS["out_bytes"]]


def _pkg_query(root, run, tool, flag, pkg):
    """(status, version triple, raw version text)."""
    dpkg = tool == "dpkg-query"
    reason, rc, out, err = _exec(root, run, [tool, flag, DPKG_FMT, pkg] if dpkg else [tool, flag, pkg])
    if reason:
        return reason, None, ""
    if rc == 0:
        text = out + "\n" + err
        if dpkg:
            # one line per architecture on a multi-arch system (Argon F-04): any installed line counts
            lines = [ln.partition(" ") for ln in out.strip().splitlines()]
            installed = [rest for state, _, rest in lines if state == "installed" and rest.strip()]
            if not installed:
                return "not_installed", None, ""      # removed with its config files kept, or only known to dpkg
            text = installed[0]
        raw = clean((text.strip().split() or [""])[-1], 80)
        ver = parse_version(text)
        return ("ok", ver, raw) if ver else ("unparsable_output", None, raw)
    if rc == 1:
        return "not_installed", None, ""
    return "command_failed", None, ""


def package_versions(root, run, packages):
    """(rows, reason). rows are {source, version}. reason is set when a manager failed in a way we will not guess past.
    not_installed and command_missing are not failures: the caller may still read a binary."""
    rows, saw, unparsable = [], False, False
    for tool, flag in PKG_TOOLS:
        missing = False
        for pkg in packages:
            if not PKG_NAME.match(str(pkg)):
                continue
            status, ver, raw = _pkg_query(root, run, tool, flag, pkg)
            if status == "command_missing":
                missing = True
                break
            if status == "not_this_machine":
                return [], "not_this_machine"
            if status in ("timeout", "exec_error", "command_failed", "command_refused"):
                return rows, status
            saw = True
            if status == "ok":
                rows.append({"source": f"{tool}:{pkg}", "version": ver, "raw": raw})
            elif status == "unparsable_output":
                unparsable = True      # a metapackage such as Debian's php (2:8.2+93) names no version: keep looking
        if missing:
            continue
    if not rows and unparsable:
        return rows, "unparsable_output"
    return rows, (None if rows or saw else "command_missing")


def _bin_dirs(root):
    rels = list(BIN_DIRS)
    if _real_root(root):
        for p in os.environ.get("PATH", "").split(":"):
            if p.startswith("/") and ".." not in p.split("/"):
                rel = p.strip("/")
                if rel and rel not in rels:
                    rels.append(rel)
    return rels


def find_binaries(root, spec):
    """Relative paths of matching binaries. Symlinks are skipped (not_visible is recorded by the caller)."""
    exact = set(spec.get("binaries") or [])
    prefixes = tuple(spec.get("binary_prefixes") or [])
    found, skipped = [], []
    for rel in _bin_dirs(root):
        st, entries = list_dir(root, rel, ACAPS["files"])
        if st != "ok":
            continue
        for n, is_link, is_dir in entries:
            if is_dir:
                continue
            match = n in exact or any(n.startswith(p) for p in prefixes)
            if not match:
                continue
            child = f"{rel}/{n}"
            if is_link:
                skipped.append(child)
                continue
            found.append(child)
    return found, skipped


class ScanBudget:
    """Per-scan byte and wall-time cap for binary reads (RW-20). Remaining candidates become scan_budget."""

    def __init__(self, bytes_cap=None, time_cap=None):
        self.bytes_cap = ACAPS["scan_bytes"] if bytes_cap is None else bytes_cap
        self.time_cap = ACAPS["scan_seconds"] if time_cap is None else time_cap
        self.used = 0
        self.t0 = time.monotonic()
        self.exhausted = False

    def remaining(self):
        if self.exhausted:
            return 0
        if time.monotonic() - self.t0 >= self.time_cap:
            self.exhausted = True
            return 0
        return max(0, self.bytes_cap - self.used)

    def consume(self, n):
        self.used += n
        if self.used >= self.bytes_cap or time.monotonic() - self.t0 >= self.time_cap:
            self.exhausted = True


_SEEK_UNSUPPORTED = {errno.EINVAL, errno.ENOTSUP}
if hasattr(errno, "EOPNOTSUPP"):
    _SEEK_UNSUPPORTED.add(errno.EOPNOTSUPP)


def _seek_data(fd, pos):
    """Offset of the next data extent at or after pos, or None. Sequential fallback if SEEK_DATA is missing or unsupported."""
    if not hasattr(os, "SEEK_DATA"):
        return pos
    try:
        return os.lseek(fd, pos, os.SEEK_DATA)
    except OSError as exc:
        if getattr(exc, "errno", None) in _SEEK_UNSUPPORTED:
            return pos
        return None


def version_from_binary(root, rel, marks=None, budget=None):
    """Read the file for version marks in bounded overlapping chunks. The binary is not executed.
    Default marks are Ollama's. Node passes NODE_VERSION_MARKS; node is never executed.

    A mark found in the bytes that were read is kept. binary_too_large is only when the file is
    longer than binary_cap and no mark was found. If the file is longer than the cap, a single
    mark is version_ambiguous: the unread tail might hold another version (NL-04, never not_affected).
    Size and S_ISREG come from fstat after the open (RW-07). A match that ends at a window end is
    retried on the next window (RW-02). Holes are skipped with SEEK_DATA so a sparse plant is cheap
    (RW-20). A mostly-sparse file with no data extents is sparse, never ok.
    """
    status, cur, stt = _walk(root, rel)
    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        return "unreadable", None
    used = VERSION_MARKS if marks is None else marks
    cap = ACAPS["binary_cap"]
    fd = None
    try:
        fd = open_read(cur)
        stt = os.fstat(fd)
        if not stat.S_ISREG(stt.st_mode):
            return "unreadable", None
        size = stt.st_size
        if budget is not None and budget.remaining() <= 0:
            return "scan_budget", None
        tail, read, found, pos = b"", 0, set(), 0
        while pos < size and pos < cap:
            data_at = _seek_data(fd, pos)
            if data_at is None or data_at >= size or data_at >= cap:
                break
            if budget is not None:
                rem = budget.remaining()
                if rem <= 0:
                    break
            else:
                rem = cap
            os.lseek(fd, data_at, os.SEEK_SET)
            want = min(BINARY_CHUNK, cap - data_at, size - data_at, rem)
            if want <= 0:
                break
            chunk = os.read(fd, want)
            if not chunk:
                break
            if budget is not None:
                budget.consume(len(chunk))
            read += len(chunk)
            window = tail + chunk
            next_pos = data_at + len(chunk)
            more = False
            nxt = _seek_data(fd, next_pos) if next_pos < size and next_pos < cap else None
            if nxt is not None and nxt < size and nxt < cap:
                more = budget is None or budget.remaining() > 0
            for mark in used:
                for m in mark.finditer(window):
                    if more and m.end() == len(window):
                        continue
                    found.add(tuple(int(x) for x in m.groups()))
            if more and nxt == next_pos:
                tail = window[-MARK_OVERLAP:]
            else:
                tail = b""
            pos = next_pos if (not more or nxt == next_pos) else nxt
        stt = os.fstat(fd)
        size = stt.st_size
        truncated = size > cap or (budget is not None and budget.exhausted and size > pos)
    except OSError:
        return "unreadable", None
    finally:
        if fd is not None:
            os.close(fd)
    if truncated and not found:
        return "binary_too_large", None
    if not found and read == 0 and size > BINARY_CHUNK:
        return "sparse", None
    if not found:
        return "version_not_in_binary", None
    if len(found) > 1 or truncated:
        return "version_ambiguous", None
    return "ok", found.pop()


def node_version_from_binary(root, rel, budget=None):
    """Node.js file marks only. The node program is never executed."""
    return version_from_binary(root, rel, NODE_VERSION_MARKS, budget=budget)


def php_binary_version(root, run, rel):
    """`<binary> -n -v` only. -n so a planted auto_prepend_file is not run."""
    logical = "/" + rel
    reason, rc, out, err = _exec(root, run, [logical, "-n", "-v"])
    if reason:
        return reason, None
    if rc != 0:
        return "command_failed", None
    ver = parse_version(out + "\n" + err)
    return ("ok", ver) if ver else ("unparsable_output", None)


def _read_capped(root, rel, limit):
    """('ok', bytes) for a regular file under root (no symlink followed), else (reason, None)."""
    status, cur, stt = _walk(root, rel)
    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        return ("absent" if status == "absent" else "unreadable"), None
    fd = None
    try:
        fd = open_read(cur)
        return "ok", os.read(fd, limit)
    except OSError:
        return "unreadable", None
    finally:
        if fd is not None:
            os.close(fd)


def deb_changelog(root, pkg):
    """(text, None) for the Debian/Ubuntu changelog of pkg, or (None, reason). A doc folder that is a symlink to a sibling
    (dh --link-doc) is used by its name only; phpX.Y-common shares the changelog of every phpX.Y package."""
    names = []
    link = readlink_name(root, f"usr/share/doc/{pkg}")
    names.append(link if link and PKG_NAME.match(link) else pkg)
    m = PHP_DEB.match(pkg)
    if m and f"php{m.group(1)}-common" not in names:
        names.append(f"php{m.group(1)}-common")
    for n in names:
        for fname in ("changelog.Debian.gz", "changelog.gz"):
            st, data = _read_capped(root, f"usr/share/doc/{n}/{fname}", CHANGELOG_BYTES)
            if st != "ok":
                continue
            try:
                return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, CHANGELOG_TEXT).decode("utf-8", "replace"), None
            except zlib.error:
                continue
    return None, "distro_changelog_missing"


# A Debian/Ubuntu changelog stanza header: "php8.3 (8.3.6-0ubuntu0.24.04.13) noble-security; urgency=medium".
STANZA = re.compile(r"^(\S+) \(([^()\s]+)\) [^;\n]*;", re.M)
BINNMU = re.compile(r"\+b[0-9]+$")
# Words in an entry that mean a CVE named there is NOT fixed by it (Argon F-03). Narrow on purpose: file names in a
# patch list (incomplete_class_..., oom_...) must not count, and a vague word must not turn a real fix into an alarm.
NEGATION = re.compile(r"(?i)\b(?:not\s+(?:yet\s+)?(?:fixed|addressed|resolved|patched)|unfixed|remains?\s+vulnerable|"
                      r"still\s+vulnerable|revert(?:s|ed|ing)?|partial(?:ly)?\s+(?:fix(?:es|ed)?|mitigat\w*)|incomplete\s+fix)\b")


def changelog_for_installed(text, installed):
    """The changelog from the stanza of the installed version down: what that build contains (Argon F-02). None when no
    stanza names the installed version (for example a newer phpX.Y-common changelog beside an older phpX.Y-fpm)."""
    want = {installed, BINNMU.sub("", installed)} - {""}
    for m in STANZA.finditer(text or ""):
        if m.group(2) in want:
            return text[m.start():]
    return None


def changelog_entries(text):
    """One string per * bullet or - sub-bullet (plus its continuation lines).
    A negation in one sub-bullet does not poison a CVE named in a sibling (NL-05)."""
    out, cur = [], []
    for line in (text or "").splitlines():
        if STANZA.match(line) or line.startswith(" -- "):
            if cur:
                out.append("\n".join(cur))
            cur = []
            continue
        if re.match(r"^\s{2}\*\s", line) or re.match(r"^\s+-\s", line):
            if cur:
                out.append("\n".join(cur))
            cur = [line]
        elif line.strip():
            cur.append(line)
    if cur:
        out.append("\n".join(cur))
    return out


def _cve_listed(cve, entries):
    """True when an entry names the CVE and nothing in that entry says it is not (fully) fixed."""
    pat = re.compile(re.escape(cve) + r"(?![0-9])")
    return any(pat.search(e) and not NEGATION.search(e) for e in entries)


def distro_php(root, row, table):
    """A Debian/Ubuntu or RPM PHP build whose upstream number is below the fix (or end of life) may carry a backport.
    dpkg: the installed package's own changelog decides. rpm: not read yet, so not_visible. pacman: unchanged."""
    tool, _, pkg = str(row.get("source") or "").partition(":")
    if row.get("verdict") not in ("vulnerable", "end_of_life") or tool not in ("dpkg-query", "rpm"):
        return row
    cves = list((table.get("php") or {}).get("cves") or [])
    if tool == "rpm":
        if FEDORA_RELEASE.search(str(row.get("raw") or "")):
            return row          # Fedora ships upstream PHP releases, so the upstream number is the answer
        return {**row, "verdict": NV, "phrase": "distro_build_unchecked", "reason": "distro_build_unchecked", "cves": cves}
    text, why = deb_changelog(root, pkg)
    scoped = changelog_for_installed(text, str(row.get("raw") or "")) if text is not None else None
    if scoped is None:
        if row.get("verdict") == "end_of_life":
            return row                    # nothing confirmed a backport: the end-of-life warning stands
        why = why if text is None else "distro_changelog_version_missing"
        return {**row, "verdict": NV, "phrase": why, "reason": why, "cves": cves}
    entries = changelog_entries(scoped)
    missing = [c for c in cves if not _cve_listed(c, entries)]
    if cves and not missing:
        return {**row, "verdict": "not_affected", "phrase": PHRASE_DISTRO_PATCHED.format(cves=", ".join(cves)), "cves": []}
    if row.get("verdict") == "end_of_life":
        return row
    return {**row, "phrase": row.get("phrase", "") + PHRASE_DISTRO_MISSING.format(cves=", ".join(missing))}


def _collect_product(root, run, table, product, budget=None):
    """{product, versions: [...], verdict, phrase, cves, reason}. versions may be empty."""
    spec = table.get(product) or {}
    rows, reason = package_versions(root, run, spec.get("packages") or [])
    versions = [{"source": r["source"], "version": r["version"], "raw": r.get("raw", ""),
                 **classify_version(product, r["version"], table, raw=r.get("raw", ""))} for r in rows]
    if product == "php":
        versions = [distro_php(root, v, table) for v in versions]
    def finish(d):
        return apply_home_gaps(d, root)
    if reason in ("timeout", "exec_error", "command_failed", "command_refused", "not_this_machine", "unparsable_output"):
        return finish({"product": product, "versions": versions, "verdict": NV, "phrase": reason, "cves": [], "reason": reason})
    binaries, skipped = find_binaries(root, spec)
    packaged = bool(versions)
    if budget is None and product == "ollama":
        budget = ScanBudget()
    for rel in binaries:
        # With a package installed, its own binary (usr/bin, usr/sbin) is that package; a copy elsewhere (usr/local) is a
        # separate install and is checked too (Argon F-11).
        if packaged and not str(rel).startswith("usr/local/"):
            continue
        if product == "ollama":
            st, ver = version_from_binary(root, rel, budget=budget)
        else:
            st, ver = php_binary_version(root, run, rel)
        if st == "ok":
            versions.append({"source": rel, "version": ver, **classify_version(product, ver, table)})
        elif st in ("timeout", "exec_error", "command_failed", "not_this_machine", "command_refused"):
            return finish({"product": product, "versions": versions, "verdict": NV, "phrase": st, "cves": [], "reason": st})
        else:
            versions.append({"source": rel, "version": None, "verdict": NV, "phrase": st, "cves": [], "reason": st})
    if not versions and not binaries:
        why = "not_installed" if reason in (None, "command_missing", "not_installed") else (reason or "not_installed")
        if skipped and why == "not_installed":
            why = "symlink"
        return finish({"product": product, "versions": [], "verdict": NV, "phrase": why, "cves": [], "reason": why})
    if not versions:
        return finish({"product": product, "versions": [], "verdict": NV, "phrase": "unparsable_output", "cves": [],
                       "reason": "unparsable_output"})
    best = worst(versions)  # every copy counts, an unreadable one too: the worse verdict wins (Argon F-11)
    if best["verdict"] == NV:
        why = best.get("reason") or best.get("phrase") or "unparsable_output"
        return finish({"product": product, "versions": versions, "verdict": NV, "phrase": why, "cves": [], "reason": why,
                       "version": best.get("version"), "source": best.get("source")})
    return finish({"product": product, "versions": versions, "verdict": best["verdict"], "phrase": best["phrase"],
                   "cves": best.get("cves") or [], "reason": best.get("reason") if best["verdict"] == NV else None,
                   "version": best.get("version"), "source": best.get("source")})


def distro_node(root, row, table):
    """Debian/Ubuntu may patch Node without bumping the upstream number. The changelog must name CVE-2026-111497.
    rpm: Fedora compares upstream; other RPM families are not_visible. pacman is unchanged."""
    tool, _, pkg = str(row.get("source") or "").partition(":")
    node_mgr = ("dpkg-query", "rpm")
    if tool not in node_mgr or row.get("verdict") not in ("vulnerable", "end_of_life"):
        return row
    spec = table.get("node") or {}
    cve = str(spec.get("distro_cve") or "CVE-2026-111497")
    cves = list(spec.get("cves") or [])
    if tool == "rpm":  # Fedora compares the upstream Node number
        raw = str(row.get("raw") or "")
        if FEDORA_RELEASE.search(raw):
            return row
        return {**row, "verdict": NV, "phrase": "distro_build_unchecked", "reason": "distro_build_unchecked", "cves": cves}
    text, why = deb_changelog(root, pkg)
    installed_raw = str(row.get("raw") or "")
    scoped = None if text is None else changelog_for_installed(text, installed_raw)
    if scoped is None:
        if row.get("verdict") == "end_of_life":
            return dict(row)
        why = "distro_changelog_version_missing" if text is not None else why
        return {**row, "verdict": NV, "phrase": why, "reason": why, "cves": cves}
    entries = changelog_entries(scoped)
    if _cve_listed(cve, entries):
        return {**row, "verdict": "not_affected", "phrase": PHRASE_DISTRO_PATCHED.format(cves=cve), "cves": []}
    if row.get("verdict") == "end_of_life":
        return dict(row)
    return {**row, "phrase": row.get("phrase", "") + PHRASE_DISTRO_MISSING.format(cves=cve)}


def _node_dir_version(name):
    m = NODE_DIR_VER.fullmatch(str(name or ""))
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def _home_searchable(root, home):
    """True when a child name under home can be lstat'd. A 0700 service home we do not own is not a Node candidate."""
    status, cur, stt = _walk(root, home)
    if status != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
        return False
    try:
        os.lstat(os.path.join(cur, ".creakboard-home-probe"))
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _unread_homes_note(n):
    """One summary for homes the scanning user cannot look inside. Not a not_visible Node copy."""
    if not n:
        return None
    if n == 1:
        return "1 other account's home folder could not be read; run as root to include it"
    return f"{n} other accounts' home folders could not be read; run as root to include them"


def _add_node_rel(root, rel, found, skipped, nvs, path_versions, ver=None):
    st, why, stt = _walk(root, rel)
    if st == "absent":
        return
    if st != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        if why == "symlink":
            skipped.append(rel)
        elif st == NV:
            nvs.append(_nv("node", rel, why or "unreadable"))
        return
    found.append(rel)
    if ver is not None:
        path_versions[rel] = ver


def _list_version_nodes(root, parent, suffix, found, skipped, nvs, path_versions):
    st, cur, stt = _walk(root, parent)
    if st == "absent":
        return
    if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
        nvs.append(_nv("node", parent, cur if st == NV else "unreadable"))
        return
    try:
        names = sorted(n for n in os.listdir(cur) if n not in (".", "..") and "/" not in n and "\x00" not in n)
    except OSError:
        nvs.append(_nv("node", parent, "unreadable"))
        return
    if len(names) > NODE_DIR_CAP:
        nvs.append(_nv("node", parent, "item_cap"))
        versioned = [n for n in names if _node_dir_version(n) is not None]
        others = [n for n in names if _node_dir_version(n) is None]
        names = (versioned + others)[:NODE_DIR_CAP]
    for entry in names:
        ver = _node_dir_version(entry)
        _add_node_rel(root, f"{parent}/{entry}/{suffix}", found, skipped, nvs, path_versions, ver)


def find_node_homes(root):
    """nvm, volta, fnm and pnpm layouts under homes. Symlinks are skipped. Caps are said.

    A home the scanning user cannot search (EACCES on a real directory) is not a Node candidate:
    it is counted once for a note. Every other home_gaps row (symlink, not a directory, unlistable
    /home, accounts past the cap) is a not_visible copy (RW-10, RW-11, RW-17). An actual node file
    that exists but cannot be read, or a symlink named node, still becomes not_visible (NL-03).
    """
    found, skipped, nvs, path_versions = [], [], [], {}
    unread = 0
    for _user, home in homes(root):
        if not _home_searchable(root, home):
            unread += 1
            continue
        _list_version_nodes(root, f"{home}/.nvm/versions/node", "bin/node", found, skipped, nvs, path_versions)
        _list_version_nodes(root, f"{home}/.volta/tools/image/node", "bin/node", found, skipped, nvs, path_versions)
        _list_version_nodes(root, f"{home}/.fnm/node-versions", "installation/bin/node", found, skipped, nvs, path_versions)
        _list_version_nodes(root, f"{home}/.local/share/fnm/node-versions", "installation/bin/node",
                            found, skipped, nvs, path_versions)
        _list_version_nodes(root, f"{home}/.local/share/pnpm/nodejs", "bin/node", found, skipped, nvs, path_versions)
        _add_node_rel(root, f"{home}/.local/share/pnpm/node", found, skipped, nvs, path_versions)
    for row in home_gap_versions(root, ".nvm/versions/node"):
        nvs.append(_nv("node", row["source"], row["reason"] or "unreadable"))
    return found, skipped, nvs, path_versions, unread


def collect_node(root="/", run=None, table=None, budget=None):
    """Node.js versions. Package manager first, then file marks. nvm/volta/fnm/pnpm copies are
    found by path and classified from marks in the file, never from the folder name.
    The node program is never executed."""
    table = table if table is not None else load_table()
    spec = table.get("node") if isinstance(table, dict) else None
    empty = {"product": "node", "versions": [], "verdict": NV, "phrase": "table_missing", "cves": [],
             "reason": "table_missing", "exposure": "not_a_service"}
    def finish(d):
        return apply_home_gaps(d, root, ".nvm/versions/node")
    if not isinstance(spec, dict) or not spec.get("branches"):
        return finish(empty)
    run = run if run is not None else RUNNER
    if budget is None:
        budget = ScanBudget()
    rows, reason = package_versions(root, run, spec.get("packages") or [])
    versions = [{"source": r["source"], "version": r["version"], "raw": r.get("raw", ""),
                 **classify_version("node", r["version"], table, raw=r.get("raw", ""))} for r in rows]
    versions = [distro_node(root, v, table) for v in versions]
    if reason in ("timeout", "exec_error", "command_failed", "command_refused", "not_this_machine", "unparsable_output"):
        return finish({"product": "node", "versions": versions, "verdict": NV, "phrase": reason, "cves": [], "reason": reason,
                       "exposure": "not_a_service"})
    binaries, skipped = find_binaries(root, spec)
    home_bins, home_skipped, nvs, path_versions, unread_homes = find_node_homes(root)
    skipped = list(skipped) + list(home_skipped)
    note = _unread_homes_note(unread_homes)
    extra = {"note": note} if note else {}
    packaged = bool(versions)
    seen = set()
    for rel in list(binaries) + list(home_bins):
        if rel in seen:
            continue
        seen.add(rel)
        if packaged and rel in ("usr/bin/node", "usr/sbin/node"):
            continue
        # File marks, never the folder name: a 26.12.0 binary in v26.12.1 is vulnerable (NL-01).
        st, ver = node_version_from_binary(root, rel, budget)
        _ = path_versions
        if st == "ok":
            versions.append({"source": rel, "version": ver, **classify_version("node", ver, table)})
        else:
            versions.append({"source": rel, "version": None, "verdict": NV, "phrase": st, "cves": [], "reason": st})
    for fact in nvs:
        versions.append({"source": fact.get("source"), "version": None, "verdict": NV,
                         "phrase": fact.get("reason"), "cves": [], "reason": fact.get("reason")})
    for rel in skipped:
        versions.append({"source": rel, "version": None, "verdict": NV, "phrase": "symlink", "cves": [], "reason": "symlink"})
    if not versions and not binaries and not home_bins:
        why = "not_installed" if reason in (None, "command_missing", "not_installed") else (reason or "not_installed")
        if skipped and why == "not_installed":
            why = "symlink"
        return finish({"product": "node", "versions": [], "verdict": NV, "phrase": why, "cves": [], "reason": why,
                       "exposure": "not_a_service", **extra})
    if not versions:
        return finish({"product": "node", "versions": [], "verdict": NV, "phrase": "unparsable_output", "cves": [],
                       "reason": "unparsable_output", "exposure": "not_a_service", **extra})
    best = worst(versions)
    if best["verdict"] == NV:
        why = best.get("reason") or best.get("phrase") or "unparsable_output"
        return finish({"product": "node", "versions": versions, "verdict": NV, "phrase": why, "cves": [], "reason": why,
                       "version": best.get("version"), "source": best.get("source"), "exposure": "not_a_service", **extra})
    return finish({"product": "node", "versions": versions, "verdict": best["verdict"], "phrase": best["phrase"],
                   "cves": best.get("cves") or [], "reason": best.get("reason") if best["verdict"] == NV else None,
                   "version": best.get("version"), "source": best.get("source"), "exposure": "not_a_service", **extra})


# ------------------------------------------------------------------ footprints
def _nv(family, source, reason):
    return {"kind": "advisory_file", "status": NV, "family": family, "source": clean(source, 300), "reason": clean(reason, 40)}


def _upload_like(path):
    parts = [p.lower() for p in str(path).split("/") if p]
    return any(p in UPLOAD_PARTS or p.endswith(("-tmp", "_tmp", "-cache", "_cache")) for p in parts)


def _file_stat(root, rel):
    status, cur, stt = _walk(root, rel)
    if status != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        return None
    return stt


def _sha(root, rel, size):
    if size > ACAPS["hash_bytes"]:
        return "", NV
    stt = _file_stat(root, rel)
    if stt is None:
        return "", NV
    h, fd, left = hashlib.sha256(), None, ACAPS["hash_bytes"]
    try:
        status, cur, _ = _walk(root, rel)
        if status != "ok":
            return "", NV
        fd = open_read(cur)
        while left:
            chunk = os.read(fd, min(65536, left))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
    except OSError:
        return "", NV
    finally:
        if fd is not None:
            os.close(fd)
    return h.hexdigest(), "ok"


def _file_fact(root, family, rel, upload=False):
    stt = _file_stat(root, rel)
    if stt is None:
        return _nv(family, rel, "unreadable")
    digest, sha_status = _sha(root, rel, stt.st_size)
    fact = {"kind": "advisory_file", "status": "ok", "family": family, "path": rel, "name": name(os.path.basename(rel)),
            "size": int(stt.st_size), "mtime_ns": int(stt.st_mtime_ns), "sha256": digest, "sha_status": sha_status,
            "upload_like": bool(upload)}
    return fact


def _link_fact(root, family, rel):
    status, cur, _ = _walk(root, os.path.dirname(rel))
    if status != "ok":
        return _nv(family, rel, "unreadable")
    path = os.path.join(cur, os.path.basename(rel))
    try:
        raw = os.readlink(path)
    except OSError:
        return _nv(family, rel, "unreadable")
    text = clean(raw, 200)
    return {"kind": "advisory_file", "status": "ok", "family": family, "path": rel, "name": name(os.path.basename(rel)),
            "size": len(raw), "mtime_ns": 0, "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "sha_status": "link", "upload_like": _upload_like(rel), "link": text}


def _kept(out, family):
    return sum(1 for f in out if f.get("family") == family and f.get("status") != NV)


def _walk_files(root, rel, family, out, nvs, depth, pred=None):
    if depth > ACAPS["depth"]:
        nvs.append(_nv(family, rel, "depth_cap"))
        return
    if _kept(out, family) >= ACAPS["files"]:
        nvs.append(_nv(family, rel, "item_cap"))
        return
    st, entries = list_dir(root, rel, ACAPS["files"] + 1)
    if st == NV:
        nvs.append(_nv(family, rel, entries or "unreadable"))
        return
    if st != "ok":
        return
    if len(entries) > ACAPS["files"]:
        entries = entries[: ACAPS["files"]]
        nvs.append(_nv(family, rel, "item_cap"))
    for n, is_link, is_dir in entries:
        if _kept(out, family) >= ACAPS["files"]:
            nvs.append(_nv(family, rel, "item_cap"))
            return
        child = f"{rel}/{n}"
        if is_link:
            out.append(_link_fact(root, family, child))
            continue
        if is_dir:
            if family == "ollama_model" and n in MODEL_OK and depth == 0:
                continue
            _walk_files(root, child, family, out, nvs, depth + 1, pred)
            continue
        if pred and not pred(n, child):
            continue
        out.append(_file_fact(root, family, child, upload=_upload_like(child) if family == "php_web" else False))


def _php_ext(n, _child):
    return n.lower().endswith(PHP_EXT)


def _parse_ini(text):
    """{auto_prepend, auto_append, upload_progress}. upload_progress is on, off, or absent."""
    out = {"auto_prepend": "", "auto_append": "", "upload_progress": "absent"}
    key = {"auto_prepend_file": "auto_prepend", "auto_append_file": "auto_append",
           "session.upload_progress.enabled": "upload_progress"}
    for line in str(text or "").splitlines():
        s = line.strip()
        if not s or s.startswith(";") or s.startswith("#"):
            continue
        m = INI_LINE.match(s) or POOL_LINE.match(s)
        if not m:
            continue
        dest = key.get(m.group(1).lower())
        if dest is None:
            continue
        val = m.group(2).strip().strip('"').strip("'")
        if dest == "upload_progress":
            low = val.lower()
            out[dest] = "off" if low in ("0", "off", "false", "no") else "on" if low in ("1", "on", "true", "yes") else "absent"
        else:
            out[dest] = "" if val.lower() in ("", "none") else clean(val, 200)
    return out


def _ini_fact(root, rel):
    stt = _file_stat(root, rel)
    if stt is None:
        return _nv("php_ini", rel, "unreadable")
    if stt.st_size > ACAPS["ini_bytes"]:
        fact = _file_fact(root, "php_ini", rel)
        fact.update(auto_prepend="", auto_append="", upload_progress=NV, ini_status="too_large")
        return fact
    st, text = read_text(root, rel, ACAPS["ini_bytes"])
    if st != "ok":
        return _nv("php_ini", rel, text or "unreadable")
    fact = _file_fact(root, "php_ini", rel)
    fact.update(_parse_ini(text))
    fact["ini_status"] = "ok"
    return fact


PHP_VER_DIR = re.compile(r"^\d{1,2}\.\d{1,2}$")


def php_versions_dirs(root):
    """Debian/Ubuntu keep one folder per PHP branch: etc/php/8.3/. The branch names found there, sorted."""
    st, entries = list_dir(root, "etc/php", 64)
    if st != "ok":
        return []
    return sorted(n for n, is_link, is_dir in entries if is_dir and not is_link and PHP_VER_DIR.match(n))


def php_ini_versioned(root, table):
    """The php_ini_versioned templates filled in for each etc/php/<X.Y>/ folder (php.ini, conf.d, the FPM pool folder)."""
    out = []
    for v in php_versions_dirs(root):
        for tpl in table.get("php_ini_versioned") or []:
            if isinstance(tpl, str) and "{v}" in tpl:
                out.append(tpl.replace("{v}", v))
    return out


def _collect_ini_dir(root, rel, out, nvs):
    st, entries = list_dir(root, rel, ACAPS["conf_files"] + 1)
    if st == NV:
        nvs.append(_nv("php_ini", rel, entries or "unreadable"))
        return
    if st != "ok":
        return
    if len(entries) > ACAPS["conf_files"]:
        entries = entries[: ACAPS["conf_files"]]
        nvs.append(_nv("php_ini", rel, "item_cap"))
    for n, is_link, is_dir in entries:
        if is_dir:
            continue
        if not n.lower().endswith((".ini", ".conf")):
            continue
        child = f"{rel}/{n}"
        out.append(_nv("php_ini", child, "symlink") if is_link else _ini_fact(root, child))


def _lib_dirs(root, table, binaries):
    rels = list(table.get("ollama_lib_dirs") or [])
    for rel in binaries:
        parent = os.path.dirname(rel)
        extra = os.path.normpath(os.path.join(parent, "..", "lib", "ollama")).strip("/")
        if extra and ".." not in extra.split("/") and extra not in rels:
            rels.append(extra)
    return rels


def _model_dirs(root, table, unit_text):
    rels = list(table.get("ollama_model_dirs") or [])
    m = MODELS_RE.search(str(unit_text or ""))
    if m:
        raw = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()
        if raw.startswith("/") and ".." not in raw.split("/"):
            rel = raw.strip("/")
            if rel and rel not in rels:
                rels.append(rel)
    for _user, home in homes(root):
        rel = f"{home}/.ollama/models"
        if rel not in rels:
            rels.append(rel)
    return rels


def _read_unit(root):
    chunks = []
    for rel in UNIT_RELS:
        st, text = read_text(root, rel, ACAPS["ini_bytes"])
        if st == "ok":
            chunks.append(text)
        drop = str(Path(rel).name) + ".d"
        parent = os.path.dirname(rel)
        st, entries = list_dir(root, f"{parent}/{drop}", ACAPS["conf_files"])
        if st != "ok":
            continue
        for n, is_link, is_dir in entries:
            if is_dir or is_link or not n.endswith(".conf"):
                continue
            s2, t2 = read_text(root, f"{parent}/{drop}/{n}", ACAPS["ini_bytes"])
            if s2 == "ok":
                chunks.append(t2)
    return "\n".join(chunks)


def _mod_php(root, table):
    """True, False, or None. None only when a listed config exists but cannot be read. Absent configs are False."""
    saw, unreadable = False, False
    for rel in table.get("apache_conf") or []:
        st, entries = list_dir(root, rel, ACAPS["conf_files"])
        files = []
        if st == "ok":
            files = [f"{rel}/{n}" for n, is_link, is_dir in entries if not is_dir and not is_link and n.endswith((".conf", ".load"))]
        elif st == "absent" or entries == "not_dir":
            st, text = read_text(root, rel, ACAPS["ini_bytes"])
            if st == "absent":
                continue
            if st != "ok":
                unreadable = True
                continue
            saw = True
            if LOAD_PHP.search(text):
                return True
            continue
        else:
            unreadable = True
            continue
        for child in files[: ACAPS["conf_files"]]:
            saw = True
            s2, text = read_text(root, child, ACAPS["ini_bytes"])
            if s2 != "ok":
                unreadable = True
                continue
            if text and LOAD_PHP.search(text):
                return True
    if unreadable and not saw:
        return None
    return False


def collect_files(root="/", table=None):
    """Footprint facts for the baseline. Unreadable paths are not_visible facts. Nothing is executed."""
    table = table if table is not None else load_table()
    if table is None:
        return [_nv("table", "advisories.json", "table_missing")]
    out, nvs = [], []
    binaries, _skipped = find_binaries(root, table.get("ollama") or {})
    for rel in _lib_dirs(root, table, binaries):
        st, _entries = list_dir(root, rel, 1)
        if st == "absent":
            continue
        if st == NV:
            nvs.append(_nv("ollama_lib", rel, _entries or "unreadable"))
            continue
        _walk_files(root, rel, "ollama_lib", out, nvs, 0)
    unit = _read_unit(root)
    for rel in _model_dirs(root, table, unit):
        st, entries = list_dir(root, rel, ACAPS["files"] + 1)
        if st == "absent":
            continue
        if st == NV:
            nvs.append(_nv("ollama_model", rel, entries or "unreadable"))
            continue
        _walk_files(root, rel, "ollama_model", out, nvs, 0)
    for rel, reason in home_gaps(root):
        nvs.append(_nv("ollama_model", f"{rel}/.ollama/models", reason))
    for rel in table.get("web_roots") or []:
        st, entries = list_dir(root, rel, 1)
        if st == "absent":
            continue
        if st == NV:
            nvs.append(_nv("php_web", rel, entries or "unreadable"))
            continue
        _walk_files(root, rel, "php_web", out, nvs, 0, _php_ext)
    for rel in list(table.get("php_ini") or []) + php_ini_versioned(root, table):
        st, entries = list_dir(root, rel, 1)
        if st == "ok":
            _collect_ini_dir(root, rel, out, nvs)
            continue
        if st == NV and entries != "not_dir":
            nvs.append(_nv("php_ini", rel, entries or "unreadable"))
            continue
        if st == NV and entries == "not_dir":
            out.append(_ini_fact(root, rel))
            continue
        fst, _ = read_text(root, rel, 1)
        if fst == "absent":
            continue
        if fst != "ok":
            nvs.append(_nv("php_ini", rel, fst if isinstance(fst, str) else "unreadable"))
            continue
        out.append(_ini_fact(root, rel))
    return out + nvs


def _index(facts):
    out = {}
    for f in facts or []:
        if isinstance(f, dict) and f.get("status") != NV and f.get("path"):
            out[(f.get("family", ""), f.get("path", ""))] = f
    return out


def _blocked(facts):
    prefs = []
    for f in facts or []:
        if isinstance(f, dict) and f.get("status") == NV and f.get("reason") in ("unreadable", "symlink", "not_dir", "item_cap", "depth_cap"):
            src = str(f.get("source") or "")
            if src:
                prefs.append(src)
    return tuple(prefs)


def _set_directive(v):
    return str(v or "").strip().lower() not in ("", "none", NV)


def _auto_newly_set(new, old):
    """True when auto_prepend_file or auto_append_file is set and was not set to that same value before."""
    if not (_set_directive(new.get("auto_prepend")) or _set_directive(new.get("auto_append"))):
        return False
    if old is None:
        return True
    return new.get("auto_prepend") != old.get("auto_prepend") or new.get("auto_append") != old.get("auto_append")


def _rule_for(new, old, status):
    if status == "gone":
        return "advisory_footprint_gone"
    family = new.get("family")
    if family == "ollama_lib":
        return "advisory_ollama_lib"
    if family == "ollama_model":
        return "advisory_ollama_model_layout"
    if family == "php_ini":
        if _auto_newly_set(new, old):
            return "advisory_php_auto_prepend"
        return "advisory_php_ini_changed"
    if family == "php_web":
        if status == "new" and new.get("upload_like") is True:
            return "advisory_php_web_upload"
        if status == "changed":
            return "advisory_php_web_changed"
        return "advisory_php_web_new"
    return "advisory_footprint_gone"


def compare(old_facts, new_facts):
    """Change dicts. A directory we could not read does not produce 'gone' for the paths under it."""
    old, new = _index(old_facts), _index(new_facts)
    blocked = _blocked(new_facts)
    out = []
    for ident in sorted(new.keys() - old.keys()):
        fact = new[ident]
        rule = _rule_for(fact, None, "new")
        out.append({"rule": rule, "status": "new", "family": fact.get("family"), "path": fact.get("path"), "fact": fact})
    for ident in sorted(old.keys() & new.keys()):
        if old[ident] != new[ident]:
            fact = new[ident]
            rule = _rule_for(fact, old[ident], "changed")
            out.append({"rule": rule, "status": "changed", "family": fact.get("family"), "path": fact.get("path"), "fact": fact})
    for ident in sorted(old.keys() - new.keys()):
        path = old[ident].get("path") or ""
        if any(path == p or path.startswith(p + "/") for p in blocked):
            continue
        fact = old[ident]
        out.append({"rule": "advisory_footprint_gone", "status": "gone", "family": fact.get("family"), "path": path, "fact": fact})
    return out


def _words(family):
    return {"ollama_lib": "Ollama library file", "ollama_model": "Ollama models file outside blobs/ and manifests/",
            "php_web": "PHP web file", "php_ini": "PHP ini file"}.get(family, "advisory file")


def to_finding(change):
    """A footprint finding. The title says it changed since the baseline. scoring.py prices change['rule']."""
    fact = change.get("fact") if isinstance(change.get("fact"), dict) else {}
    path = clean(change.get("path") or fact.get("path") or "", 300)
    title = clean(f"{_words(change.get('family'))} changed since your baseline: {path}", 200)
    detail = clean(json.dumps({"rule": change.get("rule"), "path": path, "sha_status": fact.get("sha_status"),
                               "size": fact.get("size"), "status": change.get("status")}, sort_keys=True), CAPS["field_chars"])
    return {"kind": "advisory", "status": change.get("status", "changed"), "title": title, "detail": detail,
            "fact": {"kind": "advisory", "rule": change.get("rule"), "family": change.get("family"), "path": path,
                     "sha_status": fact.get("sha_status", ""), "upload_like": fact.get("upload_like") is True}}


def version_findings(assessed):
    """Current-state findings. 'not affected' and not_visible are not findings."""
    out = []
    for prod in (assessed or {}).get("products") or []:
        if not isinstance(prod, dict):
            continue
        product = prod.get("product")
        phrase = prod.get("phrase") or ""
        ver = prod.get("version")
        shown = fmt_ver(ver) if isinstance(ver, (list, tuple)) else ""
        if product == "node":
            if prod.get("verdict") == "vulnerable":
                rule = "advisory_node_vulnerable"
            elif prod.get("verdict") == "end_of_life":
                rule = "advisory_end_of_life"
            else:
                continue
            label, exp = "Node.js", "not_a_service"
        else:
            rule = version_rule(prod.get("verdict"), prod.get("exposure"))
            if rule is None:
                continue
            label = "PHP" if product == "php" else "Ollama"
            exp = {True: "exposed", False: "not_exposed", None: NV}.get(prod.get("exposure"), NV)
        title = clean(f"{label} {shown}: {phrase}".replace("  ", " ").strip(), 200)
        detail = clean(json.dumps({"phrase": phrase, "cves": prod.get("cves") or [], "exposure": exp,
                                   "source": prod.get("source") or ""}, sort_keys=True), CAPS["field_chars"])
        out.append({"kind": "advisory", "status": "current", "title": title, "detail": detail,
                    "fact": {"kind": "advisory", "rule": rule, "product": product, "phrase": phrase,
                             "version": shown, "exposure": exp, "cves": list(prod.get("cves") or [])}})
    return out


def _mitigation(files):
    """What the ini files said about session.upload_progress.enabled. Never a claim that the machine is fixed."""
    vals = []
    for f in files or []:
        if not isinstance(f, dict) or f.get("family") != "php_ini" or f.get("status") == NV:
            continue
        v = f.get("upload_progress")
        if v == NV or f.get("ini_status") == "too_large":
            return {"status": NV, "reason": "ini_unreadable", "note": MITIGATION_NOTE}
        if v in ("on", "off", "absent"):
            vals.append(v)
    if not vals:
        return {"status": NV, "reason": "no_ini_read", "note": MITIGATION_NOTE}
    if any(v == "on" for v in vals):
        return {"status": "on", "reason": "", "note": MITIGATION_NOTE}
    if all(v == "off" for v in vals):
        return {"status": "off", "reason": "", "note": MITIGATION_NOTE}
    return {"status": "absent", "reason": "not set in the files read", "note": MITIGATION_NOTE}


def _ollama_win_versions(machine, table):
    """Version rows from Windows ollama_win facts. Empty when the scan did not collect them."""
    out = []
    for fact in (machine or {}).get("ollama_win") or []:
        if not isinstance(fact, dict) or fact.get("status") == NV:
            continue
        ver = parse_version(fact.get("version") or "")
        if ver is None:
            continue
        out.append({"source": fact.get("path") or "ollama_win", "version": ver,
                    **classify_version("ollama", ver, table)})
    return out


def assess(root="/", machine=None, runner=None, table=None):
    """Version and exposure for PHP and Ollama, plus Node.js (not a network service). machine is a collect() dict. No network."""
    table = table if table is not None else load_table()
    run = runner if runner is not None else RUNNER
    if table is None:
        missing = {"verdict": NV, "phrase": "table_missing", "cves": [], "reason": "table_missing", "exposure": None, "versions": []}
        return {"products": [{"product": "php", **missing}, {"product": "ollama", **missing},
                             {"product": "node", **{**missing, "exposure": "not_a_service"}}],
                "mitigation": {"status": NV, "reason": "table_missing", "note": ""}}
    machine = machine or {}
    listeners = machine.get("listeners") if isinstance(machine.get("listeners"), list) else None
    unit = _read_unit(root)
    products = []
    budget = ScanBudget()
    for product in ("php", "ollama"):
        got = _collect_product(root, run, table, product, budget=budget)
        if product == "ollama":
            port = (table.get("ollama") or {}).get("listen_port") or 11434
            got["exposure"] = exposure_ollama(listeners, unit, port)
            extra = _ollama_win_versions(machine, table)
            if extra:
                versions = list(got.get("versions") or []) + extra
                best = worst(versions)
                if best and best.get("verdict") != NV:
                    got = dict(got)
                    got.update({
                        "versions": versions, "verdict": best["verdict"], "phrase": best["phrase"],
                        "cves": best.get("cves") or [], "reason": None,
                        "version": best.get("version"), "source": best.get("source"),
                    })
            for fact in machine.get("ollama_win") or []:
                if isinstance(fact, dict) and fact.get("exposure") == "exposed":
                    got["exposure"] = True
                    break
        else:
            got["exposure"] = exposure_php(listeners, _mod_php(root, table))
        products.append(got)
    products.append(collect_node(root, run, table, budget=budget))
    return {"products": products, "mitigation": _mitigation(machine.get("advisory_files"))}


def _exp_word(value):
    if value is True:
        return "exposed"
    if value is False:
        return "not_exposed"
    if value in ("exposed", "not_exposed", "not_a_service", NV):
        return value
    return NV


def section(assessed, footprint_status):
    """What the report prints. footprint_status: compared, not_baselined, no_baseline, recorded."""
    assessed = assessed if isinstance(assessed, dict) else {}
    products = []
    for prod in assessed.get("products") or []:
        if not isinstance(prod, dict):
            continue
        shown = dict(prod)
        shown["exposure"] = _exp_word(prod.get("exposure"))
        ver = prod.get("version")
        if isinstance(ver, (list, tuple)):
            shown["version"] = fmt_ver(ver)
        products.append(shown)
    return {"status": footprint_status if footprint_status in ("compared", "not_baselined", "no_baseline", "recorded") else NV,
            "products": products, "mitigation": assessed.get("mitigation") or {"status": NV, "reason": "", "note": ""}}


# ------------------------------------------------------------------ LiteLLM exact releases. Current state, not a version range.
# GHSA-92x9-889m-jgmw names 1.82.7, 1.82.8, and 1.107.0. cook.pth in any searched site-packages folder is a finding
# on its own. sitecustomize.py counts only in a folder that also has one of those dist-info names or cook.pth.
# The image digest stays the 21 Oct incident image. It is not a digest for 1.82.7 or 1.82.8.
# Virtualenvs: ~/.venv, ~/venv, and one level of ~/.virtualenvs. A walk of the whole home is not a cheap read.
# Images: the overlay2 content blob for the digest, and podman images.json, only when already readable. Docker is not run.
PY_DIR = re.compile(r"python3(?:\.\d{1,2})?")
DIST_NAME = re.compile(r"litellm-\d{1,4}\.\d{1,4}\.\d{1,4}\.dist-info")
PIN_NAME = re.compile(r"litellm==\d{1,4}\.\d{1,4}\.\d{1,4}")
DIGEST_NAME = re.compile(r"sha256:([0-9a-f]{64})")
ADVISORY_ID = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}")
CHEAP_VENV_NAMES = (".venv", "venv")
LITELLM_DIR_CAP = 20000
LITELLM_PY_CAP = 32
LITELLM_VENV_CAP = 32
IMAGE_BYTES = 1048576
RULE_RELEASE = "advisory_litellm_release"
RULE_COOK = "advisory_litellm_cook"
RULE_SITE = "advisory_litellm_sitecustomize"
RULE_IMAGE = "advisory_litellm_image"
RULE_PROXY = "advisory_litellm_proxy"
SYS_LIB_PARENTS = ("usr/lib", "usr/local/lib")


def _dist_version(name):
    return name[len("litellm-"):-len(".dist-info")]


def _proxy_key(text):
    """Sort key for GHSA-7hp6-4w63-5g45 versions. rc < final < post of the same triple. None if unparsable."""
    m = PROXY_VER.fullmatch(str(text or ""))
    if not m:
        return None
    a, b, c = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if m.group(5) is not None:
        return (a, b, c, 2, int(m.group(5)))
    if m.group(4) is not None:
        return (a, b, c, 0, int(m.group(4)))
    return (a, b, c, 1, 0)


def _proxy_spec(block):
    """GHSA-7hp6-4w63-5g45 ranges from the table, or None. 1.87.0–1.90.x is not in this box."""
    proxy = block.get("proxy") if isinstance(block, dict) else None
    if not isinstance(proxy, dict):
        return None
    advisory, cve = proxy.get("advisory"), proxy.get("cve")
    if not isinstance(advisory, str) or ADVISORY_ID.fullmatch(advisory) is None:
        return None
    if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        return None
    source = proxy.get("source")
    if not isinstance(source, str) or not source.startswith("https://github.com/"):
        return None
    raw = proxy.get("ranges")
    if not isinstance(raw, list) or not raw or len(raw) > 8:
        return None
    ranges = []
    for row in raw:
        if not isinstance(row, dict):
            return None
        start, before = _proxy_key(row.get("from")), _proxy_key(row.get("before"))
        if start is None or before is None or start >= before:
            return None
        # A final "from" includes prereleases of that triple (1.101.0rc1 is in >=1.101.0) (NL-06).
        if start[3] == 1 and start[4] == 0:
            start = (start[0], start[1], start[2], 0, 0)
        ranges.append({"from": start, "before": before, "fixed": str(row.get("before"))})
    return {"advisory": advisory, "cve": cve, "source": source, "ranges": ranges}


def _proxy_match(version, proxy):
    """Patched version string for this install, or None when it is outside the GHSA affected box."""
    if not isinstance(proxy, dict):
        return None
    key = _proxy_key(version)
    if key is None:
        return None
    for row in proxy.get("ranges") or []:
        if row["from"] <= key < row["before"]:
            return row["fixed"]
    return None


def _poison_phrase(version):
    phrase = "poisoned release " + version + " found"
    return phrase if phrase in PHRASE_LITELLM_NAMED else None


def _litellm_spec(table):
    """The table's LiteLLM row, or None when it is missing or not the shape this check understands."""
    block = table.get("litellm") if isinstance(table, dict) else None
    if not isinstance(block, dict):
        return None
    raw, pin = block.get("exact_dist_info"), block.get("pin")
    advisory = block.get("advisory")
    cook, site = block.get("cook"), block.get("sitecustomize")
    digest, source = block.get("image_digest"), block.get("source")
    if not isinstance(raw, list) or not raw or len(raw) > 8:
        return None
    dists, versions = [], []
    for dist in raw:
        if not isinstance(dist, str) or DIST_NAME.fullmatch(dist) is None or dist in dists:
            return None
        version = _dist_version(dist)
        if _poison_phrase(version) is None:
            return None
        dists.append(dist)
        versions.append(version)
    if not isinstance(advisory, str) or ADVISORY_ID.fullmatch(advisory) is None:
        return None
    if not isinstance(pin, str) or PIN_NAME.fullmatch(pin) is None:
        return None
    if cook != "cook.pth" or site != "sitecustomize.py":
        return None
    matched = DIGEST_NAME.fullmatch(str(digest or ""))
    if matched is None or not isinstance(source, str) or not source.startswith("https://docs.litellm.ai/"):
        return None
    return {"dists": dists, "versions": versions, "advisory": advisory, "pin": pin, "cook": cook, "site": site,
            "digest": matched.group(1), "source": source}


def litellm_note(spec):
    """The vendor pin, the advisory id, and the credential note. Printed. Never a pip command."""
    spec = spec if isinstance(spec, dict) else {}
    advisory = str(spec.get("advisory") or "")
    tail = ""
    if advisory:
        tail = ". Advisory: " + advisory + " (https://github.com/advisories/" + advisory + ")"
    return ("Vendor pin: " + str(spec.get("pin") or "") + ". Rotate credentials this install could have read. "
            "Removing the package is your decision. Creakboard does not run pip. Source: " + str(spec.get("source") or "")
            + tail)


def _litellm_empty(reason):
    product = {"product": "litellm", "verdict": NV, "phrase": reason, "reason": reason, "cves": [],
               "exposure": "not_a_service", "version": "", "versions": [], "source": ""}
    return {"product": product, "not_visible": [], "hits": [], "cook": [], "prefixes": [], "spec": None}


def _python_names(root, parent):
    st, cur, stt = _walk(root, parent)
    if st == "absent":
        return "absent", None
    if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
        return NV, cur if st == NV else "not_dir"
    try:
        names = sorted(n for n in os.listdir(cur) if PY_DIR.fullmatch(n))
    except OSError:
        return NV, "unreadable"
    return "ok", names


def _discover_sites(root):
    """(readable site-packages and dist-packages paths, not_visible facts). Symlinks are not followed."""
    nvs, dirs, seen = [], [], set()

    def add_lib(parent):
        status, pys = _python_names(root, parent)
        if status == "absent":
            return
        if status != "ok":
            nvs.append(_nv("litellm_site", parent, pys or "unreadable"))
            return
        if len(pys) > LITELLM_PY_CAP:
            nvs.append(_nv("litellm_site", parent, "item_cap"))
            pys = pys[:LITELLM_PY_CAP]
        for py in pys:
            base = f"{parent}/{py}"
            st, why, stt = _walk(root, base)
            if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
                if st == NV:
                    nvs.append(_nv("litellm_site", base, why or "unreadable"))
                continue
            for leaf in ("site-packages", "dist-packages"):
                rel = f"{base}/{leaf}"
                if rel in seen:
                    continue
                st, why, stt = _walk(root, rel)
                if st == "absent":
                    continue
                if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
                    if st == NV:
                        nvs.append(_nv("litellm_site", rel, why or "unreadable"))
                    continue
                seen.add(rel)
                dirs.append(rel)

    for parent in SYS_LIB_PARENTS:
        add_lib(parent)
    for _user, home in homes(root):
        add_lib(f"{home}/.local/lib")
        for ven in CHEAP_VENV_NAMES:
            add_lib(f"{home}/{ven}/lib")
        vparent = f"{home}/.virtualenvs"
        st, cur, stt = _walk(root, vparent)
        if st == "absent":
            continue
        if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
            nvs.append(_nv("litellm_site", vparent, cur if st == NV else "not_dir"))
            continue
        try:
            ven_names = sorted(os.listdir(cur))
        except OSError:
            nvs.append(_nv("litellm_site", vparent, "unreadable"))
            continue
        if len(ven_names) > LITELLM_VENV_CAP:
            nvs.append(_nv("litellm_site", vparent, "item_cap"))
            ven_names = ven_names[:LITELLM_VENV_CAP]
        for ven_name in ven_names:
            if ven_name in (".", "..") or "/" in ven_name or "\x00" in ven_name:
                continue
            add_lib(f"{vparent}/{ven_name}/lib")
    for rel, reason in home_gaps(root):
        nvs.append(_nv("litellm_site", f"{rel}/.local/lib", reason or "unreadable"))
    return dirs, nvs


def site_package_dirs(root):
    """Site-packages folders this check could list. A quarantine may not leave this set."""
    dirs, _nvs = _discover_sites(root)
    return dirs


def _scan_site(root, rel, spec, nvs):
    """Interesting names in one site-packages folder. The whole name list is filtered; the cap is said, not a cut."""
    st, cur, stt = _walk(root, rel)
    if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
        nvs.append(_nv("litellm_site", rel, cur if st == NV else "unreadable"))
        return None
    try:
        names = sorted(os.listdir(cur))
    except OSError:
        nvs.append(_nv("litellm_site", rel, "unreadable"))
        return None
    if len(names) > LITELLM_DIR_CAP:
        nvs.append(_nv("litellm_site", rel, "item_cap"))
    info = {"poison": [], "others": [], "cook": [], "site_custom": []}
    info["proxy"] = []
    named = set(spec["dists"])
    for entry in names:
        if entry in (".", ".."):
            continue
        path = f"{rel}/{entry}"
        try:
            got = os.lstat(os.path.join(cur, entry))
        except OSError:
            nvs.append(_nv("litellm_site", path, "unreadable"))
            continue
        if stat.S_ISLNK(got.st_mode):
            kind = "link"
        elif stat.S_ISDIR(got.st_mode):
            kind = "dir"
        elif stat.S_ISREG(got.st_mode):
            kind = "file"
        else:
            kind = "other"
        if entry in named and kind in ("dir", "link"):
            info["poison"].append({"path": path, "kind": kind, "size": int(got.st_size), "version": _dist_version(entry)})
        elif entry.startswith("litellm-") and entry.endswith(".dist-info") and kind in ("dir", "link") and entry not in named:
            info["others"].append(entry[len("litellm-"):-len(".dist-info")])
            other_ver = entry[len("litellm-"):-len(".dist-info")]
            fixed = _proxy_match(other_ver, spec.get("proxy"))
            if fixed:
                info["proxy"].append({"path": path, "version": other_ver, "fixed": fixed})
        elif entry == spec["cook"] and kind in ("file", "link"):
            info["cook"].append({"path": path, "kind": kind, "size": int(got.st_size)})
        elif entry == spec["site"] and kind in ("file", "link"):
            info["site_custom"].append({"path": path, "kind": kind, "size": int(got.st_size)})
    return info


def _docker_one(root, store, blob, nvs, hits):
    st, why, stt = _walk(root, store)
    if st == "absent":
        return "absent"
    if st != "ok" or stt is None or not stat.S_ISDIR(stt.st_mode):
        nvs.append(_nv("litellm_image", store, "symlink" if why == "symlink" else "image_metadata_unreadable"))
        return "blocked"
    st, why, stt = _walk(root, blob)
    if st == "ok" and stt is not None and stat.S_ISREG(stt.st_mode):
        hits.append(blob)
        return "hit"
    if st == "absent":
        return "miss"
    nvs.append(_nv("litellm_image", blob, "symlink" if why == "symlink" else "image_metadata_unreadable"))
    return "blocked"


def _podman_one(root, rel, digest, nvs, hits):
    st, why, stt = _walk(root, rel)
    if st == "absent":
        return "absent"
    if st != "ok" or stt is None or not stat.S_ISREG(stt.st_mode):
        nvs.append(_nv("litellm_image", rel, "symlink" if why == "symlink" else "image_metadata_unreadable"))
        return "blocked"
    if stt.st_size > IMAGE_BYTES:
        nvs.append(_nv("litellm_image", rel, "image_metadata_too_large"))
        return "blocked"
    status, text = read_text(root, rel, IMAGE_BYTES)
    if status != "ok" or not isinstance(text, str):
        nvs.append(_nv("litellm_image", rel, "image_metadata_unreadable"))
        return "blocked"
    if digest in text.lower():
        hits.append(rel)
        return "hit"
    return "miss"


def _image_scope(phrase, image_state):
    """Say the image paths were read only when every one of them could be read or was absent."""
    if image_state == "clear":
        return phrase + IMAGE_CLEAR_SUFFIX
    return phrase


def _image_facts(root, digest):
    nvs, hits = [], []
    blocked = False
    seen = []                       # results of every store read: all 'absent' means there is no container store to speak of
    blob = f"var/lib/docker/image/overlay2/imagedb/content/sha256/{digest}"
    got = _docker_one(root, "var/lib/docker", blob, nvs, hits)
    seen.append(got)
    if got == "blocked":
        blocked = True
    for _user, home in homes(root):
        store = f"{home}/.local/share/docker"
        home_blob = f"{store}/image/overlay2/imagedb/content/sha256/{digest}"
        got = _docker_one(root, store, home_blob, nvs, hits)
        seen.append(got)
        if got == "blocked":
            blocked = True
        rel = f"{home}/.local/share/containers/storage/overlay-images/images.json"
        got = _podman_one(root, rel, digest, nvs, hits)
        seen.append(got)
        if got == "blocked":
            blocked = True
    system = "var/lib/containers/storage/overlay-images/images.json"
    got = _podman_one(root, system, digest, nvs, hits)
    seen.append(got)
    if got == "blocked":
        blocked = True
    if hits:
        return hits, nvs, "hit"
    if blocked:
        return hits, nvs, "blocked"
    if all(x == "absent" for x in seen):
        return hits, nvs, "none"     # nothing was there to read, so the report must not say it was read
    return hits, nvs, "clear"


def collect_litellm(root="/", table=None):
    """Current-state LiteLLM facts. A found footprint is a hit. Absence is a phrase plus any path that could not be read."""
    table = table if table is not None else load_table()
    if table is None:
        return _litellm_empty("table_missing")
    spec = _litellm_spec(table)
    if spec is None:
        return _litellm_empty("table_missing")
    spec["proxy"] = _proxy_spec(table.get("litellm") if isinstance(table, dict) else None)
    if spec["proxy"] is None:
        return _litellm_empty("table_missing")
    dirs, nvs = _discover_sites(root)
    sites, prefixes = [], []
    for rel in dirs:
        info = _scan_site(root, rel, spec, nvs)
        if info is None:
            continue
        prefixes.append(rel)
        sites.append(info)
    hits, cooks, others, proxy_rows = [], [], [], []
    saw_poison = saw_cook = saw_site = False
    poison_versions = []
    proxy_adv = (spec.get("proxy") or {}).get("advisory") if isinstance(spec.get("proxy"), dict) else ""
    for info in sites:
        beside = bool(info["poison"] or info["cook"])
        for row in info["poison"]:
            saw_poison = True
            if row["version"] not in poison_versions:
                poison_versions.append(row["version"])
            hits.append({"rule": RULE_RELEASE, "path": row["path"], "phrase": _poison_phrase(row["version"])})
        for row in info["cook"]:
            saw_cook = True
            hits.append({"rule": RULE_COOK, "path": row["path"], "phrase": PHRASE_LITELLM_COOK})
            cooks.append(row)
        if beside:
            for row in info["site_custom"]:
                saw_site = True
                hits.append({"rule": RULE_SITE, "path": row["path"], "phrase": PHRASE_LITELLM_SITE})
        others.extend(info["others"])
        for row in info.get("proxy") or []:
            proxy_rows.append(row)
            hits.append({"rule": RULE_PROXY, "path": row["path"],
                         "phrase": "vulnerable proxy version " + row["version"] + " (GHSA-7hp6-4w63-5g45; fixed in " + row["fixed"] + ")",
                         "advisory": proxy_adv})
    image_hits, image_nvs, image_state = _image_facts(root, spec["digest"])
    nvs.extend(image_nvs)
    for path in image_hits:
        hits.append({"rule": RULE_IMAGE, "path": path, "phrase": PHRASE_LITELLM_IMAGE})
    versions = sorted(set(others))
    site_blocked = any(f.get("family") == "litellm_site" and f.get("status") == NV for f in nvs)
    if saw_poison:
        ordered = [v for v in spec["versions"] if v in poison_versions]
        if len(ordered) == 1:
            phrase, verdict, version = _poison_phrase(ordered[0]), "incident", ordered[0]
        else:
            phrase, verdict, version = PHRASE_LITELLM_SEVERAL, "incident", ", ".join(ordered)
    elif saw_cook:
        phrase, verdict, version = PHRASE_LITELLM_COOK, "incident", ""
    elif saw_site:
        phrase, verdict, version = PHRASE_LITELLM_SITE, "incident", ""
    elif image_hits:
        phrase, verdict, version = PHRASE_LITELLM_IMAGE, "incident", ""
    elif proxy_rows:
        phrase, verdict, version = PHRASE_LITELLM_PROXY, "vulnerable", ", ".join(row["version"] for row in proxy_rows)
    elif versions:
        phrase, verdict, version = PHRASE_LITELLM_OTHER, "other_version", ", ".join(versions)
        phrase = _image_scope(phrase, image_state)
    elif site_blocked and not prefixes:
        phrase, verdict, version = "site_packages_unreadable", NV, ""
    elif not prefixes and not site_blocked and image_state == "none":
        phrase, verdict, version = PHRASE_LITELLM_NONE, "absent", ""      # nothing to look in: say so, not "did not contain"
    else:
        phrase, verdict, version = PHRASE_LITELLM_ABSENT, "absent", ""
        phrase = _image_scope(phrase, image_state)
    reason = phrase if verdict == NV else ""
    cves, source = [spec["advisory"]], spec["source"]
    if verdict == "vulnerable" and isinstance(spec.get("proxy"), dict):
        proxy = spec["proxy"]
        cves = [x for x in (proxy.get("advisory"), proxy.get("cve")) if x]
        source = proxy.get("source") or source
    product = {"product": "litellm", "verdict": verdict, "phrase": phrase, "reason": reason,
               "cves": cves, "exposure": "not_a_service", "version": version, "versions": versions,
               "source": source}
    return apply_home_gaps({"product": product, "not_visible": nvs, "hits": hits, "cook": cooks,
                            "prefixes": prefixes, "spec": spec}, root)


def litellm_findings(collected):
    """One high finding per footprint. Other installed versions are a report line, not a finding,
    unless GHSA-7hp6-4w63-5g45 names that version."""
    out = []
    collected = collected if isinstance(collected, dict) else {}
    spec = collected.get("spec") if isinstance(collected.get("spec"), dict) else {}
    source = spec.get("source") or ""
    proxy = spec.get("proxy") if isinstance(spec.get("proxy"), dict) else {}
    for hit in collected.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        rule, path, phrase = hit.get("rule") or "", clean(hit.get("path") or "", 300), hit.get("phrase") or ""
        title = clean(f"LiteLLM: {phrase}: {path}", 200)
        advisory = hit.get("advisory") or spec.get("advisory") or ""
        hit_source = (proxy.get("source") or source) if rule == RULE_PROXY else source
        detail = clean(json.dumps({"advisory": advisory, "path": path, "phrase": phrase, "rule": rule, "source": hit_source},
                                  sort_keys=True), CAPS["field_chars"])
        out.append({"kind": "advisory", "status": "current", "title": title, "detail": detail,
                    "fact": {"kind": "advisory", "rule": rule, "product": "litellm", "phrase": phrase,
                             "path": path, "exposure": "not_a_service", "source": hit_source, "advisory": advisory}})
    return out


def attach_litellm(assessed, collected):
    """Add the LiteLLM product line. assess() itself stays PHP, Ollama and Node.js."""
    assessed = dict(assessed or {})
    products = [p for p in (assessed.get("products") or []) if isinstance(p, dict)]
    prod = (collected or {}).get("product") if isinstance(collected, dict) else None
    if isinstance(prod, dict):
        products.append(prod)
    assessed["products"] = products
    return assessed
