"""Creakboard stage A baseline: atomic storage and a contract-shaped diff. Standard library only.

Findings use the shape the triage step consumes: {"kind", "severity" (0-100), "status", "title", "detail"}. Severity is a fixed
placeholder (50) until stage B adds scoring. Every string that reaches a finding came from the machine and is sanitised.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .common import CAPS, clean

SEVERITY_PLACEHOLDER = 50
# stage C: the baseline sources the agent collectors produce (collect_agents); scans without --agents ignore them
AGENT_SOURCES = ("mcp", "agent_settings", "secrets", "agent_components", "git", "shell_rc", "global_packages")
# how to identify "the same thing" across scans, per fact kind
KEYS = {
    # source too: /etc/systemd/system/x.service (or an x.service.d drop-in there) overrides the vendor x.service and must
    # not be collapsed into it
    "systemd_unit": ("scope", "user", "source", "name"),
    "scheduled": ("source", "user", "name"),
    # duplicate: a second line with the same name or key (collectors._mark_duplicates); the first line has none
    "ssh_key": ("user", "fingerprint", "duplicate"),
    "sshd": (),
    "account": ("name", "duplicate"),
    "group": ("name", "duplicate"),
    "listener": ("protocol", "address", "port"),
    "win_service": ("name",),
    "startup": ("source", "name", "path"),
    "wifi_profile": ("name",),
    "ollama_win": ("path",),
    # stage C: agent footprint
    "mcp_server": ("file_key", "scope", "name"),
    "agent_config": ("file_key",),
    "agent_permission": ("file_key", "setting", "value"),
    "agent_hook": ("file_key", "event", "matcher", "command"),
    "agent_component": ("file_key",),
    "git_hook": ("file_key",),
    "git_config": ("file_key", "key", "value"),
    "shell_rc": ("file_key",),
    "config_secret": ("file_key", "key"),
    "npm_global": ("file_key",),
    "pip_user": ("file_key",),
    # October 2026 advisory footprints (popped out of the generic diff; the key is here so a fact that does leak cannot collapse)
    "advisory_file": ("family", "path"),
}


# The Creakboard version that wrote the baseline (legacy.py uses it after an update). A one-item list, so an older
# Creakboard, which wants a list for every key and skips what is not a fact, can still read the file.
VERSION_KEY = "creakboard_version"


def write(data, directory):
    """Atomic: temp file in the same directory, fsync, os.replace. Directory 700, file 600. Stamps the version."""
    from . import __version__
    data = {**data, VERSION_KEY: [__version__]}
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    fd, tmp = tempfile.mkstemp(dir=str(d), prefix=".baseline-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, d / "baseline.json")
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(directory, with_version=False):
    """(data, warning). A missing or corrupt baseline returns ({}, reason): the caller must say so, never treat it as clean.
    with_version: (data, warning, version that wrote it or None)."""
    data, warning = _load(directory)
    v = data.pop(VERSION_KEY, None)
    v = v[0] if isinstance(v, list) and len(v) == 1 and isinstance(v[0], str) else None
    return (data, warning, v) if with_version else (data, warning)


def _load(directory):
    try:
        data = json.loads((Path(directory) / "baseline.json").read_text())
    except FileNotFoundError:
        return {}, "baseline_missing"
    except (OSError, ValueError):
        return {}, "baseline_corrupt"
    if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):
        return {}, "baseline_corrupt"
    return data, None


def _ident(fact):
    kind = fact.get("kind", "?")
    return (kind,) + tuple(str(fact.get(k, "")) for k in KEYS.get(kind, ()))


def _index(facts):
    out = {}
    for f in facts:
        if isinstance(f, dict) and f.get("status") != "not_visible":
            out[_ident(f)] = f
    return out


ROUTINE_LINK_PREFIXES = ("/usr/lib/systemd/", "/lib/systemd/")


def _quiet_links(facts):
    """Idents of systemd unit links that only give a unit another name or switch it off: a link into the package folders,
    to /dev/null, or to a unit file that is collected itself (its own changes are reported). They stay in the baseline as
    facts but are never findings on their own; a link that points anywhere else still is."""
    from .evidence import unit_rel
    units = [f for f in facts if isinstance(f, dict) and f.get("kind") == "systemd_unit" and f.get("status") != "not_visible"]
    real = {"/" + unit_rel(f) for f in units if "link" not in f}
    out = set()
    for f in units:
        t = f.get("link")
        if isinstance(t, str) and (t == "/dev/null" or t.startswith(ROUTINE_LINK_PREFIXES) or t in real):
            out.add(_ident(f))
    return out


def quiet_pairs(old_facts, new_facts):
    """(old index, new index, is_quiet(ident)): an ident is quiet when every side that has it is a quiet link."""
    a, b = _index(old_facts), _index(new_facts)
    qa, qb = _quiet_links(old_facts), _quiet_links(new_facts)
    return a, b, lambda i: (i not in a or i in qa) and (i not in b or i in qb)


def _title(status, fact):
    k = fact.get("kind", "?")
    n = fact.get("name") or fact.get("fingerprint") or ""
    if k == "listener":
        n = f"{fact.get('protocol')} {fact.get('address')}:{fact.get('port')}"
    if k == "ssh_key":
        n = f"{fact.get('user')} {fact.get('fingerprint')}"
    verb = {"new": "New", "gone": "Gone", "changed": "Changed"}[status]
    return clean(f"{verb} {k.replace('_', ' ')}: {n}", 200)


def _detail(fact, old=None):
    if old is None:
        return clean(json.dumps({k: v for k, v in fact.items() if k != "kind"}, sort_keys=True), CAPS["field_chars"])
    diffs = {k: [old.get(k), fact.get(k)] for k in sorted(set(old) | set(fact)) if old.get(k) != fact.get(k)}
    return clean(json.dumps(diffs, sort_keys=True), CAPS["field_chars"])


def diff(old, new):
    """Compare two collect() outputs. Returns findings; `not_visible` facts are never findings (see not_visible())."""
    out = []
    for source in sorted(set(old) | set(new)):
        a, b, quiet = quiet_pairs(old.get(source, []), new.get(source, []))
        for ident in sorted(i for i in b.keys() - a.keys() if not quiet(i)):
            out.append({"kind": ident[0], "severity": SEVERITY_PLACEHOLDER, "status": "new", "title": _title("new", b[ident]), "detail": _detail(b[ident])})
        for ident in sorted(i for i in a.keys() - b.keys() if not quiet(i)):
            out.append({"kind": ident[0], "severity": SEVERITY_PLACEHOLDER, "status": "gone", "title": _title("gone", a[ident]), "detail": _detail(a[ident])})
        for ident in sorted(a.keys() & b.keys()):
            if a[ident] != b[ident] and not quiet(ident):
                out.append({"kind": ident[0], "severity": SEVERITY_PLACEHOLDER, "status": "changed", "title": _title("changed", b[ident]), "detail": _detail(b[ident], a[ident])})
    return out


def not_visible(data):
    return [f for v in data.values() for f in v if isinstance(f, dict) and f.get("status") == "not_visible"]
