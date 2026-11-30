"""Creakboard stage B: bounded evidence for a finding. Standard library only.

attach(finding, root="/") adds finding["evidence"]. Everything it reads is DATA from a possibly hostile machine: nothing is
executed (the only subprocess here is `pacman -Qo`, an argv list with a scrubbed environment and a timeout; posture.py runs its own
read-only network queries), no symlink is
followed (files are lstat()ed; only the usr-merge aliases /bin /sbin /lib /lib64 with their exact standard targets are
resolved), every string passes common.clean, and every size is capped by EV below. Nothing here writes anywhere.
"""
from __future__ import annotations

import codecs
import json
import os
import re
import stat
import subprocess

from . import agent_collectors
from . import collectors as K
from .common import CAPS, _parts, _walk, clean, is_reparse, name, open_read, read_text
from . import procs

EV = {"files": 6, "excerpt_bytes": 1024, "excerpt_max_file": 1 << 20, "pacman_timeout": 3, "pacman_out": 4096,
      "exec_lines": 10, "chain": 6, "cmdline": 400, "total_json": 6000, "path_chars": 256, "fact_keys": 30, "fact_list": 50,
      "pacman_batch": 100, "pacman_batch_timeout": 15, "pacman_batch_out": 262144}
PACMAN_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}

SECRET = re.compile(r"secret|token|passw|credential|id_rsa|id_ed25519|shadow", re.I)
SSH_PUBLIC = ("authorized_keys", "authorized_keys2", "known_hosts", "config")
_EIGHT_THREE = re.compile(r"~\d")
PKG_NAME = re.compile(r"^[A-Za-z0-9@._+-]{1,128}$")
USR_MERGE = {"bin": ("usr/bin",), "sbin": ("usr/bin",), "lib": ("usr/lib",), "lib64": ("usr/lib",), "usr/sbin": ("bin",)}
# stage C: facts whose evidence is the one file they came from; config files that hold (or may hold) secrets are never excerpted
AGENT_FILE_KINDS = frozenset({"mcp_server", "agent_config", "agent_permission", "agent_hook", "agent_component", "git_hook", "git_config",
                              "shell_rc", "config_secret", "npm_global", "pip_user"})
AGENT_PRIVATE = re.compile(r"(^|/)(\.claude\.json|\.?mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.npmrc|\.gitconfig|config\.toml|settings(\.local)?\.json"
                           r"|\.bashrc|\.bash_profile|\.zshrc|\.zshenv|\.zprofile|\.profile|config\.fish|\.git/config)$")
INTERPRETERS = ("sh", "bash", "dash", "zsh", "env", "perl", "ruby", "node", "php", "lua")
EXEC_PREFIX = "-@:+!"


# ------------------------------------------------------------------ pure helpers
def withheld(rel):
    """True for paths whose contents must never be excerpted: secrets, env files, private ssh keys.

    NTFS aliases of those files (trailing dot/space, :stream, ::$DATA, 8.3 ~digit) are withheld too.
    """
    parts = []
    for part in str(rel).strip("/").replace("\\", "/").split("/"):
        part = part.split(":", 1)[0]
        part = part.rstrip(" .")
        parts.append(part)
    p = "/" + "/".join(parts)
    folded = p.lower()
    if SECRET.search(p) or folded.endswith(".env") or AGENT_PRIVATE.search(folded):
        return True
    if any(_EIGHT_THREE.search(part) for part in parts):
        return True
    parts = folded.split("/")
    public = {name.lower() for name in SSH_PUBLIC}
    return ".ssh" in parts[:-1] and not (parts[-1] in public or parts[-1].endswith(".pub"))


def _program_path(t):
    return t.startswith("/") and (not t.startswith("/dev/") or t.startswith("/dev/shm/"))


def exec_paths(value):
    """Absolute paths a command line points at, parsed as text: the program, and for an interpreter its first absolute argument."""
    toks = str(value).split()[:8]
    if not toks:
        return []
    toks[0] = toks[0].lstrip(EXEC_PREFIX)
    out = []
    if _program_path(toks[0]):
        out.append(toks[0])
    base = os.path.basename(toks[0])
    if base == "python" or base.startswith("python") or base in INTERPRETERS:
        for t in toks[1:]:
            t = t.strip("\"'")
            if _program_path(t):
                out.append(t)
                break
    return out[:3]


def sched_paths(line):
    toks = str(line).split()
    for i, t in enumerate(toks):
        if t.startswith("/"):
            return exec_paths(" ".join(toks[i:i + 8]))
    return []


def redact_command(text):
    """Mask secret-looking values on a command line. Names stay visible. Same redaction as the agent collectors."""
    return agent_collectors.redact_text(str(text).replace("\0", " "))


_NEXT_VALUE = re.compile(r"^(\s*)(\S+)")  # the first word on the next line, keeping its indent


def _redact_excerpt(text):
    """Redact each line, then join with a literal \\n. A value on the next line after a secret option is masked too."""
    lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out, expect = [], False
    for line in lines:
        if expect:
            line = _NEXT_VALUE.sub(r"\1<redacted>", line, count=1)
            expect = False
        red = agent_collectors.redact_text(line)
        # Read the line before redaction: redact_text takes a lone trailing "\" for the option's value. A trailing space, tab or
        # continuation backslash still leaves the option last (Argon R-02).
        toks = line.rstrip(" \t\\").split()
        expect = bool(toks) and agent_collectors._SECRET_OPTION_ONLY.match(toks[-1]) is not None
        out.append(red)
    return "\\n".join(out)


def _homerel(user):
    return "root" if user == "root" else f"home/{user}"


def _s(fact, key):
    v = fact.get(key, "")
    return v if isinstance(v, str) else ""


def _strs(fact, key):
    v = fact.get(key, [])
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _sanitize(obj, depth=0):
    """A fact may come from a tampered baseline file: re-clean strings, bound sizes, keep only plain JSON types."""
    if depth > 4:
        return None
    if isinstance(obj, str):
        return clean(obj)
    if isinstance(obj, (bool, int)) or obj is None:
        return obj
    if isinstance(obj, float):
        return obj if obj == obj else None
    if isinstance(obj, dict):
        return {name(k): _sanitize(v, depth + 1) for k, v in list(obj.items())[: EV["fact_keys"]]}
    if isinstance(obj, (list, tuple)):
        return [_sanitize(v, depth + 1) for v in list(obj)[: EV["fact_list"]]]
    return clean(str(obj))


def unit_rel(fact):
    n, source = _s(fact, "name"), _s(fact, "source")
    if source == "user-share":
        return f"{_homerel(_s(fact, 'user'))}/.local/share/systemd/user/{n}"
    if _s(fact, "scope") == "user" and _s(fact, "user"):
        return f"{_homerel(_s(fact, 'user'))}/.config/systemd/user/{n}"
    folder = dict(K.UNIT_DIRS_SYSTEM + K.UNIT_DIRS_USER_SYSTEM)
    return next((rel for rel, src in folder.items() if src == source), "etc/systemd/system") + "/" + n


def paths_of(fact, root="/"):
    """[(role, rel)] for a fact, at most EV['files'], no duplicates. Roles: unit, exec, config, shell."""
    kind, out = fact.get("kind"), []
    n = _s(fact, "name")
    if kind == "systemd_unit":
        out.append(("unit", unit_rel(fact)))
        for v in _strs(fact, "exec"):
            out += [("exec", p.lstrip("/")) for p in exec_paths(v)]
    elif kind == "scheduled":
        src, user = _s(fact, "source"), _s(fact, "user")
        if src == "crontab":
            out.append(("config", "etc/crontab"))
        elif src == "cron.d":
            out.append(("config", f"etc/cron.d/{n}"))
        elif src == "at":
            cands = [f"var/spool/at/{n}", f"var/spool/cron/atjobs/{n}"]
            out.append(("config", next((c for c in cands if os.path.lexists(os.path.join(root, c))), cands[0])))
        elif src == "autostart":
            out.append(("config", f"{_homerel(user)}/.config/autostart/{n}"))
        elif src == "spool":
            cands = [f"var/spool/cron/{n}", f"var/spool/cron/crontabs/{n}"]
            out.append(("config", next((c for c in cands if os.path.lexists(os.path.join(root, c))), cands[0])))
        for line in _strs(fact, "lines"):
            out += [("exec", p.lstrip("/")) for p in sched_paths(line)]
    elif kind == "ssh_key":
        out.append(("config", f"{_homerel(_s(fact, 'user'))}/.ssh/{'authorized_keys2' if _s(fact, 'file') == 'authorized_keys2' else 'authorized_keys'}"))
    elif kind == "sshd":
        out.append(("config", "etc/ssh/sshd_config"))
    elif kind == "account":
        out.append(("config", "etc/passwd"))
        if _s(fact, "shell").startswith("/"):
            out.append(("shell", _s(fact, "shell").lstrip("/")))
    elif kind == "group":
        out.append(("config", "etc/group"))
    elif kind in AGENT_FILE_KINDS and _s(fact, "file"):
        out.append(("config", _s(fact, "file").lstrip("/")))
    seen, uniq = set(), []
    for role, rel in out:
        if rel not in seen:
            seen.add(rel)
            uniq.append((role, rel))
    return uniq


# ------------------------------------------------------------------ pacman
def default_runner(argv, timeout):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=dict(PACMAN_ENV), shell=False, check=False, creationflags=procs.NO_WINDOW)
    cap = EV["pacman_batch_out"] if len(argv) > 4 else EV["pacman_out"]
    return p.returncode, p.stdout[:cap], p.stderr[:cap]


def package_of(path, root, runner, cache):
    """('owned', pkg) | ('unowned', None) | ('not_visible', None). An error is never reported as unowned."""
    memo = cache.setdefault("pkg", {})
    if path in memo:
        return memo[path]
    if "record" in cache:                     # planning pass of attach_all: note the path, answer nothing, memoise nothing
        cache["record"].add(path)
        return ("not_visible", None)
    if runner is None and root != "/":
        res = ("not_visible", None)           # a fake tree must not be answered from the real package database
    else:
        try:
            rc, out, err = (runner or default_runner)(["pacman", "-Qo", "-q", path], EV["pacman_timeout"])
            out_lines = str(out).strip().splitlines()
            if rc == 0 and len(out_lines) == 1 and PKG_NAME.match(out_lines[0].strip()):
                res = ("owned", out_lines[0].strip())
            elif rc == 1 and "No package owns" in str(err)[: EV["pacman_out"]]:
                res = ("unowned", None)
            else:
                res = ("not_visible", None)
        except Exception:
            res = ("not_visible", None)
    memo[path] = res
    return res


OWNED_LINE = re.compile(r"^(/.*) is owned by (\S+) \S+$")
UNOWNED_LINE = re.compile(r"^error: No package owns (/.*)$")


def _batchable(path):
    return isinstance(path, str) and path.startswith("/") and path == path.strip() and not any(c.isspace() or ord(c) < 32 for c in path)


def _batch_answers(paths, out, err):
    """{path: ('owned', pkg) | ('unowned', None)} for the paths the batch output answers EXACTLY once; others are absent."""
    owned, unowned = {}, set()
    for line in str(out).splitlines():
        m = OWNED_LINE.match(line)
        if m:
            owned.setdefault(m.group(1), []).append(m.group(2))
    for line in str(err).splitlines():
        m = UNOWNED_LINE.match(line)
        if m:
            unowned.add(m.group(1))
    res = {}
    for p in paths:
        pk = owned.get(p, [])
        if len(pk) == 1 and p not in unowned and PKG_NAME.match(pk[0]):
            res[p] = ("owned", pk[0])
        elif not pk and p in unowned:
            res[p] = ("unowned", None)
    return res


def prefetch_packages(paths, root, runner, cache):
    """Fill the package cache for many paths with few pacman calls. The answer per path is what package_of would say:
    a path the batch cannot answer unambiguously (pacman prints the resolved path, lists directories under many owners)
    is asked about alone; a failed or truncated batch is not_visible, never 'unowned'."""
    memo = cache.setdefault("pkg", {})
    if runner is None and root != "/":
        return
    todo = sorted({p for p in paths if p not in memo})
    batch = [p for p in todo if _batchable(p)]
    for i in range(0, len(batch), EV["pacman_batch"]):
        chunk = batch[i:i + EV["pacman_batch"]]
        try:
            rc, out, err = (runner or default_runner)(["pacman", "-Qo"] + chunk, EV["pacman_batch_timeout"])
        except Exception:
            for p in chunk:
                memo[p] = ("not_visible", None)
            continue
        if len(str(out)) >= EV["pacman_batch_out"] or len(str(err)) >= EV["pacman_batch_out"]:
            continue                          # truncated: every path of this chunk is asked about alone below
        memo.update(_batch_answers(chunk, out, err))
    for p in todo:
        if p not in memo:
            package_of(p, root, runner, cache)


# ------------------------------------------------------------------ files
def _type(mode):
    for fn, t in ((stat.S_ISREG, "file"), (stat.S_ISDIR, "dir"), (stat.S_ISLNK, "symlink"), (stat.S_ISFIFO, "fifo"), (stat.S_ISSOCK, "socket")):
        if fn(mode):
            return t
    return "other"


def _canon(root, rel):
    """Resolve ONLY a usr-merge alias at the top (/bin -> usr/bin, /usr/sbin -> bin ...) and only when the link text is exactly the standard target."""
    parts = _parts(rel)
    for n in (2, 1):
        alias = "/".join(parts[:n])
        if len(parts) >= n and alias in USR_MERGE:
            try:
                tgt = os.readlink(os.path.join(root, alias))
            except OSError:
                continue
            if tgt in USR_MERGE[alias]:
                base = parts[:n - 1]
                return "/".join(base + tgt.split("/") + parts[n:])
    return "/".join(parts)


def _names(root, st):
    if root != "/":
        return {}
    out = {}
    try:
        import pwd
        out["owner"] = name(pwd.getpwuid(st.st_uid).pw_name)
    except (ImportError, KeyError):
        pass
    try:
        import grp
        out["group"] = name(grp.getgrgid(st.st_gid).gr_name)
    except (ImportError, KeyError):
        pass
    return out


def _excerpt(path, st, rel):
    if withheld(rel):
        return {"excerpt_status": "withheld"}
    if not stat.S_ISREG(st.st_mode):
        return {"excerpt_status": "not_regular"}
    if st.st_size >= EV["excerpt_max_file"]:
        return {"excerpt_status": "too_large"}
    fd = None
    try:
        fd = open_read(path)
        data = os.read(fd, EV["excerpt_bytes"])
    except OSError:
        return {"excerpt_status": "not_visible"}
    finally:
        if fd is not None:
            os.close(fd)
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(data, final=False)
    except UnicodeDecodeError:
        return {"excerpt_status": "binary"}
    if any(ord(c) < 32 and c not in "\t\n\r" or 0x7F <= ord(c) <= 0x9F for c in text):
        return {"excerpt_status": "binary"}
    return {"excerpt_status": "ok", "excerpt": clean(_redact_excerpt(text), EV["excerpt_bytes"])}


def file_facts(root, rel, role, runner, cache):
    logical = "/" + "/".join(_parts(rel))
    entry = {"path": clean(logical, EV["path_chars"]), "role": role}
    canon = _canon(root, rel)
    parent, base = os.path.split(canon)
    status, cur, _ = _walk(root, parent)
    if status != "ok":
        entry["status"] = status
        if status == "not_visible":
            entry["reason"] = clean(cur, 40)
        return entry
    p = os.path.join(cur, base)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        entry["status"] = "absent"
        return entry
    except OSError:
        entry.update(status="not_visible", reason="unreadable")
        return entry
    entry.update(status="ok", type=_type(st.st_mode), mode="%04o" % (st.st_mode & 0o7777), uid=st.st_uid, gid=st.st_gid,
                 mtime=int(st.st_mtime), size=st.st_size, **_names(root, st))
    if "/" + canon != logical:
        entry["canonical_path"] = clean("/" + canon, EV["path_chars"])
    if is_reparse(st):
        try:
            entry["link_text"] = clean(os.readlink(p), EV["path_chars"])
        except OSError:
            entry["link_text"] = "not_visible"
        entry["excerpt_status"] = "symlink"
    else:
        entry.update(_excerpt(p, st, rel))
    state, pkg = package_of("/" + canon, root, runner, cache)
    entry["package_status"] = state
    if pkg:
        entry["package"] = pkg
    return entry


# ------------------------------------------------------------------ listeners
def _listener_inode(root, fact):
    proto = _s(fact, "protocol")
    if proto not in ("tcp", "tcp6", "udp", "udp6"):
        return None
    state = "0A" if proto.startswith("tcp") else "07"
    st, text = read_text(root, f"proc/net/{proto}", CAPS["text_bytes"] * 32)
    if st != "ok":
        return None
    for line in text.splitlines()[1:]:
        x = line.split()
        if len(x) < 10 or x[3].upper() != state:
            continue
        host, _, port = x[1].partition(":")
        try:
            if int(port, 16) == fact.get("port") and K._addr(host) == _s(fact, "address"):
                return x[9]
        except ValueError:
            continue
    return None


def _ppid(root, pid):
    st, text = read_text(root, f"proc/{pid}/status")
    if st != "ok":
        return None
    m = re.search(r"^PPid:\s*([0-9]{1,8})\s*$", text, re.M)
    return m.group(1) if m else None


def process_facts(root, fact, cache):
    if "owners" not in cache:
        cache["owners"] = K._inode_owners(root)
    inode = _listener_inode(root, fact)
    owner = cache["owners"].get(inode) if inode else None
    if owner is None:
        return {"status": "not_visible"}
    pid, comm = owner
    out = {"status": "ok", "pid": int(pid), "comm": name(comm)}
    exe = K.readlink_target(root, f"proc/{pid}/exe")
    if exe is None:
        out["exe"] = "not_visible"
    else:
        deleted = exe.endswith(" (deleted)")
        out["exe"] = clean(exe[: -len(" (deleted)")] if deleted else exe, EV["path_chars"])
        out["exe_deleted"] = deleted
    st, text = read_text(root, f"proc/{pid}/cmdline", EV["cmdline"] * 2)
    out["cmdline"] = agent_collectors.redact_display(text.replace("\0", " "), EV["cmdline"]) if st == "ok" else "not_visible"
    chain, seen, cur = [], {pid}, _ppid(root, pid)
    while cur and cur not in seen and cur != "0" and len(chain) < EV["chain"]:
        seen.add(cur)
        s2, c = read_text(root, f"proc/{cur}/comm", 64)
        chain.append({"pid": int(cur), "comm": name(c.strip()) if s2 == "ok" else "not_visible"})
        cur = _ppid(root, cur)
    out["chain"] = chain
    return out


# ------------------------------------------------------------------ attach
def _exec_start(root, fact):
    st, text = read_text(root, unit_rel(fact), 16384)
    lines = [l.split("=", 1)[1] for l in text.splitlines() if l.split("=", 1)[0].strip() in K.EXEC_KEYS] if st == "ok" else _strs(fact, "exec")
    return [{"line": agent_collectors.redact_display(v, 256), "paths": [clean(p, EV["path_chars"]) for p in exec_paths(v)]} for v in lines[: EV["exec_lines"]]]


def _bound(ev):
    def size():
        return len(json.dumps(ev, sort_keys=True))
    if size() > EV["total_json"]:
        ev["truncated"] = True
        for f in ev["files"]:
            if f.pop("excerpt", None) is not None:
                f["excerpt_status"] = "dropped_for_size"
    if size() > EV["total_json"]:
        return {"status": "not_visible", "reason": "too_large", "truncated": True}
    return ev


def attach(finding, root="/", runner=None, cache=None):
    """Add finding["evidence"] (bounded) and finding["fact"] (sanitised). Never raises on hostile input."""
    cache = {} if cache is None else cache
    raw = finding.get("fact")
    fact = _sanitize(raw) if isinstance(raw, dict) else {}
    finding["fact"] = fact
    try:
        ev = {"files": [], "truncated": False}
        wanted = paths_of(fact, root)
        if fact.get("kind") == "systemd_unit":
            ev["exec_start"] = _exec_start(root, fact)
            wanted += [("exec", p.lstrip("/")) for e in ev["exec_start"] for p in e["paths"]]
        if fact.get("kind") == "listener":
            ev["process"] = process_facts(root, fact, cache)
            exe = ev["process"].get("exe")
            if ev["process"].get("status") == "ok" and isinstance(exe, str) and exe.startswith("/") and not ev["process"]["exe_deleted"]:
                wanted.append(("process_exe", exe.lstrip("/")))
        seen = set()
        wanted = [w for w in wanted if not (w[1] in seen or seen.add(w[1]))]
        for role, rel in wanted[: EV["files"]]:
            ev["files"].append(file_facts(root, rel, role, runner, cache))
        finding["evidence"] = _bound(ev)
    except Exception:
        finding["evidence"] = {"status": "not_visible", "reason": "internal_error", "files": [], "truncated": False}
    return finding


def attach_all(findings, root="/", runner=None):
    """Attach evidence to every finding. Two passes: the first only collects which paths need a package lookup, the
    lookups then run in a few batched pacman calls, and the second pass builds the evidence from the shared cache."""
    import copy
    cache = {"record": set()}
    for f in findings:
        attach(copy.deepcopy(f), root, runner, cache)
    prefetch_packages(cache.pop("record"), root, runner, cache)
    for f in findings:
        attach(f, root, runner, cache)
    return findings


def findings_with_facts(old, new):
    """baseline.diff(old, new), but each finding also carries the fact it describes (new fact; old fact for 'gone')."""
    from . import baseline as B
    out = []

    def one(source, o, n):
        f = B.diff({source: [o]} if o else {}, {source: [n]} if n else {})[0]
        f["fact"] = n if n else o
        if o and n:
            f["changed_fields"] = sorted(k for k in set(o) | set(n) if o.get(k) != n.get(k))
        return f
    for source in sorted(set(old) | set(new)):
        a, b, quiet = B.quiet_pairs(old.get(source, []), new.get(source, []))
        for ident in sorted(i for i in b.keys() - a.keys() if not quiet(i)):
            out.append(one(source, None, b[ident]))
        for ident in sorted(i for i in a.keys() - b.keys() if not quiet(i)):
            out.append(one(source, a[ident], None))
        for ident in sorted(a.keys() & b.keys()):
            if a[ident] != b[ident] and not quiet(ident):
                out.append(one(source, a[ident], b[ident]))
    return out
