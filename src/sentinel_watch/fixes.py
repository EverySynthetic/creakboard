"""creakboard fix: confirmed, backed-up, undoable remedies. Standard library only.

Scanning stays read-only. This is the only module that changes a machine, and only
after one remedy is confirmed. It never downloads a URL, never runs the ollama
binary, and never uses a shell. Package updates go through pacman, apt-get or dnf,
and only when that manager already owns the package. A backup and an undo record
are written before the change.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import time

from . import advisories
from . import baseline
from . import collectors
from .common import _walk, homes, read_text
from . import procs

# Tests inject these. None means the real euid, the real clock, and (on a real /) the real runner.
EUID = None
NOW = None
RUNNER = None

QUARANTINE_MAX = 32 * 1024 * 1024
INI_MAX = 1024 * 1024
FIX_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C", "TERM": "dumb", "NO_COLOR": "1"}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,80}\Z")  # \Z: "$" would also accept a trailing newline
PKG_FIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,40}\Z")
# Epoch, upstream X.Y.Z, and a distro revision. No leading dash. No shell metacharacters. The suffix before the first
# hyphen is one group and only "-" repeats, so nothing overlaps and a long bad string fails at once (Argon R-01); "_" is
# for Red Hat style releases such as 1.el9_4.
VER_FIX = re.compile(r"^(?:\d+:)?\d{1,4}(?:\.\d{1,4}){2}(?:[+~._][A-Za-z0-9.+~_]*)?(?:-[A-Za-z0-9.+~_]+){0,8}\Z")
_RPM_ARCH = re.compile(r"\.(?:x86_64|aarch64|noarch|i686|i386|armv7hl|ppc64le|s390x)$")
SERVICES = {"ollama", "php-fpm", "httpd", "apache2", "nginx"}
PHP_SERVICES = ("php-fpm", "httpd", "apache2", "nginx")
DROPIN_NAME = "creakboard-loopback.conf"
UPLOAD_REL = "etc/php/conf.d/creakboard-upload-progress.ini"
SYSTEM_DROPIN = "etc/systemd/system/ollama.service.d/" + DROPIN_NAME

STILL = "changed: still vulnerable"
PASSES = "changed: check now passes"
WARN_BIND = "other machines using this Ollama will lose access"
WARN_WEB = "a site update can also add files; look before confirming"
WARN_PTH = "A .pth file runs when Python starts, including when litellm is not imported."
PACKAGE_NOTE = ("Creakboard does not download a URL itself. "
                "Undo asks the package manager for the full version it reported.")
MANUAL_OLLAMA = ("This Ollama was not installed by pacman, apt or dnf, so Creakboard will not change it. "
                 "Do not download or run an installer from this command. "
                 "If it was installed by an official script or a tarball, replace that install with a fixed release "
                 "using the same method, then restart the service. "
                 "If it runs in Docker, replace the image and recreate the container. "
                 "The ollama program is never run.")
MANUAL_PHP = ("This PHP was not installed by pacman, apt or dnf, so Creakboard will not change it. "
              "Do not download or run an installer from this command. "
              "PHP fixed in 8.5.12, 8.4.27, 8.3.36 and 8.2.35. "
              "Install a fixed build the way you installed this one, then restart php-fpm or the web server.")
EOL_TEXT = (advisories.PHRASE_EOL + ". Creakboard will not upgrade an end-of-life branch. "
            "Upgrade the branch or use your vendor's backport.")

# One table, like the scoring rules. Per-file remedies add an 8-hex suffix.
REMEDY_TABLE = (
    {"n": 1, "remedy": "ollama_version", "summary": "Affected Ollama: package update and restart, or the manual steps."},
    {"n": 2, "remedy": "ollama_bind_loopback", "summary": "Non-loopback Ollama: drop-in OLLAMA_HOST=127.0.0.1:<port>, then restart."},
    {"n": 3, "remedy": "ollama_lib_quarantine", "summary": "New Ollama library file: quarantine it, then restart Ollama."},
    {"n": 4, "remedy": "php_version", "summary": "Affected PHP: package update and restart, manual steps, or the end-of-life message."},
    {"n": 5, "remedy": "php_upload_progress_off", "summary": "Partial upload-progress drop-in, then reload."},
    {"n": 6, "remedy": "php_comment_auto_prepend", "summary": "Comment a newly set auto_prepend_file or auto_append_file, then reload."},
    {"n": 7, "remedy": "php_web_quarantine", "summary": "New web-root PHP file: quarantine it. A site update can also add files."},
    {"n": 8, "remedy": "litellm_cook_quarantine", "summary": "cook.pth in site-packages: quarantine it. The package itself is left in place."},
)

_OP = {"pacman": "pacman", "dpkg-query": "apt", "rpm": "dnf"}


def _euid():
    return os.geteuid() if EUID is None else int(EUID)


def _now():
    if NOW is None:
        return time.strftime("%Y-%m-%dT%H:%M:%S%z")
    return str(NOW() if callable(NOW) else NOW)


def _real_root(root):
    return os.path.abspath(root).strip("/") == ""


def _pkg_ok(pkg):
    return isinstance(pkg, str) and PKG_FIX.match(pkg) is not None


def _ver_ok(ver):
    return isinstance(ver, str) and len(ver) <= 64 and VER_FIX.match(ver) is not None


def _clean_rel(rel):
    """A relative path with no '..', no absolute form and no NUL. None when it is not safe to touch."""
    if not isinstance(rel, str) or not rel or "\x00" in rel or rel.startswith(("/", "~")):
        return None
    parts = []
    for part in rel.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) if parts else None


def _argv_for(action):
    """Build one allow-listed argv from a structured action. None when the action is not one of ours."""
    if not isinstance(action, dict):
        return None
    op, pkg, ver = action.get("op"), action.get("pkg"), action.get("version")
    svc, user = action.get("service"), action.get("user") is True
    if op == "pacman_update" and _pkg_ok(pkg):
        return ["pacman", "-S", "--noconfirm", pkg]
    if op == "pacman_undo" and _pkg_ok(pkg) and _ver_ok(ver):
        return ["pacman", "-S", "--noconfirm", f"{pkg}={ver}"]
    if op == "apt_update" and _pkg_ok(pkg):
        return ["apt-get", "install", "-y", "--only-upgrade", pkg]
    if op == "apt_undo" and _pkg_ok(pkg) and _ver_ok(ver):
        return ["apt-get", "install", "-y", f"{pkg}={ver}"]
    if op == "dnf_update" and _pkg_ok(pkg):
        return ["dnf", "upgrade", "-y", pkg]
    if op == "dnf_undo" and _pkg_ok(pkg) and _ver_ok(ver):
        return ["dnf", "downgrade", "-y", f"{pkg}-{ver}"]
    if op == "daemon_reload":
        return ["systemctl", "--user", "daemon-reload"] if user else ["systemctl", "daemon-reload"]
    if op in ("restart", "reload") and svc in SERVICES:
        argv = ["systemctl", op, svc]
        return ["systemctl", "--user", op, svc] if user else argv
    return None


def _argv_ok(argv):
    """True only for the package update/undo forms and the service reload/restart forms. Nothing else."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(x, str) and x and "\x00" not in x for x in argv):
        return False
    if _argv_for(_action_from_argv(list(argv))) != list(argv):
        return False
    return True


def _action_from_argv(argv):
    """The structured action an argv came from, or {} so a smuggled command cannot round-trip."""
    if argv[:3] == ["pacman", "-S", "--noconfirm"] and len(argv) == 4:
        pkg, sep, ver = argv[3].partition("=")
        if sep:
            return {"op": "pacman_undo", "pkg": pkg, "version": ver}
        return {"op": "pacman_update", "pkg": argv[3]}
    if argv[:4] == ["apt-get", "install", "-y", "--only-upgrade"] and len(argv) == 5:
        return {"op": "apt_update", "pkg": argv[4]}
    if argv[:3] == ["apt-get", "install", "-y"] and len(argv) == 4 and "=" in argv[3]:
        pkg, _, ver = argv[3].partition("=")
        return {"op": "apt_undo", "pkg": pkg, "version": ver}
    if argv[:3] == ["dnf", "upgrade", "-y"] and len(argv) == 4:
        return {"op": "dnf_update", "pkg": argv[3]}
    if argv[:3] == ["dnf", "downgrade", "-y"] and len(argv) == 4 and argv[3].count("-") >= 1:
        pkg, ver = _split_dnf(argv[3])
        return {"op": "dnf_undo", "pkg": pkg, "version": ver}
    if argv == ["systemctl", "daemon-reload"]:
        return {"op": "daemon_reload", "user": False}
    if argv == ["systemctl", "--user", "daemon-reload"]:
        return {"op": "daemon_reload", "user": True}
    if len(argv) == 3 and argv[0] == "systemctl" and argv[1] in ("restart", "reload"):
        return {"op": argv[1], "service": argv[2], "user": False}
    if len(argv) == 4 and argv[:2] == ["systemctl", "--user"] and argv[2] in ("restart", "reload"):
        return {"op": argv[2], "service": argv[3], "user": True}
    return {}


def _split_dnf(token):
    """pkg-version. The version may include an epoch and a distro revision, so it can contain hyphens."""
    best = None
    start = 0
    while True:
        i = token.find("-", start)
        if i <= 0:
            break
        pkg, ver = token[:i], token[i + 1:]
        if _pkg_ok(pkg) and _ver_ok(ver) and (best is None or len(ver) > len(best[1])):
            best = (pkg, ver)
        start = i + 1
    if best:
        return best
    return None, None


def _recorded_version(row, pkg):
    """The full version the package manager reported. Upstream X.Y.Z when that string is not a version."""
    raw = row.get("raw") if isinstance(row.get("raw"), str) else ""
    raw = raw.strip()
    if _ver_ok(raw):
        return raw
    body = _RPM_ARCH.sub("", raw)
    if pkg and body.startswith(pkg + "-"):
        ver = body[len(pkg) + 1:]
        if _ver_ok(ver):
            return ver
    if _ver_ok(body):
        return body
    plain = _fmt_version(row.get("version"))
    return plain if _ver_ok(plain) else ""


def _argv_ok_final(argv):
    """Kept as the single refusal point tests mutate: anything that is not rebuilt exactly is refused."""
    if not _argv_ok(argv):
        return False  # ollama, curl and any url stay refused
    return True


def default_runner(argv, timeout):
    """(returncode, stdout, stderr). argv list, no shell, no stdin, scrubbed environment, hard timeout."""
    p = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                       timeout=timeout, env=dict(FIX_ENV), shell=False, check=False, creationflags=procs.NO_WINDOW)
    cap = advisories.ACAPS["out_bytes"]
    return p.returncode, p.stdout[:cap], p.stderr[:cap]


def _exec(root, argv):
    """(reason, rc, out, err). A refused command or a fake root with no runner never calls the runner."""
    if not _argv_ok_final(argv):
        return "command_refused", None, "", ""  # do not call the runner
    if RUNNER is None and not _real_root(root):
        return "not_this_machine", None, "", ""
    fn = RUNNER or default_runner
    try:
        rc, out, err = fn(list(argv), advisories.ACAPS["timeout"])
    except FileNotFoundError:
        return "command_missing", None, "", ""
    except subprocess.TimeoutExpired:
        return "timeout", None, "", ""
    except Exception:
        return "exec_error", None, "", ""
    if not isinstance(rc, int) or isinstance(rc, bool):
        return "exec_error", None, "", ""
    return None, rc, str(out)[: advisories.ACAPS["out_bytes"]], str(err)[: advisories.ACAPS["out_bytes"]]


def _run_actions(root, actions):
    for action in actions or []:
        argv = _argv_for(action)
        if argv is None:
            return False, "command_refused"
        reason, rc, _out, _err = _exec(root, argv)
        if reason:
            return False, reason
        if rc != 0:
            return False, "command_failed"
    return True, ""


def _what(commands, path):
    text = " | ".join(" ".join(cmd) for cmd in commands) if commands else str(path or "")
    return text[:500]


def _usage(msg):
    import sys
    print(f"creakboard fix: {msg}", file=sys.stderr)
    return 2


def _is_yes(answer):
    return str(answer or "").strip().lower() in ("y", "yes")


def _offer(**kw):
    base = {"id": "", "remedy": "", "acts": False, "needs_root": False, "commands": [], "actions": [],
            "undo_actions": [], "file": "", "line": None, "backup": "", "undo": "", "warn": "", "manual": "",
            "note": "", "product": "", "port": None, "body": None}
    base.update(kw)
    base["undo"] = f"creakboard fix --undo {base['id']}"
    cmds = []
    for action in base["actions"]:
        argv = _argv_for(action)
        if argv is None:
            base["acts"] = False
            base["commands"] = []
            base["manual"] = (base["manual"] + " command refused").strip()
            return base
        cmds.append(argv)
    base["commands"] = cmds
    return base


def _result(offer, applied, recheck="", reason="", refused=""):
    return {"id": offer.get("id", ""), "applied": bool(applied), "recheck": recheck, "reason": reason,
            "refused": refused, "note": offer.get("note") or ""}


def _manager_of(source):
    if not isinstance(source, str) or source.count(":") != 1:
        return None, None
    tool, pkg = source.split(":", 1)
    if tool in _OP and _pkg_ok(pkg):
        return tool, pkg
    return None, None


def _fmt_version(ver):
    if isinstance(ver, (list, tuple)) and len(ver) == 3 and all(isinstance(x, int) and not isinstance(x, bool) for x in ver):
        return advisories.fmt_ver(ver)
    return ""


def _is_reg(root, rel):
    rel = _clean_rel(rel)
    if rel is None:
        return False
    status, _cur, st = _walk(root, rel)
    return status == "ok" and st is not None and stat.S_ISREG(st.st_mode)


def _lstat_final(root, rel):
    rel = _clean_rel(rel)
    if rel is None:
        return None
    parent, base = os.path.dirname(rel), os.path.basename(rel)
    if parent:
        status, cur, _st = _walk(root, parent)
        if status != "ok":
            return None
    else:
        cur = root
    path = os.path.join(cur, base)
    try:
        return path, os.lstat(path)
    except OSError:
        return None


def _present(root, rel):
    return _lstat_final(root, rel) is not None


def _outside_prefix(rel, prefixes):
    """True when rel is not under a configured prefix. A hostile baseline must not move etc/shadow."""
    rel = _clean_rel(rel)
    if rel is None:
        return True
    for pref in prefixes or []:
        pref = _clean_rel(pref) or ""
        if pref and (rel == pref or rel.startswith(pref + "/")):
            return False
    return True  # outside a configured prefix


def _prefixes_for(remedy, root, table):
    if remedy == "ollama_lib_quarantine":
        binaries, _skipped = advisories.find_binaries(root, (table or {}).get("ollama") or {})
        return advisories._lib_dirs(root, table, binaries)
    if remedy == "php_web_quarantine":
        return list((table or {}).get("web_roots") or [])
    if remedy == "php_comment_auto_prepend":
        # the Debian/Ubuntu branch folders too (/etc/php/<X.Y>/...), or the remedy never applies there (Argon F-05)
        return list((table or {}).get("php_ini") or []) + advisories.php_ini_versioned(root, table or {})
    if remedy == "litellm_cook_quarantine":
        return advisories.site_package_dirs(root)
    return []


def _system_unit(root, service):
    if service not in SERVICES:
        return None
    for base in ("etc/systemd/system", "usr/lib/systemd/system"):
        rel = f"{base}/{service}.service"
        if _is_reg(root, rel):
            return rel
    return None


def _user_unit(root):
    for _user, home in homes(root):
        rel = f"{home}/.config/systemd/user/ollama.service"
        if _is_reg(root, rel):
            return home, rel
    return None, None


def _ollama_service_actions(root, verb):
    if _system_unit(root, "ollama"):
        return [{"op": verb, "service": "ollama", "user": False}]
    home, _rel = _user_unit(root)
    if home:
        return [{"op": verb, "service": "ollama", "user": True}]
    return []


def _php_service_actions(root, verb):
    return [{"op": verb, "service": svc, "user": False} for svc in PHP_SERVICES if _system_unit(root, svc)]


def _file_id(prefix, rel):
    return prefix + "-" + hashlib.sha256(rel.encode("utf-8")).hexdigest()[:8]


def _read_reg(root, rel, max_bytes):
    rel = _clean_rel(rel)
    if rel is None:
        return None
    status, cur, st = _walk(root, rel)
    if status != "ok" or st is None or not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > max_bytes:
        return "too_large"
    fd = None
    try:
        fd = os.open(cur, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        data = os.read(fd, max_bytes + 1)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > max_bytes:
        return "too_large"
    return data


def _mkdir_under(root, rel, mode):
    rel = _clean_rel(rel)
    if not rel:
        return True
    cur = os.path.abspath(root)
    made = []
    for part in rel.split("/"):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            try:
                os.mkdir(cur, mode)
            except OSError:
                return False
            made.append(cur)
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
    for path in made:
        try:
            os.chmod(path, mode)
        except OSError:
            return False
    return True


def _write_under(root, rel, data, mode):
    rel = _clean_rel(rel)
    if rel is None:
        return False
    parent = os.path.dirname(rel)
    if parent and not _mkdir_under(root, parent, 0o755):
        return False
    if parent:
        status, cur, _st = _walk(root, parent)
        if status != "ok":
            return False
    else:
        cur = root
    dest = os.path.join(cur, os.path.basename(rel))
    try:
        if os.path.lexists(dest) and stat.S_ISLNK(os.lstat(dest).st_mode):
            return False
    except OSError:
        return False
    fd = None
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        os.write(fd, data)
        os.fsync(fd)
    except OSError:
        return False
    finally:
        if fd is not None:
            os.close(fd)
    try:
        os.chmod(dest, mode)
    except OSError:
        return False
    return True


def _unlink_under(root, rel):
    info = _lstat_final(root, rel)
    if info is None:
        return True
    path, st = info
    if stat.S_ISLNK(st.st_mode):
        return False
    try:
        os.unlink(path)
    except OSError:
        return False
    return True


def _state_path(state, rel):
    rel = _clean_rel(rel)
    if rel is None:
        return None
    base = os.path.abspath(state)
    dest = os.path.abspath(os.path.join(base, rel))
    if dest != base and not dest.startswith(base + os.sep):
        return None
    return dest


def _prepare_state(state):
    try:
        if os.path.lexists(state) and os.path.islink(state):
            return False
        os.makedirs(state, exist_ok=True)
        os.chmod(state, 0o700)
        for sub in ("undo", "quarantine"):
            path = os.path.join(state, sub)
            if os.path.lexists(path) and os.path.islink(path):
                return False
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o700)
    except OSError:
        return False
    return True


def _write_state(state, rel, data, mode):
    path = _state_path(state, rel)
    if path is None or not _prepare_state(state):
        return False
    parent = os.path.dirname(path)
    try:
        os.makedirs(parent, exist_ok=True)
        os.chmod(parent, 0o700)
        if os.path.lexists(path) and os.path.islink(path):
            return False
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, mode)
    except OSError:
        return False
    return True


def _read_state(state, rel, max_bytes):
    path = _state_path(state, rel)
    if path is None:
        return None
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return os.read(fd, max_bytes + 1)
        finally:
            os.close(fd)
    except OSError:
        return None


def _record_path(state, fix_id):
    return _state_path(state, f"undo/{fix_id}.json")


def _save_record(state, record):
    if not ID_RE.match(record.get("id", "")) or not _prepare_state(state):
        return False
    path = _record_path(state, record["id"])
    if path is None:
        return False
    try:
        if os.path.lexists(path):
            return False
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    except OSError:
        return False
    return True


def _load_record(state, fix_id):
    path = _record_path(state, fix_id)
    if path is None or not os.path.isfile(path) or os.path.islink(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.loads(handle.read())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _log(state, fix_id, action, what):
    if not _prepare_state(state):
        return False
    path = os.path.join(os.path.abspath(state), "fix.log")
    row = {"action": action, "id": fix_id, "time": _now(), "what": what}
    try:
        if os.path.lexists(path) and os.path.islink(path):
            return False
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, (json.dumps(row, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(path, 0o600)  # fix.log is mode 0600
    except OSError:
        return False
    return True


def _base_record(offer):
    return {"id": offer["id"], "remedy": offer["remedy"], "time": _now(), "actions": offer.get("undo_actions") or [],
            "files": [], "quarantine": None, "previous_version": offer.get("backup") or ""}


def _all_unit_text(root):
    chunks = [advisories._read_unit(root)]
    home, rel = _user_unit(root)
    if rel:
        status, text = read_text(root, rel, advisories.ACAPS["ini_bytes"])
        if status == "ok":
            chunks.append(text)
        drop = f"{home}/.config/systemd/user/ollama.service.d"
        status, entries = _list(root, drop)
        if status == "ok":
            for name, is_link, is_dir in entries:
                if is_dir or is_link or not name.endswith(".conf"):
                    continue
                st, body = read_text(root, f"{drop}/{name}", advisories.ACAPS["ini_bytes"])
                if st == "ok":
                    chunks.append(body)
    return "\n".join(chunks)


def _list(root, rel):
    from .common import list_dir
    return list_dir(root, rel, 30)


def _bind_target(root, table):
    port = int((table.get("ollama") or {}).get("listen_port") or 11434)
    _exposed, parsed = advisories.parse_ollama_host(_all_unit_text(root))
    if isinstance(parsed, int) and 1 <= parsed <= 65535:
        port = parsed
    if _system_unit(root, "ollama"):
        scope, rel, user = "system", SYSTEM_DROPIN, False
    else:
        home, unit = _user_unit(root)
        if not unit:
            return None
        scope, rel, user = "user", f"{home}/.config/systemd/user/ollama.service.d/{DROPIN_NAME}", True
    if scope == "user":
        needs_root = False  # a user unit drop-in does not need root
    else:
        needs_root = True
    body = f"[Service]\nEnvironment=OLLAMA_HOST=127.0.0.1:{port}\n"
    actions = [{"op": "daemon_reload", "user": user}, {"op": "restart", "service": "ollama", "user": user}]
    return _offer(id="ollama_bind_loopback", remedy="ollama_bind_loopback", acts=True, needs_root=needs_root,
                  actions=actions, undo_actions=list(actions), file=rel, line=2, port=port, body=body,
                  backup="the previous drop-in, or nothing if the file is new", warn=WARN_BIND, product="ollama")


def _version_offers(root, prod, table, mitigation):
    verdict, product = prod.get("verdict"), prod.get("product")
    offers = []
    if product == "php" and verdict == "end_of_life":
        offers.append(_offer(id="php_end_of_life", remedy="php_end_of_life", acts=False,  # end of life: do not upgrade the branch
                             product="php", manual=EOL_TEXT, backup="nothing; Creakboard does not change an end-of-life branch"))
    elif verdict in ("vulnerable", "reported") and product != "node":
        # Node has no creakboard-applied remedy. Never fall through to a PHP label (NL-07).
        tool, _pkg = _manager_of(prod.get("source"))
        if tool is None:
            manual = MANUAL_OLLAMA if product == "ollama" else MANUAL_PHP
            phrase = prod.get("phrase") or ""
            ident = "ollama_manual_upgrade" if product == "ollama" else "php_manual_upgrade"
            offers.append(_offer(id=ident, remedy=ident, acts=False,  # not package-managed: print the steps, do not act
                                 product=product, manual=manual + (" " + phrase if phrase else ""),
                                 backup="nothing; Creakboard does not change a copy it did not install"))
        else:
            offer = _package_offer(root, prod, tool)
            if offer is not None:
                offers.append(offer)
    elif prod.get("reason") in UNSEEN_DISTRO_NOTE:
        rows = _unseen_distro_rows(prod, table)
        if rows:
            tool, _pkg = _manager_of(rows[0].get("source"))
            if tool:
                offer = _package_offer(root, {**prod, "versions": rows}, tool)
                if offer is not None and offer.get("acts"):
                    offer["note"] = PACKAGE_NOTE + UNSEEN_DISTRO_NOTE[prod["reason"]]
                    offers.append(offer)
    if product == "ollama" and prod.get("exposure") is True:  # bind only when exposure was checked and it is exposed
        bound = _bind_target(root, table)
        if bound is not None:
            offers.append(bound)
        else:
            offers.append(_offer(id="ollama_bind_loopback", remedy="ollama_bind_loopback", acts=False, product="ollama",
                                 warn=WARN_BIND, manual="No ollama.service was found, so Creakboard will not write a drop-in.",
                                 backup="nothing"))
    if product == "php" and verdict == "vulnerable" and mitigation in ("on", "absent", advisories.NV):  # not when upload progress is already off, and not for end of life
        offers.append(_upload_offer(root, prod))
    return offers


# The two ways a distro changelog leaves a PHP package unchecked: none was found, or the one found skips the installed version.
UNSEEN_DISTRO_NOTE = {
    "distro_changelog_missing": " The distro changelog could not be read, so this does not claim the package is affected.",
    "distro_changelog_version_missing": " The distro changelog found does not describe the installed version, so this does not claim the package is affected.",
}


def _unseen_distro_rows(prod, table):
    """Rows whose upstream number is below the fix when the distro changelog could not be read."""
    product = prod.get("product")
    rows = []
    for row in prod.get("versions") or []:
        if not isinstance(row, dict) or row.get("reason") not in UNSEEN_DISTRO_NOTE:
            continue
        if _manager_of(row.get("source"))[0] is None:
            continue
        if advisories.classify_version(product, row.get("version"), table).get("verdict") not in ("vulnerable", "reported"):
            continue
        rows.append({**row, "verdict": "vulnerable"})
    return rows


def _package_offer(root, prod, tool):
    op = _OP[tool]
    product = prod.get("product")
    packages = []
    undo_actions, actions = [], []
    shown = []
    for row in prod.get("versions") or []:
        if row.get("verdict") not in ("vulnerable", "reported"):
            continue
        got, pkg = _manager_of(row.get("source"))
        ver = _recorded_version(row, pkg)
        if got != tool or not ver or pkg in packages:
            continue
        undo = {"op": f"{op}_undo", "pkg": pkg, "version": ver}
        if _argv_for(undo) is None:  # the recorded version has to be one undo will accept
            continue
        packages.append(pkg)
        actions.append({"op": f"{op}_update", "pkg": pkg})
        undo_actions.append(undo)
        shown.append(f"{pkg} {ver}")
    if product == "ollama":
        service_actions = _ollama_service_actions(root, "restart")
        ident = "ollama_package_update"
    elif product == "php":
        service_actions = _php_service_actions(root, "restart")
        ident = "php_package_update"
    else:
        return None  # never label Node (or an unknown product) as a PHP package update (NL-07)
    actions.extend(service_actions)
    undo_actions.extend(service_actions)
    return _offer(id=ident, remedy=ident, acts=bool(packages), needs_root=True, product=product, actions=actions,
                  undo_actions=undo_actions, backup="previous version " + ", ".join(shown), note=PACKAGE_NOTE,
                  manual="" if packages else "no package version was recorded")


DEBIAN_UPLOAD = ("On this layout (/etc/php/{v}/, Debian and Ubuntu) PHP does not read {path}, so Creakboard will not write "
                 "there. Add the line session.upload_progress.enabled = Off to a new file in /etc/php/{v}/fpm/conf.d/ "
                 "(and /etc/php/{v}/apache2/conf.d/ if you use mod_php), then reload PHP-FPM or Apache.")


OTHER_UPLOAD = ("Creakboard writes this drop-in only for Arch's PHP package, whose PHP reads {path}. This PHP may read a "
                "different folder, so Creakboard will not write it here. Run `php --ini` and look at \"Scan for additional .ini "
                "files in\"; add the line session.upload_progress.enabled = Off to a new .ini file in that folder (and in the "
                "folder of php-fpm or the web server's PHP, if they differ), then reload PHP-FPM or the web server.")


def _upload_offer(root, prod=None):
    versions = advisories.php_versions_dirs(root)
    pacman = any(_manager_of(r.get("source"))[0] == "pacman" for r in ((prod or {}).get("versions") or []) if isinstance(r, dict))
    if not versions and not pacman:  # only Arch's php is known to read etc/php/conf.d; elsewhere a drop-in there is a no-op
        return _offer(id="php_upload_progress_off", remedy="php_upload_progress_off", acts=False, needs_root=True,
                      product="php", manual=OTHER_UPLOAD.format(path="/etc/php/conf.d"),
                      backup="nothing; Creakboard does not write this one", note=advisories.MITIGATION_NOTE)
    if versions:  # Debian/Ubuntu: a drop-in in etc/php/conf.d would be ignored, so say where it goes instead of writing it
        return _offer(id="php_upload_progress_off", remedy="php_upload_progress_off", acts=False, needs_root=True,
                      product="php", manual=DEBIAN_UPLOAD.format(v="/".join(versions) if len(versions) == 1 else "<version>",
                                                                  path="/" + UPLOAD_REL),
                      backup="nothing; Creakboard does not write this one", note=advisories.MITIGATION_NOTE)
    return _offer(id="php_upload_progress_off", remedy="php_upload_progress_off", acts=True, needs_root=True,
                  product="php", file=UPLOAD_REL, line=2, actions=_php_service_actions(root, "reload"),
                  undo_actions=_php_service_actions(root, "reload"),
                  body=f"; {advisories.MITIGATION_NOTE}\nsession.upload_progress.enabled = Off\n",
                  backup="the previous drop-in, or nothing if the file is new", note=advisories.MITIGATION_NOTE)


def _only_new(change):
    if change.get("status") != "new":  # changed files are not quarantined
        return False
    return True


def _quarantine_offer(root, table, remedy, prefix, path, fact, restart, warn):
    if _outside_prefix(path, _prefixes_for(remedy, root, table)):
        return None
    ident = _file_id(prefix, path)
    offer = _offer(id=ident, remedy=remedy, acts=True, needs_root=not str(path).startswith("home/"), file=path,
                   backup=f"a copy under the state quarantine directory, plus the original mode and sha256",
                   warn=warn, actions=_ollama_service_actions(root, "restart") if restart else [])
    offer["undo_actions"] = list(offer["actions"])
    if fact.get("sha_status") == "link":  # symlink: not followed and not quarantined
        offer["acts"] = False
        offer["manual"] = "symlink: not followed and not quarantined"
        offer["commands"] = []
        offer["actions"] = []
        offer["undo_actions"] = []
        return offer
    size = fact.get("size")
    if isinstance(size, int) and size > QUARANTINE_MAX:  # too large: leave the original in place
        offer["acts"] = False
        offer["manual"] = "too large: left in place"
        offer["commands"] = []
        offer["actions"] = []
        offer["undo_actions"] = []
    return offer


def _is_auto_line(body):
    match = advisories.INI_LINE.match(body) or advisories.POOL_LINE.match(body)
    return bool(match and match.group(1).lower() in ("auto_prepend_file", "auto_append_file"))


def _first_auto_line(text):
    for number, line in enumerate(text.splitlines(), 1):
        body = line.strip()
        if not body or body.startswith(";") or body.startswith("#"):
            continue
        if _is_auto_line(body):
            return number
    return None


def _comment_offer(root, table, path):
    if _outside_prefix(path, _prefixes_for("php_comment_auto_prepend", root, table)):
        return None
    ident = _file_id("php_comment_auto_prepend", path)
    data = _read_reg(root, path, INI_MAX)
    if data == "too_large" or data is None:
        return _offer(id=ident, remedy="php_comment_auto_prepend", acts=False, file=path, product="php",
                      needs_root=not str(path).startswith("home/"), manual="unreadable",
                      backup="nothing; the file could not be read")
    line = _first_auto_line(data.decode("utf-8", "replace"))
    actions = _php_service_actions(root, "reload")
    return _offer(id=ident, remedy="php_comment_auto_prepend", acts=line is not None, file=path, line=line,
                  product="php", needs_root=not str(path).startswith("home/"), actions=actions, undo_actions=list(actions),
                  backup="the whole file, before the line is commented")


def _footprint_offer(root, table, change):
    rule = change.get("rule")
    fact = change.get("fact") if isinstance(change.get("fact"), dict) else {}
    path = change.get("path") or fact.get("path") or ""
    if rule == "advisory_ollama_lib":
        if not _only_new(change):
            return None
        return _quarantine_offer(root, table, "ollama_lib_quarantine", "ollama_lib_quarantine", path, fact, True, "")
    if rule in ("advisory_php_web_new", "advisory_php_web_upload"):
        if not _only_new(change):
            return None
        return _quarantine_offer(root, table, "php_web_quarantine", "php_web_quarantine", path, fact,
                                 False,  # web quarantine does not restart the web server
                                 WARN_WEB)
    if rule == "advisory_php_auto_prepend":
        return _comment_offer(root, table, path)
    return None


def _litellm_release_left(root):
    """True when a poisoned LiteLLM release (or a check that could not read a site folder) is still there."""
    try:
        got = advisories.collect_litellm(root)
    except Exception:
        return True                       # could not look again: no pass
    if any(isinstance(h, dict) and h.get("rule") == "advisory_litellm_release" for h in got.get("hits") or []):
        return True
    return (got.get("product") or {}).get("verdict") == "not_visible"


def _litellm_offers(root, collected):
    """Quarantine cook.pth when it is there. Otherwise print the pin. Never pip, never removing the package."""
    collected = collected if isinstance(collected, dict) else {}
    spec = collected.get("spec")
    if not isinstance(spec, dict):
        return []
    malware_rules = (advisories.RULE_RELEASE, advisories.RULE_COOK, advisories.RULE_SITE, advisories.RULE_IMAGE)
    hits = [h for h in (collected.get("hits") or []) if isinstance(h, dict)]
    malware = any(h.get("rule") in malware_rules for h in hits)
    if malware:
        note = advisories.litellm_note(spec)
    else:
        proxy = spec.get("proxy") if isinstance(spec.get("proxy"), dict) else {}
        adv = str(proxy.get("advisory") or "")
        src = str(proxy.get("source") or "")
        note = "LiteLLM proxy " + adv + ". Creakboard does not run pip. Source: " + src
    offers = []
    for row in collected.get("cook") or []:
        if not isinstance(row, dict):
            continue
        path = row.get("path") or ""
        fact = {"sha_status": "link" if row.get("kind") == "link" else "ok", "size": row.get("size")}
        offer = _quarantine_offer(root, None, "litellm_cook_quarantine", "litellm_cook_quarantine", path, fact, False, WARN_PTH)
        if offer is None:
            continue
        offer["product"] = "litellm"
        offer["note"] = note
        offers.append(offer)
    if offers:
        return offers
    if hits:
        offers.append(_offer(id="litellm_pin", remedy="litellm_pin", acts=False, product="litellm", note=note,
                             backup="nothing; Creakboard does not remove the package"))
    return offers


def list_offers(root, state, table=None):
    """Remedies for this tree. Does not run a package update, restart a service, or write the state dir."""
    table = table if table is not None else advisories.load_table()
    if table is None:
        return []
    machine = collectors.collect(root)
    files = advisories.collect_files(root, table)
    machine = dict(machine)
    machine["advisory_files"] = files
    assessed = advisories.assess(root, machine, runner=advisories.RUNNER, table=table)
    mitigation = (assessed.get("mitigation") or {}).get("status")
    offers = []
    for prod in assessed.get("products") or []:
        if isinstance(prod, dict):
            offers.extend(_version_offers(root, prod, table, mitigation))
    offers.extend(_litellm_offers(root, advisories.collect_litellm(root)))
    old, warning = baseline.load(state)
    if warning is None and isinstance(old.get("advisory_files"), list):
        changes = advisories.compare(old.get("advisory_files"), files)
    else:
        changes = []  # no baseline: do not quarantine existing files
    for change in changes:
        offer = _footprint_offer(root, table, change)
        if offer:
            offers.append(offer)
    return offers


def render_text(offers):
    lines = ["creakboard fix: remedies (nothing is applied until you confirm)", ""]
    if not offers:
        lines.append("no remedy for the checks that could be read")
        lines.append("")
    for offer in offers:
        lines.append(f"fix {offer['id']}")
        lines.append(f"  acts: {'yes' if offer['acts'] else 'no'}")
        lines.append(f"  needs_root: {'yes' if offer['needs_root'] else 'no'}")
        if offer["commands"]:
            for cmd in offer["commands"]:
                lines.append("  command: " + " ".join(cmd))
        else:
            lines.append("  command:")
        lines.append(f"  file: {offer.get('file') or ''}")
        lines.append(f"  line: {'' if not offer.get('line') else offer['line']}")
        lines.append(f"  backup: {offer.get('backup') or ''}")
        lines.append(f"  undo: {offer['undo']}")
        lines.append(f"  warn: {offer.get('warn') or ''}")
        if offer.get("note"):
            lines.append(f"  note: {offer['note']}")
        if offer.get("manual"):
            lines.append(f"  manual: {offer['manual']}")
        lines.append("")
    return "\n".join(lines)


def render_results(results):
    lines = []
    for row in results:
        if row.get("refused") == "needs_root":
            lines.append(f"not applied {row['id']}: needs root")
        elif row.get("refused"):
            lines.append(f"not applied {row['id']}: {row['refused']}")
        elif row.get("applied"):
            lines.append(f"applied {row['id']}")
        else:
            lines.append(f"not applied {row['id']}: {row.get('reason') or 'skipped'}")
        if row.get("recheck"):
            lines.append(f"  {row['recheck']}")
        if row.get("reason") and row.get("applied"):
            lines.append(f"  reason: {row['reason']}")
        if row.get("note"):
            lines.append(f"  note: {row['note']}")
    return ("\n".join(lines) + "\n") if lines else ""


def _recheck_version(root, offer):
    assessed = advisories.assess(root, collectors.collect(root), runner=advisories.RUNNER)
    verdict = ""
    for prod in assessed.get("products") or []:
        if prod.get("product") == offer.get("product"):
            verdict = prod.get("verdict")
            break
    if verdict == "not_affected":
        return PASSES, ""
    if verdict in (None, "", advisories.NV, "not_visible"):
        return STILL, "not_visible"  # a pass would be a claim we cannot make
    return STILL, str(verdict)


def _recheck_bind(root, offer):
    machine = collectors.collect(root)
    exposed = advisories.exposure_ollama(machine.get("listeners"), _all_unit_text(root), offer.get("port") or 11434)
    if exposed is None:
        return STILL, "not_visible"
    passed = exposed is False  # drop-in text alone is not a pass
    if passed:
        return PASSES, ""
    return STILL, "exposed"


def _recheck_gone(root, rel):
    rel = _clean_rel(rel)
    if rel is None:
        return STILL, "not_visible"
    status, _cur, _st = _walk(root, rel)
    if status == "absent":
        return PASSES, ""
    if status != "ok":
        return STILL, "not_visible"
    return STILL, "still_present"


def _recheck_upload(root):
    mitigation = advisories._mitigation(advisories.collect_files(root))
    if mitigation.get("status") == "off":
        return PASSES, ""
    if mitigation.get("status") == advisories.NV:
        return STILL, "not_visible"
    return STILL, str(mitigation.get("status") or "not_off")


def _recheck_auto(root, rel):
    status, text = read_text(root, rel, advisories.ACAPS["ini_bytes"])
    if status != "ok":
        return STILL, "not_visible"
    parsed = advisories._parse_ini(text)
    if parsed.get("auto_prepend") == "" and parsed.get("auto_append") == "":
        return PASSES, ""
    return STILL, "still_set"


def _finish(state, offer, applied, recheck, reason):
    if applied:
        _log(state, offer["id"], "apply", _what(offer.get("commands") or [], offer.get("file")))
    if reason and recheck == PASSES:
        recheck = STILL
    return _result(offer, applied, recheck=recheck, reason=reason)


def _apply_package(root, state, offer):
    record = _base_record(offer)
    if not _save_record(state, record):  # backup and undo record before the package command
        return _result(offer, False, reason="undo_not_written")
    ok, why = _run_actions(root, offer["actions"])
    recheck, reason = _recheck_version(root, offer)
    if not ok:
        return _result(offer, False, recheck=STILL, reason=why or reason)
    return _finish(state, offer, True, recheck, reason)


def _apply_bind(root, state, offer):
    rel, body = offer.get("file"), offer.get("body")
    user_dropin = str(rel).endswith("/.config/systemd/user/ollama.service.d/" + DROPIN_NAME)
    if not isinstance(body, str) or (rel != SYSTEM_DROPIN and not user_dropin):
        return _result(offer, False, reason="refused_path")
    if _outside_prefix(rel, ["etc/systemd/system/ollama.service.d", os.path.dirname(rel)]):
        return _result(offer, False, reason="outside_prefix")
    existed = _is_reg(root, rel)
    previous = _read_reg(root, rel, INI_MAX) if existed else b""
    if previous == "too_large" or previous is None and existed:
        return _result(offer, False, reason="unreadable")
    record = _base_record(offer)
    stored = f"undo/{offer['id']}/drop-in"
    if existed:
        if not _write_state(state, stored, previous, 0o600):
            return _result(offer, False, reason="undo_not_written")
    record["files"] = [{"path": rel, "existed": existed, "mode": 0o644, "stored": stored if existed else "",
                        "sha256": hashlib.sha256(previous if existed else b"").hexdigest()}]
    if not _save_record(state, record):  # undo record before the drop-in is written
        return _result(offer, False, reason="undo_not_written")
    if not _write_under(root, rel, body.encode("utf-8"), 0o644):
        return _result(offer, False, recheck=STILL, reason="write_failed")
    ok, why = _run_actions(root, offer["actions"])
    recheck, reason = _recheck_bind(root, offer)
    if not ok:
        return _result(offer, True, recheck=STILL, reason=why or "command_failed")
    return _finish(state, offer, True, recheck, reason)


def _chmod_quarantine(state, fix_id):
    path = _state_path(state, f"quarantine/{fix_id}")
    if path is None:
        return False
    os.chmod(path, 0o700)  # quarantine directory is mode 0700
    return True


def _apply_quarantine(root, state, offer):
    table = advisories.load_table()
    rel = offer.get("file")
    if _outside_prefix(rel, _prefixes_for(offer.get("remedy"), root, table)):
        return _result(offer, False, reason="outside_prefix")
    info = _lstat_final(root, rel)
    if info is None:
        return _result(offer, False, recheck=STILL, reason="not_visible")
    if stat.S_ISLNK(info[1].st_mode):
        return _result(offer, False, reason="symlink")
    if info[1].st_size > QUARANTINE_MAX:  # leave the original in place; do not delete and do not truncate
        return _result(offer, False, reason="too_large")
    got = _read_reg(root, rel, QUARANTINE_MAX)
    if not isinstance(got, (bytes, bytearray)):
        return _result(offer, False, recheck=STILL, reason="not_visible")
    mode = stat.S_IMODE(info[1].st_mode)
    digest = hashlib.sha256(got).hexdigest()
    stored = f"quarantine/{offer['id']}/{os.path.basename(_clean_rel(rel) or 'file')}"
    if not _write_state(state, stored, bytes(got), 0o600):
        return _result(offer, False, reason="quarantine_failed")
    try:
        _chmod_quarantine(state, offer["id"])
    except OSError:
        return _result(offer, False, reason="quarantine_failed")
    record = _base_record(offer)
    record["quarantine"] = {"path": _clean_rel(rel), "mode": mode, "sha256": digest, "stored": stored}
    if not _save_record(state, record):  # undo record before the original is removed
        return _result(offer, False, reason="undo_not_written")
    try:
        os.unlink(info[0])
    except OSError:
        return _result(offer, False, recheck=STILL, reason="unlink_failed")  # both copies remain
    ok, why = _run_actions(root, offer.get("actions") or [])
    recheck, reason = _recheck_gone(root, rel)
    if not ok:
        return _result(offer, True, recheck=STILL, reason=why or "command_failed")
    return _finish(state, offer, True, recheck, reason)


def _apply_upload(root, state, offer):
    if offer.get("file") != UPLOAD_REL:
        return _result(offer, False, reason="refused_path")
    existed = _is_reg(root, UPLOAD_REL)
    previous = _read_reg(root, UPLOAD_REL, INI_MAX) if existed else b""
    if existed and not isinstance(previous, (bytes, bytearray)):
        return _result(offer, False, reason="unreadable")
    record = _base_record(offer)
    stored = f"undo/{offer['id']}/upload.ini"
    if existed and not _write_state(state, stored, previous, 0o600):
        return _result(offer, False, reason="undo_not_written")
    record["files"] = [{"path": UPLOAD_REL, "existed": existed, "mode": 0o644, "stored": stored if existed else "",
                        "sha256": hashlib.sha256(previous if existed else b"").hexdigest()}]
    if not _save_record(state, record):  # undo record before the drop-in is written
        return _result(offer, False, reason="undo_not_written")
    body = offer.get("body") or ""
    if advisories.MITIGATION_NOTE not in body:
        body = f"; {advisories.MITIGATION_NOTE}\n" + body
    if not _mkdir_under(root, "etc/php/conf.d", 0o755):
        return _result(offer, False, recheck=STILL, reason="write_failed")
    if not _write_under(root, UPLOAD_REL, body.encode("utf-8"), 0o644):
        return _result(offer, False, recheck=STILL, reason="write_failed")
    ok, why = _run_actions(root, offer.get("actions") or [])
    recheck, reason = _recheck_upload(root)
    if not ok:
        return _result(offer, True, recheck=STILL, reason=why or "command_failed")
    # The note stays even when the check passes: the drop-in is partial.
    result = _finish(state, offer, True, recheck, reason)
    result["note"] = advisories.MITIGATION_NOTE
    return result


def _comment_bytes(data):
    text = data.decode("utf-8", "replace")
    changed = False
    out = []
    for line in text.splitlines(keepends=True):
        core = line[:-2] if line.endswith("\r\n") else line[:-1] if line.endswith("\n") else line
        body = core.strip()
        if body and not body.startswith((";", "#")) and _is_auto_line(body):
            out.append("; " + line)
            changed = True
        else:
            out.append(line)
    if not changed:
        return None
    return "".join(out).encode("utf-8")


def _apply_comment(root, state, offer):
    table = advisories.load_table()
    rel = offer.get("file")
    if _outside_prefix(rel, _prefixes_for("php_comment_auto_prepend", root, table)):
        return _result(offer, False, reason="outside_prefix")
    data = _read_reg(root, rel, INI_MAX)
    if not isinstance(data, (bytes, bytearray)):
        return _result(offer, False, recheck=STILL, reason="not_visible" if data != "too_large" else "too_large")
    updated = _comment_bytes(data)
    if updated is None:
        return _result(offer, False, reason="line_not_found")
    info = _lstat_final(root, rel)
    mode = stat.S_IMODE(info[1].st_mode) if info else 0o644
    stored = f"undo/{offer['id']}/file"
    if not _write_state(state, stored, bytes(data), 0o600):
        return _result(offer, False, reason="undo_not_written")
    record = _base_record(offer)
    record["files"] = [{"path": _clean_rel(rel), "existed": True, "mode": mode, "stored": stored,
                        "sha256": hashlib.sha256(data).hexdigest()}]
    if not _save_record(state, record):  # undo record before the line is commented
        return _result(offer, False, reason="undo_not_written")
    if not _write_under(root, rel, updated, mode):
        return _result(offer, False, recheck=STILL, reason="write_failed")
    ok, why = _run_actions(root, offer.get("actions") or [])
    recheck, reason = _recheck_auto(root, rel)
    if not ok:
        return _result(offer, True, recheck=STILL, reason=why or "command_failed")
    return _finish(state, offer, True, recheck, reason)


def apply_offer(root, state, offer):
    """Apply one offer. Refuses when it does not act or the euid is not root for a root remedy. No sudo."""
    if not offer.get("acts"):
        return _result(offer, False, reason="does_not_act")
    if offer.get("needs_root") and _euid() != 0:  # not root: do not apply and do not call the runner
        return _result(offer, False, refused="needs_root")
    remedy = offer.get("remedy")
    if remedy in ("ollama_package_update", "php_package_update"):
        return _apply_package(root, state, offer)
    if remedy == "ollama_bind_loopback":
        return _apply_bind(root, state, offer)
    if remedy in ("ollama_lib_quarantine", "php_web_quarantine"):
        return _apply_quarantine(root, state, offer)
    if remedy == "litellm_cook_quarantine":
        rel = _clean_rel(offer.get("file") or "")
        if rel is None or os.path.basename(rel) != "cook.pth":
            return _result(offer, False, reason="refused_path")
        got = _apply_quarantine(root, state, offer)
        if got.get("recheck") == PASSES and _litellm_release_left(root):
            # cook.pth is gone, but a poisoned release is still installed: never let that read as a pass
            got.update(recheck=STILL, reason="poisoned_release_still_installed")
        return got
    if remedy == "litellm_pin":
        return _result(offer, False, reason="does_not_act")
    if remedy == "php_upload_progress_off":
        return _apply_upload(root, state, offer)
    if remedy == "php_comment_auto_prepend":
        return _apply_comment(root, state, offer)
    return _result(offer, False, reason="no_action")


def _restore_file(root, state, row):
    rel = row.get("path")
    if not row.get("existed"):
        return _unlink_under(root, rel)
    data = _read_state(state, row.get("stored") or "", INI_MAX)
    if not isinstance(data, (bytes, bytearray)):
        return False
    if hashlib.sha256(data).hexdigest() != row.get("sha256"):
        return False
    return _write_under(root, rel, bytes(data), int(row.get("mode") or 0o644))


def _undo_record(root, state, record):
    quarantine = record.get("quarantine")
    if isinstance(quarantine, dict):
        rel = quarantine.get("path")
        if _present(root, rel):
            return False, "undo_refused_target_exists"  # do not overwrite
        data = _read_state(state, quarantine.get("stored") or "", QUARANTINE_MAX)
        if not isinstance(data, (bytes, bytearray)) or hashlib.sha256(data).hexdigest() != quarantine.get("sha256"):
            return False, "undo_checksum"
        if not _write_under(root, rel, bytes(data), int(quarantine.get("mode") or 0o644)):
            return False, "undo_restore_failed"
        qpath = _state_path(state, quarantine.get("stored") or "")
        if qpath and os.path.isfile(qpath) and not os.path.islink(qpath):
            try:
                os.unlink(qpath)
            except OSError:
                return False, "undo_restore_failed"
    for row in record.get("files") or []:
        if not _restore_file(root, state, row):
            return False, "undo_restore_failed"
    ok, why = _run_actions(root, record.get("actions") or [])
    if not ok:
        return False, why or "command_failed"
    return True, ""


def undo(root, state, fix_id):
    """Restore one undo record. Exit 2 when the id or the record is missing. Exit 0 when the restore finished."""
    if not ID_RE.match(fix_id or ""):
        return _usage("fix id is not recognised"), None
    record = _load_record(state, fix_id)
    if record is None:
        return _usage("no undo record for that id"), None
    ok, why = _undo_record(root, state, record)
    if not ok:
        return 1, {"id": fix_id, "applied": False, "reason": why, "recheck": "", "refused": why, "note": ""}
    _log(state, fix_id, "undo", _what([_argv_for(a) or [] for a in record.get("actions") or []], (record.get("quarantine") or {}).get("path")))
    path = _record_path(state, fix_id)
    try:
        os.replace(path, path + ".done")
    except OSError:
        pass
    return 0, {"id": fix_id, "applied": True, "reason": "restored", "recheck": "", "refused": "", "note": ""}


def _ask(offer, input_fn):
    prompt = f"apply {offer['id']}? [y/N] "
    try:
        if input_fn is None:
            answer = input(prompt)
        else:
            print(prompt, end="", flush=True)
            answer = input_fn()
    except EOFError:
        answer = ""
    return _is_yes(answer)


def _windows_refuse(json_out):
    message = "creakboard fix does not run on Windows. This copy only reads. It does not change the registry or services."
    if json_out:
        print(json.dumps({"offers": [], "results": [], "refused": "windows_read_only", "message": message}, sort_keys=True))
    else:
        print(message)
    return 2


def cli(root, state, only=None, yes=False, undo_id=None, json_out=False, input_fn=None, platform=None):
    """List, apply or undo. --yes without --only applies nothing. Returns the process exit code."""
    if (os.name if platform is None else platform) == "nt":
        return _windows_refuse(json_out)
    if yes and not only:  # --yes only together with --only
        return _usage("--yes requires --only <fix-id>; nothing was applied")
    if undo_id and (yes or only):  # --undo is not combined with --yes or --only
        return _usage("--undo is not combined with --yes or --only")
    if undo_id:
        code, row = undo(root, state, undo_id)
        if json_out and row is not None:
            print(json.dumps({"offers": [], "results": [row]}, sort_keys=True))
        elif row is not None and row.get("applied"):
            print(f"undone {undo_id}\n  restored\n", end="")
        elif row is not None:
            print(f"not undone {undo_id}: {row.get('reason')}\n", end="")
        return code
    if only and not ID_RE.match(only):
        return _usage("fix id is not recognised")
    offers = list_offers(root, state)
    chosen = offers
    if only:
        chosen = [offer for offer in offers if offer["id"] == only]
        if not chosen:
            return _usage("no remedy with that id")
    if json_out and not yes:
        print(json.dumps({"offers": [_public(o) for o in chosen], "results": []}, sort_keys=True))
        return 0
    if not json_out:
        print(render_text(chosen), end="")
    results = []
    root_refused = False
    still = False
    for offer in chosen:
        if not offer["acts"]:
            continue
        if not yes and not _ask(offer, input_fn):
            continue
        result = apply_offer(root, state, offer)
        results.append(result)
        if result.get("refused") == "needs_root":
            root_refused = True
        if result.get("recheck") == STILL:
            still = True
    if json_out:
        print(json.dumps({"offers": [_public(o) for o in chosen], "results": results}, sort_keys=True))
    else:
        print(render_results(results), end="")
    if still:
        return 4
    if root_refused and yes:
        return 1
    return 0


def _public(offer):
    keys = ("id", "remedy", "acts", "needs_root", "commands", "file", "line", "backup", "undo", "warn", "manual", "note")
    return {key: offer.get(key) for key in keys}
