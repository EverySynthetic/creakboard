"""Creakboard tripwires: bait files, a watcher, and a hash-chained logbook. Standard library only (inotify through ctypes).

The idea is Cliff Stoll's (The Cuckoo's Egg): leave something only an intruder would touch, write down every touch by hand,
and hand the record to people who can act on it. Nothing here strikes back, blocks or deletes. Opt-in: nothing is planted
until the owner runs `creakboard tripwire plant`.

Why a watcher and not the hourly scan: the scan could have spotted a read through the bait's access time, but /home on
Frosty is btrfs `noatime` (tested 2026-10-29: a `cat` left atime unchanged), and many installs mount that way.

What it cannot see: inotify does not say WHICH process opened the file (fanotify and auditd need root). A hit records a
read-only snapshot taken at the first event (processes, connections) instead; a reader that exits within milliseconds
(a bare `cat`) can still be gone by then, a shell or a copy in progress is not. File indexers and backups can trip a bait; every alert
says so. The watcher itself never opens a bait: it only stats and watches.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import secrets
import select
import stat
import struct
import tempfile
import time
import zipfile

try:
    import fcntl
except ImportError:          # not on Windows, where the tripwire watcher does not run
    fcntl = None

from .common import clean

FORMAT = "creakboard-tripwires-1"
TRIPWIRES, LOGBOOK, SNAPSHOTS = "tripwires.json", "logbook.jsonl", "snapshots"
ZERO = "0" * 64
HEARTBEAT_EVERY = 3600      # seconds; a gap in heartbeats longer than GAP_AFTER means the watcher was not running
GAP_AFTER = 2 * HEARTBEAT_EVERY + 300
COALESCE = 2.0              # seconds: one `cat` gives OPEN, ACCESS, CLOSE; that is one touch, not three
MAX_LINE = 65536
MAX_LINES = 200000

# inotify (linux/inotify.h)
IN_ACCESS, IN_MODIFY, IN_ATTRIB = 0x001, 0x002, 0x004
IN_OPEN, IN_MOVE_SELF, IN_DELETE_SELF, IN_IGNORED = 0x020, 0x800, 0x400, 0x8000
IN_CLOEXEC, IN_NONBLOCK = 0o2000000, 0o4000
MASK = IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_OPEN | IN_MOVE_SELF | IN_DELETE_SELF
NAMES = ((IN_OPEN, "opened"), (IN_ACCESS, "read"), (IN_MODIFY, "written"), (IN_ATTRIB, "attributes_changed"),
         (IN_MOVE_SELF, "moved"), (IN_DELETE_SELF, "deleted"))

WHAT_TO_DO = """What to do with this evidence (Creakboard tripwire logbook)

1. Do not wipe or reinstall the machine yet. Unplug it from the network if you believe someone is still in it.
2. Keep this zip somewhere off the machine (a USB stick, your phone). Run `creakboard logbook verify` and keep its output too.
3. Who to call: your local police (non-emergency line), the FBI Internet Crime Complaint Center at https://www.ic3.gov
   (United States), and your internet provider's abuse desk. A business may also need to tell its insurer.
4. Do not try to break into whoever did this. That is a crime too, and it often lands on an innocent machine they borrowed.
5. If a hit was your own backup, file search or antivirus, it was not an intruder. Mark it with `creakboard tripwire ok <seq>`.

Creakboard only watched and wrote things down. It did not block, delete or strike back at anything.
"""


# ------------------------------------------------------------------ the bait
def _rand_b64(n):
    return base64.b64encode(secrets.token_bytes(n)).decode()


def _ssh_bait(token):
    body = _rand_b64(300) + token
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


def _aws_bait(token):
    abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    kid = "AKIA" + "".join(secrets.choice(abc) for _ in range(16))
    sec = base64.b64encode(secrets.token_bytes(30)).decode()[:40]
    return f"[default]\naws_access_key_id = {kid}\naws_secret_access_key = {sec}\n# {token}\n"


def _passwords_bait(token):
    rows = [f"{site}  {user}  {secrets.token_urlsafe(9)}" for site, user in
            (("bank", "admin"), ("email", "office"), ("router", "root"), ("payroll", "manager"))]
    return "old passwords - do not share\n" + "\n".join(rows) + f"\nref {token}\n"


BAITS = (("ssh_key", ".ssh/id_ed25519_backup", _ssh_bait),
         ("aws_credentials", ".aws/credentials.bak", _aws_bait),
         ("passwords", "Documents/passwords_old.txt", _passwords_bait))


def _write_private(path, data):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".creakboard-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(state):
    """The planted list, or None. Read-only; never opens a bait."""
    path = os.path.join(state, TRIPWIRES)
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_size > MAX_LINE:
            return None
        with open(path, "rb") as f:
            data = json.loads(f.read(MAX_LINE + 1).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("baits"), list):
        return None
    return data


def plant(state, home=None, now=None):
    """Write the bait files the owner asked for. Never overwrites anything: a path that already exists is skipped and
    reported. Returns {"planted": [...], "skipped": [...]}."""
    home = os.path.expanduser("~") if home is None else home
    now = time.time() if now is None else now
    data = load(state) or {"format": FORMAT, "baits": []}
    known = {b.get("path") for b in data["baits"]}
    planted, skipped = [], []
    for kind, rel, make in BAITS:
        path = os.path.join(home, rel)
        if path in known:
            skipped.append({"kind": kind, "path": path, "why": "already_planted"})
            continue
        if os.path.lexists(path):
            skipped.append({"kind": kind, "path": path, "why": "exists_not_ours"})
            continue
        parent = os.path.dirname(path)
        if not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
        token = secrets.token_hex(8)
        body = make(token).encode()
        _write_private(path, body)
        st = os.lstat(path)
        entry = {"kind": kind, "path": path, "token": token, "sha256": hashlib.sha256(body).hexdigest(),
                 "size": st.st_size, "ino": st.st_ino, "planted": int(now)}
        data["baits"].append(entry)
        planted.append(entry)
    os.makedirs(state, mode=0o700, exist_ok=True)
    _write_private(os.path.join(state, TRIPWIRES), json.dumps(data, indent=2, sort_keys=True).encode() + b"\n")
    if planted:
        append(state, "planted", {"baits": [{"kind": b["kind"], "path": b["path"]} for b in planted]}, now=now)
    return {"planted": planted, "skipped": skipped}


def bait_state(entry):
    """Is the bait still the one we planted? stat only: opening it would trip our own wire."""
    try:
        st = os.lstat(entry["path"])
    except OSError:
        return "missing"
    if not stat.S_ISREG(st.st_mode):
        return "replaced"
    if st.st_ino != entry.get("ino") or st.st_size != entry.get("size"):
        return "changed"
    return "ok"


# ------------------------------------------------------------------ the logbook
def _digest(rec):
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _lines(state):
    path = os.path.join(state, LOGBOOK)
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(path, "rb") as f:
            raw = f.read(MAX_LINE * 1000)
    except FileNotFoundError:
        return []
    except OSError:
        return None
    return raw.decode("utf-8", "replace").splitlines()


def _last(state):
    lines = _lines(state) or []
    for line in reversed(lines):
        try:
            rec = json.loads(line)
        except ValueError:
            break
        if isinstance(rec, dict):
            return rec
    return None


def append(state, kind, detail, now=None):
    """Add one line. Each line carries the hash of the one before it, so a cut or an edit that was not re-chained shows on
    verify. The hash has no secret key: someone with this account who rewrites every later line can make it verify again,
    and a cut at the END cannot be seen from the file alone. Every alert sends the seq and hash prefix to the owner's phone,
    which is the copy an intruder cannot reach."""
    os.makedirs(state, mode=0o700, exist_ok=True)
    path = os.path.join(state, LOGBOOK)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)   # the watcher and `logbook ok` can write at once: one waits, so seq stays unique
        last = _last(state)
        rec = {"seq": (last["seq"] + 1) if last else 1, "time": int(time.time() if now is None else now),
               "kind": clean(kind, 32), "detail": detail, "prev": last["hash"] if last else ZERO}
        rec["hash"] = _digest(rec)
        os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)
    return rec


def verify(state):
    """Walk the chain. Returns {"status": "ok"|"broken"|"empty"|"unreadable", "lines", "hits", "gaps", "problem"}."""
    lines = _lines(state)
    if lines is None:
        return {"status": "unreadable", "lines": 0, "hits": 0, "gaps": [], "problem": "logbook_unreadable"}
    if not lines:
        return {"status": "empty", "lines": 0, "hits": 0, "gaps": [], "problem": None}
    prev, seq, hits, gaps, last_alive = ZERO, 0, 0, [], None
    for n, line in enumerate(lines[:MAX_LINES], 1):
        try:
            rec = json.loads(line)
        except ValueError:
            return {"status": "broken", "lines": n - 1, "hits": hits, "gaps": gaps, "problem": f"line {n} is not JSON"}
        if not isinstance(rec, dict):
            return {"status": "broken", "lines": n - 1, "hits": hits, "gaps": gaps, "problem": f"line {n} is not a record"}
        if rec.get("seq") != seq + 1:
            return {"status": "broken", "lines": n - 1, "hits": hits, "gaps": gaps, "problem": f"line {n}: seq jumps to {rec.get('seq')}"}
        if rec.get("prev") != prev:
            return {"status": "broken", "lines": n - 1, "hits": hits, "gaps": gaps, "problem": f"line {n}: chain broken"}
        if rec.get("hash") != _digest(rec):
            return {"status": "broken", "lines": n - 1, "hits": hits, "gaps": gaps, "problem": f"line {n}: edited"}
        t = rec.get("time") if isinstance(rec.get("time"), int) else None
        if rec.get("kind") in ("heartbeat", "watch_start", "hit") and t is not None:
            if rec.get("kind") == "watch_start" or last_alive is None:
                pass
            elif t - last_alive > GAP_AFTER:
                gaps.append({"from": last_alive, "to": t})
            last_alive = t
        if rec.get("kind") == "hit":
            hits += 1
        prev, seq = rec["hash"], rec["seq"]
    return {"status": "ok", "lines": seq, "hits": hits, "gaps": gaps, "problem": None, "head": prev}


def records(state, kind=None):
    out = []
    for line in _lines(state) or []:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and (kind is None or rec.get("kind") == kind):
            out.append(rec)
    return out


# ------------------------------------------------------------------ the moment of a hit
def snapshot(root="/"):
    """Read-only picture of the moment: running processes (pid, uid, name, capped command line) and connections."""
    procs = []
    try:
        pids = [p for p in os.listdir(os.path.join(root, "proc")) if p.isdigit()]
    except OSError:
        pids = []
    for pid in sorted(pids, key=int)[:2000]:
        base = os.path.join(root, "proc", pid)
        try:
            with open(os.path.join(base, "comm"), "rb") as f:
                comm = f.read(64).decode("utf-8", "replace").strip()
            with open(os.path.join(base, "cmdline"), "rb") as f:
                cmd = f.read(512).replace(b"\0", b" ").decode("utf-8", "replace").strip()
            uid = os.stat(base).st_uid
        except OSError:
            continue
        procs.append({"pid": int(pid), "uid": uid, "name": clean(comm, 64), "cmd": clean(cmd, 256)})
    try:
        from . import connections
        conns = connections.collect(root)
    except Exception as e:      # a snapshot must never stop the logbook line from being written
        conns = [{"status": "not_visible", "reason": clean(type(e).__name__, 64)}]
    return {"processes": procs, "connections": conns}


def holders(path, root="/"):
    """Processes that have `path` open right now (from /proc/PID/fd; only the owner's own processes without root).
    This names the reader when it is still holding the file; a reader that already closed it is not here."""
    out = []
    target = os.path.realpath(path)
    try:
        pids = [p for p in os.listdir(os.path.join(root, "proc")) if p.isdigit()]
    except OSError:
        return out
    for pid in pids[:5000]:
        fdd = os.path.join(root, "proc", pid, "fd")
        try:
            fds = os.listdir(fdd)
        except OSError:
            continue
        for fd in fds[:4096]:
            try:
                if os.readlink(os.path.join(fdd, fd)) == target:
                    with open(os.path.join(root, "proc", pid, "cmdline"), "rb") as f:
                        cmd = f.read(512).replace(b"\0", b" ").decode("utf-8", "replace").strip()
                    out.append({"pid": int(pid), "cmd": clean(cmd, 256)})
                    break
            except OSError:
                continue
    return out


def record_hit(state, entry, events, now=None, snap=None, notify_config=None, sender=None):
    """One touch: save the snapshot, chain a logbook line that names the snapshot's hash, then tell the owner."""
    now = time.time() if now is None else now
    snap = snapshot() if snap is None else snap
    body = json.dumps(snap, sort_keys=True).encode()
    digest = hashlib.sha256(body).hexdigest()
    sdir = os.path.join(state, SNAPSHOTS)
    os.makedirs(sdir, mode=0o700, exist_ok=True)
    _write_private(os.path.join(sdir, digest + ".json"), body)
    who = [h["cmd"] for h in snap.get("holding_it", [])][:5]
    rec = append(state, "hit", {"bait": entry["kind"], "path": entry["path"], "events": sorted(set(events)),
                                "bait_state": bait_state(entry), "snapshot": digest, "holding_it": who}, now=now)
    by = f"Opened by: {who[0]}. " if who else ""
    msg = (f"Creakboard tripwire: someone touched your {entry['kind'].replace('_', ' ')} bait ({', '.join(sorted(set(events)))}). "
           + by + f"Logbook #{rec['seq']} {rec['hash'][:12]}. If this was your backup or a search, mark it OK; otherwise "
           "do not wipe the machine and run `creakboard logbook export`.")
    if notify_config:
        from . import notify
        notify.send_text(notify_config, msg, sender=sender)
    return rec


# ------------------------------------------------------------------ the watcher
class Inotify:
    """Thin ctypes wrapper. Linux only; anything else raises OSError and the CLI says not_visible."""

    def __init__(self):
        libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
        self._add = libc.inotify_add_watch
        self._add.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
        self.fd = libc.inotify_init1(IN_CLOEXEC | IN_NONBLOCK)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")

    def add(self, path, mask=MASK):
        wd = self._add(self.fd, os.fsencode(path), mask)
        if wd < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch")
        return wd

    def read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            buf = os.read(self.fd, 65536)
        except OSError as e:
            if e.errno == errno.EAGAIN:
                return []
            raise
        out, off = [], 0
        while off + 16 <= len(buf):
            wd, mask, _cookie, ln = struct.unpack_from("iIII", buf, off)
            out.append((wd, mask))
            off += 16 + ln
        return out

    def close(self):
        os.close(self.fd)


def _names(mask):
    return [n for bit, n in NAMES if mask & bit]


def watch(state, notify_config=None, stop=None, clock=time.time, source=None, snap=None, sender=None):
    """Run until `stop()` is true. Heartbeat into the logbook each hour, coalesce a burst of events on one bait into one
    hit, re-watch a bait that came back. Returns the number of hits recorded."""
    data = load(state)
    if not data or not data["baits"]:
        return -1
    ino = source or Inotify()
    wds = {}

    def arm():
        for b in data["baits"]:
            if b["path"] in wds.values():
                continue
            try:
                wds[ino.add(b["path"])] = b["path"]
            except OSError:
                pass
    arm()
    by_path = {b["path"]: b for b in data["baits"]}
    append(state, "watch_start", {"watching": sorted(wds.values())}, now=clock())
    last_beat, pending, hits = clock(), {}, 0
    try:
        while not (stop and stop()):
            for wd, mask in ino.read(0.5):
                path = wds.get(wd)
                if path is None:
                    continue
                if mask & IN_IGNORED:
                    wds.pop(wd, None)
                    continue
                if path not in pending:      # snapshot at the FIRST event: a quick reader is gone 2 s later (seen 2026-10-29)
                    shot = snapshot() if snap is None else dict(snap)
                    shot["holding_it"] = holders(path)
                    pending[path] = (clock(), [], shot)
                first, evs, shot = pending[path]
                pending[path] = (first, evs + _names(mask), shot)
            now = clock()
            for path, (first, evs, shot) in list(pending.items()):
                if now - first >= COALESCE and evs:
                    record_hit(state, by_path[path], evs, now=now, snap=shot, notify_config=notify_config, sender=sender)
                    hits += 1
                    del pending[path]
            if now - last_beat >= HEARTBEAT_EVERY:
                arm()
                append(state, "heartbeat", {"watching": len(wds)}, now=now)
                last_beat = now
    finally:
        for path, (_first, evs, shot) in pending.items():
            if evs:
                record_hit(state, by_path[path], evs, now=clock(), snap=shot, notify_config=notify_config, sender=sender)
                hits += 1
        append(state, "watch_stop", {}, now=clock())
        if source is None:
            ino.close()
    return hits


# ------------------------------------------------------------------ evidence
def mark_ok(state, seq, now=None):
    """The owner says hit #seq was their own backup/search. A new line, never an edit."""
    if not any(r.get("seq") == seq and r.get("kind") == "hit" for r in records(state)):
        return None
    return append(state, "marked_ok", {"hit": seq}, now=now)


def export(state, out_path):
    """Zip the logbook, the snapshots it names, the planted list (tokens included: they identify YOUR bait in a leak),
    the verify result and the what-to-do page."""
    res = verify(state)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in (LOGBOOK, TRIPWIRES):
            p = os.path.join(state, name)
            if os.path.isfile(p) and not os.path.islink(p):
                z.write(p, name)
        for rec in records(state, "hit"):
            d = rec.get("detail") or {}
            sp = os.path.join(state, SNAPSHOTS, str(d.get("snapshot", "")) + ".json")
            if len(str(d.get("snapshot", ""))) == 64 and os.path.isfile(sp) and not os.path.islink(sp):
                z.write(sp, f"{SNAPSHOTS}/{d['snapshot']}.json")
        z.writestr("VERIFY.json", json.dumps(res, indent=2, sort_keys=True) + "\n")
        z.writestr("WHAT_TO_DO.txt", WHAT_TO_DO)
    os.chmod(out_path, 0o600)
    return res


# ------------------------------------------------------------------ what the hourly report and the page say
def summary(state, now=None):
    """None when nothing is planted. Otherwise the bait states (stat only), the chain check, hits nobody has marked OK,
    and whether the watcher looks alive. Read-only: never opens a bait and never writes the logbook."""
    data = load(state)
    if data is None:
        return None
    now = time.time() if now is None else now
    baits = [{"kind": clean(str(b.get("kind")), 32), "path": clean(str(b.get("path")), 200), "state": bait_state(b)}
             for b in data["baits"] if isinstance(b, dict) and isinstance(b.get("path"), str)]
    chk = verify(state)
    recs = records(state)
    oked = {r.get("detail", {}).get("hit") for r in recs if r.get("kind") == "marked_ok" and isinstance(r.get("detail"), dict)}
    hits = []
    for r in recs:
        if r.get("kind") == "hit" and r.get("seq") not in oked:
            d = r.get("detail") if isinstance(r.get("detail"), dict) else {}
            hits.append({"seq": r.get("seq"), "time": r.get("time"), "bait": clean(str(d.get("bait")), 32),
                         "events": [clean(str(e), 20) for e in (d.get("events") or [])][:6],
                         "holding_it": [clean(str(c), 40) for c in (d.get("holding_it") or [])][:3]})
    alive = [r for r in recs if r.get("kind") in ("watch_start", "heartbeat", "hit", "watch_stop")]
    last = alive[-1] if alive else None
    if last is None:
        watcher = "never_started"
    elif last.get("kind") == "watch_stop":
        watcher = "stopped"
    elif isinstance(last.get("time"), int) and now - last["time"] > GAP_AFTER:
        watcher = "silent"
    else:
        watcher = "running"
    out = {"baits": baits, "chain": chk["status"], "chain_problem": chk.get("problem"), "gaps": len(chk.get("gaps") or []),
           "open_hits": list(reversed(hits))[:10], "open_hit_count": len(hits), "watcher": watcher,
           "last_alive": last.get("time") if last else None}
    out["alarm"] = bool(hits) or chk["status"] in ("broken", "unreadable") or any(b["state"] != "ok" for b in baits)
    out["attention"] = out["alarm"] or watcher != "running" or out["gaps"] > 0
    return out
