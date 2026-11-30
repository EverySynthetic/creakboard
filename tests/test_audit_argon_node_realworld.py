#!/usr/bin/env python3
"""Argon audit of the 0.5.4 real-world Node changes (chunked reader, unreadable-home note), release-0.5.4 f1c309c.

Run ONLY on a copy, inside:  unshare -rn capsh --drop=cap_dac_override,cap_dac_read_search -- -c 'python3 -I tests/test_audit_argon_node_realworld.py -v'
(the capsh drop makes chmod 000 mean something for the namespace root). Each test asserts the SAFE behavior and FAILS on a bug.
Tests named *_guard are expected to PASS (they pin behavior the brief says must hold).
"""
from __future__ import annotations

import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
from sentinel_watch import advisories as A  # noqa: E402

CHUNK = A.BINARY_CHUNK
NODE_VULN = b"node.js/v22.0.0\x00"
NODE_PATCHED = b"node.js/v22.23.4\x00"
NODE_URL_VULN = b"https://nodejs.org/download/release/v22.0.0/"


def no_pkg(argv, timeout):
    return 1, "", ""


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="argon_rw_")

    def tearDown(self):
        for d, dirs, files in os.walk(self.root):
            for n in dirs + files:
                try:
                    os.chmod(os.path.join(d, n), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.root, ignore_errors=True)

    def plant(self, rel, data=b"", mode=0o755):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def blob(self, rel, size, marks):
        """sparse zero file of `size` bytes with (offset, bytes) marks written in."""
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.truncate(size)
            for off, b in marks:
                f.seek(off)
                f.write(b)
        return p

    def passwd(self, lines):
        self.plant("etc/passwd", ("\n".join(lines) + "\n").encode())

    def node(self, rel="home/bob/.nvm/versions/node/v22.0.0/bin/node", data=NODE_VULN):
        return self.plant(rel, data)

    def collect(self):
        return A.collect_node(self.root, run=no_pkg)


class Reader(Base):
    def test_rw01_node_marks_straddling_chunk_boundary_guard(self):
        """Every offset where a Node mark crosses the 1 MiB chunk boundary must still be read as 22.0.0."""
        bad = []
        for mark in (NODE_VULN, NODE_URL_VULN):
            for back in range(0, len(mark) + 2):  # mark starts `back` bytes before the boundary
                self.blob("n/node", 3 * CHUNK, [(CHUNK - back, mark)])
                got = A.node_version_from_binary(self.root, "n/node")
                if got != ("ok", (22, 0, 0)):
                    bad.append((mark[:12], back, got))
        self.assertEqual(bad, [])

    def test_rw02_ollama_mark_at_chunk_boundary_is_not_ambiguous(self):
        """RW-02: the Ollama build-flag mark ends in (?![\\d.]); a window that ends mid-number matches a truncated version
        (0.5.1 of 0.5.12), so ONE real mark becomes two versions -> version_ambiguous (a real ollama goes not_visible)."""
        mark = b"ollama/version.Version=0.5.12\x00"
        cut = mark.index(b"0.5.12") + len(b"0.5.1")  # the first window ends right after '0.5.1'
        self.blob("o/ollama", 3 * CHUNK, [(CHUNK - cut, mark)])
        self.assertEqual(A.version_from_binary(self.root, "o/ollama"), ("ok", (0, 5, 12)))

    def test_rw03_cap_edges(self):
        cap = 3 * CHUNK
        with mock.patch.dict(A.ACAPS, {"binary_cap": cap}):
            # a mark ending exactly at the cap, file exactly cap bytes: complete, one mark -> ok
            self.blob("a/node", cap, [(cap - len(NODE_VULN), NODE_VULN)])
            self.assertEqual(A.node_version_from_binary(self.root, "a/node"), ("ok", (22, 0, 0)))
            # cap+1 bytes: a mark inside the window is never a plain ok (the unread byte could hold another)
            self.blob("b/node", cap + 1, [(10, NODE_PATCHED)])
            self.assertNotEqual(A.node_version_from_binary(self.root, "b/node")[0], "ok")
            # clean first cap bytes, vulnerable mark past the cap: must never be not_affected
            self.blob("c/node", cap + 4096, [(cap + 100, NODE_VULN)])
            st, ver = A.node_version_from_binary(self.root, "c/node")
            self.assertNotEqual(st, "ok")
            self.blob("home/bob/.nvm/versions/node/v22.0.0/bin/node", cap + 4096, [(cap + 100, NODE_VULN)])
            self.assertNotEqual(self.collect()["verdict"], "not_affected")
            # a patched mark first, a vulnerable one past the cap: never not_affected
            self.blob("home/bob/.nvm/versions/node/v22.0.0/bin/node", cap + 4096, [(100, NODE_PATCHED), (cap + 100, NODE_VULN)])
            self.assertNotEqual(self.collect()["verdict"], "not_affected")

    def test_rw04_two_versions_and_thousands_of_marks(self):
        self.blob("t/node", 2 * CHUNK, [(5, NODE_VULN), (CHUNK + 5, NODE_PATCHED)])
        self.assertEqual(A.node_version_from_binary(self.root, "t/node")[0], "version_ambiguous")
        same = [(i * 40, NODE_VULN) for i in range(5000)]
        self.blob("s/node", 2 * CHUNK, same)
        self.assertEqual(A.node_version_from_binary(self.root, "s/node"), ("ok", (22, 0, 0)))
        many = [(i * 40, b"node.js/v%d.%d.%d\x00" % (i % 9999 + 1, i % 7, i % 5)) for i in range(5000)]
        self.blob("m/node", 2 * CHUNK, many)
        t0 = time.time()
        self.assertEqual(A.node_version_from_binary(self.root, "m/node")[0], "version_ambiguous")
        self.assertLess(time.time() - t0, 3)
        self.plant("z/node", b"")
        self.assertEqual(A.node_version_from_binary(self.root, "z/node"), ("version_not_in_binary", None))

    def test_rw05_fifo_dir_socket_named_node_do_not_hang_guard(self):
        os.makedirs(os.path.join(self.root, "x"))
        os.mkfifo(os.path.join(self.root, "x/node"))
        os.makedirs(os.path.join(self.root, "d/node"))
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(self.root, "x/sock-node"))
        out = {}

        def run():
            for rel in ("x/node", "d/node", "x/sock-node"):
                out[rel] = A.node_version_from_binary(self.root, rel)

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(5)
        s.close()
        self.assertFalse(t.is_alive(), "reader hung on a special file")
        self.assertTrue(all(v == ("unreadable", None) for v in out.values()), out)

    def test_rw06_fifo_swapped_in_after_lstat_does_not_hang_guard(self):
        """lstat says regular file, then the path becomes a FIFO with a silent writer: O_NONBLOCK must save us."""
        p = self.plant("x/node", b"x" * 100)
        real_walk = A._walk
        holder = {}

        def swap(root, rel):
            r = real_walk(root, rel)
            if rel == "x/node" and not holder:
                os.unlink(p)
                os.mkfifo(p)
                holder["w"] = os.open(p, os.O_RDWR)  # a writer that never writes
            return r

        out = {}
        with mock.patch.object(A, "_walk", swap):
            t = threading.Thread(target=lambda: out.setdefault("r", A.node_version_from_binary(self.root, "x/node")), daemon=True)
            t.start()
            t.join(5)
        if "w" in holder:
            os.close(holder["w"])
        self.assertFalse(t.is_alive(), "reader hung on a swapped-in FIFO")

    def test_rw07_growth_after_lstat_cannot_hide_a_second_version(self):
        """RW-07 (LOW, TOCTOU): `truncated` uses the lstat size from before the read. A file that is small at lstat time and
        grows past the cap before the read finishes is called complete; the unread tail with a vulnerable mark is never seen."""
        cap = 2 * CHUNK
        p = self.blob("home/bob/.nvm/versions/node/v22.23.4/bin/node", 4096, [(10, NODE_PATCHED)])
        real_open = os.open

        def grow_open(path, flags, *a, **k):
            if str(path) == p and os.path.getsize(p) == 4096:   # after version_from_binary's own lstat, before its read
                with open(p, "r+b") as f:
                    f.truncate(cap + 8192)
                    f.seek(cap + 100)
                    f.write(NODE_VULN)
            return real_open(path, flags, *a, **k)

        with mock.patch.dict(A.ACAPS, {"binary_cap": cap}), mock.patch.object(A.os, "open", grow_open):
            verdict = self.collect()["verdict"]
        self.assertNotEqual(verdict, "not_affected", "a file that grew during the read was reported complete")

    def test_rw20_total_bytes_read_has_a_budget(self):
        """RW-20 (MEDIUM, cost/DoS): one user can plant sparse 256 MiB files named node (4 KiB of disk each). Every one is read in
        full on every scan; there is no per-scan byte or time budget. 40 planted files = 10 GiB read."""
        self.passwd(["root:x:0:0::/root:/bin/sh", "mal:x:1001:1001::/home/mal:/bin/sh"])
        for i in range(32):
            self.blob(f"home/mal/.nvm/versions/node/v22.{i}.0/bin/node", A.ACAPS["binary_cap"], [])
        for i in range(8):
            self.blob(f"home/mal/.volta/tools/image/node/v22.{i}.0/bin/node", A.ACAPS["binary_cap"], [])
        total = [0]
        real_read = os.read

        def counting(fd, n):
            b = real_read(fd, n)
            total[0] += len(b)
            return b

        with mock.patch.object(A.os, "read", counting):
            self.collect()
        self.assertLess(total[0], 2 << 30, f"{total[0] >> 20} MiB read for one user's planted files in one scan")



class Homes(Base):
    def _setup_common(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])

    def test_rw10_symlinked_home_with_vulnerable_node_is_not_a_green_verdict(self):
        """RW-10: a readable home that is a symlink is a home_gap; collect_node now only counts it in a note.
        Before 5d718c6 it forced not_visible. A vulnerable node behind the symlink is now invisible AND the verdict is green."""
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])
        self.node("srv/bob/.nvm/versions/node/v22.0.0/bin/node")
        os.makedirs(os.path.join(self.root, "home"), exist_ok=True)
        os.symlink("../srv/bob", os.path.join(self.root, "home/bob"))
        self.plant("usr/bin/node", NODE_PATCHED)  # one readable, patched system node
        got = self.collect()
        self.assertNotIn(got["verdict"], ("not_affected",), f"symlinked home hid a vulnerable node: {got['verdict']} note={got.get('note')!r}")

    def test_rw11_home_that_is_a_file_is_not_a_green_verdict(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])
        self.plant("home/bob", b"not a dir")
        self.plant("usr/bin/node", NODE_PATCHED)
        got = self.collect()
        self.assertNotEqual(got["verdict"], "not_affected", f"home that is a file: {got['verdict']} note={got.get('note')!r}")

    def test_rw12_unreadable_nvm_inside_searchable_home_downgrades_guard(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])
        self.node()
        os.chmod(os.path.join(self.root, "home/bob/.nvm"), 0)
        self.plant("usr/bin/node", NODE_PATCHED)
        got = self.collect()
        self.assertEqual(got["verdict"], "not_visible", got)

    def test_rw13_unreadable_version_dir_downgrades_guard(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])
        self.node()
        os.chmod(os.path.join(self.root, "home/bob/.nvm/versions/node/v22.0.0"), 0)
        self.plant("usr/bin/node", NODE_PATCHED)
        self.assertEqual(self.collect()["verdict"], "not_visible")

    def test_rw14_unreadable_node_file_and_symlinked_node_stay_not_visible_guard(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "bob:x:1000:1000::/home/bob:/bin/sh"])
        p = self.node()
        os.chmod(p, 0)
        self.plant("usr/bin/node", NODE_PATCHED)
        self.assertEqual(self.collect()["verdict"], "not_visible")
        os.chmod(p, 0o755)
        os.unlink(p)
        os.symlink("/usr/bin/node", p)
        self.assertEqual(self.collect()["verdict"], "not_visible")

    def test_rw15_home_without_search_permission_is_a_note_guard(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "svc:x:999:999::/home/svc:/bin/false"])
        self.node("home/svc/.nvm/versions/node/v22.0.0/bin/node")
        os.chmod(os.path.join(self.root, "home/svc"), 0)
        self.plant("usr/bin/node", NODE_PATCHED)
        got = self.collect()
        self.assertEqual(got["verdict"], "not_affected")
        self.assertIn("could not be read", got.get("note") or "")

    def test_rw16_root_run_sees_everything_guard(self):
        """Everything readable: copies appear, no note."""
        self.passwd(["root:x:0:0::/root:/bin/sh", "svc:x:999:999::/home/svc:/bin/false"])
        self.node("home/svc/.nvm/versions/node/v22.0.0/bin/node")
        got = self.collect()
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertFalse(got.get("note"))

    def test_rw17_passwd_with_10000_accounts_is_not_silently_truncated(self):
        """RW-17 (pre-existing, found while testing the new logic): _homes reads passwd with a 64 KiB limit and 500 lines.
        An account at line 9000 whose home is outside /home is never scanned and nothing says so."""
        lines = [f"u{i}:x:{2000 + i}:{2000 + i}::/home/u{i}:/bin/sh" for i in range(9000)]
        lines.append("late:x:60000:60000::/srv/late:/bin/sh")
        self.passwd(lines)
        self.node("srv/late/.nvm/versions/node/v22.0.0/bin/node")
        self.plant("usr/bin/node", NODE_PATCHED)
        t0 = time.time()
        got = self.collect()
        self.assertLess(time.time() - t0, 10)
        self.assertNotEqual(got["verdict"], "not_affected", f"late passwd account not scanned and not mentioned: note={got.get('note')!r}")

    def test_rw18_duplicate_and_odd_homes_do_not_double_count(self):
        self.passwd(["root:x:0:0::/root:/bin/sh", "a:x:1:1::/home/bob:/bin/sh", "b:x:2:2::/home/bob/:/bin/sh",
                     "c:x:3:3::/home/../etc:/bin/sh", "d:x:4:4::/:/bin/sh", "e:x:5:5::relative:/bin/sh"])
        self.node()
        got = self.collect()
        self.assertEqual(got["verdict"], "vulnerable")
        self.assertEqual(len([v for v in got["versions"] if v.get("source", "").endswith("v22.0.0/bin/node")]), 1)


if __name__ == "__main__":
    unittest.main()
