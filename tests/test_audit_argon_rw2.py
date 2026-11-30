import errno
import inspect
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from sentinel_watch import advisories as A
from sentinel_watch import common as C

NODE_PATCHED = (
    b"\x7fELF" + b"\x00" * 1000 + b"node-v22.23.4\x00" + b"\x00" * 1000
)
NODE_VULN = (
    b"\x7fELF" + b"\x00" * 1000 + b"node-v22.0.0\x00" + b"\x00" * 1000
)


def mock_runner_patched(argv, timeout):
    if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
        return 0, "nodejs 26.12.1-1\n", ""
    if argv and argv[0] == "pacman" and argv[-1] == "ollama":
        return 0, "ollama 0.35.0-1\n", ""
    if argv and argv[0] == "pacman" and argv[-1] == "php":
        return 0, "php 8.3.37-1\n", ""
    if argv and argv[0] in ("pacman", "dpkg-query", "rpm"):
        return 1, "", "not found"
    raise FileNotFoundError(argv[0] if argv else "empty")


class TestAuditArgonRW2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.table = A.load_table()

    def tearDown(self):
        self.tmp.cleanup()

    def test_rw2_01_passwd_symlink_must_not_silent_drop_and_green(self):
        """RW2-01: When /etc/passwd is a symlink, _passwd_homes returns ([], False).
        _homes drops it silently with no gap, producing false green not_affected for Node."""
        os.makedirs(os.path.join(self.root, "etc"))
        os.makedirs(os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin"))
        target = os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin/node")
        with open(target, "wb") as f:
            f.write(NODE_VULN)

        real_pw = os.path.join(self.root, "etc/passwd.real")
        with open(real_pw, "w") as f:
            f.write("late:x:1001:1001::/srv/late:/bin/sh\n")
        os.symlink("passwd.real", os.path.join(self.root, "etc/passwd"))

        # _passwd_homes returns cut=False
        rows, cut = C._passwd_homes(self.root)
        self.assertTrue(cut, f"_passwd_homes must flag cut=True on symlink passwd, got cut={cut}")

        got = A.collect_node(self.root, mock_runner_patched, self.table)
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"Symlinked /etc/passwd allowed vulnerable Node in /srv/late to be silently skipped: {got}",
        )

    def test_rw2_02_passwd_fifo_must_not_silent_drop_and_green(self):
        """RW2-02: When /etc/passwd is a FIFO, _passwd_homes returns ([], False).
        _homes silently skips passwd, producing false green not_affected."""
        os.makedirs(os.path.join(self.root, "etc"))
        os.makedirs(os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin"))
        target = os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin/node")
        with open(target, "wb") as f:
            f.write(NODE_VULN)

        os.mkfifo(os.path.join(self.root, "etc/passwd"))

        rows, cut = C._passwd_homes(self.root)
        self.assertTrue(cut, f"_passwd_homes must flag cut=True on non-regular passwd, got cut={cut}")

        got = A.collect_node(self.root, mock_runner_patched, self.table)
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"FIFO /etc/passwd allowed vulnerable Node to be silently skipped: {got}",
        )

    def test_rw2_03_passwd_partial_line_past_20000_drops_without_cut(self):
        """RW2-03: When /etc/passwd has 20,000 lines and a 20,001st line without newline,
        the line is dropped but cut is False because os.read(fd, 1) hits EOF."""
        os.makedirs(os.path.join(self.root, "etc"))
        os.makedirs(os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin"))
        target = os.path.join(self.root, "srv/late/.nvm/versions/node/v22.0.0/bin/node")
        with open(target, "wb") as f:
            f.write(NODE_VULN)

        with open(os.path.join(self.root, "etc/passwd"), "w") as f:
            for i in range(20000):
                f.write(f"u{i}:x:{i}:{i}::/var/u{i}:/bin/sh\n")
            f.write("late:x:99999:99999::/srv/late:/bin/sh")

        rows, cut = C._passwd_homes(self.root)
        self.assertTrue(
            cut,
            f"_passwd_homes dropped line 20,001 without setting cut=True: cut={cut}, rows={len(rows)}",
        )

        got = A.collect_node(self.root, mock_runner_patched, self.table)
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"Dropped 20,001st account produced false green: {got}",
        )

    def test_rw2_04_passwd_nul_byte_crashes_scanner(self):
        """RW2-04: An embedded NUL byte in an /etc/passwd home path causes unhandled
        ValueError in os.lstat during _walk in _homes."""
        os.makedirs(os.path.join(self.root, "etc"))
        os.makedirs(os.path.join(self.root, "home"))
        with open(os.path.join(self.root, "etc/passwd"), "w") as f:
            f.write("bad:x:1000:1000::/home/bad\x00user:/bin/sh\n")

        try:
            got = A.collect_node(self.root, mock_runner_patched, self.table)
            self.assertIn("verdict", got)
        except ValueError as exc:
            self.fail(f"Scanner crashed with unhandled ValueError on NUL byte in /etc/passwd: {exc}")

    def test_rw2_05_litellm_home_gaps_yield_false_green_absent(self):
        """RW2-05: collect_litellm ignores home gaps (symlinks/unreadable) when system
        site-packages prefixes exist, producing false green 'absent'."""
        sys_site = os.path.join(self.root, "usr/lib/python3.12/site-packages")
        os.makedirs(sys_site)

        os.makedirs(os.path.join(self.root, "home"))
        os.symlink("/tmp", os.path.join(self.root, "home/bob"))

        os.makedirs(os.path.join(self.root, "etc"))
        with open(os.path.join(self.root, "etc/passwd"), "w") as f:
            f.write("bob:x:1000:1000::/home/bob:/bin/sh\n")

        got = A.collect_litellm(self.root, self.table)
        prod = got.get("product") or {}
        self.assertNotEqual(
            prod.get("verdict"),
            "absent",
            f"LiteLLM falsely reported absent when bob's home was a symlink: {prod}",
        )

    def test_rw2_06_scan_budget_not_shared_between_node_and_ollama(self):
        """RW2-06: assess() constructs one ScanBudget and passes it to Node and Ollama."""
        os.makedirs(os.path.join(self.root, "home/bob"))
        os.makedirs(os.path.join(self.root, "etc"))
        with open(os.path.join(self.root, "etc/passwd"), "w") as f:
            f.write("bob:x:1000:1000::/home/bob:/bin/sh\n")
        n = {"n": 0}
        orig = A.ScanBudget.__init__

        def counting(self, *a, **k):
            n["n"] += 1
            return orig(self, *a, **k)

        A.ScanBudget.__init__ = counting
        try:
            A.assess(self.root, runner=mock_runner_patched, table=self.table)
            self.assertEqual(n["n"], 1, f"assess() must construct one ScanBudget, constructed {n['n']}")
        finally:
            A.ScanBudget.__init__ = orig

    def test_rw2_07_seek_data_unsupported_fs_einval_sparse_misclassification(self):
        """RW2-07: When a filesystem returns EINVAL on SEEK_DATA, _seek_data returns None
        instead of falling back to sequential read, falsely calling a dense file 'sparse'."""
        dense_bin = os.path.join(self.root, "usr/local/bin/node")
        os.makedirs(os.path.dirname(dense_bin))
        with open(dense_bin, "wb") as f:
            f.write(b"\x00" * 1024 * 1024 + b"node.js/v22.23.4\x00" + b"\x00" * 1024 * 1024)

        orig_lseek = os.lseek

        def fake_lseek(fd, pos, whence):
            if whence == getattr(os, "SEEK_DATA", 3):
                raise OSError(errno.EINVAL, "Invalid argument")
            return orig_lseek(fd, pos, whence)

        os.lseek = fake_lseek
        try:
            st, ver = A.node_version_from_binary(self.root, "usr/local/bin/node")
            self.assertEqual(
                st,
                "ok",
                f"SEEK_DATA EINVAL should fall back to sequential read; got st={st!r}",
            )
            self.assertEqual(ver, (22, 23, 4))
        finally:
            os.lseek = orig_lseek

    def test_rw2_08_collect_product_ollama_home_gap_yields_false_green(self):
        """RW2-08: _collect_product for Ollama ignores symlink/unreadable home gaps,
        reporting not_affected when pacman reports a patched version."""
        os.makedirs(os.path.join(self.root, "home"))
        os.symlink("/tmp", os.path.join(self.root, "home/bob"))

        os.makedirs(os.path.join(self.root, "etc"))
        with open(os.path.join(self.root, "etc/passwd"), "w") as f:
            f.write("bob:x:1000:1000::/home/bob:/bin/sh\n")

        got = A._collect_product(self.root, mock_runner_patched, self.table, "ollama")
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"Ollama falsely reported not_affected despite symlink home gap: {got}",
        )

    def test_every_product_collector_home_gaps_are_never_green(self):
        """Every product collector uses apply_home_gaps. A gap is never not_affected or absent."""
        found = []
        for name, fn in inspect.getmembers(A, inspect.isfunction):
            if name.startswith("collect_") and name != "collect_files":
                found.append(name)
                self.assertIn("apply_home_gaps", inspect.getsource(fn), name)
        self.assertIn("collect_node", found)
        self.assertIn("collect_litellm", found)
        self.assertIn("apply_home_gaps", inspect.getsource(A._collect_product))
        names = [n for n, _ in A.iter_product_collectors()]
        self.assertIn("collect_node", names)
        self.assertIn("collect_litellm", names)
        self.assertIn("_collect_product:php", names)
        self.assertIn("_collect_product:ollama", names)
        old_homes = C.CAPS["homes"]
        C.CAPS["homes"] = 3
        try:
            for reason in ("symlink", "not_dir", "unreadable", "homes_not_listed"):
                with tempfile.TemporaryDirectory() as d:
                    home = os.path.join(d, "home")
                    os.makedirs(home)
                    os.makedirs(os.path.join(d, "usr/lib/python3.12/site-packages"))
                    os.makedirs(os.path.join(d, "etc"))
                    locked = None
                    if reason == "symlink":
                        os.symlink("/tmp", os.path.join(home, "bob"))
                        with open(os.path.join(d, "etc/passwd"), "w") as f:
                            f.write("bob:x:1000:1000::/home/bob:/bin/sh\n")
                    elif reason == "not_dir":
                        with open(os.path.join(home, "bob"), "w") as f:
                            f.write("file")
                        with open(os.path.join(d, "etc/passwd"), "w") as f:
                            f.write("bob:x:1000:1000::/home/bob:/bin/sh\n")
                    elif reason == "unreadable":
                        os.chmod(home, 0)
                        locked = home
                    else:
                        for i in range(C.CAPS["homes"]):
                            os.makedirs(os.path.join(home, f"u{i:03d}"))
                        os.makedirs(os.path.join(d, "srv/late"))
                        with open(os.path.join(d, "etc/passwd"), "w") as f:
                            f.write("late:x:9:9::/srv/late:/bin/sh\n")
                    try:
                        for name, fn in A.iter_product_collectors():
                            got = fn(d, mock_runner_patched, self.table)
                            prod = got["product"] if isinstance(got.get("product"), dict) else got
                            self.assertNotIn(
                                prod.get("verdict"),
                                ("not_affected", "absent"),
                                f"{name} reason={reason} verdict={prod.get('verdict')!r}",
                            )
                    finally:
                        if locked is not None:
                            os.chmod(locked, 0o755)
        finally:
            C.CAPS["homes"] = old_homes


if __name__ == "__main__":
    unittest.main()
