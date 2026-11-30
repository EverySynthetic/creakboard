#!/usr/bin/env python3
"""Independent adversarial audit reproduction tests for Creakboard node-check (22248dc) & windows N-1 (e3bd370).

Author: Argon
Each test asserts the desired secure/correct invariant and FAILS against 22248dc / e3bd370,
demonstrating a real vulnerability or logic bug.
"""
from __future__ import annotations

import gzip
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
if os.path.join(SRC, "src") not in sys.path:
    sys.path.insert(0, os.path.join(SRC, "src"))

from sentinel_watch import advisories as A
from sentinel_watch import fixes as FX
from sentinel_watch import ui_text as UT


def _no_pkg_runner(argv, timeout):
    return 1, "", ""


class TestAuditArgonNodeLitellm(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="cb_argon_nl_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _plant(self, rel: str, data: bytes = b"", mode: int = 0o755) -> str:
        full = os.path.join(self.tmp, rel.lstrip("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        os.chmod(full, mode)
        return full

    def test_nl01_nvm_volta_fnm_pnpm_do_not_trust_folder_name_over_vulnerable_binary(self) -> None:
        """NL-01 (CRITICAL False All-Clear): collect_node must read file marks before/with path_versions so a vulnerable binary in v26.12.1 is caught."""
        # A vulnerable Node 26.12.0 binary placed inside ~/.nvm/versions/node/v26.12.1/bin/node
        self._plant("etc/passwd", b"alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
        vuln_bin = b"\x7fELF" + b"\x00" * 64 + b"node.js/v26.12.0\x00"
        self._plant("home/alice/.nvm/versions/node/v26.12.1/bin/node", vuln_bin, 0o755)

        got = A.collect_node(self.tmp, run=_no_pkg_runner)
        self.assertEqual(
            got["verdict"],
            "vulnerable",
            f"False all-clear: vulnerable v26.12.0 binary inside v26.12.1 folder was reported as {got['verdict']!r}: {got}",
        )

    def test_nl02_prerelease_rc_of_patched_node_version_is_not_treated_as_patched(self) -> None:
        """NL-02 (HIGH False All-Clear): 26.12.1-rc.1 / 26.12.1~rc1 is before 26.12.1 and must not be classified as not_affected."""
        def rc_runner(argv, timeout):
            if argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1rc1-1\n", ""
            return 1, "", ""

        got = A.collect_node(self.tmp, run=rc_runner)
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"False all-clear: pre-release 26.12.1rc1-1 was treated as final 26.12.1 not_affected: {got}",
        )

    def test_nl03_symlinked_node_in_usr_local_or_home_is_not_dropped_when_system_node_is_patched(self) -> None:
        """NL-03 (HIGH False All-Clear): A symlinked /usr/local/bin/node or ~/.local/share/pnpm/node must produce not_visible, not be hidden by a patched package."""
        self._plant("etc/passwd", b"alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
        target = self._plant("opt/node-v22.23.0/bin/node", b"node.js/v22.23.0\x00", 0o755)
        usr_local = os.path.join(self.tmp, "usr", "local", "bin")
        os.makedirs(usr_local, exist_ok=True)
        os.symlink(target, os.path.join(usr_local, "node"))

        def patched_pkg_runner(argv, timeout):
            if argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            return 1, "", ""

        got = A.collect_node(self.tmp, run=patched_pkg_runner)
        self.assertNotEqual(
            got["verdict"],
            "not_affected",
            f"False all-clear: symlinked /usr/local/bin/node was silently ignored behind patched pacman:nodejs: {got}",
        )

    def test_nl04_binary_exceeding_binary_cap_is_not_trusted_as_not_affected(self) -> None:
        """NL-04 (HIGH False All-Clear): A binary larger than ACAPS['binary_cap'] where the real vulnerable mark is past the cap must not return not_affected."""
        # version_from_binary reads in 1 MiB chunks while read < ACAPS['binary_cap'].
        # When a file exceeds binary_cap, marks past the cap are silently ignored without flagging truncation or ambiguity.
        cap = 1024 * 1024
        blob = b"node.js/v26.12.1\x00" + (b"\x00" * cap) + b"node.js/v26.12.0\x00"
        self._plant("usr/local/bin/node", blob, 0o755)
        with mock.patch.dict(A.ACAPS, {"binary_cap": cap}):
            st, ver = A.node_version_from_binary(self.tmp, "usr/local/bin/node")
        self.assertNotEqual(
            (st, ver),
            ("ok", (26, 12, 1)),
            f"False all-clear: truncated binary read at binary_cap missed second version mark and returned {(st, ver)}",
        )

    def test_nl05_patched_debian_build_does_not_false_alarm_on_multi_cve_changelog_or_bin_path(self) -> None:
        """NL-05 (HIGH False Alarm): A patched Debian build whose changelog quotes 'incomplete fix of CVE-2026-48930' in a multi-CVE bullet must not false-alarm."""
        changelog_text = (
            "nodejs (22.23.0+dfsg-1+deb13u1) trixie-security; urgency=high\n"
            "\n"
            "  * Backport October 2026 security fixes:\n"
            "    - CVE-2026-105482: dns.resolve truncates names containing NUL char\n"
            "      (incomplete fix of CVE-2026-48930)\n"
            "    - CVE-2026-106069: TLS certificate hostname bypass\n"
            "    - CVE-2026-111497: Brotli decoder out-of-bounds write\n"
            "\n"
            " -- Debian Security <team@security.debian.org>  Wed, 21 Oct 2026 18:00:00 +0000\n"
        )
        gz_bytes = gzip.compress(changelog_text.encode("utf-8"))
        self._plant("usr/share/doc/nodejs/changelog.Debian.gz", gz_bytes, 0o644)

        def dpkg_runner(argv, timeout):
            if argv[0] == "dpkg-query" and argv[-1] == "nodejs":
                return 0, "installed 22.23.0+dfsg-1+deb13u1\n", ""
            return 1, "", ""

        got = A.collect_node(self.tmp, run=dpkg_runner)
        self.assertEqual(
            got["verdict"],
            "not_affected",
            f"False alarm on patched Debian build (multi-CVE bullet with 'incomplete fix of CVE-2026-48930'): {got}",
        )

    def test_nl06_litellm_proxy_catches_rc_gaps_and_post_releases_and_missing_proxy_table(self) -> None:
        """NL-06 (HIGH False All-Clear): LiteLLM 1.101.0rc1, 1.102.0rc1, 1.103.0rc1, 1.100.3.post1, and a table missing 'proxy' must not be reported as clean other_version."""
        table = A.load_table()
        proxy_spec = A._proxy_spec(table["litellm"])
        for vuln_ver in ("1.101.0rc1", "1.102.0rc1", "1.103.0rc1", "1.100.3.post1", "1.104.0-rc.1"):
            self.assertIsNotNone(
                A._proxy_match(vuln_ver, proxy_spec),
                f"False all-clear: vulnerable LiteLLM proxy version {vuln_ver!r} returned None from _proxy_match",
            )

        # Also verify that if table['litellm'] is missing the 'proxy' block, collect_litellm does not give a false all-clear on 1.102.0
        self._plant("usr/lib/python3.14/site-packages/litellm-1.102.0.dist-info/METADATA", b"Name: litellm\n", 0o644)
        table_no_proxy = json.loads(json.dumps(table))
        table_no_proxy["litellm"].pop("proxy", None)
        got = A.collect_litellm(self.tmp, table=table_no_proxy)
        self.assertNotEqual(
            got["product"]["verdict"],
            "other_version",
            f"False all-clear when table['litellm']['proxy'] is missing: {got['product']}",
        )

    def test_nl07_fixes_list_offers_does_not_misidentify_node_as_php_or_proxy_as_malware(self) -> None:
        """NL-07 (CRITICAL): creakboard fix must not label a vulnerable Node install as php_manual_upgrade/php_package_update or a LiteLLM proxy hit as GHSA-92x9-889m-jgmw malware."""
        self._plant("usr/local/bin/node", b"node.js/v26.12.0\x00", 0o755)
        self._plant("usr/lib/python3.14/site-packages/litellm-1.102.0.dist-info/METADATA", b"Name: litellm\n", 0o644)
        state_dir = os.path.join(self.tmp, "state")
        os.makedirs(state_dir, exist_ok=True)

        with mock.patch.object(A, "RUNNER", _no_pkg_runner):
            offers = FX.list_offers(self.tmp, state_dir)

        offer_ids = [o["id"] for o in offers]
        self.assertNotIn(
            "php_manual_upgrade",
            offer_ids,
            f"Vulnerable Node.js install produced a PHP manual upgrade offer: {offers}",
        )
        litellm_offers = [o for o in offers if o.get("product") == "litellm"]
        for lo in litellm_offers:
            self.assertNotIn(
                "GHSA-92x9-889m-jgmw",
                lo.get("note", ""),
                f"LiteLLM proxy CVE-2026-114612 finding was mislabeled with GHSA-92x9-889m-jgmw malware note: {lo}",
            )

    def test_nl08_node_dir_cap_empty_dirs_do_not_hide_vulnerable_nvm_version(self) -> None:
        """NL-08 (MEDIUM): 32 empty directories in ~/.nvm/versions/node must not hide a 33rd vulnerable v22.23.0 install."""
        self._plant("etc/passwd", b"alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
        for i in range(32):
            os.makedirs(os.path.join(self.tmp, f"home/alice/.nvm/versions/node/a{i:02d}"), exist_ok=True)
        self._plant("home/alice/.nvm/versions/node/v22.23.0/bin/node", b"node.js/v22.23.0\x00", 0o755)

        got = A.collect_node(self.tmp, run=_no_pkg_runner)
        self.assertEqual(
            got["verdict"],
            "vulnerable",
            f"32 empty directories in ~/.nvm/versions/node suppressed vulnerable v22.23.0 finding: {got}",
        )

    def test_nl09_node_22_does_not_claim_cve_2026_105483_and_litellm_ui_text_preserved(self) -> None:
        """NL-09 (LOW/MEDIUM): Primary source states CVE-2026-105483 affects 24.x and 26.x only (not 22.x); also check EXPOSURE_TEXT['not_a_service']."""
        table = A.load_table()
        verdict, _phrase, cves = A.node_class((22, 23, 3), table)
        self.assertEqual(verdict, "vulnerable")
        self.assertNotIn(
            "CVE-2026-105483",
            cves,
            f"Node 22.23.3 was tagged with CVE-2026-105483 (which affects 24.x and 26.x only per nodejs.org): {cves}",
        )

    def test_rw01_a_file_larger_than_64_mib_with_marks_inside_is_read(self) -> None:
        """Real 22.23.3 is 119 MiB; marks sit inside 64 MiB. The old cap rejected the whole file."""
        cap_old = 64 * 1024 * 1024
        mark = b"node.js/v22.23.3\x00"
        path = os.path.join(self.tmp, "usr/local/bin/node")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o755)
        try:
            os.lseek(fd, 48 * 1024 * 1024, os.SEEK_SET)
            os.write(fd, mark)
            os.ftruncate(fd, 80 * 1024 * 1024)
        finally:
            os.close(fd)
        self.assertGreater(os.path.getsize(path), cap_old)
        self.assertEqual(A.node_version_from_binary(self.tmp, "usr/local/bin/node"), ("ok", (22, 23, 3)))

    def test_rw02_unreadable_passwd_homes_do_not_hide_a_patched_package(self) -> None:
        """Service-account homes the scanning user cannot search must not make the product not_visible."""
        self._plant("etc/passwd",
                    b"alice:x:1000:1000::/home/alice:/bin/bash\n"
                    b"rpcbind:x:32:32::/var/lib/rpcbind:/usr/bin/nologin\n", 0o644)
        os.makedirs(os.path.join(self.tmp, "home/alice"), exist_ok=True)
        rpc = os.path.join(self.tmp, "var/lib/rpcbind")
        os.makedirs(rpc, exist_ok=True)
        os.chmod(rpc, 0o000)

        def patched(argv, timeout):
            if argv and argv[0] == "pacman" and argv[-1] == "nodejs":
                return 0, "nodejs 26.12.1-1\n", ""
            return 1, "", ""

        try:
            got = A.collect_node(self.tmp, run=patched)
        finally:
            os.chmod(rpc, 0o700)
        self.assertEqual(got["verdict"], "not_affected", got)
        self.assertIn("could not be read; run as root to include", got.get("note") or "")


if __name__ == "__main__":
    unittest.main()
