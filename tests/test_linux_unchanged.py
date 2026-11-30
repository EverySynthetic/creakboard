"""Ordinary Linux behavior on this branch must match release-0.5.4 (f1c309c) unless a test names the change.

RA-02, RA-04 and RA-05 each record what Linux did after the Windows CW fix (the regression)
and what it does now (restored, or a named fail-closed exception).
"""
from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RELEASE_054 = "f1c309c"
MAIN_053 = "5cc05c9"
sys.path.insert(0, str(REPO / "src"))

from sentinel_watch import agent_collectors as ac
from sentinel_watch import collectors
from sentinel_watch import common

LINUX_REDACT = (
    "/usr/bin/gnome-keyring-daemon start",
    "node server.js --bypass fast",
    "/opt/passwd-sync run now",
    "tool --keyfile /home/u/k.pem",
    "tool --keyboard qwerty",
    "tool /key abc",
    "echo password hunter2",
    "/usr/bin/passwd -S",
    "x --password hunter2 TOKEN=abc /usr/bin/passwd -S --user=bob",
    "curl --header Authorization:x",
    "app --api-token=zzz --secret yyy",
    "svc.exe --api_key UnderscoreSecret88 --user bob",
)

POSIX_JOINS = (
    ("home/u", "a:b/c"),
    ("home/u", "\\foo"),
    ("home/dev/wt", "../wt.git"),
    ("home/dev", "../../../outside"),
    ("home/dev", "/tmp/x"),
    ("home/dev", "~/.secret"),
    ("home/u", "bin/foo"),
)

KEY = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHdhc2hlcmV2ZXJ5dGhpbmdkdW1teWtleWZvcnRlc3Q attacker@evil"


def _load(commit, prefix):
    blob = subprocess.check_output(
        ["git", "archive", f"--prefix={prefix}/", f"{commit}:src/sentinel_watch"],
        cwd=REPO,
    )
    dest = Path(tempfile.mkdtemp(prefix=prefix + "-"))
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tar:
        tar.extractall(dest)
    sys.path.insert(0, str(dest))
    ac = __import__(f"{prefix}.agent_collectors", fromlist=["agent_collectors"])
    cm = __import__(f"{prefix}.common", fromlist=["common"])
    col = __import__(f"{prefix}.collectors", fromlist=["collectors"])
    return ac, cm, col


def _have_release_054():
    """This public repo starts at 0.6.8, so release-0.5.4 is not in its history; the comparison runs in the maintainers' repo."""
    return subprocess.run(["git", "cat-file", "-e", RELEASE_054 + "^{commit}"], cwd=os.path.dirname(os.path.abspath(__file__)),
                          capture_output=True).returncode == 0


@unittest.skipUnless(_have_release_054(), "needs release-0.5.4 in git history (maintainers' repo only)")
class TestLinuxUnchangedVsRelease054(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rac, cls.rcm, cls.rcol = _load(RELEASE_054, "rel054_sentinel_watch")
        cls.mac, cls.mcm, cls.mcol = _load(MAIN_053, "main_sentinel_watch")

    def test_redact_text_matches_release_054_on_ordinary_linux_lines(self):
        for s in LINUX_REDACT:
            self.assertEqual(ac.redact_text(s), self.rac.redact_text(s), s)

    def test_rel_join_matches_release_054_on_posix_names(self):
        for base, target in POSIX_JOINS:
            self.assertEqual(common.rel_join(base, target), self.rcm.rel_join(base, target), target)

    def test_planted_utf16_bom_authorized_keys_matches_release_054(self):
        """RA-02 restored: a UTF-8 key after a planted FF FE line is visible, same as 0.5.4's UTF-8 replace decode."""
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "etc"))
        os.makedirs(os.path.join(root, "home", "u", ".ssh"))
        with open(os.path.join(root, "etc", "passwd"), "w") as fh:
            fh.write("u:x:1000:1000::/home/u:/bin/bash\n")
        with open(os.path.join(root, "home", "u", ".ssh", "authorized_keys"), "wb") as fh:
            fh.write(b"\xff\xfe\n" + KEY + b"\n")
        n_now = len([k for k in collectors.ssh(root) if k.get("kind") == "ssh_key"])
        n_054 = len([k for k in self.rcol.ssh(root) if k.get("kind") == "ssh_key"])
        self.assertEqual(n_now, 1)
        self.assertEqual(n_now, n_054)

    def test_api_key_underscore_matches_release_054_and_differs_from_0_5_3(self):
        """redact-fix / CW-10: --api_key with a space is redacted on 0.5.4 and here; main 5cc05c9 left it visible."""
        s = "svc.exe --api_key UnderscoreSecret88 --user bob"
        self.assertEqual(ac.redact_text(s), self.rac.redact_text(s))
        self.assertNotEqual(ac.redact_text(s), self.mac.redact_text(s))
        self.assertIn("--api_key <redacted>", ac.redact_text(s))

    def test_windows_slash_key_is_unchanged_on_linux_redact_text(self):
        """RA-04 restored: Linux redact_text does not apply Windows /key. winwatch uses redact_windows_text."""
        s = "tool /key abc"
        self.assertEqual(ac.redact_text(s), s)
        self.assertEqual(ac.redact_text(s), self.rac.redact_text(s))
        self.assertEqual(ac.redact_windows_text(s), "tool /key <redacted>")


class TestLinuxBeforeAndAfter(unittest.TestCase):
    """What Linux did after the Windows CW commits (the bug) vs what it does now."""

    def test_ra02_naive_utf16_bom_hid_the_key_the_guard_does_not(self):
        data = b"\xff\xfe\n" + KEY + b"\n"
        naive = data.decode("utf-16-le", "replace")
        self.assertNotIn("ssh-ed25519", naive)
        self.assertIn("ssh-ed25519", common.decode_text(data, replace=True))
        self.assertFalse(common._looks_like_utf16(data))

    def test_ra04_widened_option_rewrote_linux_the_guard_does_not(self):
        flag_name = r"[a-z0-9_.-]*"
        qval = r'"(?:\\.|[^"\\])*"|\'[^\']*\'|\S+'
        old_kw = r"secret|token|passw|api[_.-]?key|auth|bearer|credential|private[_.-]?key|pwd|pass|key"
        old = re.compile(
            r"(?i)((?:--?|/)" + flag_name + r"(?:" + old_kw + r")" + flag_name + r")"
            r"(\s*[:=]\s*|\s+)(?!-)(" + qval + r")"
        )
        samples = (
            "/usr/bin/gnome-keyring-daemon start",
            "node server.js --bypass fast",
            "/opt/passwd-sync run now",
            "tool /key abc",
            "tool --keyfile /home/u/k.pem",
        )
        for s in samples:
            rewritten = old.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", s)
            self.assertNotEqual(rewritten, s, s)
            self.assertEqual(ac.redact_text(s), s, s)

    def test_ra05_colon_as_drive_dropped_posix_names_the_guard_does_not(self):
        def old_join(base, target):
            t = str(target).strip().strip('"')
            if not t or t.startswith("~") or t.startswith("/") or t.startswith("\\\\") or (
                len(t) >= 2 and t[1] == ":"
            ):
                return None
            parts = [p for p in str(base).split("/") if p and p != "."]
            for p in t.replace("\\", "/").split("/"):
                if p in ("", "."):
                    continue
                if p == "..":
                    if not parts:
                        return None
                    parts.pop()
                    continue
                parts.append(p)
            return "/".join(parts)

        self.assertIsNone(old_join("home/u", "a:b/c"))
        self.assertEqual(common.rel_join("home/u", "a:b/c"), "home/u/a:b/c")
        self.assertEqual(common.rel_join("home/u", "\\foo"), "home/u/foo")
        self.assertIsNone(common.rel_join("home/u", "C:\\Windows\\foo"))
        self.assertIsNone(common.rel_join("home/u", "C:/Windows/foo"))

    def test_ra05_drive_letter_path_is_refused_on_purpose(self):
        """Fail-closed: X:\\ and X:/ look like Windows drives. 0.5.4 joined them as POSIX names."""
        self.assertIsNone(common.rel_join("home/u", "C:/Windows/foo"))
        self.assertIsNone(common.rel_join("home/u", r"C:\Windows\foo"))


if __name__ == "__main__":
    unittest.main()
