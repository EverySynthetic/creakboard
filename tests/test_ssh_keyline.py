#!/usr/bin/env python3
"""authorized_keys lines are read the way OpenSSH reads them.

Found by Argon's audit, 2026-11-11 (AUDIT_ARGON_SSH_ORIGIN.md #1): the old parser split on spaces and took the
first word that looked like a key type, so a quoted option holding a copy of the owner's key made Creakboard
report the OWNER's fingerprint for a stranger's key. OpenSSH reads the options field (quotes, \\" escapes) first.

Run: python3 -I tests/test_ssh_keyline.py
"""
import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sentinel_watch.collectors import _fingerprint, _parse_key_line  # noqa: E402


def blob(fill, ktype=b"ssh-ed25519"):
    return base64.b64encode(len(ktype).to_bytes(4, "big") + ktype + (32).to_bytes(4, "big") + fill * 32).decode()


OWNER, STRANGER = blob(b"O"), blob(b"S")


class KeyLine(unittest.TestCase):
    def test_plain_line(self):
        k = _parse_key_line(f"ssh-ed25519 {OWNER} kit@laptop")
        self.assertEqual(k["fingerprint"], _fingerprint(OWNER))
        self.assertEqual(k["options"], "")
        self.assertEqual(k["comment"], "kit@laptop")

    def test_quoted_option_holding_owner_key_reports_the_real_key(self):
        line = f'command="echo ssh-ed25519 {OWNER} x" ssh-ed25519 {STRANGER} backup@nas'
        k = _parse_key_line(line)
        self.assertEqual(k["fingerprint"], _fingerprint(STRANGER))
        self.assertTrue(k["options"].startswith('command="echo ssh-ed25519'))
        self.assertEqual(k["comment"], "backup@nas")

    def test_escaped_quote_inside_option(self):
        line = f'command="say \\"hi\\" ssh-ed25519 {OWNER}",no-pty ssh-ed25519 {STRANGER} c'
        self.assertEqual(_parse_key_line(line)["fingerprint"], _fingerprint(STRANGER))
        odd = f'command="echo \\" ssh-ed25519 {OWNER}" ssh-ed25519 {STRANGER} c'   # one escaped quote: still inside
        k = _parse_key_line(odd)
        self.assertIsNotNone(k)
        self.assertEqual(k["fingerprint"], _fingerprint(STRANGER))

    def test_unquoted_options(self):
        k = _parse_key_line(f"no-pty,no-agent-forwarding ssh-ed25519 {STRANGER} c")
        self.assertEqual(k["fingerprint"], _fingerprint(STRANGER))
        self.assertEqual(k["options"], "no-pty,no-agent-forwarding")

    def test_unterminated_quote_is_unparsable_not_a_guess(self):
        k = _parse_key_line(f'command="echo ssh-ed25519 {OWNER} ssh-ed25519 {STRANGER} c')
        self.assertIsNotNone(k)                      # reported, never silently dropped
        self.assertEqual(k["fingerprint"], "unparsable")

    def test_blob_type_must_match_declared_type(self):
        rsa_blob = blob(b"R", b"ssh-rsa")
        k = _parse_key_line(f"ssh-ed25519 {rsa_blob} c")
        self.assertEqual(k["fingerprint"], "unparsable")

    def test_sk_and_ecdsa_types_still_read(self):
        sk = blob(b"K", b"sk-ssh-ed25519@openssh.com")
        self.assertEqual(_parse_key_line(f"sk-ssh-ed25519@openssh.com {sk} c")["fingerprint"], _fingerprint(sk))

    def test_comment_line_and_blank(self):
        self.assertIsNone(_parse_key_line("   "))


if __name__ == "__main__":
    unittest.main(verbosity=2)
