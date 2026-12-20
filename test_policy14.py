import unittest
import os, re, sys, json, tempfile, contextlib, io
from pathlib import Path
from unittest.mock import patch
import harden14 as h

class Policy(unittest.TestCase):
    def test_aging(self):
        data="# baseline\nUMASK 022\nPASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 7\n"
        expected="# baseline\nUMASK 027\nPASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 14\n"
        self.assertEqual(h.login_policy(data),expected)
        self.assertEqual(h.login_policy(expected),expected)
        strong="UMASK 077\nPASS_MAX_DAYS 60\nPASS_MIN_DAYS 10\nPASS_WARN_AGE 21\n"
        self.assertEqual(h.login_policy(strong),strong)
        with self.assertRaises(ValueError):
            h.login_policy("PASS_MIN_DAYS 100\n")
        with self.assertRaises(ValueError):
            h.login_policy(data+data)
    def test_pam_preserve_comments_and_auth_order(self):
        original="# auth optional pam_unix.so nullok\nauth [success=1 default=ignore] pam_unix.so nullok_secure try_first_pass\nauth required pam_deny.so\n"
        self.assertEqual(h.pam_tighten(original,"auth"),original.replace(" nullok_secure",""))
        orig="password requisite pam_unix.so obscure nullok remember=2\n"
        tightened=h.pam_tighten(orig,"password")
        self.assertEqual(tightened,"password requisite pam_unix.so obscure remember=5\n")
        self.assertEqual(h.pam_tighten(tightened,"password"),tightened)
        with self.assertRaises(ValueError):
            h.pam_tighten(orig+orig,"password")
    def test_quality(self):
        before="minlen = 18\ndcredit = -2\nmaxrepeat = 1\n"
        updated=h.quality_policy(before)
        self.assertTrue(updated.startswith(before))
        self.assertIn("enforce_for_root",updated)
        self.assertIn("ocredit = -1",updated)
        self.assertEqual(h.quality_policy(updated),updated)
    def test_ssh_no_relaxation(self):
        original="MaxAuthTries 2\nPort 2222\nMatch User jane\n    X11Forwarding no\n"
        new=h.ssh_policy(original)
        self.assertTrue(new.endswith(original))
        self.assertIn("maxauthtries 2",new)
        self.assertIn("permitemptypasswords no",new)
        self.assertEqual(h.ssh_policy(new),new)
    def test_nginx_and_apache(self):
        original="events {}\nhttp {\n    # server_tokens on;\n    server_tokens on;\n}\n"
        self.assertEqual(h.nginx_policy(original),original.replace("    server_tokens on","    server_tokens off"))
        apache=h.apache_policy("ServerTokens Full\nTraceEnable on\n")
        self.assertIn("ServerTokens Prod",apache)
        self.assertIn("TraceEnable Off",apache)
        self.assertEqual(h.apache_policy(apache),apache)
    def test_lightdm(self):
        self.assertEqual(h.lightdm("[Seat:*]\nautologin-user=user\nAllow-Guest=true\n"),
                         "[Seat:*]\nautologin-user=\nAllow-Guest=false\n")
    def test_never_overwrite_unmanaged_dropins(self):
        with self.assertRaises(ValueError):
            h.managed("existing local policy\n","new policy")
    def test_guided_needs_terminal(self):
        with patch.object(sys, "stdin",io.StringIO("")), self.assertRaises(ValueError):
            h.guided(None)

if __name__=="__main__":
    unittest.main()
