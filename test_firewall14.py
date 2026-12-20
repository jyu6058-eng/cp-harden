"""Run next to the assembled harden14.py. All kernel and filesystem changes are simulated."""
import os
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import harden14 as backend


class FirewallChecks(unittest.TestCase):
    def setUp(self):
        self.files, self.errors, self.actions, self.log = {}, [], [], []
        self.live = ""
        self.forward = "0"
        self.failure = None
        self.sockets = (
            'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=87,fd=3))\n'
            'tcp LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=91,fd=5))\n'
            'tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:(("mysqld",pid=90,fd=2))\n'
        )
        self.ctx = SimpleNamespace(mode="apply", remote=False, services={"ssh", "nginx"},
                                   firewall=True, state={}, exec=self.command, save=lambda: None,
                                   log=self.log.append, error=self.errors.append)
        self.patches = [
            patch.object(backend, "_fw_local", lambda c: None),
            patch.object(backend, "_fw_parent", lambda p: None),
            patch.object(backend, "_fw_write", self.write),
            patch.object(Path, "read_text", lambda p: self.forward),
            patch.object(Path, "exists", lambda p: False),
            patch.object(os.path, "lexists", lambda p: False),
            patch.object(Path, "lstat", lambda p: self.metadata(p)),
            patch.object(Path, "read_bytes", lambda p: self.files[p].encode()),
            patch.object(Path, "unlink", lambda p: self.files.pop(p)),
            patch.object(os, "readlink", lambda p: self.files[p]),
        ]
        for mock in self.patches:
            mock.start()
            self.addCleanup(mock.stop)

    def write(self, kind, path, content):
        self.assertNotIn(path, self.files)
        self.files[path] = content

    def metadata(self, path):
        if path not in self.files:
            raise FileNotFoundError()
        mode = stat.S_IFLNK if path == backend._FW_LINK else stat.S_IFREG | 0o600
        return SimpleNamespace(st_uid=0, st_mode=mode, st_nlink=1, st_size=len(self.files[path]))

    def command(self, argv):
        self.assertIsInstance(argv, list)
        program, *args = argv
        if program == backend._FW_SS:
            out = self.sockets
        elif program == backend._FW_SYSTEM:
            out = "nftables.service disabled disabled\n"
        elif program == backend._FW_NFT:
            if args[0] == self.failure:
                return subprocess.CompletedProcess(argv, 1, "", "simulated failure")
            if args == ["list", "tables"]:
                out = "table inet cp_audit_input" if self.live else ""
            elif args[0] == "--check":
                out = ""
            elif args[0] == "-f":
                self.actions.append("apply")
                self.live = self.files[backend._FW_FILE]
                out = ""
            elif args[0] == "--numeric":
                out = self.live
            elif args == ["delete", "table", "inet", "cp_audit_input"]:
                self.actions.append("delete")
                self.live = out = ""
            else:
                self.failUnexpected(argv)
        else:
            self.failUnexpected(argv)
        return subprocess.CompletedProcess(argv, 0, out, "")

    def failUnexpected(self, argv):
        raise AssertionError(str(argv))

    def test_preview_apply_repeat_undo(self):
        self.ctx.mode = "preview"
        backend.firewall(self.ctx)
        self.assertFalse(self.files or self.actions or self.ctx.state)
        self.ctx.mode = "apply"
        backend.firewall(self.ctx)
        self.assertFalse(self.errors)
        self.assertIn("tcp dport { 443, 2222 }", self.live)
        self.assertIn("policy drop", self.live)
        self.assertIn("ct state established,related", self.live)
        self.assertNotIn("3306", self.live)
        self.assertNotIn("output", self.live)
        self.assertNotIn("flush", self.live)
        self.assertEqual(len(self.files), 3)
        backend.firewall(self.ctx)
        self.assertEqual(self.actions, ["apply"])
        self.ctx.mode = "undo"
        self.ctx.firewall = False
        backend.firewall(self.ctx)
        self.assertEqual(self.actions, ["apply", "delete"])
        self.assertFalse(self.errors or self.files or self.ctx.state or self.live)

    def test_preflight_and_apply_failure_clean_up(self):
        for failure in ("--check", "-f"):
            self.failure = failure
            backend.firewall(self.ctx)
            self.assertFalse(self.files or self.actions or self.ctx.state or self.live)
        self.assertEqual(len(self.errors), 2)

    def test_interrupted_verification_does_not_delete_unknown_policy(self):
        self.failure = "--numeric"
        backend.firewall(self.ctx)
        self.assertTrue(self.ctx.state["firewall"]["pending"])
        self.ctx.mode = "undo"
        backend.firewall(self.ctx)
        self.assertEqual(len(self.errors), 2)
        self.assertEqual(self.actions, ["apply"])
        self.assertEqual(len(self.files), 3)

    def test_tamper_protects_undo(self):
        backend.firewall(self.ctx)
        self.ctx.mode = "undo"
        original = self.live
        self.live += "\nchanged"
        backend.firewall(self.ctx)
        self.live = original
        self.files[backend._FW_FILE] += "changed"
        backend.firewall(self.ctx)
        self.assertEqual(len(self.errors), 2)
        self.assertEqual(self.actions, ["apply"])
        self.assertEqual(len(self.files), 3)

    def test_conflicts_and_missing_services(self):
        self.live = "existing table"
        backend.firewall(self.ctx)
        self.live, self.forward = "", "1"
        backend.firewall(self.ctx)
        self.forward = "0"
        self.ctx.services = {"unknown"}
        backend.firewall(self.ctx)
        self.ctx.services = {"ssh", "postgresql"}
        backend.firewall(self.ctx)
        self.ctx.services = {"ssh", "nginx"}
        self.sockets = self.sockets.replace(":443", ":12000")
        backend.firewall(self.ctx)
        self.assertEqual(len(self.errors), 5)
        self.assertFalse(self.actions or self.files)

    def test_remote_session_and_default_opt_out(self):
        self.patches[0].stop()
        self.ctx.remote = True
        self.ctx.firewall = False
        backend.firewall(self.ctx)
        self.assertFalse(self.errors)
        self.ctx.firewall = True
        backend.firewall(self.ctx)
        self.assertEqual(len(self.errors), 1)
        self.assertFalse(self.actions or self.files)


if __name__ == "__main__":
    unittest.main()
