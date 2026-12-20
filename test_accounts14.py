"""Mocked Linux account-policy checks. No system databases or programs are used."""
import copy
import json
import unittest
from unittest.mock import patch

import harden14 as backend


class Context:
    mode = "apply"
    accounts = True
    services = {"nginx"}
    users = {"worker"}
    admins = {"keeper"}
    deny_users = set()

    def __init__(self):
        self.state, self.errors, self.messages, self.saved = {}, [], [], []

    def log(self, message):
        self.messages.append(message)

    def error(self, message):
        self.errors.append(message)

    def save(self):
        self.saved.append(copy.deepcopy(self.state))


class AccountPolicy(unittest.TestCase):
    def setUp(self):
        self.ctx = Context()
        self.db = ({}, {}, {"sudo": ["sudo", "x", "27", "keeper,worker"]},
                   {"sudo": ["sudo", "!", "", "keeper,worker"]})
        for uid, name in enumerate(("keeper", "worker", "outsider", "caller", "nginx"), 1100):
            self.db[0][name] = [name, "x", str(uid), str(uid), "", "/home/" + name, "/bin/bash"]
            self.db[1][name] = [name, "$6$fixture$PRIVATE_MARKER", "19000", "", "99999", "", "", "", ""]
        self.db[0]["root"] = ["root", "x", "0", "0", "", "/root", "/bin/bash"]
        self.db[0]["daemon"] = ["daemon", "x", "107", "107", "", "/home/daemon", "/bin/bash"]
        self.calls, self.active = [], {"caller"}
        self.grant, self.write = "(ALL : ALL) ALL", True
        self.patch("_acct_db", side_effect=lambda: copy.deepcopy(self.db))
        self.patch("_acct_active", side_effect=lambda ctx, users: self.active)
        self.patch("_acct_exec", side_effect=self.command)
        self.services = set()
        self.patch("_acct_service_users", return_value=self.services)
        for func, fake in (("access", lambda *a: True), ("lstat", self.meta)):
            p = patch.object(backend.os, func, side_effect=fake)
            p.start()
            self.addCleanup(p.stop)

    def patch(self, name, **kw):
        p = patch.object(backend, name, **kw)
        p.start()
        self.addCleanup(p.stop)

    def meta(self, path):
        from types import SimpleNamespace
        uid = 0 if path == "/home" else int(self.db[0][path.split("/")[-1]][2])
        return SimpleNamespace(st_mode=0o40755, st_uid=uid)

    def command(self, ctx, args):
        from types import SimpleNamespace
        result = SimpleNamespace(returncode=0, stdout=self.grant, stderr="PRIVATE_MARKER")
        if args[0] == "/usr/bin/sudo":
            self.assertEqual(args[1:], ["-n", "-l", "-U", "keeper"])
            return result
        self.assertEqual(ctx.mode, "undo" if args[1] in ("-a", "-U") else "apply")
        self.assertTrue(ctx.saved)
        self.calls.append(args)
        if not self.write:
            return result
        if args[0] == "/usr/bin/gpasswd":
            self.assertEqual(args[3], "sudo")
            for index in (2, 3):
                members = set(self.db[index]["sudo"][3].split(","))
                if args[1] == "-a":
                    members.add(args[2])
                else:
                    members.remove(args[2])
                self.db[index]["sudo"][3] = ",".join(sorted(members))
        else:
            self.assertEqual(args[0], "/usr/sbin/usermod")
            auth = self.db[1][args[-1]]
            if args[1] == "-L":
                self.assertEqual(args[2:4], ["-e", "1970-01-02"])
                auth[1], auth[7] = "!" + auth[1], "1"
            else:
                self.assertEqual(args[1:4], ["-U", "-e", ""])
                auth[1], auth[7] = auth[1][1:], ""
        return result

    def test_preview(self):
        self.ctx.mode = "preview"
        backend.accounts(self.ctx)
        self.assertFalse(self.ctx.errors or self.calls or self.ctx.saved)
        self.assertIn("outsider", str(self.ctx.messages))

    def test_apply_idempotence_and_reversible_journal(self):
        original = copy.deepcopy(self.db)
        backend.accounts(self.ctx)
        backend.accounts(self.ctx)
        self.assertFalse(self.ctx.errors)
        self.assertEqual([cmd[1] for cmd in self.calls], ["-L", "-d"])
        self.assertEqual(self.db[1]["outsider"][7], "1")
        self.assertEqual(self.db[2]["sudo"][3], "keeper")
        self.assertNotIn("PRIVATE_MARKER", json.dumps(vars(self.ctx)))
        self.ctx.mode, self.ctx.accounts = "undo", False
        backend.accounts(self.ctx)
        backend.accounts(self.ctx)
        self.assertEqual(self.db, original)
        self.assertEqual([cmd[1] for cmd in self.calls], ["-L", "-d", "-a", "-U"])
        self.assertFalse(self.ctx.errors)

    def test_no_implicit_changes(self):
        self.ctx.accounts = False
        backend.accounts(self.ctx)
        self.assertFalse(self.calls or self.ctx.saved)

    def test_invalid_roster(self):
        for users, admins in ((set(), {"keeper"}), ({"worker"}, set()), ({"worker", "absent"}, {"keeper"})):
            self.ctx = Context()
            self.ctx.users, self.ctx.admins = users, admins
            backend.accounts(self.ctx)
            self.assertTrue(self.ctx.errors)
            self.assertFalse(self.calls)

    def test_no_viable_admin(self):
        self.grant = "(ALL) /usr/bin/id"
        backend.accounts(self.ctx)
        self.assertTrue(self.ctx.errors)
        self.grant = "(ALL) ALL"
        self.db[1]["keeper"][1] = "!"
        backend.accounts(self.ctx)
        self.assertFalse(self.calls)

    def test_denylist_cannot_override_roster(self):
        self.ctx.deny_users = {"keeper"}
        backend.accounts(self.ctx)
        self.assertTrue(self.ctx.errors)
        self.assertFalse(self.calls)
        self.ctx.deny_users = {"caller"}
        backend.accounts(self.ctx)
        self.assertEqual([cmd[1] for cmd in self.calls], ["-d"])

    def test_active_and_primary_admin_protected(self):
        self.active.add("outsider")
        self.db[0]["worker"][3] = "27"
        backend.accounts(self.ctx)
        self.assertFalse(self.calls)

    def test_stopped_service_account_is_protected(self):
        self.services.add("outsider")
        backend.accounts(self.ctx)
        self.assertEqual([cmd[1] for cmd in self.calls], ["-d"])

    def test_undo_refuses_credential_and_group_drift(self):
        backend.accounts(self.ctx)
        self.db[1]["outsider"][1] = "!unrelated"
        self.db[2]["sudo"][3] += ",caller"
        self.ctx.mode = "undo"
        backend.accounts(self.ctx)
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(self.ctx.errors)

    def test_command_exit_is_not_verification(self):
        self.write = False
        backend.accounts(self.ctx)
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(self.ctx.errors)
        self.assertEqual(self.ctx.state["accounts"][0]["status"], "pending")


if __name__ == "__main__":
    unittest.main(verbosity=2)
