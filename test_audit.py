"""Run with python3 -IB test_audit.py beside cp-audit.sh. No root or network needed."""

import base64
import contextlib
import io
import json
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch

module = runpy.run_path(str(Path(__file__).with_name("cp-audit.sh")))
Audit, Local, options = (module[k] for k in ("Audit", "Local", "get_options"))


class Sandbox(Local):
    """Simulated POSIX metadata, including on Windows. No real privilege bits are set."""

    def __init__(self, root):
        super().__init__(root)
        self.override = {}

    def info(self, path):
        m = super().info(path)
        plain = 0o755 if stat.S_ISDIR(m.mode) else 0o644
        return m._replace(mode=stat.S_IFMT(m.mode) | self.override.get(path, plain), uid=0, gid=0)


class Practice(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.folder = Path(d.name)
        self.fs = Sandbox(d.name)
        self.put("/etc/os-release", "ID=debian\nVERSION_CODENAME=bookworm")
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\namy:x:1000:20::/home/amy:/bin/sh\n")
        self.put("/etc/group", "sudo:x:20:\nshadow:x:42:\n")
        self.put("/etc/shadow", "root:!:::::::\namy:!:::::::\n", 0o600)

    def put(self, path, text, mode=0o644):
        p = self.folder / path.lstrip("/")
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_text(text, encoding="utf-8")
        self.fs.override[path] = mode
        return p

    def audit(self, *args):
        with patch("subprocess.run", side_effect=AssertionError("offline command")):
            self.obj = Audit(self.fs, options(list(args))).run()
        self.rows = self.obj.rows
        return {r["rule"] for r in self.rows}

    def test_missing_and_empty_are_distinct(self):
        self.put("/etc/shadow", "amy::::::::\n", 0o600)
        self.assertTrue({"EMPTY_PASSWORD", "MISSING_AUTH"} <= self.audit())
        self.assertEqual([r["detail"] for r in self.rows if r["rule"] == "EMPTY_PASSWORD"], ["amy"])

    def test_primary_group(self):
        admins = self.put("/admins", "amy\n")
        rules = self.audit("-a", str(admins), "-g", "sudo=amy")
        self.assertFalse({"UNLISTED", "MISSING"} & rules)

    def test_privileged_alias(self):
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\nRoot:x:0:0::/opt:/bin/sh")
        self.assertTrue({"CASE_COLLISION", "EXTRA_UID_ZERO", "DUPLICATE_UID"} <= self.audit())

    def test_freebsd_toor(self):
        self.put("/etc/passwd", "root:*:0:0::/root:/bin/sh\ntoor:*:0:0::/root:/bin/sh")
        self.put(
            "/etc/master.passwd", "root:*:0:0::0:0::/root:/bin/sh\ntoor:*:0:0::0:0::/root:/bin/sh", 0o600
        )
        self.assertIn("BSD_TOOR", self.audit())
        self.assertEqual(self.obj.os, "freebsd")
        self.assertNotIn("EXTRA_UID_ZERO", self.audit())
        self.put(
            "/etc/master.passwd", "root:*:0:0::0:0::/root:/bin/sh\ntoor::0:0::0:0::/root:/bin/sh", 0o600
        )
        self.assertIn("EXTRA_UID_ZERO", self.audit())

    def test_hidden_rule_and_redaction(self):
        self.put("/etc/sudoers.d/lab", "amy ALL=(ALL) NOPASSWD: /opt/do-not-echo")
        self.put("/etc/shadow", "root:secret-placeholder:::::::\namy:!:::::::", 0o600)
        self.assertIn("PASSWORDLESS_RULE", self.audit())
        for token in ["secret-placeholder", "do-not-echo"]:
            self.assertNotIn(token, json.dumps(self.rows))

    def test_deb822(self):
        f = "/etc/apt/sources.list.d/test.sources"
        text = "Types: deb\nURIs: https://example.invalid\nSuites: bookworm bookworm-security\n"
        self.put(f, text + "Enabled: no\n")
        self.assertIn("SECURITY_REPO", self.audit())
        self.put(f, text)
        self.assertNotIn("SECURITY_REPO", self.audit())

    def test_mint_base(self):
        self.put("/etc/os-release", "ID=linuxmint\nUBUNTU_CODENAME=jammy\nVERSION_CODENAME=vanessa")
        self.put("/etc/apt/sources.list", "deb https://example.invalid jammy-security main")
        self.assertNotIn("SECURITY_REPO", self.audit())

    def test_multi_port(self):
        self.put("/etc/ssh/sshd_config", "Port 22\nPort 2222\nPermitRootLogin no")
        self.put("/etc/ssh/sshd_config.d/test.conf", "PermitRootLogin yes")
        self.assertIn("SSH_TEXT", self.audit())
        self.assertEqual({r["detail"] for r in self.rows if r["rule"] == "SSH_PORT"}, {"22", "2222"})

    def test_shared_key(self):
        key = "ssh-ed25519 " + base64.b64encode(b"fake-key-for-test-only-1234567").decode()
        for home in ("/root", "/home/amy"):
            self.put(home + "/.ssh/authorized_keys", key + " " + home)
        self.assertIn("REUSED_LOGIN_KEY", self.audit())
        self.assertNotIn(key, json.dumps(self.rows))

    def test_startup_chain(self):
        self.put("/opt/lab/worker", "sample", 0o777)
        for tag in ("one", "two"):
            self.put("/etc/cron.d/" + tag, "@daily root /opt/lab/worker")
        self.assertTrue({"SHARED_STARTUP", "STARTUP_TRUST"} <= self.audit())

    def test_copied_shell_simulated(self):
        self.put("/bin/sh", "inert test string")
        self.put("/usr/local/bin/something", "inert test string", 0o4555)
        self.assertIn("SETUID_SHELL", self.audit())
        self.assertNotIn("SETUID_SHELL", self.audit("-f"))

    def test_package_mismatch(self):
        self.put("/usr/bin/sudo", "inert test string", 0o4755)
        self.put("/var/lib/dpkg/info/sudo.md5sums", "0" * 32 + "  usr/bin/sudo")
        self.assertIn("PACKAGE_MISMATCH", self.audit())

    def test_restrictive_mode_not_loosened(self):
        self.put("/etc/shadow", "root:!:::::::", 0o400)
        self.put("/etc/ssh/ssh_host_test_key", "placeholder", 0o640)
        self.audit()
        self.assertNotIn("/etc/shadow", self.obj.plan)
        self.assertEqual(self.obj.plan["/etc/ssh/ssh_host_test_key"]["new"], 0o600)

    def test_report_and_drift(self):
        self.put("/etc/hosts", "127.0.0.1 a")
        self.audit()
        previous = self.folder.parent / (self.folder.name + "-test.json")
        self.obj.a.json = str(previous)
        with contextlib.redirect_stdout(io.StringIO()):
            module["summary"](self.obj)
        self.addCleanup(previous.unlink)
        with self.assertRaises(FileExistsError):
            module["persist"](str(previous), {})
        self.put("/etc/hosts", "127.0.0.1 b")
        self.audit("--compare", str(previous))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            module["summary"](self.obj)
        self.assertIn("CONFIG changed  /etc/hosts", out.getvalue())

    def test_argument_guards(self):
        for argv in (
            ["--root", "/", "--apply"],
            ["--root", "/", "--undo", "test"],
            ["--kernel"],
            ["-c", "demo;false"],
        ):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                options(argv)


    def test_forwarding_is_review_only(self):
        self.put("/etc/sysctl.d/99-net.conf", "# net.ipv4.ip_forward=0\nnet.ipv4.ip_forward=1\n")
        self.put("/etc/ufw/sysctl.conf", "net/ipv6/conf/all/forwarding = 1 # verify role\n")
        self.assertIn("IP_FORWARD", self.audit("-f"))
        self.assertEqual(len([r for r in self.rows if r["rule"] == "IP_FORWARD"]), 2)
        self.assertFalse(any("forward" in item["sysctl"] for item in self.obj.kernel_plan))
        self.put("/etc/sysctl.d/99-net.conf", "net.ipv4.ip_forward=0\n")
        self.put("/etc/ufw/sysctl.conf", "# net/ipv6/conf/all/forwarding=1\n")
        self.assertNotIn("IP_FORWARD", self.audit())

    def test_web_root_and_token_disclosure(self):
        self.put("/etc/nginx/nginx.conf", "http { server_tokens on; root /srv/class; }")
        self.put("/srv/class/.env", "password=example-value-473")
        self.put("/var/www/html/config.php.bak", "example-value-473")
        self.assertTrue({"NGINX_TOKENS", "WEB_ENV", "WEB_BACKUP"} <= self.audit())
        self.assertNotIn("example-value-473", json.dumps(self.rows))
        self.put("/etc/nginx/nginx.conf", "# server_tokens on;\nserver_tokens off;")
        self.assertNotIn("NGINX_TOKENS", self.audit())

    def test_local_unit_summary_and_merged_usr(self):
        self.put("/var/lib/dpkg/info/pkg.list", "/lib/systemd/system/known.service\n")
        self.put("/usr/lib/systemd/system/known.service", "[Service]\nExecStart=/usr/bin/true")
        self.put("/etc/systemd/system/local.service",
                 "[Service]\nExecStart=-/opt/app --token example-value-474 https://example.invalid")
        self.assertTrue({"UNPACKAGED_UNIT", "UNIT_EXEC"} <= self.audit())
        unknown = [r["path"] for r in self.rows if r["rule"] == "UNPACKAGED_UNIT"]
        self.assertEqual(unknown, ["/etc/systemd/system/local.service"])
        details = next(r["detail"] for r in self.rows if r["rule"] == "UNIT_EXEC")
        self.assertIn("/opt/app", details)
        self.assertIn("credential", details)
        self.assertNotIn("example-value-474", json.dumps(self.rows))
        self.assertNotIn("example.invalid", details)

    def test_login_hook_and_hidden_schedule(self):
        self.put("/etc/cron.d/.placeholder", "ignored")
        self.put("/etc/cron.d/.unusual", "@daily root /opt/.private/utility\n")
        self.put("/etc/update-motd.d/99-extra", "#!/bin/sh\n/tmp/utility example-value-475\n", 0o755)
        self.assertTrue({"HIDDEN_CRON", "CRON_COMMAND", "MOTD_COMMAND"} <= self.audit())
        self.assertNotIn("example-value-475", json.dumps(self.rows))
        self.assertEqual([r["path"] for r in self.rows if r["rule"] == "HIDDEN_CRON"],
                         ["/etc/cron.d/.unusual"])

    def test_history_locations_only(self):
        p = "/home/amy/.bash_history"
        self.put(p, "echo ok\napp --password=example-value-476\napp --password=$PASS\n"
                    "mysql -uexample -pexample-value-477\n# APP_PASSWORD=example-value-478\n")
        self.assertIn("HISTORY_PASSWORD", self.audit())
        found = [r["path"] for r in self.rows if r["rule"] == "HISTORY_PASSWORD"]
        self.assertEqual(found, [p + ":2", p + ":4"])
        self.assertNotIn("example-value-", json.dumps(self.rows))
        self.assertNotIn(p, self.obj.fingerprints)

    def test_attribute_names_and_values_withheld(self):
        p = "/var/www/html/test.txt"
        self.put(p, "example")
        with patch.object(self.fs, "attrs", side_effect=lambda q: ["user.clue-example-value-479"] if q == p else []):
            self.assertIn("USER_XATTR", self.audit())
            self.assertNotIn("example-value-479", json.dumps(self.rows))
            self.assertNotIn("USER_XATTR", self.audit("-f"))


    def _mock_live_checks(self, reply, tamper=False):
        import subprocess
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\nmysql:x:108:108::/var/lib/mysql:/bin/false\n")
        for pkg, path in (("nftables", "usr/sbin/nft"), ("apt", "usr/bin/apt"),
                          ("mariadb-client-core", "usr/bin/mariadb")):
            self.put("/" + path, "changed" if tamper else "abc", 0o755)
            self.put("/var/lib/dpkg/info/" + pkg + ".md5sums", "900150983cd24fb0d6963f7d28e17f72  " + path)
        self.put("/var/lib/apt/lists/fixture_Packages.lz4", "inert")
        self.put("/run/mysqld/mysqld.sock", "inert")
        obj = Audit(self.fs, options(["-f"]))
        obj.live = True
        obj.count["packages"] = 23
        sock = "/run/mysqld/mysqld.sock"
        obj.cache[sock] = obj.info(sock)._replace(uid=108, mode=stat.S_IFSOCK | 0o777)
        calls = []

        def fake(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            if argv[0] == "/usr/bin/apt":
                self.assertEqual(list(argv[1:]), ["list", "--upgradable"])
                config = Path(kwargs["env"]["APT_CONFIG"]).read_text()
                self.assertIn("Dir::Etc::Parts", config)
                self.assertIn("Dir::Etc::Main", config)
                out = b"Listing...\nfoo/stable-security 2 amd64 [upgradable from: 1]\n"
            elif argv[0] == "/usr/sbin/nft":
                self.assertIn("list", argv)
                out = b'{"nftables":[{"chain":{"family":"inet","hook":"input","policy":"drop"}}]}'
            elif argv[0] == "/usr/bin/mariadb":
                self.assertEqual(argv[1], "--no-defaults")
                self.assertIn("--protocol=SOCKET", argv)
                self.assertIn("--skip-password", argv)
                self.assertIn("--local-infile=0", argv)
                self.assertNotIn("MYSQL_PWD", kwargs["env"])
                self.assertTrue(argv[-1].startswith("SELECT COUNT("))
                out = reply
            else:
                self.fail("Unexpected helper")
            return subprocess.CompletedProcess(argv, 0, out)

        fn = module["extra_live"]
        scratch = lambda: tempfile.TemporaryDirectory(dir=self.folder)
        with patch("os.geteuid", create=True, return_value=0), patch("subprocess.run", side_effect=fake), \
                patch.dict(fn.__globals__, {"private_workdir": scratch}):
            fn(obj)
        return obj, calls

    def test_live_local_counts_only(self):
        obj, calls = self._mock_live_checks(b"7\t1\t2\t1\n")
        self.assertEqual(len(calls), 3)
        self.assertEqual(obj.count["apt_pending"], 1)
        self.assertEqual({"IPv4", "IPv6"}, {r["path"] for r in obj.rows
                                             if r["rule"] == "FIREWALL" and "DROP" in r["detail"]})
        self.assertTrue({"MYSQL_ANONYMOUS", "MYSQL_REMOTE_ROOT", "MYSQL_EMPTY_AUTH"}
                        <= {r["rule"] for r in obj.rows})

    def test_live_fail_closed_on_client_drift(self):
        obj, calls = self._mock_live_checks(b"", tamper=True)
        self.assertEqual(calls, [])
        self.assertTrue({"APT_PENDING", "MYSQL_ACCOUNTS", "FIREWALL"}
                        <= {r["rule"] for r in obj.rows if r["level"] == "SKIP"})
        self.assertIn("PACKAGE_MISMATCH", {r["rule"] for r in obj.rows})

    def test_unexpected_database_output_redacted_without_retry(self):
        obj, calls = self._mock_live_checks(b"private-placeholder\n")
        self.assertEqual(len(calls), 3)
        self.assertNotIn("private-placeholder", json.dumps(obj.rows))
        self.assertIn("MYSQL_ACCOUNTS", {r["rule"] for r in obj.rows if r["level"] == "SKIP"})



    def _local_evidence(self, obj, tty=True):
        terminal, normal = io.StringIO(), io.StringIO()
        terminal.isatty = lambda: tty
        before = json.dumps(obj.rows)
        with patch("sys.stdin", terminal), contextlib.redirect_stderr(terminal), contextlib.redirect_stdout(normal):
            module["show_evidence"](obj)
        self.assertEqual(json.dumps(obj.rows), before)
        self.assertEqual(normal.getvalue(), "")
        return terminal.getvalue()

    def test_evidence_service_and_terminal_only(self):
        path = "/etc/systemd/system/lab.service"
        self.put(path, "[Service]\nExecStart=/opt/lab --config /etc/lab.conf --verbose\n"
                 "ExecStartPre=/usr/bin/curl -fsS https://example.invalid/remote-location\n"
                 "ExecStartPost=/opt/other --token sensitive-placeholder\n"
                 "ExecStart=/opt/ignored --debug\n")
        obj = Audit(self.fs, options([]))
        obj.read(path)
        for n, detail in [(2, "ExecStart executable /opt/lab"),
                          (3, "ExecStartPre executable /usr/bin/curl"),
                          (4, "ExecStartPost executable /opt/other")]:
            obj.note("REVIEW", "UNIT_EXEC", path + ":" + str(n), detail + ". Arguments withheld")
        obj.live = True
        self.assertEqual(self._local_evidence(obj), "")
        obj.a.evidence = True
        self.assertEqual(self._local_evidence(obj, False), "")
        visible = self._local_evidence(obj)
        self.assertIn("/opt/lab --config /etc/lab.conf --verbose", visible)
        self.assertIn("/usr/bin/curl -fsS", visible)
        for hidden in ("example.invalid", "remote-location", "sensitive-placeholder", "/opt/other", "/opt/ignored"):
            self.assertNotIn(hidden, visible)
        self.put(path, "ExecStart=/opt/lab --verbose")
        self.assertNotIn("/opt/lab", self._local_evidence(obj))

    def test_evidence_attribute_filter(self):
        obj = Audit(self.fs, options([]))
        obj.live = obj.a.evidence = True
        for p in ("/opt/lab", "/root/.bash_history", "/home/amy/.ssh/id_rsa"):
            self.put(p, "not for display")
            obj.info(p)
            obj.note("REVIEW", "USER_XATTR", p, "Review locally")
        values = {"user.note": b"Inspect the spare report", "user.secret": b"never show",
                  "user.memo": b"token hidden here", "user.clue": b"\x1b[31mcontrol text"}
        with patch("os.listxattr", create=True, return_value=list(values)) as listing, \
                patch("os.getxattr", create=True, side_effect=lambda fd, name: values[name]) as read:
            visible = self._local_evidence(obj)
            self.assertEqual(listing.call_count, 1)
            self.assertEqual(read.call_count, 3)
        self.assertIn("Inspect the spare report", visible)
        for hidden in ("never show", "hidden here", "\x1b", "control text", "not for display", "history", "id_rsa"):
            self.assertNotIn(hidden, visible)




    def test_ubuntu_mint_debian_release_detection(self):
        for family, number in (("ubuntu","24.04"), ("linuxmint","21"), ("debian","10")):
            self.put("/etc/os-release", 'ID=%s\nVERSION_ID="%s"\n' % (family,number))
            self.audit()
            self.assertEqual(self.obj.label, family + " " + number)

    def test_likely_high_priority(self):
        self.put("/etc/shadow", "root:!:::::::\namy:!:::::::\n",0o644)
        self.put("/etc/ufw/ufw.conf", "ENABLED=no\n")
        self.put("/etc/sudoers", "amy ALL=(ALL:ALL) NOPASSWD: ALL\n")
        self.audit()
        self.assertTrue({"PASSWORDLESS_RULE","PUBLIC_AUTH","UFW_DISABLED"} <=
                        {r["rule"] for r in self.rows if r["level"]=="HIGH"})

    def test_auto_guards_and_selection(self):
        for extra in (["--root","/"], ["-c","ssh"], ["--no-readme"], ["-f"], ["--kernel"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                options(["--auto-fix"]+extra)
        for p in ("/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf", "/etc/cron.d/fixture"):
            self.put(p, "# fixture\n", 0o666)
        self.audit("--no-readme","-c","nginx")
        obj=self.obj
        with self.assertRaises(ValueError):
            module["auto_plan"](obj)
        obj.a.users=set()
        obj.a.admins={"amy"}
        obj.note("INFO","README_SERVICES","services","nginx")
        obj.note("INFO","README_SOURCE","/README","scenario")
        with contextlib.redirect_stdout(io.StringIO()):
            module["auto_plan"](obj)
        self.assertIn("/etc/nginx/nginx.conf",obj.plan)
        self.assertNotIn("/etc/apache2/apache2.conf",obj.plan)
        self.assertNotIn("/etc/cron.d/fixture",obj.plan)
        obj.note("REVIEW","README_CONFLICT","users","conflict")
        with self.assertRaises(ValueError):
            module["auto_plan"](obj)


    def test_unusual_logs_and_unlisted_logins(self):
        self.put("/var/tmp/archive.log", "#!/bin/sh\n# inert sample\n")
        self.put("/tmp/srv.log", "password=NeverPublish912\n")
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/bash\n" + "".join(
            "%s:x:%s:20::/home/example:/bin/sh\n" % (name, n)
            for n, name in enumerate(("amy","vex","testacct",".."),1000)))
        want=self.put("/roster","amy\n")
        self.assertTrue({"LOG_CONTENT", "LOG_LOCATION", "DISGUISED_FILE"} <= self.audit("-u",str(want),"-a",str(want)))
        self.assertEqual({"..","vex","testacct"}, {r["detail"] for r in self.rows
                          if r["rule"] == "UNLISTED" and r["path"] == "users"})
        self.assertNotIn("NeverPublish912", str(self.rows))

    def test_no_ssh_key_activation(self):
        self.put("/home/amy/.ssh/authorized_keys", "# fixture")
        self.audit("--no-readme")
        obj=self.obj
        obj.a.users=set()
        obj.a.admins={"amy"}
        obj.note("INFO","README_SOURCE","/README","scenario")
        obj.note("INFO","README_SERVICES","services","(explicitly none)")
        obj.cache["/home/amy"]=self.fs.info("/home/amy")._replace(uid=1000,mode=stat.S_IFDIR|0o777)
        with contextlib.redirect_stdout(io.StringIO()):
            module["auto_plan"](obj)
        self.assertNotIn("/home/amy",obj.plan)
        self.assertIn("HOME_SSH",{r["rule"] for r in obj.rows})



    def test_companion_defaults_and_human_aging(self):
        self.put("/etc/login.defs", "PASS_MAX_DAYS 91\nPASS_MIN_DAYS 6\nPASS_WARN_AGE 13\n")
        self.put("/etc/shadow", "root:private-marker:::::::\namy:!:20000:1:100:7:::\n", 0o600)
        rules = self.audit("-f")
        fields = {"ROOT_PASSWORD", "AGING_DEFAULTS", "AGING_USER"}
        self.assertTrue(fields <= rules)
        self.assertNotIn("private-marker", json.dumps(self.rows))
        self.assertEqual(["amy"], [r["path"] for r in self.rows if r["rule"] == "AGING_USER"])
        self.put("/etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 14\n")
        self.put("/etc/shadow", "root:!:::::::\namy:!:20000:8:80:15:::\n", 0o600)
        self.assertFalse(fields & self.audit("-f"))

    def test_companion_pam_thresholds(self):
        p = "/etc/pam.d/common-password"
        good = ("minlen = 12\nminclass=3\nucredit=-1\ndcredit=-1\nlcredit=-1\nocredit=-1\n")
        self.put("/etc/security/pwquality.conf", good)
        self.put(p, "password requisite pam_pwquality.so minlen=8\npassword required pam_unix.so remember=4\n")
        rules = {"PASSWORD_HISTORY", "PWQUALITY_TARGET"}
        self.assertTrue(rules <= self.audit())
        self.put("/etc/security/pwhistory.conf", "remember=5\n")
        self.put(p, "password requisite pam_pwquality.so\npassword required pam_pwhistory.so\n")
        self.assertFalse(rules & self.audit())
        self.put("/etc/security/pwquality.conf", good.replace("ocredit=-1", "ocredit=0"))
        self.assertIn("PWQUALITY_TARGET", self.audit())

    def test_companion_ssh_and_firewall(self):
        self.put("/etc/ufw/ufw.conf", "ENABLED=no\nLOGLEVEL=off\n")
        self.put("/etc/default/ufw", 'DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        self.put("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\nMaxAuthTries 5\nLoginGraceTime 0\n")
        self.assertTrue({"UFW_POLICY", "SSH_TARGET"} <= self.audit("-f"))
        self.put("/etc/ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n")
        self.put("/etc/default/ufw", 'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        self.put("/etc/ssh/sshd_config", "PermitRootLogin no\nMaxAuthTries 4\nLoginGraceTime 1m\n")
        self.assertFalse({"UFW_POLICY", "SSH_TARGET", "SSH_UNCONFIRMED"} & self.audit("-f"))

    def test_companion_protected_package_and_media(self):
        records = "".join("Package: " + p + "\nStatus: install ok installed\n\n"
                          for p in ("apache2", "gnome-mahjongg"))
        self.put("/var/lib/dpkg/status", "").write_bytes(records.encode("ascii"))
        self.put("/home/amy/music.WAV", "inert")
        self.assertTrue({"REQUIRED_PACKAGE", "PROFILE_PACKAGE", "MEDIA_OR_MACRO"} <= self.audit("-c", "apache"))
        self.assertEqual(["gnome-mahjongg"], [r["detail"].split()[0] for r in self.rows if r["rule"] == "PROFILE_PACKAGE"])
        self.assertNotIn("MEDIA_OR_MACRO", self.audit("-f"))

    def test_companion_sysctls_are_read_only(self):
        self.put("/etc/sysctl.d/98-test.conf", "net/ipv4/conf/default/rp_filter=0\nkernel.kptr_restrict=1\n"
                 "net.ipv4.icmp_echo_ignore_broadcasts = 1\nnet.ipv4.conf.all.rp_filter = 1\n")
        self.assertIn("PROFILE_SYSCTL", self.audit("-f"))
        self.assertEqual(self.obj.count["profile_sysctl_targets"], 19)
        self.assertEqual(len([r for r in self.rows if r["rule"] == "PROFILE_SYSCTL"]), 2)
        self.assertEqual(self.obj.kernel_plan, [])

    def test_companion_live_uses_only_queries(self):
        audit = Audit(self.fs, options(["-f"]))
        audit.live = True
        with patch.object(audit, "cmd", return_value="0") as command:
            module["companion_checks"](audit)
        self.assertIn("PROFILE_SYSCTL", {r["rule"] for r in audit.rows})
        self.assertTrue(all(call[0][:2] == ("sysctl", "-n") for call in command.call_args_list))
        self.assertEqual(audit.kernel_plan, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
