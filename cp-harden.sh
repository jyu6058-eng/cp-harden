#!/bin/sh
""":"
# CP Audit 1.4. Use sh in the guest. FreeBSD always selects the base-system edition.
PATH=/bin:/usr/bin:/sbin:/usr/sbin
export PATH
unset BASH_ENV ENV CDPATH
os=$(uname -s)
hard=yes
# A stored recovery copy named cp-audit.sh always defaults to audit.
case "$0" in cp-audit.sh|*/cp-audit.sh) hard=no ;; esac
case "$1" in
    --harden|--guided) hard=yes ;;
    --internal-audit) shift; hard=no ;;
esac
if [ "$hard" != yes ] && [ "$os" = Linux ] && [ "$1" != --playbook ]; then
    for py in /usr/bin/python3 /usr/local/bin/python3 /usr/local/bin/python3.1[0-9] /usr/local/bin/python3.[789]; do
        if [ -x "$py" ]; then exec "$py" -ISB "$0" "$@"; fi
    done
    echo 'Linux mode requires Python 3.7+. Try sh cp-audit.sh --playbook -n for the Bash audit.' >&2
    exit 2
fi
: <<'END_OF_CP_LINUX_ENGINE'
":"""
import argparse
import collections
import base64
import binascii
import datetime
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import time

VERSION = "1.4"
MiB = 1024 * 1024
Info = collections.namedtuple("Info", "mode uid gid size links ino dev")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,62}\$?")
SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_@.-]{0,79}")
LEVELS = ["HIGH", "FIX", "REVIEW", "SKIP", "INFO"]
ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
    "LC_ALL": "C",
    "HOME": "/",
    "SYSTEMD_PAGER": "cat",
    "PAGER": "cat",
}


def clean(s):
    return "".join(c if 32 <= ord(c) <= 126 else "?" for c in str(s))[:480]


def parts(path):
    if not path.startswith("/") or ".." in path.split("/") or "\0" in path:
        raise ValueError("Unsafe path")
    fields = tuple(x for x in path.split("/") if x and x != ".")
    if os.name == "nt" and any("\\" in x or ":" in x for x in fields):
        raise ValueError("Unsafe Windows path")
    return fields


def meta(st):
    return Info(
        st.st_mode,
        getattr(st, "st_uid", 0),
        getattr(st, "st_gid", 0),
        st.st_size,
        st.st_nlink,
        st.st_ino,
        st.st_dev,
    )


class Local:
    """Avoid traversing image symlinks. Offline roots must be static and read-only."""

    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)

    def path(self, path):
        p = self.root
        for item in parts(path):
            if p.is_symlink() or getattr(p, "is_junction", lambda: False)():
                raise FileNotFoundError(path)
            p = p / item
        return p

    def info(self, path):
        return meta(self.path(path).lstat())

    def names(self, path):
        return os.listdir(self.path(path))

    def read(self, path, limit):
        fd = os.open(
            self.path(path),
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0),
        )
        with os.fdopen(fd, "rb") as file:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Not regular")
            return file.read(limit)

    def link(self, path):
        return os.readlink(self.path(path))

    def attrs(self, path):
        if hasattr(os, "listxattr"):
            return os.listxattr(self.path(path), follow_symlinks=False)
        return []


def lines(text):
    for n, row in enumerate(text.splitlines(), 1):
        row = row.strip()
        if row and not row.startswith(("#", ";")):
            yield n, row


def tokens(text):
    return {k: v.strip().strip("\"'") for k, _, v in (row.partition("=") for _, row in lines(text))}


def entries(text):
    for chunk in re.split(r"\r?\n[ \t]*\r?\n", text):
        fields = {}
        field = ""
        for line in chunk.splitlines():
            if line.startswith("#"):
                continue
            if line.startswith((" ", "\t")) and field:
                fields[field] += " " + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                field = k.lower()
                fields[field] = v.strip()
        if fields:
            yield fields


def names_file(path):
    if path is None:
        return None
    data = Path(path).read_text(encoding="utf-8-sig")
    result = set()
    for row in data.splitlines():
        for name in row.split("#")[0].replace(",", " ").split():
            if not NAME.fullmatch(name):
                raise ValueError("Invalid account name in list")
            result.add(name)
    return result


def get_options(argv=None):
    p = argparse.ArgumentParser(
        description="Local practice VM audit. Automatic README discovery and expanded live checks. No changes by default.", epilog="Run sh cp-audit.sh --harden --help for the integrated hardener or --guided for the Linux companion. Linux only: use sh cp-audit.sh --playbook -h for the original expanded Bash checks.", allow_abbrev=False
    )
    run = p.add_mutually_exclusive_group()
    run.add_argument("--audit", action="store_true", help="report only (default)")
    run.add_argument(
        "--apply", action="store_true", help="apply the printed permission plan with a recovery journal"
    )
    run.add_argument("--undo", metavar="RUN_ID", help="revert a previous permission plan if unchanged")
    p.add_argument(
        "--kernel",
        action="store_true",
        help="with --apply, also set the listed runtime-only kernel values",
    )
    p.add_argument("-f", "--fast", action="store_true", help="skip integrity and extended file scans")
    p.add_argument("-u", "--users", metavar="FILE", help="authorized regular users")
    p.add_argument("-a", "--admins", metavar="FILE", help="authorized administrators")
    p.add_argument(
        "-g",
        "--group",
        action="append",
        default=[],
        metavar="GROUP=user,user",
        help="expected membership, repeatable",
    )
    choice = p.add_mutually_exclusive_group()
    choice.add_argument("--readme", metavar="/PATH", help="select one absolute README path inside the guest")
    choice.add_argument("--no-readme", action="store_true", help="disable automatic local README discovery")
    p.add_argument("--core-only",action="store_true",help="skip the extra live Linux Bash playbook")
    p.add_argument("-c", "--critical", default=None, metavar="svc,svc", help="required service names")
    p.add_argument(
        "-r", "--root", metavar="DIR", help="audit an offline filesystem only, never run guest commands"
    )
    p.add_argument("-n", action="store_true", help="plain output (already the default)")
    p.add_argument("-o", metavar="FILE", help="also save the pre-change audit text to a new private file")
    p.add_argument("--json", metavar="FILE", help="create a private JSON report, refuses overwrite")
    p.add_argument("--compare", metavar="FILE", help="compare with a previous JSON report from this VM")
    p.add_argument("--all", action="store_true", help="show all findings on the console")
    p.add_argument("--version", action="version", version=VERSION)
    run.add_argument("--auto-fix", action="store_true", help=argparse.SUPPRESS)
    run.add_argument("--auto-plan", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--evidence", action="store_true", help="Show selected local evidence only at a Linux terminal")
    a = p.parse_args(argv)
    if a.evidence and (a.root is not None or a.undo or a.apply or a.auto_fix or a.auto_plan):
        p.error("--evidence requires a live Linux audit")
    if a.auto_fix or a.auto_plan:
        if a.root is not None or a.users is not None or a.admins is not None or a.critical is not None or a.group or a.no_readme or a.fast or a.kernel:
            p.error("Automatic mode requires a live guest and a local README. Manual lists are disabled")
        a.apply = a.kernel = a.auto_fix
        a.core_only = True
    if a.readme is not None and (not a.readme.startswith("/") or clean(a.readme)!=a.readme or ".." in a.readme.split("/")):
        p.error("Use an absolute README path inside the guest")
    if a.kernel and not a.apply:
        p.error("--kernel requires --apply")
    if a.undo and (a.json or a.compare or a.o):
        p.error("Run audit separately after --undo")
    if a.root is not None and (a.apply or a.undo):
        p.error("Offline images are read-only")
    a.users, a.admins = names_file(a.users), names_file(a.admins)
    a.services = [s.strip() for s in (a.critical or "").split(",") if s.strip()]
    if not all(SERVICE.fullmatch(s) for s in a.services):
        p.error("Invalid service name")
    a.groups = {}
    for spec in a.group:
        group, sep, rest = spec.partition("=")
        members = set(rest.split(",")) if rest else set()
        if not sep or not all(NAME.fullmatch(x) for x in [group] + list(members)):
            p.error("Invalid group or member name")
        a.groups[group] = members
    return a


class Audit:
    def __init__(self, fs, args, live=False):
        self.fs, self.a, self.live = fs, args, live
        self.rows, self.plan, self.count = [], {}, collections.Counter()
        self.kernel_plan = []
        self.fingerprints = {}
        self.shared_keys = collections.defaultdict(set)
        self.bad_programs = set()
        self.seen, self.cache, self.home, self.groups = set(), {}, {}, {}
        self.shadow_gid = None
        self.known = set()
        self.release = tokens(self.read("/etc/os-release") or self.read("/usr/lib/os-release"))
        self.os = self.release.get("ID", "").lower()
        if (live and platform.system() == "FreeBSD") or (
            not live and (self.info("/etc/master.passwd") or self.info("/bin/freebsd-version"))
        ):
            self.os = "freebsd"
        if self.os not in ("debian", "ubuntu", "linuxmint", "freebsd"):
            raise ValueError("Expected Ubuntu, Linux Mint, Debian or FreeBSD. Check the image root.")
        self.bsd = self.os == "freebsd"
        if live and platform.system() != ("FreeBSD" if self.bsd else "Linux"):
            raise ValueError("Kernel and OS do not agree")
        self.label = (
            self.os
            + " "
            + (platform.release() if self.bsd and live else self.release.get("VERSION_ID", ""))
        )
        self.label = clean(self.label.strip())

    def note(self, level, rule, path, message):
        key = (level, rule, clean(path), clean(message))
        if key in self.seen:
            return
        self.seen.add(key)
        self.rows.append(dict(zip(("level", "rule", "path", "detail"), key)))

    def info(self, path):
        if path not in self.cache:
            try:
                self.cache[path] = self.fs.info(path)
            except (FileNotFoundError, NotADirectoryError):
                self.cache[path] = None
            except (OSError, ValueError) as e:
                self.note("SKIP", "STAT", path, type(e).__name__)
                self.cache[path] = None
        return self.cache[path]

    def children(self, d, pattern="*"):
        m = self.info(d)
        if not m or not stat.S_ISDIR(m.mode):
            return []
        try:
            return [
                d.rstrip("/") + "/" + s
                for s in sorted(self.fs.names(d))
                if s not in (".", "..") and "/" not in s and fnmatch.fnmatchcase(s, pattern)
            ]
        except (OSError, ValueError) as e:
            self.note("SKIP", "DIRECTORY", d, type(e).__name__)
            return []

    def walk(self, base, depth=4, limit=15000):
        queue = [(base, depth)]
        total = 0
        while queue:
            d, steps = queue.pop()
            for f in self.children(d):
                total += 1
                if total > limit:
                    self.note("SKIP", "LIMIT", base, "Directory scan capped at %d entries" % limit)
                    return
                m = self.info(f)
                if m is None:
                    continue
                yield f, m
                if (
                    steps
                    and stat.S_ISDIR(m.mode)
                    and f.rsplit("/", 1)[1]
                    not in (".cache", ".git", "node_modules", "site-packages", "__pycache__", ".cargo")
                ):
                    queue.append((f, steps - 1))

    def raw(self, path, limit=2 * MiB):
        m = self.info(path)
        if not m or not stat.S_ISREG(m.mode):
            return b""
        try:
            self.count["reads"] += 1
            if m.size > limit:
                self.note("SKIP", "TRUNCATED", path, "Only first %s bytes checked" % limit)
            blob = self.fs.read(path, limit)
            if (
                path.startswith(("/etc/", "/usr/local/etc/", "/var/cron/", "/var/spool/cron/", "/boot/"))
                and not path.endswith(("shadow", "master.passwd", "_key"))
                and len(blob) == m.size
            ):
                self.fingerprints[clean(path)] = hashlib.sha256(blob).hexdigest()
            return blob
        except (OSError, ValueError) as e:
            self.note("SKIP", "READ", path, type(e).__name__)
            return b""

    def read(self, path, limit=2 * MiB):
        return self.raw(path, limit).decode("utf-8", "replace")

    def cmd(self, *argv, required=False, timeout=12):
        if not self.live:
            return None
        if argv[0].split("/")[-1] in self.bad_programs:
            self.note(
                "SKIP", "UNTRUSTED_COMMAND", argv[0], "Critical package check flagged this program"
            )
            return None
        try:
            result = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                env=ENV,
                cwd="/",
            )
            if result.returncode == 0:
                return result.stdout[: 4 * MiB].decode("utf-8", "replace").strip()
        except (OSError, subprocess.SubprocessError):
            pass
        if required:
            self.note("SKIP", "COMMAND", " ".join(argv), "Unavailable or failed")
        return None

    def identities(self):
        passwd = self.read("/etc/passwd")
        group = self.read("/etc/group")
        secret = "/etc/master.passwd" if self.bsd else "/etc/shadow"
        shadow = self.read(secret)
        auth = {}
        for _, row in lines(shadow):
            fields = row.split(":")
            if len(fields) < 2:
                continue
            name = fields[0]
            if name in auth:
                self.note("HIGH", "DUPLICATE_AUTH", secret, name)
            auth[name] = "empty" if not fields[1] else "locked" if fields[1][0] in "*!" else "set"
            if auth[name] == "empty":
                self.note("HIGH", "EMPTY_PASSWORD", secret, name)
        for p, content in [("/etc/passwd", passwd), ("/etc/group", group), (secret, shadow)]:
            if not content:
                self.note("SKIP", "ACCOUNT_DATABASE", p, "Missing, empty or unreadable")
        gids = collections.defaultdict(set)
        users, byuid, folded = {}, {}, {}
        for n, row in lines(passwd):
            f = row.split(":")
            if len(f) != 7 or not all(re.fullmatch("[0-9]{1,10}", v) for v in f[2:4]):
                self.note(
                    "REVIEW", "ACCOUNT_FORMAT", "/etc/passwd:" + str(n), "Malformed or external record"
                )
                continue
            name, uid, gid, shell = f[0], int(f[2]), int(f[3]), f[6]
            if name in users:
                self.note("HIGH", "DUPLICATE_NAME", "/etc/passwd", name)
            locked_toor = self.bsd and uid == 0 and name == "toor" and auth.get(name) == "locked"
            if uid in byuid and not locked_toor:
                self.note("HIGH", "DUPLICATE_UID", name, "Shares UID %d with %s" % (uid, byuid[uid]))
            if name.lower() in folded and name != folded[name.lower()]:
                self.note("REVIEW", "CASE_COLLISION", name, folded[name.lower()])
            users[name], byuid[uid], folded[name.lower()] = uid, name, name
            gids[gid].add(name)
            if locked_toor:
                self.note(
                    "INFO",
                    "BSD_TOOR",
                    "/etc/master.passwd",
                    "Conventional UID 0 alias, password field locked. Review login keys separately",
                )
            elif uid == 0 and name != "root":
                self.note("HIGH", "EXTRA_UID_ZERO", "/etc/passwd", name)
            if shadow and name not in auth and (self.bsd or f[1] == "x"):
                self.note("HIGH", "MISSING_AUTH", secret, name + " has no entry")
            if not self.bsd and f[1] not in ("x", "!", "*", "!!"):
                self.note("HIGH", "PUBLIC_PASSWORD_FIELD", "/etc/passwd", name)
            can_login = shell.rsplit("/", 1)[-1] not in ("false", "nologin", "sync", "halt", "shutdown")
            if 0 < uid < 1000 and can_login:
                self.note("REVIEW", "SYSTEM_SHELL", name, "Low UID %d with a login shell" % uid)
            if uid == 0 or uid >= 1000 or can_login:
                home = f[5]
                if home.startswith(("/home/", "/usr/home/")) or home == "/root":
                    if ".." not in home.split("/"):
                        self.home[home] = (name, uid)
        for name in auth.keys() - users.keys():
            self.note("REVIEW", "ORPHAN_AUTH", secret, name)
        if passwd and users.get("root") != 0:
            self.note("HIGH", "ROOT_RECORD", "/etc/passwd", "Missing root with UID 0")
        if "root" in auth:
            self.note("INFO", "ROOT_STATE", secret, auth["root"])
        for _, row in lines(group):
            f = row.split(":")
            if len(f) != 4 or not re.fullmatch("[0-9]{1,10}", f[2]):
                continue
            g, gid = f[0], int(f[2])
            self.groups[g] = set(filter(None, f[3].split(","))) | gids[gid]
            if g == "shadow":
                self.shadow_gid = gid
            if g in (
                "wheel",
                "sudo",
                "admin",
                "docker",
                "lxd",
                "disk",
                "shadow",
                "libvirt",
                "operator",
                "root",
                "kmem",
            ):
                names = sorted(self.groups[g] - {"root"})
                if names:
                    self.note(
                        "INFO" if g in ("sudo", "wheel") else "REVIEW",
                        "PRIVILEGED_GROUP",
                        g,
                        ", ".join(names),
                    )
        for _, row in lines(self.read("/etc/gshadow")):
            f = row.split(":")
            if len(f) > 1 and f[1] and f[1][0] not in "!*":
                self.note("REVIEW", "GROUP_PASSWORD", "/etc/gshadow", f[0])
        admins = self.groups.get("wheel" if self.bsd else "sudo", set()) - {"root"}
        if self.bsd and users.get("toor") == 0 and auth.get("toor") == "locked":
            admins.discard("toor")
        people = {
            u for u, uid in users.items() if 1000 <= uid < 65534 and u not in ("nobody", "nfsnobody")
        }
        self.note("INFO", "UID_LIST", "/etc/passwd", ", ".join(sorted(people)) or "No usual user UIDs")

        def compare(group, actual, wanted):
            for name in sorted(actual - wanted):
                self.note("HIGH" if group in ("users", "admins") else "REVIEW", "UNLISTED", group, name)
            for name in sorted(wanted - actual):
                self.note("REVIEW", "MISSING", group, name)

        if self.a.admins is not None:
            compare("admins", admins, self.a.admins - {"root"})
        if self.a.users is not None:
            expected = self.a.users | (self.a.admins if self.a.admins is not None else admins)
            compare("users", people | (expected & users.keys()), expected)
        for g, want in self.a.groups.items():
            if g not in self.groups:
                self.note("REVIEW", "MISSING_GROUP", "/etc/group", g)
            compare(g, self.groups.get(g, set()), want)
        for p in (
            ["/etc/sudoers", "/usr/local/etc/sudoers", "/usr/local/etc/doas.conf", "/etc/doas.conf"]
            + self.children("/etc/sudoers.d")
            + self.children("/usr/local/etc/sudoers.d")
        ):
            if p.rsplit("/", 2)[-2] == "sudoers.d" and ("." in p.split("/")[-1] or p.endswith("~")):
                continue
            for n, row in lines(self.read(p)):
                loc = p + ":" + str(n)
                if re.search(r"\b(NOPASSWD\s*:|nopass\b|!authenticate\b)", row, re.I):
                    self.note("HIGH" if re.search(r"\bNOPASSWD\s*:\s*ALL\b", row, re.I) else "REVIEW", "PASSWORDLESS_RULE", loc, "Check whether the rule is authorized")
                if re.search(r"\b(SETENV:|!env_reset|!use_pty|timestamp_timeout\s*=\s*-1)", row, re.I):
                    self.note(
                        "REVIEW", "SUDO_DEFAULTS", loc, "Review environment or authentication settings"
                    )
            for n, row in enumerate(self.read(p).splitlines(), 1):
                if re.match(r"\s*[@#]include", row) and not re.search(
                    r"/(?:usr/local/)?etc/sudoers\.d\s*$", row
                ):
                    self.note("REVIEW", "SUDO_INCLUDE", p + ":" + str(n), "Verify nonstandard include")

    def permissions(self):
        masks = {
            "/etc/passwd": 0o644,
            "/etc/group": 0o644,
            "/etc/master.passwd": 0o600,
            "/etc/spwd.db": 0o600,
            "/etc/pwd.db": 0o644,
            "/etc/ssh/sshd_config": 0o644,
            "/etc/crontab": 0o644,
            "/etc/rc.conf": 0o644,
            "/etc/rc.conf.local": 0o644,
            "/etc/sysctl.conf": 0o644,
            "/etc/login.conf": 0o644,
            "/etc/login.defs": 0o644,
            "/etc/hosts": 0o644,
            "/etc/pf.conf": 0o644,
            "/etc/ld.so.preload": 0o644,
        }
        for p in ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"):
            m = self.info(p)
            if m:
                if stat.S_ISREG(m.mode) and m.mode & 0o004:
                    self.note("HIGH", "PUBLIC_AUTH", p, "Authentication database is world-readable")
                masks[p] = 0o640 if m.gid == self.shadow_gid and m.gid != 0 else 0o600
        for base in ("/etc", "/usr/local/etc"):
            for f in ["sudoers", "doas.conf"]:
                masks[base + "/" + f] = 0o640
            for p in self.children(base + "/sudoers.d"):
                masks[p] = 0o640
        for p in self.children("/etc/ssh", "ssh_host_*_key"):
            masks[p] = 0o600
        for p in (
            "/etc/passwd-",
            "/etc/group-",
            "/etc/apt/sources.list",
            "/etc/anacrontab",
            "/etc/profile",
            "/etc/rc.local",
            "/etc/inetd.conf",
            "/boot/loader.conf",
        ):
            masks[p] = 0o755
        for d in (
            "/etc/ssh/sshd_config.d",
            "/etc/cron.d",
            "/etc/pam.d",
            "/usr/local/etc/pam.d",
            "/etc/sysctl.d",
            "/etc/apt/apt.conf.d",
            "/etc/apt/sources.list.d",
        ):
            for p in self.children(d):
                masks[p] = 0o644
        for d in (
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.hourly",
            "/etc/cron.monthly",
            "/etc/rc.d",
            "/usr/local/etc/rc.d",
            "/etc/init.d",
            "/etc/systemd/system",
            "/etc/profile.d",
            "/etc/rc.conf.d",
            "/boot/loader.conf.d",
            "/etc/udev/rules.d",
            "/etc/network/if-up.d",
            "/etc/NetworkManager/dispatcher.d",
        ):
            for p in self.children(d):
                masks[p] = 0o755
        for p in (
            "/etc",
            "/etc/ssh",
            "/etc/sudoers.d",
            "/etc/pam.d",
            "/etc/cron.d",
            "/etc/systemd/system",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/lib",
            "/etc/rc.d",
            "/usr/local/etc/rc.d",
            "/etc/apt",
            "/usr/local/etc",
            "/bin",
            "/sbin",
            "/root",
        ):
            masks[p] = 0o755
        for p in ("/tmp", "/var/tmp"):
            masks[p] = 0o1777
        for service_path in selected_files(self.a):
            masks[service_path] = 0o755
        for p, mask in masks.items():
            m = self.info(p)
            if not m:
                continue
            if stat.S_ISLNK(m.mode):
                if mask in (0o640, 0o600) or p in ("/etc/passwd", "/etc/group"):
                    self.note(
                        "HIGH", "SENSITIVE_LINK", p, "Inspect link target before changing permissions"
                    )
                continue
            if not (stat.S_ISREG(m.mode) or stat.S_ISDIR(m.mode)):
                continue
            if m.uid != 0:
                self.note("HIGH", "UNEXPECTED_OWNER", p, "Owner UID %s. Manual review only" % m.uid)
                continue
            mode = stat.S_IMODE(m.mode)
            if p in ("/tmp", "/var/tmp"):
                if not stat.S_ISDIR(m.mode):
                    continue
                target = mode | 0o1000 if mode & 0o002 else mode
            else:
                # Preserve execute bits on scripts and all directory traverse bits.
                target = mode & (mask if mask in (0o600, 0o640) else 0o755)
            if target == mode:
                continue
            reason = "%04o -> %04o" % (mode, target)
            if (
                mode & 0o6000
                or (stat.S_ISREG(m.mode) and m.links != 1)
                or (stat.S_ISDIR(m.mode) and mask < 0o700)
                or (self.bsd and p.startswith("/usr/local/") and m.gid != 0)
            ):
                self.note("REVIEW", "SPECIAL_MODE", p, reason + " requires manual review")
                continue
            if self.live and not self.bsd:
                try:
                    if "system.posix_acl_access" in self.fs.attrs(p):
                        self.note("REVIEW", "ACL_MODE", p, "Extended ACL present. Inspect manually")
                        continue
                except OSError:
                    self.note("SKIP", "ACL_MODE", p, "Unable to verify ACL")
                    continue
            self.plan[p] = dict(path=p, old=mode, new=target, ino=m.ino, dev=m.dev, gid=m.gid)
            self.note("FIX", "MODE", p, reason)
        for p in (
            "/usr/bin/sudo",
            "/usr/local/bin/sudo",
            "/bin/su",
            "/usr/bin/su",
            "/usr/local/bin/doas",
        ):
            m = self.info(p)
            if m and stat.S_ISREG(m.mode) and (not m.mode & 0o4000 or m.uid != 0 or m.mode & 0o022):
                self.note(
                    "HIGH",
                    "ADMIN_BINARY",
                    p,
                    "Verify owner, package and mode. Never restore setuid blindly",
                )
        for home, (name, uid) in self.home.items():
            for path in (
                home,
                home + "/.ssh",
                home + "/.ssh/authorized_keys",
                home + "/.ssh/authorized_keys2",
            ):
                m = self.info(path)
                if not m:
                    continue
                if stat.S_ISLNK(m.mode):
                    self.note("REVIEW", "HOME_LINK", path, "Check link destination")
                elif m.uid not in (0, uid) or m.mode & 0o022:
                    self.note("HIGH", "HOME_ACCESS", path, "Unexpected owner or group/world write")
                if "authorized_keys" in path:
                    records = list(lines(self.read(path)))
                    if records:
                        self.note(
                            "REVIEW",
                            "LOGIN_KEYS",
                            path,
                            "%d entries for %s. Verify authorization" % (len(records), name),
                        )
                    for n, row in records:
                        if re.search(r"\bcommand\s*=", row):
                            self.note(
                                "REVIEW", "FORCED_COMMAND", path + ":" + str(n), "Verify key restriction"
                            )
                        match = re.search(r"(?:^|\s)(?:ssh-|sk-|ecdsa-)\S+\s+([A-Za-z0-9+/=]{30,})", row)
                        if match:
                            try:
                                key = base64.b64decode(match[1] + "===")
                            except binascii.Error:
                                continue
                            self.shared_keys[hashlib.sha256(key).digest()].add(name)
        for users in self.shared_keys.values():
            if len(users) > 1:
                self.note(
                    "REVIEW",
                    "REUSED_LOGIN_KEY",
                    "authorized_keys",
                    "Same public key across " + ", ".join(sorted(users)),
                )

    def ssh(self):
        base = "/etc/ssh/sshd_config"
        if not self.info(base):
            self.note("INFO", "SSH", base, "No base server configuration found")
            return
        keys = {
            "permitrootlogin": ("yes",),
            "permitemptypasswords": ("yes",),
            "permituserenvironment": ("yes",),
            "ignorerhosts": ("no",),
            "hostbasedauthentication": ("yes",),
            "gatewayports": ("yes",),
            "strictmodes": ("no",),
            "x11forwarding": ("yes",),
            "pubkeyauthentication": ("no",),
            "loglevel": ("quiet",),
        }

        def examine(k, v, loc, effective):
            risky = v in keys.get(k, ()) or (
                k == "maxauthtries" and v.isdigit() and len(v) < 9 and int(v) > 6
            )
            if risky:
                self.note(
                    "HIGH"
                    if effective and k in ("permitrootlogin", "permitemptypasswords", "strictmodes")
                    else "REVIEW",
                    "SSH_EFFECTIVE" if effective else "SSH_TEXT",
                    loc,
                    k + " " + v,
                )
            if k == "port" and v.isdigit():
                self.note("INFO", "SSH_PORT", loc, v)

        for p in (
            [base]
            + self.children("/etc/ssh/sshd_config.d", "*.conf")
            + ["/usr/local/etc/ssh/sshd_config"]
        ):
            for n, row in lines(self.read(p)):
                fields = re.split(r"[\s=]+", row.lower(), maxsplit=1)
                if len(fields) < 2:
                    continue
                k, v = fields
                v = v.split("#")[0].strip().strip('"')
                loc = p + ":" + str(n)
                examine(k, v, loc, False)
                if k in (
                    "authorizedkeyscommand",
                    "authorizedprincipalscommand",
                    "forcecommand",
                    "match",
                ) or (k == "include" and v != "/etc/ssh/sshd_config.d/*.conf"):
                    self.note("REVIEW", "SSH_SCOPE", loc, k + " may change access for specific users")
                if k in ("allowusers", "allowgroups") and "," in v:
                    self.note("REVIEW", "SSH_LIST", loc, "Review comma-separated entries")
        if self.live:
            output = self.cmd("/usr/sbin/sshd", "-T")
            self.companion_sshd = output
            if not output:
                self.note(
                    "SKIP",
                    "SSH_EFFECTIVE",
                    base,
                    "No effective result. Check sshd -t, host keys and runtime directory",
                )
            else:
                for _, row in lines(output):
                    k, _, v = row.partition(" ")
                    examine(k, v, "sshd -T", True)

    def auth_policy(self):
        pam = "/etc/pam.d/"
        paths = (
            ["passwd", "su", "system", "login", "sshd"]
            if self.bsd
            else ["common-auth", "common-password", "common-account", "sshd", "su"]
        )
        allpam = {}
        for f in paths:
            p = pam + f
            allpam[f] = "\n".join(row for _, row in lines(self.read(p)))
            for n, row in lines(self.read(p)):
                if re.search(r"\b(nullok(?:_secure)?|pam_exec\.so|pam_script\.so|pam_debug\.so)\b", row):
                    self.note(
                        "REVIEW",
                        "PAM_OPTION",
                        p + ":" + str(n),
                        "Check empty-password or external module behavior",
                    )
                if re.search(r"\bsufficient\s+.*pam_permit\.so", row):
                    self.note(
                        "HIGH", "PAM_PERMIT", p + ":" + str(n), "Review authentication control flow"
                    )
        if self.bsd:
            if "pam_passwdqc" not in allpam["passwd"]:
                self.note("REVIEW", "QUALITY", pam + "passwd", "No pam_passwdqc reference")
            if "pam_group" not in allpam["su"]:
                self.note("REVIEW", "SU_CONTROL", pam + "su", "Review restrictions on su")
            if not self.info("/etc/login.conf.db"):
                self.note("REVIEW", "LOGIN_DB", "/etc/login.conf", "Verify compiled login capabilities")
            for _, row in lines(self.read("/etc/ttys")):
                if row.startswith("console") and "secure" in row.split():
                    self.note("REVIEW", "CONSOLE", "/etc/ttys", "Check physical console policy")
        else:
            for key, pat, code in [
                ("common-password", r"pam_(pwquality|passwdqc|cracklib)", "QUALITY"),
                ("common-password", r"pam_pwhistory|remember=", "HISTORY"),
                ("common-auth", r"pam_faillock", "LOCKOUT"),
                ("common-auth", r"pam_deny", "DENY_CONTROL"),
            ]:
                if not re.search(pat, allpam[key]):
                    self.note("REVIEW", code, pam + key, "Check intended policy and includes")
            for _, row in lines(self.read("/etc/login.defs")):
                f = row.split()
                if len(f) > 1 and f[0] in (
                    "PASS_MAX_DAYS",
                    "PASS_MIN_DAYS",
                    "PASS_WARN_AGE",
                    "ENCRYPT_METHOD",
                    "UMASK",
                ):
                    self.note("INFO", "NEW_ACCOUNT_DEFAULT", "/etc/login.defs", " ".join(f[:2]))
            display = [
                "/etc/gdm3/daemon.conf",
                "/etc/gdm3/custom.conf",
                "/etc/lightdm/lightdm.conf",
                "/etc/sddm.conf",
            ]
            for d in (
                "/etc/lightdm/lightdm.conf.d",
                "/usr/share/lightdm/lightdm.conf.d",
                "/etc/sddm.conf.d",
            ):
                display += self.children(d, "*.conf")
            for p in display:
                for n, row in lines(self.read(p)):
                    if re.match(
                        r"(?i)(?:(?:AutomaticLoginEnable|TimedLoginEnable|allow-guest)\s*=\s*(?:true|1|yes)|autologin-user\s*=\s*[^#\s])",
                        row,
                    ):
                        self.note(
                            "REVIEW",
                            "AUTOLOGIN",
                            p + ":" + str(n),
                            "Check active display manager and preserve console access",
                        )

    def package_policy(self):
        flagged = re.compile(
            r"^(?:john|hydra|nmap|wireshark|sqlmap|nikto|aircrack-ng|telnetd|vsftpd|proftpd|"
            r"steam|transmission|qbittorrent|deluge|gnome-mines|gnome-sudoku|aisleriot|gameconqueror|"
            r"netcat|ncat|socat|hashcat|tcpdump|ettercap|kismet|xinetd|rsh-server|telnet-server)(?:-|$)"
        )
        if self.bsd:
            if self.live and self.info("/usr/local/sbin/pkg"):
                out = self.cmd("/usr/local/sbin/pkg", "query", "%n", required=True)
                for name in (out or "").splitlines():
                    if flagged.search(name):
                        self.note("REVIEW", "PACKAGE", "pkg", name)
                if not self.a.fast:
                    verified = self.cmd("/usr/local/sbin/pkg", "check", "-s", "-a", timeout=180)
                    if verified is None:
                        self.note(
                            "REVIEW",
                            "PKG_VERIFY",
                            "pkg check -s -a",
                            "Failed or mismatched. Inspect locally",
                        )
            else:
                self.note(
                    "SKIP",
                    "PKG",
                    "/var/db/pkg",
                    "Check installed packages inside FreeBSD if pkg is installed",
                )
            return
        installed = set()
        status = self.read("/var/lib/dpkg/status", 64 * MiB)
        if not status:
            self.note("SKIP", "DPKG_STATUS", "/var/lib/dpkg/status", "No package database available")
        for rec in entries(status):
            if not rec.get("status", "").endswith(" ok installed"):
                continue
            name = rec.get("package", "")
            installed.add(name)
            if flagged.search(name):
                self.note("REVIEW", "PACKAGE", "dpkg", name)
            if rec["status"].startswith("hold "):
                self.note("REVIEW", "HOLD", "dpkg", name + " may be intentionally held")
        self.companion_installed = installed
        self.count["packages"] = len(installed)
        codename = (
            self.release.get("UBUNTU_CODENAME")
            or self.release.get("DEBIAN_CODENAME")
            or self.release.get("VERSION_CODENAME", "")
        )
        suites = set()
        for p in (
            ["/etc/apt/sources.list"]
            + self.children("/etc/apt/sources.list.d", "*.list")
            + self.children("/etc/apt/sources.list.d", "*.sources")
        ):
            src = self.read(p)
            if p.endswith(".sources"):
                for rec in entries(src):
                    if rec.get("enabled", "").lower() in ("no", "false", "0"):
                        self.note("INFO", "REPO_DISABLED", p, "A disabled stanza was excluded")
                        continue
                    if "deb" in rec.get("types", "").split() and rec.get("uris"):
                        suites.update(rec.get("suites", "").split())
                    if rec.get("trusted", "").lower() == "yes":
                        self.note("HIGH", "APT_TRUST", p, "Repository marked trusted")
            else:
                for n, row in lines(src):
                    match = re.match(r"^deb\s+(?:\[[^\]]+\]\s+)?\S+\s+([^\s#]+)", row)
                    if match:
                        suites.add(match[1])
                    if re.search(r"(?i)trusted\s*=\s*yes|^deb\s+cdrom:", row):
                        self.note(
                            "REVIEW",
                            "APT_SOURCE",
                            p + ":" + str(n),
                            "Verify trust flags and media source",
                        )
        for suite in sorted(suites):
            if any(bad in suite.lower() for bad in ("kali", "parrot")) or (
                codename and suite.endswith("-security") and suite != codename + "-security"
            ):
                self.note("REVIEW", "REPO_SUITE", "/etc/apt", suite + " vs " + codename)
        if not any(
            s.endswith(("-security", "/updates"))
            and (not codename or s.startswith(codename + "-") or s == codename + "/updates")
            for s in suites
        ):
            self.note(
                "REVIEW",
                "SECURITY_REPO",
                "/etc/apt",
                "No matching active security suite detected for " + codename,
            )
        auto = False
        for p in self.children("/etc/apt/apt.conf.d") + ["/etc/apt/apt.conf"]:
            for n, row in lines(self.read(p)):
                if re.search(r'(?i)periodic::unattended-upgrade\s+"[1-9]', row):
                    auto = True
                if re.search(
                    r'(?i)(allowunauthenticated|allowinsecurerepositories)\s+"?(true|1)|verify-peer\s+"?(false|0)',
                    row,
                ):
                    self.note("HIGH", "APT_VERIFICATION", p + ":" + str(n), "Review disabled validation")
                if re.search(r"(?i)(pre|post)-invoke", row) and re.search(
                    r"/(?:tmp|home|dev/shm)/|\bcurl\b|\bwget\b", row
                ):
                    self.note("HIGH", "APT_HOOK", p + ":" + str(n), "Inspect package manager hook")
        if self.os == "linuxmint" and "mintupdate" in installed:
            if not self.info("/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled"):
                self.note(
                    "REVIEW", "MINT_UPDATE", "mintupdate", "Check automatic upgrade flag and timer"
                )
        elif not auto or "unattended-upgrades" not in installed:
            self.note(
                "REVIEW", "AUTO_UPDATE", "APT", "Verify unattended-upgrades and effective schedule"
            )

    def startup(self):
        sources = {
            "/etc/crontab",
            "/etc/anacrontab",
            "/etc/rc.local",
            "/etc/profile",
            "/etc/rc.conf",
            "/etc/rc.conf.local",
            "/etc/inetd.conf",
            "/boot/loader.conf",
            "/etc/bash.bashrc",
            "/etc/csh.cshrc",
            "/etc/ld.so.preload",
            "/etc/rc.local.d",
        }
        roots = [
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/cron.hourly",
            "/etc/profile.d",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/etc/xdg/autostart",
            "/usr/local/etc/cron.d",
        ]
        if self.bsd:
            roots += [
                "/var/cron/tabs",
                "/etc/rc.conf.d",
                "/usr/local/etc/rc.d",
                "/usr/local/etc/periodic",
                "/boot/loader.conf.d",
            ]
        else:
            roots += [
                "/var/spool/cron/crontabs",
                "/etc/systemd/system",
                "/etc/systemd/user",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
                "/etc/network/if-up.d",
                "/etc/tmpfiles.d",
                "/etc/udev/rules.d",
                "/etc/NetworkManager/dispatcher.d",
                "/etc/polkit-1/rules.d",
                "/usr/local/lib/systemd/system",
            ]
        for home in self.home:
            sources.update(
                home + "/" + x for x in (".profile", ".bashrc", ".cshrc", ".zshrc", ".ssh/rc")
            )
            for d in (home + "/.config/autostart", home + "/.config/systemd/user"):
                sources.update(self.children(d))
        for d in roots:
            for p, m in self.walk(d, 2, 5000):
                if stat.S_ISLNK(m.mode) and "/systemd/" in p:
                    try:
                        link = self.fs.link(p)
                    except OSError:
                        continue
                    if link.startswith(
                        ("/home/", "/tmp/", "/var/tmp/", "/opt/", "/dev/shm/", "/usr/local/")
                    ):
                        self.note("REVIEW", "UNIT_LINK", p, "Points to " + link)
                        if ".." not in link.split("/") and link.endswith(
                            (".service", ".socket", ".timer")
                        ):
                            sources.add(link)
                    elif link == "/dev/null" and p.startswith("/etc/"):
                        self.note("REVIEW", "MASKED_UNIT", p, "Explicitly masked")
                elif stat.S_ISREG(m.mode) and m.size <= MiB:
                    sources.add(p)
        signal = re.compile(
            r"(?i)(?:\b(?:ncat|netcat|nc|socat)\s+|/dev/(tcp|udp)/|"
            r"(?:curl|wget)\b.{0,180}\|\s*(?:ba)?sh\b|"
            r"\b(?:ba)?sh\s+-i\b|(?:base64\s+(-d|--decode)|/dev/shm/))"
        )
        refs = collections.defaultdict(set)
        for p in sorted(sources):
            if not self.info(p):
                continue
            data = self.read(p, MiB)
            if "\0" in data:
                continue
            for n, row in lines(data):
                row = row[:4096]
                loc = p + ":" + str(n)
                if p == "/etc/ld.so.preload":
                    self.note("HIGH", "GLOBAL_PRELOAD", loc, "Check system-wide library injection")
                if signal.search(row):
                    self.note(
                        "HIGH",
                        "STARTUP_COMMAND",
                        loc,
                        "Inspect network utility, shell or encoded startup action",
                    )
                if re.search(
                    r"(?i)(?:LD_PRELOAD\s*=|LD_LIBRARY_PATH\s*=.*?/(?:home|tmp)/|alias\s+(?:sudo|su|ssh|passwd|ls|cd)=)",
                    row,
                ) and not re.match(r"""alias\s+ls=['"]?ls\s+--color(?:=auto)?['"]?$""", row):
                    self.note("REVIEW", "ENV_OVERRIDE", loc, "Review loader or command substitution")
                if re.search(r"(?i)polkit\.Result\.YES", row):
                    self.note("REVIEW", "POLKIT", loc, "Check unconditional authorization")
                if re.search(
                    r"(?i)(?:Exec\w*=|^\*|\broot\b|^@).*(?:/home/|/tmp/|/var/tmp/|/dev/shm/)", row
                ):
                    self.note(
                        "REVIEW", "STARTUP_LOCATION", loc, "Inspect use of user or temporary storage"
                    )
                if not ("cron" in p or "/systemd/" in p or "/rc." in p or p == "/etc/inetd.conf"):
                    continue
                for ref in re.findall(
                    r'(?:^|[\s=";@!-])(/(?:opt|home|root|tmp|usr/local|var/tmp|dev/shm)/[\w./+-]+)', row
                ):
                    if ".." in ref.split("/") or len(ref) > 380:
                        continue
                    m = self.info(ref)
                    if not m or not stat.S_ISREG(m.mode):
                        continue
                    refs[ref].add(p)
                    for part in [ref] + [str(x) for x in PurePosixPath(ref).parents if str(x) != "/"]:
                        pm = self.info(part)
                        if pm and (pm.uid != 0 or pm.mode & 0o022) and not stat.S_ISLNK(pm.mode):
                            self.note(
                                "HIGH" if p.startswith("/etc/") else "REVIEW",
                                "STARTUP_TRUST",
                                loc,
                                "Verify owner/write access to " + part,
                            )
                            break
        for ref, paths in refs.items():
            if len(paths) > 1:
                self.note("REVIEW", "SHARED_STARTUP", ref, "Referenced by %d startup files" % len(paths))
            m = self.info(ref)
            if m and m.size < MiB:
                x = self.read(ref)
                if "\0" not in x and signal.search(x):
                    self.note(
                        "HIGH",
                        "STARTUP_TARGET",
                        ref,
                        "Referenced by " + sorted(paths)[0] + ". Inspect command behavior",
                    )
        self.count["startup_targets"] = len(refs)
        for n, row in lines(self.read("/etc/hosts")):
            bits = row.split("#")[0].split()
            if len(bits) > 1 and any(
                re.search(
                    r"(?i)(?:debian|ubuntu|mint|freebsd|github|update|security|microsoft|mozilla)", x
                )
                for x in bits[1:]
            ):
                self.note(
                    "REVIEW",
                    "HOST_OVERRIDE",
                    "/etc/hosts:" + str(n),
                    "Verify local override of an update or vendor name",
                )

    def applications(self):
        patterns = [
            ("FTP_ANON", r"^anonymous_enable\s*=\s*(yes|1|true)\b"),
            ("WEB_LISTING", r"^(?:autoindex\s+on|options\b.*(?<![-\w])\+?indexes\b)"),
            ("WEB_ROOT", r"^(?:user\s+root\b|user\s*=\s*root\b)"),
            ("WEB_TLS", r"^ssl_protocols\s+.*\b(?:SSLv[23]|TLSv1(?:\.1)?)\s*[; ]"),
            ("WEB_LOGS", r"^access_log\s+off"),
            ("PHP_DEBUG", r"^(display_errors|expose_php|allow_url_include)\s*=\s*(on|1|true)\b"),
            ("SAMBA_GUEST", r"^(?:guest ok|public|guest only)\s*=\s*yes"),
            ("ROOT_SHARE", r"^path\s*=\s*/\s*$"),
            (
                "OPEN_DB",
                r"^(?:skip[-_]grant[-_]tables\s*$|bind[-_]address\s*=\s*(?:0\.0\.0\.0|::|\*)|protected-mode\s+no)",
            ),
            ("DB_LOCAL_FILE", r"^local[-_]infile\s*=\s*(1|true|on)\b"),
            ("POSTGRES_TRUST", r"^(?:host|local)\S*\s+.*\btrust\b"),
            (
                "MAIL_TLS",
                r"^(?:disable_plaintext_auth\s*=\s*no|ssl\s*=\s*no|smtpd_tls_security_level\s*=\s*none)",
            ),
            ("WEBMAIL_INSTALLER", r".*enable_installer.*=\s*true\b"),
            ("SEARCH_AUTH", r"^xpack\.security\.enabled\s*:\s*false"),
            (
                "CONTAINER_PRIVILEGE",
                r'^(?:privileged\s*:\s*true|pid\s*:\s*["'
                + "'"
                + r"]?host|.*docker\.sock:|-\s*SYS_ADMIN|.*insecure-registries)",
            ),
            ("DEBUG_MODE", r".*WP_DEBUG.{0,15}true\b"),
        ]
        patterns = [(k, re.compile(s, re.I)) for k, s in patterns]
        files = set()
        for prefix in ["/etc", "/usr/local/etc"]:
            for p in (
                "vsftpd.conf",
                "smb4.conf",
                "redis.conf",
                "my.cnf",
                "docker/daemon.json",
                "roundcube/config.inc.php",
                "postgresql/pg_hba.conf",
            ):
                files.add(prefix + "/" + p)
            for d in (
                "nginx",
                "apache2",
                "apache24",
                "php",
                "mysql",
                "redis",
                "samba",
                "dovecot",
                "postfix",
                "postgresql",
                "elasticsearch",
                "kibana",
                "vsftpd",
            ):
                for p, m in self.walk(prefix + "/" + d, 4, 1600):
                    if stat.S_ISREG(m.mode) and (
                        p.endswith((".cnf", ".conf", ".ini", ".cf", ".yml")) or "/sites-available/" in p
                    ):
                        files.add(p)
        for base in ("/opt", "/srv", "/var/www", "/usr/local/www"):
            for p, _ in self.walk(base, 3, 3500):
                if p.split("/")[-1] in (
                    "wp-config.php",
                    "compose.yml",
                    "compose.yaml",
                    "docker-compose.yaml",
                    "docker-compose.yml",
                ):
                    files.add(p)
        for p in sorted(files):
            for n, row in lines(self.read(p)):
                for name, pat in patterns:
                    if pat.match(row[:3000]):
                        self.note(
                            "REVIEW",
                            name,
                            p + ":" + str(n),
                            "Verify active configuration against service requirements",
                        )
        for home in self.home:
            for d in self.children(home + "/.mozilla/firefox"):
                for f in ("prefs.js", "user.js"):
                    for n, row in lines(self.read(d + "/" + f)):
                        if re.search(
                            r'(?:browser\.safebrowsing\.[^"]+|dom\.security\.https_only_mode|signon\.management\.page\.breach-alerts\.enabled)",\s*false',
                            row,
                        ):
                            self.note(
                                "REVIEW",
                                "BROWSER_PREF",
                                d + "/" + f + ":" + str(n),
                                "Disabled browser protection",
                            )
        for d in ("/var/www", "/usr/local/www"):
            for p, m in self.walk(d, 7, 12000):
                if (
                    not stat.S_ISREG(m.mode)
                    or not p.lower().endswith((".php", ".phtml", ".php5"))
                    or m.size > MiB
                ):
                    continue
                text = self.read(p)
                if re.search(
                    r"(?i)\b(?:system|exec|shell_exec|assert|passthru|eval|popen)\s*\(\s*(?:\$_(?:POST|GET|REQUEST|COOKIE)|base64_decode\s*\()",
                    text,
                ):
                    self.note(
                        "HIGH", "WEB_CODE", p, "Inspect direct request-to-command or dynamic code flow"
                    )

    def integrity(self):
        if self.a.fast:
            return
        if self.bsd:
            self.note(
                "INFO",
                "BASE_INTEGRITY",
                "FreeBSD",
                "Verify the base system separately against a trusted release manifest",
            )
            return
        files = self.children("/var/lib/dpkg/info", "*.md5sums")
        if not files:
            self.note("SKIP", "PACKAGE_HASH", "dpkg", "No local checksum manifests")
            return
        for f in files:
            for row in self.read(f, 8 * MiB).splitlines():
                if len(row) < 35 or row[32:34] != "  ":
                    continue
                name = row[34:]
                if not name.startswith(
                    ("bin/", "sbin/", "usr/bin/", "usr/sbin/", "usr/lib/", "lib/", "usr/libexec/")
                ):
                    continue
                if ".." in name.split("/") or len(name) > 600:
                    continue
                p = "/" + name
                if name.startswith(("bin/", "sbin/", "lib/")):
                    top = "/" + name.split("/")[0]
                    if self.info(top) and stat.S_ISLNK(self.info(top).mode):
                        p = "/usr" + p
                self.known.add(p)
                if not re.search(
                    r"/(?:[a-zA-Z0-9_-]*pam_[^/]*\.so|sudo|su|sshd|ssh|ufw|login|passwd|"
                    r"apt(?:-get)?|dpkg|bash|dash|sh|systemctl|systemd|cron|crontab|ss|"
                    r"sysctl|nft|iptables|polkitd|pkexec|chage|usermod|visudo|python3\.\d+|"
                    r"ld-linux[^/]*\.so\.\d+|libpam\.so\.[^/]+|libcrypto\.so\.[^/]+)$",
                    p,
                ):
                    continue
                m = self.info(p)
                if not m or not stat.S_ISREG(m.mode):
                    self.note("REVIEW", "PACKAGE_PATH", p, "Missing, linked, or diverted package file")
                    continue
                if m.size > 32 * MiB:
                    self.note("SKIP", "PACKAGE_SIZE", p, "Over checksum limit")
                    continue
                payload = self.raw(p, 32 * MiB)
                if not payload and m.size:
                    continue
                try:
                    try:
                        digest = hashlib.md5(payload, usedforsecurity=False).hexdigest()
                    except TypeError:
                        digest = hashlib.md5(payload).hexdigest()
                except ValueError:
                    self.note("SKIP", "PACKAGE_HASH", "dpkg", "MD5 disabled by policy")
                    return
                self.count["critical_hashes"] += 1
                if digest != row[:32].lower():
                    self.bad_programs.add(p.split("/")[-1])
                    self.note(
                        "HIGH",
                        "PACKAGE_MISMATCH",
                        p,
                        "Differs from local dpkg manifest. Verify with trusted media",
                    )
        self.count["package_manifests"] = len(files)

    def extra_files(self):
        if self.a.fast:
            return
        shells = {}
        for prefix in ("/bin/", "/usr/bin/", "/usr/local/bin/"):
            for tool in ("bash", "sh", "csh", "tcsh", "dash", "ksh", "zsh", "fish"):
                path = prefix + tool
                m = self.info(path)
                if m and stat.S_ISREG(m.mode) and 0 < m.size < 8 * MiB:
                    shells[hashlib.sha256(self.raw(path, 8 * MiB)).digest()] = path
        exposed = collections.defaultdict(list)
        for d, depth in [
            ("/etc", 5),
            ("/usr/local/bin", 2),
            ("/usr/local/sbin", 2),
            ("/usr/bin", 0),
            ("/usr/sbin", 0),
            ("/bin", 0),
            ("/sbin", 0),
            ("/usr/lib", 1),
            ("/opt", 4),
            ("/srv", 4),
            ("/var/tmp", 2),
            ("/tmp", 2),
            ("/var/lib", 0),
            ("/root", 4),
            ("/home", 6),
            ("/usr/home", 6),
        ]:
            for p, m in self.walk(d, depth, 30000):
                self.count["entries"] += 1
                reg = stat.S_ISREG(m.mode)
                folder = stat.S_ISDIR(m.mode)
                if not reg and not folder:
                    continue
                user = d in ("/home", "/root", "/usr/home")
                leaf = p.rsplit("/", 1)[-1]
                if m.mode & 0o002 and (reg or not m.mode & 0o1000) and p not in self.plan:
                    if user:
                        exposed["/".join(p.split("/")[: len(d.split("/")) + int(d != "/root")])].append(
                            p
                        )
                    else:
                        self.note(
                            "REVIEW" if d in ("/tmp", "/var/tmp") else "HIGH",
                            "WORLD_WRITE",
                            p,
                            "Check owner and expected access",
                        )
                if (
                    folder
                    and leaf.startswith(".")
                    and d in ("/usr/lib", "/etc", "/var/lib", "/opt")
                    and leaf
                    not in (".git", ".java", ".pwd.lock", ".build-id", ".dwz", ".Sent", ".Trash")
                    and not p.startswith("/etc/skel/")
                ):
                    self.note("REVIEW", "HIDDEN_DIR", p, "Verify directory purpose")
                if not reg:
                    continue
                if m.mode & 0o6000 and m.mode & 0o111:
                    unusual = d.startswith(
                        ("/home", "/root", "/opt", "/usr/local", "/tmp", "/var/tmp")
                    ) or (self.known and p not in self.known)
                    if m.mode & 0o4000 and m.uid == 0 and 0 < m.size < 8 * MiB:
                        match = shells.get(hashlib.sha256(self.raw(p, 8 * MiB)).digest())
                        if match:
                            self.note(
                                "HIGH",
                                "SETUID_SHELL",
                                p,
                                "Root setuid executable matches " + match + " byte for byte",
                            )
                        elif unusual and leaf not in ("sudo", "doas", "sudoedit", "pkexec"):
                            self.note(
                                "HIGH", "LOCAL_SETUID", p, "Verify provenance of root setuid executable"
                            )
                    self.note(
                        "REVIEW" if unusual else "INFO",
                        "SET_ID",
                        p,
                        "UID %d, mode %04o" % (m.uid, stat.S_IMODE(m.mode)),
                    )
                if not self.bsd and (
                    m.mode & 0o111 or p in self.plan or p.startswith(("/etc/ssh/", "/etc/sudoers"))
                ):
                    try:
                        attrs = self.fs.attrs(p)
                    except OSError:
                        self.count["attribute_errors"] += 1
                        continue
                    if "security.capability" in attrs:
                        self.note("REVIEW", "CAPABILITY", p, "Check Linux file capabilities")
                    if "system.posix_acl_access" in attrs:
                        self.note("REVIEW", "EXTENDED_ACL", p, "Check named ACL grants and mask")
                if user or d in ("/srv", "/opt", "/tmp", "/var/tmp", "/etc"):
                    if re.search(
                        r"(?i)\.(mp3|mp4|mkv|avi|ogg|m4a|flac|wav|webm|mov|torrent|xlsm|docm|pptm)$", leaf
                    ):
                        self.note("REVIEW", "MEDIA_OR_MACRO", p, "Check role before moving or deleting")
                    if re.search(
                        r"(?i)(?:passw(?:or)?ds?|credentials?|secrets?|\.env)(?:\.(txt|csv|bak|old|ods|xlsx)|~)$|^\.env$",
                        leaf,
                    ):
                        self.note(
                            "REVIEW", "SENSITIVE_NAME", p, "Review exposure without copying contents"
                        )
                    if user and (leaf.lower().startswith(("forensic", "readme")) and "/Desktop/" in p):
                        self.note("INFO", "SCENARIO_FILE", p, "Read before changing the image")
                    if user and re.search(r"(?i)\.(jpg|jpeg|png|txt)$", leaf) and m.size > 16:
                        try:
                            magic = self.fs.read(p, 8)
                        except OSError:
                            continue
                        if magic.startswith((b"PK\x03\x04", b"%PDF-", b"\x7fELF", b"MZ\x90\x00")):
                            self.note(
                                "REVIEW",
                                "DISGUISED_FILE",
                                p,
                                "Header suggests archive, document or program",
                            )
        for base, affected in exposed.items():
            self.note(
                "REVIEW",
                "HOME_WORLD_WRITE",
                base,
                "%d writable entries. First example %s" % (len(affected), affected[0]),
            )
            self.count["writable_home_entries"] += len(affected)
        if self.count["attribute_errors"]:
            self.note("SKIP", "ATTRIBUTES", "filesystem", "Some extended attributes were unreadable")
        if self.live and not self.bsd:
            for p in self.children("/proc"):
                if not p.split("/")[-1].isdigit():
                    continue
                try:
                    target = os.readlink(p + "/exe")
                except OSError:
                    continue
                if target.endswith(" (deleted)") or target.startswith(
                    ("/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:")
                ):
                    self.note(
                        "REVIEW",
                        "PROCESS_IMAGE",
                        p + "/exe",
                        "Deleted, temporary or memory-backed executable. Check recent upgrades",
                    )

    def runtime(self):
        policy = BSD_SYS if self.bsd else LINUX_SYS
        if self.bsd:
            rcdata = "\n".join(
                self.read(p)
                for p in ["/etc/rc.conf", "/etc/rc.conf.local"] + self.children("/etc/rc.conf.d")
            )
            for var in (
                "pf",
                "firewall",
                "sshd",
                "auditd",
                "syslogd",
                "inetd",
                "telnetd",
                "rpcbind",
                "sendmail",
                "ntpd",
                "local_unbound",
            ):
                flags = re.findall(r"(?im)^\s*" + var + r'_enable\s*=\s*["\x27]?(\w+)', rcdata)
                if flags:
                    self.note(
                        "REVIEW"
                        if len(set(flags)) > 1
                        or (var in ("inetd", "telnetd", "rpcbind") and flags[-1].upper() == "YES")
                        else "INFO",
                        "RC_FLAG",
                        var,
                        "Explicit rc values " + ", ".join(flags) + " (verify runtime separately)",
                    )
            for n, row in lines(self.read("/etc/inetd.conf")):
                if row.split()[0].lower() in ("ftp", "telnet", "shell", "login", "exec", "tftp"):
                    self.note(
                        "REVIEW", "INETD", "/etc/inetd.conf:" + str(n), "Verify required legacy service"
                    )
        values = collections.defaultdict(set)
        for p in (
            ["/etc/sysctl.conf", "/etc/sysctl.conf.local"]
            + self.children("/etc/sysctl.d", "*.conf")
            + self.children("/usr/lib/sysctl.d", "*.conf")
        ):
            for n, row in lines(self.read(p)):
                k, _, v = row.partition("=")
                k = k.strip().lstrip("-")
                v = v.split("#")[0].strip()
                if k in policy and re.fullmatch(r"-?\d{1,10}", v):
                    values[k].add(v)
                    if v != policy[k]:
                        self.note(
                            "REVIEW",
                            "SYSCTL_FILE",
                            p + ":" + str(n),
                            k + "=" + v + " (check precedence)",
                        )
        for k, v in values.items():
            if len(v) > 1:
                self.note("REVIEW", "SYSCTL_CONFLICT", k, "Multiple values in configuration")
        if not self.live:
            self.note(
                "SKIP",
                "LIVE_ONLY",
                "offline",
                "No process, active firewall, effective SSH, service, runtime sysctl or socket checks",
            )
            for svc in self.a.services:
                self.note("SKIP", "SERVICE", svc, "Check running state in the guest")
            return
        for k, want in policy.items():
            current = self.cmd("sysctl", "-n", k)
            if current is None:
                self.note("SKIP", "KERNEL", k, "Unavailable")
            elif current != want:
                self.note(
                    "REVIEW", "KERNEL", k, "Live %s. Suggested %s for a standalone lab" % (current, want)
                )
                if (
                    current in ("0", "1", "2")
                    and not k.startswith("security.bsd.see_other")
                    and not (k.endswith("tcp_syncookies") and current == "2")
                ):
                    self.kernel_plan.append(dict(sysctl=k, old=current, new=want))
        if self.bsd:
            sockets = self.cmd("sockstat", "-4", "-6", "-l", required=True)
            pf = self.cmd("pfctl", "-si") or ""
            fw = self.cmd("sysctl", "-n", "net.inet.ip.fw.enable")
            if "Status: Enabled" in pf or fw == "1":
                self.note("INFO", "FIREWALL", "pf / ipfw", "Enabled indication found. Verify rules")
            else:
                self.note(
                    "REVIEW", "FIREWALL", "pf / ipfw", "No active indication, or insufficient privileges"
                )
            # rc files are shell code. Never source them or start arbitrary service scripts.
            running = set((self.cmd("ps", "-axo", "comm=", required=True) or "").split())
            for svc in self.a.services:
                key = {"ssh": "sshd", "apache": "apache24", "mysql": "mysql_server"}.get(svc, svc)
                matches = re.findall(
                    r"(?im)^\s*" + re.escape(key) + r'_enable\s*=\s*["\x27]?(\w+)', rcdata
                )
                process = {"apache24": "httpd", "mysql_server": "mysqld", "postgresql": "postgres"}.get(
                    key, key
                )
                msg = (
                    "rc flag "
                    + (matches[-1] if matches else "unknown")
                    + ", process "
                    + ("seen" if process in running else "unconfirmed")
                )
                self.note(
                    "INFO"
                    if matches and matches[-1].upper() == "YES" and process in running
                    else "REVIEW",
                    "SERVICE",
                    svc,
                    msg,
                )
        else:
            sockets = self.cmd("ss", "-H", "-lntu", required=True)
            extra_live(self)
            for svc in self.a.services:
                unit = {"sshd": "ssh", "apache": "apache2"}.get(svc, svc)
                if not unit.endswith((".service", ".socket", ".timer")):
                    unit += ".service"
                active = self.cmd("systemctl", "is-active", unit)
                enabled = self.cmd("systemctl", "is-enabled", unit)
                if (
                    unit == "ssh.service"
                    and active != "active"
                    and self.cmd("systemctl", "is-active", "ssh.socket") == "active"
                ):
                    self.note(
                        "INFO", "SERVICE", svc, "SSH socket active. Test an actual connection separately"
                    )
                else:
                    self.note(
                        "INFO" if active == "active" and enabled == "enabled" else "REVIEW",
                        "SERVICE",
                        svc,
                        "active=%s, boot=%s" % (active or "unconfirmed", enabled or "unconfirmed"),
                    )
            if self.os == "linuxmint" and self.info(
                "/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled"
            ):
                if (
                    self.cmd("systemctl", "is-enabled", "mintupdate-automation-upgrade.timer")
                    != "enabled"
                ):
                    self.note(
                        "REVIEW",
                        "MINT_TIMER",
                        "mintupdate",
                        "Flag present but timer enablement unconfirmed",
                    )
            for unit in ("auditd", "rsyslog", "systemd-journald", "apparmor"):
                state = self.cmd("systemctl", "is-active", unit + ".service")
                self.note("INFO", "MONITOR", unit, state or "not confirmed active")
        for row in (sockets or "").splitlines():
            f = row.split()
            if self.bsd and len(f) >= 6 and f[0] != "USER":
                self.note("INFO", "LISTENER", f[1], f[4] + " " + f[5])
            elif not self.bsd and len(f) >= 5:
                self.note("INFO", "LISTENER", f[0], f[4])

    def run(self):
        read_scenario(self)
        for check in (
            self.identities,
            self.permissions,
            self.integrity,
            self.ssh,
            self.auth_policy,
            self.package_policy,
            self.startup,
            lambda: extra_audit(self),
            self.applications,
            self.extra_files,
            self.runtime,
        ):
            check()
        companion_checks(self)
        combined_playbook(self)
        return self


LINUX_SYS = {
    "kernel.randomize_va_space": "2",
    "kernel.dmesg_restrict": "1",
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "fs.suid_dumpable": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
}
BSD_SYS = {
    "security.bsd.see_other_uids": "0",
    "security.bsd.see_other_gids": "0",
    "net.inet.ip.redirect": "0",
    "net.inet.icmp.drop_redirect": "1",
    "net.inet.ip.sourceroute": "0",
    "net.inet.ip.accept_sourceroute": "0",
    "net.inet6.ip6.redirect": "0",
    "kern.sugid_coredump": "0",
}


# Apply only to the running guest. Offline analysis never calls these functions.
def persist(path, obj):
    with open(path, "x", encoding="utf-8") as h:
        json.dump(obj, h, indent=2, sort_keys=True)
        h.write("\n")
        h.flush()
        os.fsync(h.fileno())


def guarded_open(path, uid=0):
    """Pin every directory and the final inode. Refuse links, devices and unsafe ancestors."""
    components = parts(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in components[:-1]:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = parent
            st = os.fstat(fd)
            if st.st_uid not in (0, uid) or st.st_mode & 0o022:
                raise ValueError("Untrusted parent of " + path)
        st = os.stat(components[-1], dir_fd=fd, follow_symlinks=False)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError("Not a plain path " + path)
        return os.open(components[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)


def change_mode(item, undo=False):
    path = item["path"]
    source, target = (item["new"], item["old"]) if undo else (item["old"], item["new"])
    uid = item.get("uid", 0)
    if uid and not (1000 <= uid < 60000 and re.fullmatch(r"/home/[A-Za-z_][A-Za-z0-9_.-]*\$?(?:/\.(?:bash_history|zsh_history|mysql_history|psql_history))?", path)):
        raise ValueError("Unrecognized user-owned target")
    fd = guarded_open(path, uid)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino, st.st_uid, st.st_gid) != (item["dev"], item["ino"], uid, item["gid"]):
            raise ValueError("Owner or file identity changed")
        if stat.S_ISREG(st.st_mode):
            if st.st_nlink != 1:
                raise ValueError("Unexpected hard link")
            if "mtime" in item and item["mtime"] != st.st_mtime_ns:
                raise ValueError("File contents may have changed")
        if stat.S_IMODE(st.st_mode) == target:
            return False
        if stat.S_IMODE(st.st_mode) != source:
            raise ValueError("Mode changed after audit")
        if hasattr(os, "listxattr") and "system.posix_acl_access" in os.listxattr(fd):
            raise ValueError("Extended ACL requires manual review")
        if platform.system() == "FreeBSD":
            acl = subprocess.run(
                ["/bin/getfacl", "-q", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=ENV,
                timeout=5,
                check=True,
            ).stdout.decode("utf-8", "replace")
            if not acl or any(
                not row.strip().startswith(
                    ("user::", "group::", "other::", "owner@:", "group@:", "everyone@:")
                )
                for row in acl.splitlines()
                if row.strip()
            ):
                raise ValueError("Nontrivial or unreadable ACL")
            if "owner@:" in acl and ("deny" in acl or acl.count("allow") != 3):
                raise ValueError("NFSv4 ACL requires manual review")
        os.fchmod(fd, target)
        if stat.S_IMODE(os.fstat(fd).st_mode) != target:
            raise ValueError("Mode verification failed")
        return True
    finally:
        os.close(fd)


def kernel_change(item, undo):
    policy = BSD_SYS if platform.system() == "FreeBSD" else LINUX_SYS
    key = item["sysctl"]
    if policy.get(key) != item["new"] or item["old"] not in ("0", "1", "2"):
        raise ValueError("Unrecognized kernel change")
    old, new = (item["new"], item["old"]) if undo else (item["old"], item["new"])

    def get():
        return (
            subprocess.check_output(["sysctl", "-n", key], env=ENV, timeout=6, stderr=subprocess.DEVNULL)
            .decode()
            .strip()
        )

    if get() == new:
        return False
    if get() != old:
        raise ValueError("Runtime value changed after audit")
    subprocess.run(
        ["sysctl", key + "=" + new],
        env=ENV,
        timeout=6,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if get() != new:
        raise ValueError("Kernel verification failed")
    return True


def operate(audit, args):
    root = Path("/root")
    directory = root / ".cp-audit"
    for d in [root, directory]:
        if d == directory:
            d.mkdir(mode=0o700, exist_ok=True)
        st = d.lstat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != 0
            or st.st_mode & (0o077 if d == directory else 0o022)
        ):
            raise ValueError("Recovery folder or parent is unsafe")
    import fcntl

    lock = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.undo:
            runid = args.undo
            if not re.fullmatch(r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}", runid):
                raise ValueError("Invalid recovery ID")
            journal = directory / (runid + ".json")
            st = journal.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_nlink != 1:
                raise ValueError("Unsafe recovery journal")
            state = json.loads(journal.read_text(encoding="utf-8"))
            if state["os"] != audit.os:
                raise ValueError("Journal does not match guest OS")
            if state.get("pending"):
                print("Interrupted operation. Inspect the pending journal entry manually.", file=sys.stderr)
            changes = list(reversed(state["changes"]))
        else:
            if "sysctl" in audit.bad_programs and args.kernel:
                raise ValueError("Kernel changes blocked by failed sysctl integrity check")
            changes = sorted(audit.plan.values(), key=lambda i: i["path"].count("/"))
            for item in changes:
                st = os.lstat(item["path"])
                item["mtime"] = st.st_mtime_ns
            if args.kernel:
                changes += audit.kernel_plan
            if not changes:
                print("No eligible changes.")
                return 0
            runid = time.strftime("%Y%m%dT%H%M%S") + "-" + os.urandom(4).hex()
            journal = directory / (runid + ".json")
            state = dict(os=audit.os, changes=[], boot=boot_id())
            persist(journal, state)
            os.fsync(lock)
            if args.auto_fix and args.json==os.getcwd()+"/before.json" and re.fullmatch(r"/root/cp-harden\.[A-Za-z0-9]{10}",os.getcwd()):
                with open("core-id","x",encoding="ascii") as h:
                    h.write(runid+"\n")
                    h.flush()
                    os.fsync(h.fileno())
            print("Recovery journal " + str(journal), flush=True)
            import shlex
            print("Recovery command   sh " + shlex.quote(os.path.realpath(__file__)) + " --undo " + runid, flush=True)
        errors = done = 0
        for item in changes:
            name = item.get("path", item.get("sysctl"))
            if "sysctl" in item and (not state.get("boot") or state["boot"] != boot_id()):
                print("SKIPPED runtime value after reboot or unknown boot ID  " + clean(name))
                continue
            if not args.undo:
                state["pending"] = item
                commit_step(journal, lock, state)
            try:
                changed = (kernel_change if "sysctl" in item else change_mode)(item, bool(args.undo))
                if changed:
                    done += 1
                    if not args.undo:
                        state["changes"].append(item)
                print(("VERIFIED " if changed else "NO CHANGE ") + clean(name))
            except (OSError, ValueError, subprocess.SubprocessError) as e:
                print("SKIPPED " + clean(name) + "  " + clean(e), file=sys.stderr)
                errors += 1
                if not args.undo:
                    state.setdefault("unverified", []).append(item)
            if not args.undo:
                state.pop("pending")
                commit_step(journal, lock, state)
        print("%d verified changes, %d errors or conflicts" % (done, errors))
        return 3 if errors else 0
    finally:
        os.close(lock)


def row_key(row):
    return tuple(row[k] for k in ("level", "rule", "path", "detail"))


def summary(audit):
    a = audit.a
    rows = sorted(
        audit.rows, key=lambda row: (LEVELS.index(row["level"]), row["rule"], row["path"], row["detail"])
    )
    context = {
        "system": audit.label,
        "live": audit.live,
        "fast": a.fast,
        "expanded_linux": audit.live and not audit.bsd and not a.core_only,
        "services": sorted(a.services),
        "users": sorted(a.users) if a.users is not None else None,
        "admins": sorted(a.admins) if a.admins is not None else None,
        "groups": {k: sorted(v) for k, v in a.groups.items()},
    }
    report = {
        "version": VERSION,
        "context": context,
        "findings": rows,
        "counts": audit.count,
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "permission_plan": list(audit.plan.values()),
        "optional_runtime_plan": audit.kernel_plan,
        "configuration_sha256": audit.fingerprints,
    }
    print(
        "\nCP AUDIT  "
        + VERSION
        + "   |   "
        + audit.label
        + "   |   "
        + ("live" if audit.live else "offline")
        + "   |   "
        + ("fast" if a.fast else "full")
        + "   |   practice only"
    )
    print("Findings require review. Preserve evidence and required services.")
    if a.compare:
        prior = json.loads(Path(a.compare).read_text(encoding="utf-8"))
        if prior.get("context") != context or prior.get("version") != VERSION:
            raise ValueError("Compare using the same version, OS, checks and scenario options")
        old = set(map(row_key, prior["findings"]))
        new = set(map(row_key, rows))
        before = prior.get("configuration_sha256", {})
        for path in sorted(set(before) | set(audit.fingerprints)):
            if before.get(path) != audit.fingerprints.get(path):
                state = (
                    "changed"
                    if path in before and path in audit.fingerprints
                    else ("newly read" if path not in before else "no longer read")
                )
                print("CONFIG " + state + "  " + clean(path))
        print(
            "\nSince last report on this profile   +%d new   -%d no longer observed"
            % (len(new - old), len(old - new))
        )
        for mark, delta in [("+", new - old), ("-", old - new)]:
            for item in sorted(delta):
                print(mark + "  " + "  ".join(clean(x) for x in item))
    featured = {"README_SOURCE", "README_USERS", "README_ADMINS", "README_SERVICES", "README_OVERRIDE", "PLAYBOOK_SUMMARY"}
    for r in rows:
        if r["rule"] in featured:
            print("  %-22s  %s  %s" % (r["rule"],r["path"],r["detail"]))
    totals = collections.Counter(row["level"] for row in rows)
    print("\n" + "   ".join("%s %s" % (k, totals[k]) for k in LEVELS))
    for level in LEVELS:
        subset = [r for r in rows if r["level"] == level and r["rule"] not in featured]
        limit = (
            len(subset)
            if a.all or level in ("HIGH", "FIX", "SKIP")
            else (45 if level == "REVIEW" else 18)
        )
        if subset:
            print("\n" + level)
        for r in subset[:limit]:
            print("  %-22s  %s  %s" % (r["rule"], r["path"], r["detail"]))
        if len(subset) > limit:
            print("  + %d more. Use --all or --json for all rows." % (len(subset) - limit))
    print("\nCoverage  " + "  ".join("%s=%s" % item for item in sorted(audit.count.items())))
    if audit.kernel_plan:
        print("Temporary kernel plan (lost at reboot)" if a.auto_fix or a.auto_plan else "Optional runtime changes with --apply --kernel (lost at reboot)")
        for i in audit.kernel_plan:
            print("  " + i["sysctl"] + "  " + i["old"] + " -> " + i["new"])
    if a.json:
        persist(a.json, report)
        print("Saved pre-change report to " + clean(a.json))
    if not a.apply:
        print("Audit complete. No remediation requested.")


def main():
    os.umask(0o077)
    a = get_options()
    live = a.root is None
    if live and os.name != "posix":
        raise ValueError("Run inside the guest or pass --root DIR to audit an offline tree")
    if a.o and a.json and Path(a.o).resolve() == Path(a.json).resolve():
        raise ValueError("Use different text and JSON report names")
    for destination in (a.json, a.o):
        if live or not destination:
            continue
        target = Path(destination).resolve()
        if Path(a.root).resolve() in target.parents:
            raise ValueError("Keep offline reports outside the scanned tree")
    if live and os.geteuid() != 0:
        if a.apply or a.undo:
            raise ValueError("Run as root inside a disposable practice VM for changes")
        print("Partial audit. Run as root to inspect protected files.", file=sys.stderr)
    audit = Audit(Local("/" if live else a.root), a, live)
    if a.undo:
        return operate(audit, a)
    audit.run()
    if a.auto_fix or a.auto_plan:
        auto_plan(audit)
        if re.fullmatch(r"/root/cp-harden\.[A-Za-z0-9]{10}",os.getcwd()) and a.json==os.getcwd()+"/before.json":
            for key,values in (("admins",a.admins),("users",a.users),("services",a.services),
                               ("prohibited",audit.prohibited),("mode-paths",audit.plan)):
                with open(key,"x",encoding="utf-8") as h:
                    for name in sorted(values):
                        h.write(name+"\n")
    if a.evidence:
        show_evidence(audit)
    if a.o:
        import contextlib
        import io
        with open(a.o, "x", encoding="utf-8") as report:
            console = io.StringIO()
            with contextlib.redirect_stdout(console):
                summary(audit)
            report.write(console.getvalue())
            report.flush()
            print(console.getvalue(), end="")
    else:
        summary(audit)
    if a.apply:
        return operate(audit, a)
    return 0


def private_workdir():
    import tempfile
    for p in (("/root", "/run", "/tmp") if os.geteuid() == 0 else ("/tmp",)):
        try:
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and (
                not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX
            ):
                return tempfile.TemporaryDirectory(prefix="cp-audit-", dir=p)
        except OSError:
            continue
    raise OSError("Private scratch space unavailable")


def bounded_child(command, scratch, timeout, source=None, extra=None):
    import signal
    env = dict(ENV, PATH="/bin:/usr/bin:/sbin:/usr/sbin", TMPDIR=scratch, HOME=scratch)
    env.update(extra or {})
    with subprocess.Popen(
        command, stdin=subprocess.PIPE if source else subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
        start_new_session=True, cwd=scratch,
    ) as child:
        try:
            child.communicate(source, timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        if child.returncode:
            raise ValueError("Incomplete child audit")


def read_scenario(audit):
    a = audit.a
    if a.no_readme:
        return
    if os.name != "posix":
        audit.note("SKIP", "README_ENGINE", "scenario", "Automatic discovery needs a Linux or FreeBSD host")
        return
    overrides = " ".join(k for k, v in (("admins", a.admins), ("users", a.users), ("services", a.critical)) if v is not None)
    # The only program given to the base shell is the fixed reader embedded below.
    # Document names are positional parameters and the image provides data only.
    source = SCENARIO_PROGRAM + """
ROOT=$1 TMP=$2 SELECT_README=$3 MANUAL_FIELDS=$4 CP_BSD=$5
umask 077
scenario_scan
"""
    try:
        with private_workdir() as tmp:
            base = "" if audit.live else str(audit.fs.root)
            bounded_child(["/bin/sh", "-s", "--", base, tmp, a.readme or "", overrides,
                           "1" if audit.bsd else "0"], tmp, 60, source.encode())
            folder = Path(tmp, "scenario")
            block = folder / "prohibited"
            audit.prohibited = set(block.read_text(encoding="ascii").splitlines()) if block.is_file() else set()
            values = {}
            for key in ("users", "admins", "services"):
                path = folder / key
                if path.is_file():
                    data = path.read_text(encoding="ascii").splitlines()
                    pattern = SERVICE if key == "services" else NAME
                    if len(data) > 256 or not all(pattern.fullmatch(v) for v in data):
                        raise ValueError("Invalid scenario values")
                    values[key] = data if key == "services" else set(data)
            for row in (folder / "notes").read_text(encoding="ascii", errors="replace").splitlines():
                fields = row.split("\t")
                if len(fields) == 4 and fields[0] in ("INFO", "SKIP", "REVIEW") and fields[1].startswith("README_"):
                    if fields[1] in ("README_USERS", "README_ADMINS", "README_SERVICES"):
                        chunk = ""
                        for token in fields[3].split(","):
                            if len(chunk) + len(token) >= 470:
                                audit.note(*fields[:3], chunk)
                                chunk = ""
                            chunk += ("," if chunk else "") + token
                        audit.note(*fields[:3], chunk)
                    else:
                        audit.note(*fields)
            for k,v in values.items():
                setattr(a,k,v)
    except (OSError, ValueError, subprocess.SubprocessError):
        audit.note("SKIP", "README_ERROR", "scenario", "Local reader unavailable or timed out. General audit continues")


def combined_playbook(audit):
    if not audit.live or audit.bsd or audit.a.core_only:
        return
    unsafe = {p for p in audit.bad_programs if not re.fullmatch(r"pam_[A-Za-z0-9_-]+\.so",p)}
    if audit.bad_programs - unsafe:
        audit.note("HIGH", "PAM_INTEGRITY", "Linux", "PAM mismatch. Verify with trusted media. Do not rely on local login tests")
    if unsafe or not os.access("/bin/bash",os.X_OK) or not os.path.isdir("/dev/fd"):
        audit.note("SKIP", "PLAYBOOK", "Linux", "Bash or /dev/fd unavailable, or an integrity check failed")
        return
    try:
        with private_workdir() as tmp:
            script = Path(tmp,"playbook.sh")
            report = Path(tmp,"results")
            script.write_text(PLAYBOOK_PROGRAM, encoding="utf-8")
            command = ["/bin/bash", "--noprofile", "--norc", str(script), "-n", "-o", str(report)]
            if audit.a.fast:
                command.append("-f")
            if audit.a.services:
                command.extend(["-c", ",".join(audit.a.services)])
            print("Running the expanded Linux playbook. Use --core-only for the main audit alone.",file=sys.stderr,flush=True)
            bounded_child(command,tmp,None,extra={"CP_MERGED":"1"})
            if report.stat().st_size > 16*MiB:
                raise ValueError("Oversized playbook report")
            section = "System"
            sections, found = 0, 0
            complete = False
            for line in report.read_text(encoding="utf-8",errors="replace").splitlines():
                if line.startswith("=== ") and line.endswith(" ==="):
                    section=line[4:-4]
                    if section=="SUMMARY":
                        complete=True
                        break
                    sections+=1
                elif line.startswith(("[!!] ", "[??] ")):
                    # Preserve review prompts, never import suggested commands as fixes.
                    audit.note("HIGH" if line.startswith("[!!]") else "REVIEW", "PLAYBOOK", section, line[5:])
                    found+=1
            if not complete:
                raise ValueError("Missing playbook summary")
            audit.count["playbook_sections"] = sections
            audit.note("INFO", "PLAYBOOK_SUMMARY", "Linux", "%d sections, %d review prompts. Use --all to see all findings" % (sections,found))
    except (OSError, ValueError, subprocess.SubprocessError):
        audit.note("SKIP", "PLAYBOOK", "Linux", "Supplemental pass incomplete. Check --playbook separately")



# The README can only select entries from fixed maps. Never execute its contents.
SERVICE_FILES = {
    "nginx": ("/etc/nginx/nginx.conf",),
    "ssh": ("/etc/ssh/sshd_config",),
    "apache2": ("/etc/apache2/apache2.conf", "/etc/apache2/ports.conf"),
    "smbd": ("/etc/samba/smb.conf",),
    "mariadb": ("/etc/mysql/mariadb.cnf", "/etc/mysql/mariadb.conf.d/50-server.cnf"),
    "mysql": ("/etc/mysql/mysql.conf.d/mysqld.cnf", "/etc/mysql/mysql.cnf"),
    "bind9": ("/etc/bind/named.conf", "/etc/bind/named.conf.options"),
    "vsftpd": ("/etc/vsftpd.conf",),
    "proftpd": ("/etc/proftpd/proftpd.conf",),
    "cups": ("/etc/cups/cupsd.conf",),
    "postfix": ("/etc/postfix/main.cf", "/etc/postfix/master.cf"),
    "dovecot": ("/etc/dovecot/dovecot.conf",),
    "docker": ("/etc/docker/daemon.json",),
    "redis-server": ("/etc/redis/redis.conf",),
    "dnsmasq": ("/etc/dnsmasq.conf",),
    "rsyslog": ("/etc/rsyslog.conf",),
    "lighttpd": ("/etc/lighttpd/lighttpd.conf",),
    "squid": ("/etc/squid/squid.conf",),
    "xrdp": ("/etc/xrdp/xrdp.ini",),
    "chrony": ("/etc/chrony/chrony.conf",),
    "fail2ban": ("/etc/fail2ban/jail.local",),
}
BASE_AUTO = set((
    "/etc", "/etc/ssh", "/etc/apt", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
    "/usr/local/etc", "/tmp", "/var/tmp", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
    "/etc/shadow-", "/etc/gshadow-", "/etc/passwd-", "/etc/group-", "/etc/login.defs", "/etc/hosts",
    "/etc/sysctl.conf", "/etc/apt/sources.list",
))
AUTO_RUNTIME = {"kernel.randomize_va_space", "kernel.dmesg_restrict", "fs.protected_hardlinks",
                "fs.protected_symlinks", "fs.suid_dumpable", "net.ipv4.tcp_syncookies"}


def selected_files(a):
    return {p for svc in a.services for p in SERVICE_FILES.get(svc, ())}


def auto_plan(audit):
    a = audit.a
    # A failed or partial parse is an audit only, even if a previous list was valid.
    reasons = [r["rule"] for r in audit.rows if r["rule"].startswith("README_") and r["level"] != "INFO"]
    if (reasons or not a.admins or a.users is None or a.admins & a.users
            or not any(r["rule"] == "README_SERVICES" for r in audit.rows)
            or sum(r["rule"] == "README_SOURCE" for r in audit.rows) != 1):
        raise ValueError("No fixes applied. Need one clear local README with separate admins, users and critical services. "
                         "Use --readme /absolute/path to resolve duplicate files. Explicit None is accepted for users or services.")
    eligible = BASE_AUTO | selected_files(a)
    for path in list(audit.plan):
        if path not in eligible:
            audit.note("REVIEW", "MANUAL_MODE", path, "Outside automatic scope. Inspect before adjusting permissions")
            del audit.plan[path]
    audit.rows[:] = [r for r in audit.rows if r["level"] != "FIX" or r["path"] in audit.plan]
    for path, (name, uid) in sorted(audit.home.items()):
        if (name not in a.users | a.admins or not NAME.fullmatch(name) or path != "/home/" + name
                or not 1000 <= uid < 60000):
            continue
        # A stricter home mode can turn an ignored login key into a working one.
        home = audit.info(path)
        if not home or not stat.S_ISDIR(home.mode) or home.uid != uid:
            continue
        if home.mode & 0o022 and (audit.info(path + "/.ssh") or
                any(audit.info(p) for p in ("/usr/sbin/sshd", "/usr/local/sbin/sshd", "/usr/bin/sshd"))
                or "ssh" in a.services):
            audit.note("REVIEW", "HOME_SSH", path, "Check login keys and SSH policy before changing the home mode")
            continue
        for suffix, mask in (("", 0o755), ("/.bash_history", 0o600), ("/.zsh_history", 0o600),
                             ("/.mysql_history", 0o600), ("/.psql_history", 0o600)):
            if suffix and home.mode & 0o022 and path not in audit.plan:
                continue
            p = path + suffix
            m = audit.info(p)
            if not m or m.uid != uid or m.mode & 0o7000:
                continue
            if not suffix and not stat.S_ISDIR(m.mode):
                continue
            if suffix and (not stat.S_ISREG(m.mode) or m.links != 1):
                continue
            mode = stat.S_IMODE(m.mode)
            target = mode & mask
            if mode == target:
                continue
            try:
                if "system.posix_acl_access" in audit.fs.attrs(p):
                    audit.note("REVIEW", "ACL_MODE", p, "Extended ACL. Review manually")
                    continue
            except OSError:
                audit.note("SKIP", "ACL_MODE", p, "Unable to verify ACL")
                continue
            audit.plan[p] = dict(path=p, old=mode, new=target, ino=m.ino, dev=m.dev, uid=uid, gid=m.gid)
            audit.note("FIX", "MODE", p, "%04o -> %04o" % (mode, target))
    audit.kernel_plan[:] = [i for i in audit.kernel_plan if i["sysctl"] in AUTO_RUNTIME]
    if "sysctl" in audit.bad_programs:
        audit.kernel_plan.clear()
        a.kernel = False
    print("README-guided plan: %d permission and %d temporary kernel changes. Other findings require review."
          % (len(audit.plan), len(audit.kernel_plan)))


def boot_id():
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def commit_step(journal, lock, state):
    # Atomically update a private write-ahead journal. A pending item is not
    # proof of success. Never undo a pending or failed operation automatically.
    target = journal.with_suffix(".new")
    persist(target, state)
    os.replace(str(target), str(journal))
    os.fsync(lock)



def _live_binary(audit, manifests, path, package):
    # Even in fast mode, require an ordinary, root-owned binary and a matching
    # local dpkg record. This catches drift, not a forged package database.
    if path.rsplit("/", 1)[-1] in audit.bad_programs:
        return False
    for directory in ("/usr", path.rsplit("/", 1)[0], "/var/lib/dpkg/info"):
        st = audit.info(directory)
        if not st or not stat.S_ISDIR(st.mode) or st.uid or st.mode & 0o022:
            return False
    st = audit.info(path)
    if not (st and stat.S_ISREG(st.mode) and not st.uid and st.mode & 0o100
            and not st.mode & 0o6022 and 0 < st.size <= 64 * MiB):
        return False
    for f in manifests:
        if not re.fullmatch(package + r"(?::[a-z0-9-]+)?\.md5sums", f.rsplit("/", 1)[-1]):
            continue
        m = audit.info(f)
        if not m or m.uid or m.mode & 0o022 or not stat.S_ISREG(m.mode):
            continue
        for row in audit.read(f, 8 * MiB).splitlines():
            if row[32:] != "  " + path[1:]:
                continue
            data = audit.raw(path, 64 * MiB)
            if len(data) != st.size:
                return False
            try:
                try:
                    actual = hashlib.md5(data, usedforsecurity=False).hexdigest()
                except TypeError:
                    actual = hashlib.md5(data).hexdigest()
            except ValueError:
                return False
            if actual == row[:32].lower():
                return True
            audit.bad_programs.add(path.rsplit("/", 1)[-1])
            audit.note("HIGH", "PACKAGE_MISMATCH", path, "Differs from local dpkg manifest. Verify with trusted media")
            return False
    return False


def _live_query(argv, scratch, extra):
    # Fresh HOME, fixed PATH, no inherited client settings or interactive input.
    env = dict(ENV, PATH="/usr/bin:/usr/sbin:/bin:/sbin", HOME=scratch, TMPDIR=scratch)
    env.update(extra)
    try:
        result = subprocess.run(
            argv, cwd=scratch, env=env, timeout=20, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        if not result.returncode and len(result.stdout) < 4 * MiB:
            return result.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _live_updates(audit, manifests):
    lists = "/var/lib/apt/lists"
    indices = [p for p in audit.children(lists, "*_Packages*")
               if re.search(r"_Packages(?:\.(?:gz|lz4|xz|bz2|zst))?$", p)]
    if not audit.count["packages"] or not any(
        st and stat.S_ISREG(st.mode) and st.size for st in map(audit.info, indices)
    ):
        audit.note("SKIP", "APT_PENDING", lists, "Local package indices or installed package data unavailable")
        return
    apt = "/usr/bin/apt"
    if "dpkg" in audit.bad_programs or not _live_binary(audit, manifests, apt, "apt"):
        audit.note("SKIP", "APT_PENDING", apt, "Unavailable or package verification failed")
        return
    # Apt reads APT_CONFIG before apt.conf.d and apt.conf. Exclude both to
    # avoid hooks. Keep the source lists and preferences, disable cache writes.
    with private_workdir() as tmp:
        config = Path(tmp, "query.conf")
        Path(tmp, "empty").mkdir()
        config.write_text(
            'Dir::Etc::Parts "' + tmp + '/empty/";\nDir::Etc::Main "/dev/null";\n'
            'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n'
            'Debug::NoLocking "true";\nAPT::Color "false";\n',
            encoding="ascii",
        )
        out = _live_query([apt, "list", "--upgradable"], tmp, {"APT_CONFIG": str(config)})
    lines_out = (out or "").splitlines()
    candidates = [s for s in lines_out if not s.startswith("Listing...")]
    if not lines_out or any(not re.match(r"^[a-z0-9][a-z0-9+.:-]*/\S+\s+\S+\s+\S+", s)
                            for s in candidates):
        audit.note("SKIP", "APT_PENDING", lists, "Local APT query failed or output was incomplete")
        return
    total = len(candidates)
    audit.count["apt_pending"] = total
    audit.note("REVIEW" if total else "INFO", "APT_PENDING", lists,
               "%d upgrade candidates in cached indices. Data may be stale. Local apt.conf overrides excluded" % total)


def _live_firewall(audit, manifests):
    # Inspect input policies in the running kernel. Never run ufw, its helper
    # scripts, or firewall configuration. Only summarize predefined fields.
    nft = "/usr/sbin/nft"
    policies = {"ip": [], "ip6": []}
    ufw_chains = set()
    nft_ok = False
    if _live_binary(audit, manifests, nft, "nftables"):
        raw = audit.cmd(nft, "--numeric", "--json", "list", "chains")
        try:
            data = json.loads(raw or "null")
            items = data.get("nftables") if isinstance(data, dict) else None
            nft_ok = isinstance(items, list)
            for item in items if nft_ok else ():
                chain = item.get("chain") if isinstance(item, dict) else None
                if isinstance(chain, dict) and re.fullmatch(r"ufw6?-(?:before|user|after)-input", str(chain.get("name", ""))):
                    ufw_chains.add(str(chain.get("family", "")))
                if not isinstance(chain, dict) or chain.get("hook") != "input":
                    continue
                for family in policies:
                    if chain.get("family") in (family, "inet"):
                        policies[family].append(chain.get("policy", "unknown"))
        except (ValueError, RecursionError):
            pass
    legacy = "/usr/sbin/xtables-legacy-multi"
    compat = "/usr/sbin/xtables-nft-multi"
    for family, tool, label in (("ip", "iptables", "IPv4"), ("ip6", "ip6tables", "IPv6")):
        have_data = nft_ok
        for binary in (compat, legacy):
            if binary == compat and nft_ok:
                continue
            # /proc/self and /proc/net are symlinks, avoided by Local.info.
            if binary == legacy and not audit.info("/proc/%d/net/%s_tables_names" % (os.getpid(), family)):
                continue
            text = None
            if _live_binary(audit, manifests, binary, "iptables"):
                text = audit.cmd(binary, tool + "-save")
            if text is None or len(text) >= 4 * MiB - 1:
                audit.note("SKIP", "FIREWALL", label + " " + binary, "Could not read kernel policy with a verified tool")
                continue
            have_data = True
            if re.search(r"(?m)^:ufw6?-(?:before|user|after)-input ", text):
                ufw_chains.add(family)
            section = re.search(r"(?ms)^\*filter\s*\n(.*?)^COMMIT", text)
            match = section and re.search(r"(?m)^:INPUT (ACCEPT|DROP) ", section[1])
            if match:
                policies[family].append(match[1].lower())
        if not have_data:
            continue
        policy = policies[family]
        message = ("Input default DROP detected" if "drop" in policy else
                   "Input defaults do not show DROP" if policy else "No input chain seen in checked tables")
        audit.note("INFO" if "drop" in policy else "REVIEW", "FIREWALL", label,
                   message + ". Check individual rules and required service ports")
        if family in ufw_chains or "inet" in ufw_chains:
            audit.note("INFO", "UFW_LIVE", label, "UFW input chains present. Confirm hook order and enforcement")
        elif family == "ip" and audit.info("/etc/ufw/ufw.conf") and not policy:
            audit.note("HIGH", "UFW_LIVE", label, "No UFW chains or input policy observed in inspected kernel tables. Verify other firewalls")


def _live_database(audit, manifests):
    sock = "/run/mysqld/mysqld.sock"
    local = audit.info(sock)
    parent = audit.info("/run/mysqld")
    owner = re.search(r"(?m)^mysql:[^:]*:([0-9]{1,10}):", audit.read("/etc/passwd"))
    if not (os.geteuid() == 0 and owner and local and stat.S_ISSOCK(local.mode)
            and local.uid == int(owner[1]) and local.uid != 0 and parent
            and stat.S_ISDIR(parent.mode) and parent.uid in (0, local.uid) and not parent.mode & 0o022):
        audit.note("SKIP", "MYSQL_ACCOUNTS", sock, "Requires local root and a mysql-owned server socket in a protected directory")
        return
    client = next((p for p in ("/usr/bin/mariadb", "/usr/bin/mysql")
                   if _live_binary(audit, manifests, p, r"(?:mariadb|mysql)(?:-community)?-client[-.a-z0-9]*")), None)
    if not client:
        audit.note("SKIP", "MYSQL_ACCOUNTS", sock, "No verified packaged client available")
        return
    # One ambient, local socket connection. Aggregate on the server so that
    # account names, host patterns and authentication data never leave it.
    query = (
        "SELECT COUNT(*),COUNT(IF(User='',1,NULL)),"
        "COUNT(IF(User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'),1,NULL)),"
        "COUNT(IF(User NOT IN ('mariadb.sys','mysql.sys','mysql.session','mysql.infoschema') "
        "AND plugin IN ('mysql_native_password','caching_sha2_password','sha256_password') "
        "AND authentication_string='',1,NULL)) FROM mysql.user"
    )
    with private_workdir() as tmp:
        result = _live_query([
            client, "--no-defaults", "--protocol=SOCKET", "--socket=" + sock, "--skip-password",
            "--connect-timeout=4", "--local-infile=0", "--batch", "--skip-column-names", "--execute", query,
        ], tmp, {"MYSQL_TEST_LOGIN_FILE": "/dev/null", "MYSQL_HISTFILE": "/dev/null"})
    if not re.fullmatch(r"[0-9]{1,10}(?:\t[0-9]{1,10}){3}", result or ""):
        audit.note("SKIP", "MYSQL_ACCOUNTS", sock, "Local socket query unavailable. No password requested or retry made")
        return
    total, anonymous, remote, empty = map(int, result.split())
    audit.note("INFO", "MYSQL_ACCOUNTS", sock, "%d account records checked. Verify locks and grants separately" % total)
    for rule, count, detail in (
        ("MYSQL_ANONYMOUS", anonymous, "anonymous account records"),
        ("MYSQL_REMOTE_ROOT", remote, "root records outside standard loopback hosts"),
        ("MYSQL_EMPTY_AUTH", empty, "password-plugin records with empty authentication data"),
    ):
        if count:
            audit.note("REVIEW", rule, sock, "%d %s. Confirm account locks and login policy" % (count, detail))


def extra_live(audit):
    if not audit.live or audit.bsd:
        return
    manifests = audit.children("/var/lib/dpkg/info", "*.md5sums")
    for check, rule in ((_live_updates, "APT_PENDING"), (_live_firewall, "FIREWALL"), (_live_database, "MYSQL_ACCOUNTS")):
        try:
            check(audit, manifests)
        except (OSError, ValueError, subprocess.SubprocessError):
            audit.note("SKIP", rule, "Linux", "Local query unavailable or incomplete")


def extra_audit(self):
    if self.bsd:
        return
    for n, row in lines(self.read("/etc/ufw/ufw.conf")):
        if re.fullmatch(r"""(?i)ENABLED\s*=\s*["']?(?:no|off|false|0)["']?\s*(?:#.*)?""", row):
            self.note("HIGH", "UFW_DISABLED", "/etc/ufw/ufw.conf:" + str(n),
                      "UFW disabled in configuration. Verify live firewall policy and required ports")

    # Routing may be required by the scenario. Never add these keys to the change plan.
    forward = ("net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding", "net.ipv6.conf.all.forwarding")
    configs = ["/etc/sysctl.conf", "/etc/sysctl.conf.local", "/etc/ufw/sysctl.conf"]
    for prefix in ("/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib"):
        configs.extend(self.children(prefix + "/sysctl.d", "*.conf"))
    for p in configs:
        for n, row in lines(self.read(p)):
            k, sep, v = row.partition("=")
            k = k.strip().lstrip("-").replace("/", ".")
            if sep and k in forward and re.fullmatch(r"\s*0*1\s*(?:[#;].*)?", v):
                self.note("HIGH", "IP_FORWARD", p + ":" + str(n),
                          k + "=1 configured. Check precedence and whether this machine should route traffic")
    if self.live:
        for k in (forward[0], forward[2]):
            if self.cmd("sysctl", "-n", k) == "1":
                self.note("HIGH", "IP_FORWARD", k, "Forwarding active. Verify routing or container requirements")

    def regular(base, depth, count):
        for path, m in self.walk(base, depth, count):
            if stat.S_ISREG(m.mode):
                yield path, m

    web = {"/var/www", "/usr/local/www", "/usr/share/nginx/html", "/srv/www", "/srv/http"}
    for base in ("/etc/nginx", "/usr/local/etc/nginx", "/etc/apache2"):
        nginx = base.endswith("/nginx")
        seen_tokens = False
        for p, m in regular(base, 4, 1500):
            if not (p.endswith(".conf") or "/sites-" in p or "/conf.d/" in p):
                continue
            for n, row in lines(self.read(p, 512 * 1024)):
                row = row[:4096].split("#", 1)[0]
                if nginx:
                    for hit in re.finditer(r"(?i)(?:^|[;{}])\s*server_tokens\s+(\w+)\s*;", row):
                        seen_tokens = True
                        if hit[1].lower() in ("on", "build"):
                            self.note("REVIEW", "NGINX_TOKENS", p + ":" + str(n),
                                      "server_tokens may expose a version. Check active server and location scopes")
                # Respect common custom document roots without letting arbitrary config
                # redirect the scan into devices, virtual filesystems or the image root.
                for hit in re.finditer(r'(?i)(?:^|[;{}])\s*(?:root|DocumentRoot)\s+["\x27]?(/[\w./+-]+)', row):
                    root = hit[1].rstrip("/")
                    if (len(web) < 24 and len(root) < 320 and ".." not in root.split("/")
                            and root.startswith(("/var/www/", "/opt/", "/srv/", "/home/", "/usr/share/nginx/"))):
                        web.add(root)
        if nginx and not seen_tokens and self.info(base + "/nginx.conf"):
            self.note("REVIEW", "NGINX_TOKENS", base + "/nginx.conf",
                      "No explicit server_tokens setting found. Check the effective configuration")

    # Do not read web backups, secrets or attribute values. A file under a possible
    # document root is a review lead, not proof of reachability over HTTP.
    attrs_checked = set()
    def attributes(p):
        if self.a.fast or p in attrs_checked or len(attrs_checked) >= 25000:
            return
        attrs_checked.add(p)
        try:
            attrs = [k.lower() for k in self.fs.attrs(p) if k.startswith("user.")]
        except (OSError, ValueError):
            self.count["attribute_errors"] += 1
            return
        attrs = [k for k in attrs if not k.startswith(("user.xdg.", "user.mime_type", "user.dosattrib"))]
        if attrs:
            hints = []
            for tag, words in (("credential", "pass|token|secret|key"),
                               ("command", "cmd|exec|script|shell"),
                               ("stored data", "flag|hidden|payload|data|clue|note")):
                if any(re.search(words, k) for k in attrs):
                    hints.append(tag)
            hint = " Possible " + ", ".join(hints) + " marker." if hints else ""
            self.note("REVIEW", "USER_XATTR", p,
                      "%d uncommon user attributes.%s Inspect locally. Names and values withheld" % (len(attrs), hint))

    roots = []
    for base in sorted(web, key=lambda item: (len(item), item)):
        if any(base.startswith(above + "/") for above in roots):
            continue
        roots.append(base)
        for p, m in regular(base, 7 if not self.a.fast else 3, 12000 if not self.a.fast else 2000):
            attributes(p)
            leaf = p.rsplit("/", 1)[-1].lower()
            env = leaf == ".env" or leaf.startswith(".env.") or leaf.endswith(".env")
            if env or leaf.endswith((".bak", ".backup", ".orig", ".old", ".swp", ".sql", ".sql.gz", "~")):
                risk = "HIGH" if m.size and not leaf.endswith((".sample", ".example", ".dist")) else "REVIEW"
                self.note(risk, "WEB_ENV" if env else "WEB_BACKUP", p,
                          "Possible document-root exposure. Verify access restrictions and preserve evidence")

    # Include dpkg .list entries, which cover conffiles excluded by many .md5sums.
    def canonical(p):
        return "/usr" + p if p.startswith("/lib/") else p

    def relevant(p):
        return "/systemd/" in p or p.startswith(("/etc/cron", "/etc/update-motd.d/"))

    owned = {canonical(p) for p in self.known if relevant(p)}
    indexed = bool(self.known)
    if not self.a.fast:
        lists = self.children("/var/lib/dpkg/info", "*.list")
        budget = 64 * MiB
        for p in lists[:8000]:
            m = self.info(p)
            if not m or not stat.S_ISREG(m.mode):
                continue
            budget -= min(m.size, 4 * MiB)
            if budget < 0:
                self.note("SKIP", "PACKAGE_LIST_LIMIT", "/var/lib/dpkg/info", "64 MiB list budget reached")
                break
            for entry in self.read(p, 4 * MiB).splitlines():
                if entry.startswith("/"):
                    indexed = True
                if relevant(entry) and len(entry) < 600:
                    owned.add(canonical(entry))
        if len(lists) > 8000:
            self.note("SKIP", "PACKAGE_LIST_LIMIT", "/var/lib/dpkg/info", "Only first 8000 package lists inspected")
    self.count["startup_package_paths"] = len(owned)
    utility = re.compile(r"(?i)\b(?:curl|wget|nc|ncat|netcat|socat|ssh|telnet)\b|/dev/(?:tcp|udp)/")
    dangerous = re.compile(
        r"(?i)/dev/(tcp|udp)/|\b(?:ba|da|z)?sh\s+-i\b|\b(?:nc|netcat|ncat|socat)\s+|"
        r"\b(?:curl|wget)\b.{0,400}\|\s*(?:/[\w./-]+/)?(?:ba)?sh\b|"
        r"\bbase64\s+(?:-d|--decode)\b|"
        r"(?:^|[;&|]\s*|\b(?:root|sh|bash|python3?)\s+)/(?:tmp|var/tmp|dev/shm)/[\w.-]+"
    )
    hidden = re.compile(r"(?:^|[\s/])\.[a-zA-Z0-9_-]")
    temporary = re.compile(r"/(?:tmp|var/tmp|dev/shm)/")
    def jobs(base):
        if base in ("/etc/crontab", "/etc/anacrontab"):
            m = self.info(base)
            if m and stat.S_ISREG(m.mode):
                yield base, m
        else:
            yield from regular(base, 1, 1500)

    for base in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
                 "/etc/cron.monthly", "/etc/crontab", "/etc/anacrontab",
                 "/var/spool/cron/crontabs", "/etc/update-motd.d"):
        motd = base.endswith("motd.d")
        for p, m in jobs(base):
            leaf = p.rsplit("/", 1)[-1]
            if leaf == ".placeholder":
                continue
            attributes(p)
            if leaf.startswith("."):
                self.note("REVIEW", "HIDDEN_MOTD" if motd else "HIDDEN_CRON", p,
                          "Hidden file. Confirm provenance and whether the scheduler or login handler uses it")
            if motd and p not in owned and (m.mode & 0o111 or not indexed):
                self.note("REVIEW", "MOTD_SCRIPT", p, "Verify local login hook and package ownership")
            found_review = False
            for n, row in lines(self.read(p, 256 * 1024)):
                row = row[:4096]
                risk = dangerous.search(row)
                if risk or (not found_review and (hidden.search(row) or temporary.search(row)
                                                  or (motd and utility.search(row)))):
                    self.note("HIGH" if risk else "REVIEW",
                              "MOTD_COMMAND" if motd else "CRON_COMMAND", p + ":" + str(n),
                              "Review network, hidden path, temporary file or encoded action. Command withheld")
                    if risk:
                        break
                    found_review = True

    unit_dirs = ["/etc/systemd/system", "/etc/systemd/user", "/usr/local/lib/systemd/system",
                 "/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/system"]
    unit_dirs.extend(home + "/.config/systemd/user" for home in sorted(self.home))
    for base in unit_dirs:
        vendor = base in ("/lib/systemd/system", "/usr/lib/systemd/system")
        for p, m in regular(base, 2, 5000):
            if not (p.endswith(".service") or (".service.d/" in p and p.endswith(".conf"))):
                continue
            local = canonical(p) not in owned and (not vendor or indexed)
            if local:
                rule = "UNPACKAGED_UNIT" if indexed else "LOCAL_UNIT"
                detail = "Absent from inspected dpkg lists" if indexed else "Package ownership unconfirmed"
                self.note("REVIEW", rule, p, detail + ". Verify the service against the scenario")
            attributes(p)
            if m.size > MiB:
                self.note("SKIP", "UNIT_SIZE", p, "Unit larger than 1 MiB")
                continue
            data = self.read(p, MiB)
            for n, row in lines(data):
                assign = re.match(r"^(ExecStart(?:Pre|Post)?)\s*=\s*[-+!:@|]*\s*(.+)$", row[:4096])
                if not assign:
                    continue
                action, cmd = assign.groups()
                exe = cmd.split()[0].strip("\"'")
                if not re.fullmatch(r"(?:/[\w.+-]+)+|[A-Za-z0-9_.+-]+", exe) or len(exe) > 180:
                    exe = "[dynamic or quoted path]"
                markers = []
                if utility.search(cmd):
                    markers.append("network tool")
                if re.search(r"(?i)\b(?:ba|da|z)?sh\b|\b(?:perl|python[0-9.]*|ruby)\b", cmd):
                    markers.append("interpreter")
                if re.search(r"(?i)\b(?:token|secret|passwd|password|api[_-]?key)\b|://[^/\s]+@", cmd):
                    markers.append("possible credential")
                if re.search(r"(?:\d{1,3}\.){3}\d{1,3}|://", cmd):
                    markers.append("network address")
                if hidden.search(cmd) or temporary.search(cmd):
                    markers.append("hidden or temporary path")
                risky = dangerous.search(cmd)
                if local or risky or "possible credential" in markers:
                    detail = action + " executable " + exe + ". Arguments withheld"
                    if markers:
                        detail += " (" + ", ".join(markers) + ")"
                    self.note("HIGH" if risky else "REVIEW", "UNIT_EXEC", p + ":" + str(n), detail)

    # Match likely literals only. Neither matched text nor history hashes enter reports.
    literal = r'["\x27]?(?!["\x27$\s*<])[^\s"\x27;&|]+'
    password = re.compile(
        r"(?i)(?:\b(?:[a-z0-9_]*(?:password|passwd|_pass|_token|_secret|api_key)|pass|token|secret)\s*=\s*"
        r"|--(?:password|passwd|token|secret|api-key)(?:=|\s+)|\bsshpass\s+-p\s*"
        r"|\b(?:mysql|mariadb|mysqldump)\b[^;|]{0,400}\s-p(?=[^-\s])"
        r"|\b(?:curl|wget)\b[^;|]{0,400}\s(?:-u|--user)\s+\S{1,128}:"
        r"|\b(?:identified\s+by|password)\s+)" + literal
    )
    histories = (".bash_history", ".zsh_history", ".history", ".sh_history", ".mysql_history",
                 ".psql_history", ".python_history", ".local/share/fish/fish_history")
    for home in sorted(set(self.home) | {"/root"}):
        for leaf in histories:
            p = home + "/" + leaf
            m = self.info(p)
            if not m or not stat.S_ISREG(m.mode):
                continue
            hits = 0
            for n, row in lines(self.read(p, 2 * MiB)):
                if password.search(row[:4096].replace(r"\040", " ")):
                    if hits == 12:
                        self.note("SKIP", "HISTORY_LIMIT", p, "Showing only the first 12 possible credentials")
                        break
                    self.note("HIGH", "HISTORY_PASSWORD", p + ":" + str(n),
                              "Possible literal credential in command history. Review locally and rotate if confirmed")
                    hits += 1

    if not self.a.fast:
        # Logs outside conventional destinations can be evidence too. Keep
        # contents, possible credentials, and executable arguments out of reports.
        log_budget = 8 * MiB
        for base in ("/tmp", "/var/tmp", "/dev/shm", "/srv", "/opt", "/var/www",
                     "/root", "/home", "/etc", "/usr/local", "/var/log"):
            for p, m in regular(base, 4, 6000):
                if not p.lower().endswith((".log", ".log.old")):
                    continue
                attributes(p)
                unusual = (base in ("/tmp", "/var/tmp", "/dev/shm", "/var/www", "/etc", "/srv") or
                           p.rsplit("/",1)[-1].startswith(".") or m.mode & 0o113 or
                           (base in ("/home", "/root") and "/." not in p))
                if unusual:
                    self.note("REVIEW", "LOG_LOCATION", p, "Unusual log location or permissions. Preserve and check the writer")
                if not log_budget or not m.size:
                    continue
                try:
                    sample = self.fs.read(p, min(log_budget, 32768))
                except OSError:
                    continue
                log_budget -= len(sample)
                if sample.startswith((b"\x7fELF", b"#!", b"PK\x03\x04", b"%PDF", b"MZ\x90")):
                    self.note("HIGH", "DISGUISED_FILE", p, "Log name with a program, archive or document header")
                elif unusual and any(dangerous.search(line[:1024]) or password.search(line[:1024])
                                     for line in sample.decode("utf-8", "replace").splitlines()[:100]):
                    self.note("HIGH", "LOG_CONTENT", p, "Possible command or exposed credential in log sample. Check locally")
        if not hasattr(os, "listxattr"):
            self.note("SKIP", "XATTR", "Linux", "Host lacks extended attribute support")
        for base in ("/root", "/home", "/opt", "/srv", "/tmp", "/var/tmp"):
            for p, m in regular(base, 5, 6000):
                attributes(p)
        if len(attrs_checked) >= 25000:
            self.note("SKIP", "XATTR_LIMIT", "Linux", "Attribute inspection capped at 25000 files")
    self.count["xattr_candidates"] = len(attrs_checked)


# Optional, terminal-only excerpts. Never add these strings to Audit or a report.
_E_SECRET = re.compile(
    r"(?i)pass(?:word|wd|phrase)?|secret|token|cred(?:ential)?|auth|api[-_]?key|keyring|"
    r"private|cookie|bearer|session|(?:^|[^a-z])(?:key|pin|pwd|salt|hash|dsn|login|shadow|"
    r"ssh|rsa|ecdsa|ed25519|id_rsa|gpg|pgp|history|env|pem|p12|pfx|netrc|kube)(?:[^a-z]|$)|"
    r"_history|://[^/\s]*@|(?:^|\s)(?:-[puH]|--(?:user|header|proxy-user|data))|"
    r"\b[a-f0-9]{16,}\b|[a-z0-9+_]{25,}"
)
_E_NETWORK = re.compile(
    r"(?i)\b(?:curl|wget|nc|netcat|ncat|socat|sftp|scp|telnet|ftp|rsync|openssl|"
    r"bash|sh|zsh|dash|env|socket|connect|proxy)\b|://|/dev/(?:tcp|udp)/|"
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[@:;&|$<>\x60\\]"
)
_E_FLAG = re.compile(
    r"-(?:[cdiqvflLsSnxVh]{1,4}|-(?:verbose|quiet|foreground|no-daemon|debug|dry-run|"
    r"config|file|mode|log-level|help|version|silent|show-error|fail|location|listen|check))"
)


def _evidence_exec(line, detail):
    if (len(line) > 2048 or not line.isascii() or not line.isprintable()
            or "possible credential" in detail or _E_SECRET.search(line) or line.endswith("\\")):
        return ""
    assign = re.fullmatch(r"(ExecStart(?:Pre|Post)?)\s*=\s*([-+!:@|]*)\s*(.+)", line)
    if not assign:
        return ""
    action, prefix, command = assign.groups()
    exe, *args = command.split()
    exe = exe.strip("\"'")
    if (len(exe) > 180 or not re.fullmatch(r"(?:/[\w.+-]+)+|[A-Za-z0-9_.+-]+", exe)
            or ".." in exe.split("/") or not detail.startswith(action + " executable " + exe + ".")):
        return ""
    flags_only = _E_NETWORK.search(command) or "|" in prefix
    visible = [action + "=" + exe]
    for arg in args[:8]:
        if _E_FLAG.fullmatch(arg):
            visible.append(arg)
        elif not flags_only and re.fullmatch(
            r"(?:--(?:config|file)=)?/(?:opt|usr|etc|var|tmp|home|root)/[A-Za-z0-9_./-]{1,100}"
            r"\.(?:py|sh|pl|rb|cfg|ini|conf|toml|json|ya?ml)|"
            r"(?:--(?:mode|log-level)=)?(?:start|run|test|info|debug|warn|error|production)", arg
        ) and ".." not in arg.split("/"):
            visible.append(arg)
        else:
            # Never descend into an inline script or resume after an unknown argument.
            break
    if len(visible) <= len(args):
        visible.append("[other arguments withheld]")
    return " ".join(visible)


def _evidence_attrs(fd):
    if not hasattr(os, "listxattr") or not hasattr(os, "getxattr"):
        return ""
    excerpts = []
    for name in os.listxattr(fd)[:64]:
        if not re.fullmatch(
            r"user\.(?:note|clue|comment|description|message|hint|memo|text|info|label|"
            r"forensics?|hidden|data|evidence|flag|lab|test)[0-9]{0,2}", name, re.I
        ):
            continue
        if len(excerpts) == 3:
            break
        # Linux limits an extended attribute to 64 KiB. Inspect the full value
        # before deciding whether any of it can be displayed.
        text = os.getxattr(fd, name).decode("ascii", "replace")
        if (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .,/_-]{2,139}", text)
                and len(re.findall(r"\b[A-Za-z]{2,}\b", text)) >= 2
                and not _E_SECRET.search(text) and not _E_NETWORK.search(text)):
            excerpts.append(name + " = " + text)
        else:
            excerpts.append("[attribute withheld]")
    return " | ".join(excerpts)


def _evidence_item(audit, row):
    location = row["path"]
    unit = row["rule"] == "UNIT_EXEC"
    path, _, number = location.rpartition(":") if unit else (location, "", "")
    # Audit.note replaces unprintable bytes with '?' and truncates at 480.
    # Never open a path reconstructed from a possibly lossy display string.
    if (len(location) >= 480 or not re.fullmatch(r"/[A-Za-z0-9@_./+ -]+", path)
            or _E_SECRET.search(path) or ".." in path.split("/")):
        return ""
    if unit and (not re.fullmatch(r"[1-9][0-9]{0,6}", number) or "/systemd/" not in path
                 or not (path.endswith(".service") or (".service.d/" in path and path.endswith(".conf")))):
        return ""
    previous = audit.cache.get(path)
    if not previous or not stat.S_ISREG(previous.mode) or previous.links != 1:
        return ""
    if audit.fs.info(path) != previous:
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(audit.fs.path(path), flags | getattr(os, "O_NOCTTY", 0)), "rb") as source:
        now = meta(os.fstat(source.fileno()))
        if (not stat.S_ISREG(now.mode) or now.links != 1 or
                (now.dev, now.ino, now.size) != (previous.dev, previous.ino, previous.size)):
            return ""
        if not unit:
            return _evidence_attrs(source.fileno())
        if now.size > MiB:
            return ""
        data = source.read(MiB + 1)
        digest = audit.fingerprints.get(path)
        if len(data) != now.size or (digest and hashlib.sha256(data).hexdigest() != digest):
            return ""
        rows = data.decode("utf-8", "replace").splitlines()
        if int(number) <= len(rows):
            return _evidence_exec(rows[int(number) - 1].strip(), row["detail"])
    return ""


def show_evidence(audit):
    if (not getattr(audit.a, "evidence", False) or not audit.live or audit.bsd
            or not sys.stdin or not sys.stderr or not sys.stdin.isatty() or not sys.stderr.isatty()):
        return
    print("\nLOCAL EVIDENCE  |  Selected excerpts only. Treat all text as untrusted.", file=sys.stderr)
    shown = 0
    for row in audit.rows:
        if row["rule"] not in ("UNIT_EXEC", "USER_XATTR") or row["level"] not in ("HIGH", "REVIEW"):
            continue
        if shown == 20:
            print("Evidence display limited to 20 findings.", file=sys.stderr)
            break
        shown += 1
        try:
            value = _evidence_item(audit, row)
        except (OSError, ValueError, TypeError, NotImplementedError):
            value = ""
        if value:
            print("  " + clean(row["path"]) + "  " + clean(value), file=sys.stderr)
        else:
            print("  " + row["rule"] + "  [withheld or unavailable]", file=sys.stderr)
    if not shown:
        print("  No flagged service commands or user attributes.", file=sys.stderr)



def companion_checks(audit):
    # Read-only comparisons with the supplied Linux practice profile. These targets
    # never expand the remediation plan or imply a service should be removed.
    if audit.bsd:
        return
    note, read = audit.note, audit.read

    def number(value):
        return int(value) if re.fullmatch(r"-?[0-9]{1,9}", value or "") else None

    def kv(files):
        out = {}
        for p in files:
            for _, row in lines(read(p)):
                key, mark, val = row.partition("#")[0].partition("=")
                if mark:
                    out[key.lower().strip()] = val.strip().strip("\"'").strip()
        return out

    def age(rule, path, max_days, min_days, warning):
        fields = [number(x) for x in (max_days, min_days, warning)]
        maximum, minimum, warn = fields
        if (maximum is None or not 0 < maximum <= 90 or minimum is None or minimum < 7
                or minimum >= maximum or warn is None or warn < 14):
            shown = ["unset/invalid" if n is None else str(n) for n in fields]
            note("REVIEW", rule, path,
                 "Maximum/minimum/warning days " + "/".join(shown) + ". Practice target 90/7/14. Check expiry before changing")

    defaults = {}
    for _, row in lines(read("/etc/login.defs")):
        pair = row.partition("#")[0].split()
        if len(pair) == 2:
            defaults[pair[0]] = pair[1]
    age("AGING_DEFAULTS", "/etc/login.defs", defaults.get("PASS_MAX_DAYS"),
        defaults.get("PASS_MIN_DAYS"), defaults.get("PASS_WARN_AGE"))
    people = set()
    for _, row in lines(read("/etc/passwd")):
        f = row.split(":")
        if len(f) == 7 and NAME.fullmatch(f[0]) and 1000 <= (number(f[2]) or 0) < 60000:
            people.add(f[0])
    for _, row in lines(read("/etc/shadow")):
        f = row.split(":")
        if len(f) < 2:
            continue
        if f[0] == "root" and f[1] and f[1][0] not in "!*":
            note("REVIEW", "ROOT_PASSWORD", "/etc/shadow",
                 "Root password field is set. Verify alternate administrator and console access before locking")
        if f[0] in people and len(f) >= 6:
            age("AGING_USER", f[0], f[4], f[3], f[5])
            audit.count["aging_users"] += 1

    quality = kv(audit.children("/etc/security/pwquality.conf.d", "*.conf") + ["/etc/security/pwquality.conf"])
    history = kv(["/etc/security/pwhistory.conf"])
    pam = "/etc/pam.d/common-password"
    remember = []
    for n, row in lines(read(pam)):
        tokens_ = row.partition("#")[0].split()
        if not tokens_ or tokens_[0].lstrip("-") != "password":
            continue
        for i, field in enumerate(tokens_):
            module = field.rsplit("/", 1)[-1]
            if module not in ("pam_unix.so", "pam_pwhistory.so", "pam_pwquality.so"):
                continue
            args = dict(t.split("=", 1) for t in tokens_[i+1:] if "=" in t)
            where = pam + ":" + str(n)
            if module == "pam_pwquality.so":
                conf = dict(quality)
                conf.update(args)
                weak = []
                for key, threshold in (("minlen", 12), ("minclass", 3), ("dcredit", -1),
                                       ("ucredit", -1), ("lcredit", -1), ("ocredit", -1)):
                    actual = number(conf.get(key))
                    if actual is None or (actual < threshold if threshold > 0 else actual > threshold):
                        weak.append(key + "=" + (str(actual) if actual is not None else "unspecified"))
                if number(conf.get("enforcing")) == 0:
                    weak.append("enforcing=0")
                if weak:
                    note("REVIEW", "PWQUALITY_TARGET", where, ", ".join(weak)
                         + ". Profile requires length >=12, >=3 classes and each credit <=-1. Check PAM overrides")
            else:
                default = history.get("remember") if module == "pam_pwhistory.so" else None
                if "remember" in args or module == "pam_pwhistory.so":
                    remember.append(number(args.get("remember", default)))
            break
    if remember and max((v or 0) for v in remember) < 5:
        current = ", ".join("unspecified" if n is None else str(n) for n in remember)
        note("REVIEW", "PASSWORD_HISTORY", pam, "remember=" + current + ". Verify at least 5 previous passwords")

    ufw = "/etc/ufw/ufw.conf"
    if audit.info(ufw) or audit.info("/etc/default/ufw"):
        fw = kv([ufw, "/etc/default/ufw"])
        for setting, expected in (("enabled", ("yes",)), ("default_input_policy", ("drop", "reject")),
                                  ("default_output_policy", ("accept",)),
                                  ("loglevel", ("low", "medium", "high", "full", "on"))):
            if fw.get(setting, "").lower() not in expected:
                note("REVIEW", "UFW_POLICY", ufw if setting in ("enabled", "loglevel") else "/etc/default/ufw",
                     setting.upper() + " differs from " + "/".join(expected)
                     + ". Verify required services, stricter outbound rules and alternate firewalls")

    ssh = "/etc/ssh/sshd_config"
    if audit.info(ssh):
        effective = getattr(audit, "companion_sshd", None)
        if audit.live and not hasattr(audit, "companion_sshd"):
            effective = audit.cmd("/usr/sbin/sshd", "-T")
        if effective:
            sources = [("sshd -T", effective)]
        else:
            sources = [(p, read(p)) for p in [ssh] + audit.children(ssh + ".d", "*.conf")]
        seen = set()
        for path, text in sources:
            conditional = False
            for n, row in lines(text):
                pieces = re.split(r"[\s=]+", row.partition("#")[0].strip().lower(), maxsplit=1)
                if len(pieces) != 2:
                    continue
                key, v = pieces[0], pieces[1].strip('"')
                if key == "match":
                    conditional = True
                if not conditional:
                    seen.add(key)
                issue = None
                if key == "maxauthtries" and not 1 <= (number(v) or 0) <= 4:
                    issue = "MaxAuthTries should be 1-4"
                elif key == "logingracetime":
                    duration = re.fullmatch(r"([0-9]{1,8})([smh]?)", v)
                    if not duration or not 1 <= int(duration[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[duration[2]] <= 60:
                        issue = "LoginGraceTime should be 1-60 seconds"
                elif key == "permitrootlogin" and v not in ("no", "yes"):
                    issue = "PermitRootLogin differs from no. Other settings may allow key-based login"
                if issue:
                    note("REVIEW", "SSH_TARGET", path if effective else path + ":" + str(n), issue)
        if not effective:
            missing = sorted({"maxauthtries", "logingracetime", "permitrootlogin"} - seen)
            if missing:
                note("REVIEW", "SSH_UNCONFIRMED", ssh, "No global setting seen for " + ", ".join(missing)
                     + ". Verify includes, Match blocks and effective defaults")

    # Existing rules cover 14 settings. Keep additional checks separate from
    # LINUX_SYS so --kernel never turns off routing or changes reverse-path rules.
    extra = {"kernel.kptr_restrict": "2", "net.ipv4.conf.all.rp_filter": "1",
             "net.ipv4.conf.default.rp_filter": "1", "net.ipv4.icmp_echo_ignore_broadcasts": "1",
             "net.ipv4.ip_forward": "0"}
    goals = dict(LINUX_SYS)
    goals.update(extra)
    dirs = ("/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib")
    files = ["/etc/sysctl.conf", "/etc/sysctl.conf.local", "/etc/ufw/sysctl.conf"]
    for base in dirs:
        files.extend(audit.children(base + "/sysctl.d", "*.conf"))
    observed = set()
    seen_sysctls = {r["path"] for r in audit.rows if r["rule"] in ("SYSCTL_FILE", "IP_FORWARD")}
    for path in files:
        for n, row in lines(read(path)):
            raw, sep, value = row.partition("=")
            key = raw.strip().lstrip("-").replace("/", ".")
            if not sep or key not in goals:
                continue
            val = number(re.split(r"[#;]", value, maxsplit=1)[0].strip())
            observed.add(key)
            if val != int(goals[key]):
                # Deduplicate the main engine's decimal file checks.
                loc = path + ":" + str(n)
                if loc not in seen_sysctls:
                    note("REVIEW", "PROFILE_SYSCTL", loc, key + " differs from " + goals[key]
                         + ". Check precedence, routing and network role")
    audit.count["profile_sysctl_configured"] = len(observed)
    audit.count["profile_sysctl_targets"] = len(goals)
    if audit.live:
        for key, target in extra.items():
            if key == "net.ipv4.ip_forward":
                continue  # extra_audit already checks live routing
            actual = audit.cmd("sysctl", "-n", key)
            if actual is None:
                note("SKIP", "PROFILE_SYSCTL", key, "Live value unavailable")
            elif number(actual) != int(target):
                note("REVIEW", "PROFILE_SYSCTL", key, "Live value differs from " + target + ". Verify host role")

    # Installed packages are review candidates only. A required service wins.
    candidates = set(("hydra john nmap zenmap ophcrack wireshark tshark nikto aircrack-ng netcat ncat "
                      "netcat-openbsd netcat-traditional telnet telnetd rsh-server nis talk aisleriot "
                      "gnome-mahjongg gnome-mines gnome-sudoku freeciv minetest transmission-gtk deluge "
                      "qbittorrent squid vsftpd samba nginx apache2 bind9").split())
    roles = {"apache2": {"apache", "httpd", "http", "https", "web"},
             "nginx": {"http", "https", "web"}, "bind9": {"bind", "named", "dns"},
             "vsftpd": {"ftp"}, "samba": {"smb", "smbd", "nmbd"}, "squid": {"proxy"}}
    services = {s.lower().split(".")[0] for s in audit.a.services}
    installed = getattr(audit, "companion_installed", None)
    if installed is None:
        installed = {e.get("package") for e in entries(read("/var/lib/dpkg/status", 64 * MiB))
                     if e.get("status", "").endswith(" ok installed")}
    for pkg in sorted(installed & candidates):
        if services & (roles.get(pkg, set()) | {pkg}):
            note("INFO", "REQUIRED_PACKAGE", "dpkg", pkg + " supports a required service. Preserve it")
        else:
            note("REVIEW", "PROFILE_PACKAGE", "dpkg", pkg + " appears in the practice list. Verify its role before changes")
    if not audit.a.fast:
        for p, m in audit.walk("/home", 6, 30000):
            if stat.S_ISREG(m.mode) and p.lower().endswith(".wav"):
                note("REVIEW", "MEDIA_OR_MACRO", p, "Check role before moving or deleting")


SHELL_BODY = r"""
END_OF_CP_LINUX_ENGINE
# Shared shell entry to the extended policies. No policy is run for ordinary audits.
if [ "$hard" = yes ]; then
    if [ "$1" = --harden ]; then shift; fi
    umask 077
    LC_ALL=C
    export LC_ALL
    unset CDPATH ENV BASH_ENV AWKPATH AWKLIBPATH TMPDIR
    fail14() { printf 'CP Harden  %s\n' "$*" >&2; exit 2; }
    mode=apply doc= deny= full=no accounts=no software=no firewall=no updates=no guided=no
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --preview) mode=preview ;;
            --full) full=yes; accounts=yes; firewall=yes; software=yes; updates=yes ;;
            --accounts) accounts=yes ;;
            --software) software=yes ;;
            --firewall) firewall=yes ;;
            --updates) updates=yes ;;
            --guided) guided=yes ;;
            --deny-users)
                shift
                [ -n "$1" ] || fail14 'Provide a comma-separated list'
                deny=$1; accounts=yes ;;
            --readme)
                shift
                case "$1" in /*) doc=$1 ;; *) fail14 'Absolute README path required' ;; esac ;;
            --undo)
                [ "$#" = 2 ] && [ "$mode" = apply ] || fail14 'Use --undo RUN_ID alone'
                mode=undo; shift; run=$1 ;;
            --version) echo 'CP Harden 1.4'; exit 0 ;;
            --help|-h)
                cat <<'CP_HELP'
CP Harden 1.4 for disposable practice VMs. Take a snapshot first.
  sh cp-audit.sh --harden [--preview] [--full] [--readme /path/to/README]
  sh cp-audit.sh --harden --guided       Interactive Linux companion actions
  sh cp-audit.sh --harden --undo RUN_ID  Restore verified, unchanged items
  sh cp-harden.sh --full                 Equivalent separate launcher
The base profile changes file permissions, password defaults, service settings
and kernel protections. --full also requests all supported optional modules.
--accounts, --software, --firewall, --updates can also be selected individually.
--deny-users NAME,NAME narrows Linux locks and selects FreeBSD password locks.
--guided includes decisions that require snapshot recovery. Use a local console.
CP_HELP
                exit 0 ;;
            *) fail14 'Unknown option. See --harden --help' ;;
        esac
        shift
    done
    [ "$(id -u)" = 0 ] || fail14 'Run as root in a disposable practice VM'
    case "$os" in
        FreeBSD) meta14() { stat -f '%u:%Lp' "$1"; } ;;
        Linux)
            meta14() { stat -c '%u:%a' "$1"; }
            py=/usr/bin/python3
            [ -x "$py" ] || fail14 'Linux requires system Python 3.7 or newer' ;;
        *) fail14 'Use a supported Linux or FreeBSD guest' ;;
    esac
    if [ "$guided" = yes ]; then
        [ "$os" = Linux ] && [ "$mode" = apply ] && [ -t 0 ] && [ -t 1 ] ||
            fail14 'Guided mode requires a live Linux console. Preview separately'
        [ "$firewall" = no ] || fail14 'Use --guided alone for UFW or --full for nftables'
        printf 'Finish forensics and take a snapshot before hardening. Continue? [y/N] '
        read -r reply
        case "$reply" in Y|y|yes|YES) ;; *) exit 0 ;; esac
    fi
    [ -d /root ] && [ ! -L /root ] || fail14 'Unsafe root directory'
    case "$(meta14 /)" in 0:[0-7][0145][0145]) ;; *) fail14 'Unsafe filesystem root, check the VM before proceeding' ;; esac
    case "$(meta14 /root)" in 0:[0-7][0145][0145]) ;; *) fail14 'Check ownership and permissions of /root' ;; esac
    if [ -n "$deny" ]; then
        case "$deny" in *[!a-zA-Z0-9_.,-]*|,*|*,|*,,*) fail14 'Invalid account selector' ;; esac
        printf '%s\n' "$deny" | tr , '\n' | awk 'NR>128||length>32||!/^[a-zA-Z_][a-zA-Z0-9_.-]*$/ {exit 1}' ||
            fail14 'Invalid account list'
    fi
    mkdir -m 700 /root/.cp-harden-lock 2>/dev/null || fail14 'Another run or stale /root/.cp-harden-lock. Inspect before retrying.'
    trap 'rmdir /root/.cp-harden-lock 2>/dev/null || :' EXIT
    trap 'exit 130' INT HUP TERM
    if [ "$mode" = undo ]; then
        case "$run" in *[!a-zA-Z0-9]*|'') fail14 'Invalid run ID' ;; esac
        [ "${#run}" = 10 ] || fail14 'Invalid run ID'
        dir=/root/cp-harden.$run
        [ ! -L "$dir" ] && [ -d "$dir" ] && [ "$(meta14 "$dir")" = 0:700 ] || fail14 'Missing or unsafe recovery folder'
        [ ! -L "$dir/platform" ] && [ "$(cat "$dir/platform")" = "$os" ] || fail14 'Wrong platform'
    else
        dir=$(mktemp -d /root/cp-harden.XXXXXXXXXX) || fail14 'Cannot create workspace'
        run=${dir##*.}
        printf '%s\n' "$os" > "$dir/platform" || fail14 'Cannot save platform'
        cp -- "$0" "$dir/cp-audit.sh" && chmod 600 "$dir/cp-audit.sh" || fail14 'Cannot save engine'
        for opt in accounts software firewall updates; do
            case "$opt" in accounts) flag=$accounts ;; software) flag=$software ;; firewall) flag=$firewall ;; updates) flag=$updates ;; esac
            if [ "$flag" = yes ]; then : > "$dir/enable-$opt" || fail14 'Cannot save options'; fi
        done
        if [ -n "$deny" ]; then printf '%s\n' "$deny"|tr , '\n' > "$dir/deny-users" || fail14 'Cannot save list'; fi
        if [ "$os" = Linux ]; then
            cat > "$dir/harden14.py" <<'END_PY_14' || fail14 'Cannot save Linux policy'
'''Local guest policies. These routines are called only from CP Harden's private workspace.'''
import os, sys, stat, re, time, hashlib, json, pathlib, subprocess, tempfile
from pathlib import Path

def secure_parent(path):
    for d in path.parents:
        s=d.lstat()
        if s.st_uid or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o022:
            raise ValueError("unsafe parent " + str(d))

def sync_dir(folder):
    fd=os.open(str(folder),os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def inspect_file(p, binary=False):
    secure_parent(p)
    try:
        m=p.lstat()
    except FileNotFoundError:
        return None,None
    if (m.st_uid or m.st_nlink != 1 or not stat.S_ISREG(m.st_mode) or m.st_mode & 0o7022 or
        (not binary and m.st_mode & 0o111) or m.st_size > (67108864 if binary else 2097152)):
        raise ValueError("unsafe ownership, links, type, permissions or size")
    if os.listxattr(p, follow_symlinks=False):
        raise ValueError("ACL or extended metadata present")
    with os.fdopen(os.open(str(p),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as h:
        if not os.path.samestat(m,os.fstat(h.fileno())):
            raise ValueError("identity changed")
        b=h.read(m.st_size+1)
    if len(b)!=m.st_size:
        raise ValueError("length changed")
    return b,[m.st_dev,m.st_ino,m.st_gid,stat.S_IMODE(m.st_mode),digest(b),m.st_mtime_ns]

def safe_command(path):
    if not path.is_absolute():
        raise ValueError("absolute command required")
    secure_parent(path)
    s=path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode & 0o022 or not s.st_mode & 0o100:
        raise ValueError("unsafe utility " + path.name)

class Context:
    def __init__(self,mode,folder):
        self.dir=Path(folder)
        self.mode=mode
        if mode not in ("preview","apply","undo") or os.geteuid()!=0 or not re.fullmatch(r"/root/cp-harden\.[A-Za-z0-9]{10}",folder):
            raise ValueError("expected private guest workspace")
        secure_parent(self.dir)
        m=self.dir.lstat()
        if m.st_uid or m.st_mode!=stat.S_IFDIR|0o700:
            raise ValueError("unsafe folder")
        self.remote=any(os.getenv(k) for k in ("SSH_CLIENT","SSH_CONNECTION","XRDP_SESSION","SSH_TTY"))
        self.journal=self.dir/"hardening.json"
        self.status=0
        self.state={"version":1}
        self.bad=set()
        self.changed=set()
        if mode=="undo":
            if self.journal.exists():
                self.state=json.loads(self.journal.read_text(encoding="utf8"))
                if self.state.get("version")!=1:
                    raise ValueError("wrong journal")
            return
        def read(name):
            return set((self.dir/name).read_text(encoding="ascii").splitlines())
        self.admins=read("admins")
        self.users=read("users")
        self.services=read("services")
        self.deny_users=read("deny-users") if (self.dir/"deny-users").exists() else set()
        self.prohibited=read("prohibited")
        self.changed=read("mode-paths")
        for key in ("accounts","software","firewall","updates","remove"):
            setattr(self,key,(self.dir/("enable-"+key)).exists())
        report=json.loads((self.dir/"before.json").read_text(encoding="utf8"))
        for r in report["findings"]:
            if r["rule"]=="PACKAGE_MISMATCH":
                self.bad.add(Path(r["path"]).name)
        if not self.admins or self.admins & self.users or self.deny_users & (self.users|self.admins):
            raise ValueError("conflicting local account policy")
        if self.journal.exists():
            raise ValueError("journal already exists")
    def exec(self, args):
        safe_command(Path(args[0]))
        if Path(args[0]).name in self.bad:
            raise ValueError("utility failed integrity check")
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","HOME":"/root",
             "DEBIAN_FRONTEND":"noninteractive","SYSTEMD_PAGER":"cat"}
        try:
            return subprocess.run(args,cwd="/",env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL,encoding="utf-8",errors="replace",timeout=90)
        except subprocess.TimeoutExpired:
            raise OSError("command timed out")
    def save(self):
        if self.mode=="preview":
            raise ValueError("no writes during preview")
        with tempfile.NamedTemporaryFile(dir=self.dir,mode="w",delete=False) as h:
            json.dump(self.state,h,sort_keys=True,indent=2)
            h.flush()
            os.fsync(h.fileno())
        os.replace(h.name,self.journal)
        sync_dir(self.dir)
    def log(self,s):
        print(re.sub(r"[^ -~]","?",s)[:450],flush=True)
    def error(self,s):
        self.log("CONFLICT  "+s)
        self.status=3

def replace_config(p,expected,b,mode,gid,validate=None):
    secure_parent(p)
    fd,tmp=tempfile.mkstemp(dir=str(p.parent),prefix=".cp-harden-")
    try:
        with os.fdopen(fd,"wb") as h:
            h.write(b)
            h.flush()
            os.fchown(h.fileno(),0,gid)
            os.fchmod(h.fileno(),mode)
            os.fsync(h.fileno())
        if inspect_file(Path(tmp))[0]!=b:
            raise ValueError("candidate metadata or content changed")
        if validate:
            validate(tmp)
        if inspect_file(p)[1]!=expected:
            raise ValueError("configuration changed during processing")
        os.replace(tmp,p)
        sync_dir(p.parent)
        now,s=inspect_file(p)
        if now!=b or s[2:4]!=[gid,mode]:
            raise ValueError("configuration did not verify")
        return s
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def set_config(ctx, filename, convert, create=False, validate=None):
    p=Path(filename)
    if filename in ctx.changed:
        ctx.log("REVIEW  "+filename+" required permission repair. Review its contents before running again.")
        return
    try:
        if not p.parent.is_dir():
            ctx.log("SKIP  "+filename+" directory absent")
            return
        before,stamp=inspect_file(p)
        if before is None and not create:
            ctx.log("SKIP  "+filename+" absent")
            return
        source=(before or b"").decode("utf8")
        if "\0" in source or "\r" in source:
            raise ValueError("unsupported file encoding")
        target=convert(source).encode("utf8")
        if before==target or not target:
            ctx.log("OK  "+filename+" needs no selected changes")
            return
        ctx.log(("PLAN  " if ctx.mode=="preview" else "APPLY  ")+filename)
        if ctx.mode=="preview":
            return
        idx=len(ctx.state.setdefault("files",[]))
        if before is not None:
            with (ctx.dir/("original-%d"%idx)).open("xb") as h:
                h.write(before)
                h.flush()
                os.fsync(h.fileno())
        entry=dict(path=filename,old=stamp,new=None,planned=digest(target))
        ctx.state["files"].append(entry)
        ctx.save()
        gid,mode=stamp[2:4] if stamp else (0,0o644)
        entry["new"]=replace_config(p,stamp,target,mode,gid,validate)
        ctx.save()
        ctx.log("VERIFIED  "+filename)
    except (ValueError,OSError) as exc:
        ctx.error(filename+"  "+str(exc))

def undo_configs(ctx):
    for idx,entry in reversed(list(enumerate(ctx.state.get("files",[])))):
        p=Path(entry["path"])
        if entry.get("undone"):
            continue
        try:
            if str(p) not in CONFIGS:
                raise ValueError("unknown configuration target")
            current=inspect_file(p)[1]
            if current==entry["old"]:
                continue
            if not entry["new"] or current!=entry["new"]:
                raise ValueError("changed since apply or unconfirmed. Left untouched")
            prior=entry["old"]
            if prior is None:
                p.unlink()
                sync_dir(p.parent)
                if os.path.lexists(p):
                    raise ValueError("still exists")
            else:
                data=(ctx.dir/("original-%d"%idx)).read_bytes()
                if digest(data)!=prior[4]:
                    raise ValueError("backup changed")
                replace_config(p,current,data,prior[3],prior[2])
            entry["undone"]=True
            ctx.save()
            ctx.log("RESTORED  "+str(p))
        except (ValueError,OSError) as exc:
            ctx.error(str(p)+"  "+str(exc))




LOGIN="/etc/login.defs"
QUALITY="/etc/security/pwquality.conf"
SSH="/etc/ssh/sshd_config"
SYS="/etc/sysctl.d/99-zz-cp-harden.conf"
APT="/etc/apt/apt.conf.d/52cp-harden"
DM="/etc/lightdm/lightdm.conf.d/99-zz-cp-harden.conf"
NGINX="/etc/nginx/nginx.conf"
APACHE="/etc/apache2/conf-available/security.conf"
CORE="/etc/systemd/coredump.conf.d/99-cp-harden.conf"
CONFIGS={LOGIN,QUALITY,SSH,SYS,APT,DM,NGINX,APACHE,CORE}
HEADER="# Managed by CP Harden 1.4\n"

def managed(old,body):
    if old and not old.startswith(HEADER):
        raise ValueError("unrecognized existing policy file")
    return HEADER+body

def directives(old,policies,separator=" ",eq=False):
    new=old
    for key,choose in policies.items():
        pattern=re.compile(r"(?m)^([ \t]*"+re.escape(key)+
                           (r"[ \t]*=[ \t]*" if eq else r"[ \t]+")+
                           r")([^ \t#\n]+)([ \t]*(?:#[^\n]*)?)$")
        active=re.findall(r"(?m)^[ \t]*"+re.escape(key)+r"(?=[ \t=]|$)",new)
        matches=list(pattern.finditer(new))
        if len(active)!=len(matches) or len(matches)>1:
            raise ValueError("ambiguous "+key+" setting")
        if matches:
            value=choose(matches[0][2])
            new=pattern.sub(lambda m:m[1]+str(value)+m[3],new)
        else:
            new+=("" if not new or new.endswith("\n") else "\n")+key+separator+str(choose(None))+"\n"
    return new

def login_policy(old):
    def days(s):
        n=int(s or 90)
        return n if 0<n<90 else 90
    def mask(s):
        if s and not re.fullmatch(r"0?[0-7]{3}",s):
            raise ValueError("unexpected UMASK")
        return "%03o"%(int(s or "027",8)|0o027)
    out=directives(old,{"PASS_MAX_DAYS":days,"PASS_MIN_DAYS":lambda s:max(7,int(s or 7)),
                        "PASS_WARN_AGE":lambda s:max(14,int(s or 14)),"UMASK":mask})
    def get(k):
        return int(re.search(r"(?m)^[ \t]*"+k+r"[ \t]+(-?[0-9]+)",out)[1])
    if get("PASS_MIN_DAYS")>=get("PASS_MAX_DAYS"):
        raise ValueError("inconsistent password-age limits")
    return out

def quality_policy(old):
    def repetition(v):
        return min(3,int(v)) if v and int(v)>0 else 3
    args={"minlen":lambda s:max(14,int(s or 14)),"minclass":lambda s:max(3,int(s or 3)),
          "difok":lambda s:max(4,int(s or 4)),"maxrepeat":repetition,
          "dictcheck":lambda s:1,"usercheck":lambda s:1,"enforcing":lambda s:1}
    for k in ("dcredit","ucredit","lcredit","ocredit"):
        args[k]=lambda s:min(-1,int(s or -1))
    new=directives(old,args," = ",True)
    if not re.search(r"(?m)^\s*enforce_for_root\s*(?:#.*)?$",new):
        new+="\nenforce_for_root\n"
    return new

def ssh_policy(old):
    opts={"permitemptypasswords":"no","hostbasedauthentication":"no","ignorerhosts":"yes",
          "maxauthtries":"4","maxsessions":"10","logingracetime":"60","strictmodes":"yes"}
    # Preserve tighter numeric values. Avoid account or login-method restrictions.
    for row in old.splitlines():
        if re.match(r"(?i)^\s*match\b",row):
            break
        m=re.match(r"(?i)^\s*(maxauthtries|maxsessions|logingracetime)[\s=]+(\d+)\s*(?:#.*)?$",row)
        if m:
            k=m[1].lower()
            if k!="logingracetime" or int(m[2])>0:
                opts[k]=str(min(int(m[2]),int(opts[k])))
    marker="# CP Harden SSH settings\n"
    end="# End CP Harden SSH settings\n"
    if marker in old or end in old:
        if not (old.startswith(marker) and old.count(marker)==1 and old.count(end)==1):
            raise ValueError("unexpected SSH marker")
        old=old.split(end,1)[1]
    return marker+"".join(k+" "+v+"\n" for k,v in opts.items())+end+old

def nginx_policy(old):
    # Change only simple standalone directives. Do not rewrite embedded strings.
    sub,n=re.subn(r"(?im)^([ \t]*server_tokens[ \t]+)(?:on|build)([ \t]*;[ \t]*(?:#[^\n]*)?)$",r"\1off\2",old)
    if re.search(r"(?im)^[ \t]*server_tokens\b",sub):
        return sub
    if re.search(r"\bserver_tokens\b",old):
        raise ValueError("nonstandard server_tokens context")
    result,n=re.subn(r"(?m)^([ \t]*http[ \t]*\{[ \t]*(?:#[^\n]*)?\n)",r"\1    server_tokens off;\n",old)
    if n!=1:
        raise ValueError("expected a single multiline http block")
    return result

def apache_policy(old):
    if not re.search(r"(?im)^[ \t]*ServerTokens[ \t]+",old):
        raise ValueError("unexpected Apache security include")
    for key,value in (("ServerTokens","Prod"),("ServerSignature","Off"),("TraceEnable","Off")):
        old,n=re.subn(r"(?im)^([ \t]*"+key+r"[ \t]+)\w+([ \t]*)$",lambda m:m[1]+value+m[2],old)
        if n==0:
            old+="\n"+key+" "+value+"\n"
    return old

def policy_files(ctx):
    ctx.log("POLICY  New accounts: maximum 90 days, minimum 7 days, warning 14 days, umask 027 or stricter")
    set_config(ctx,LOGIN,login_policy)
    try:
        pam=(inspect_file(Path("/etc/pam.d/common-password"))[0] or b"").decode("utf8")
        active=[row for row in pam.splitlines() if re.match(r"^\s*password\s+",row) and
                re.search(r"\bpam_pwquality\.so\b",row.partition("#")[0])]
        if active:
            ctx.log("POLICY  pwquality minimum 14 characters and 3 classes. PAM arguments can override these settings")
            set_config(ctx,QUALITY,quality_policy,True)
        else:
            ctx.log("SKIP  No active local pam_pwquality module. Password complexity enforcement not verified")
    except (ValueError,OSError):
        ctx.log("SKIP  Cannot verify common-password")
    settings={"kernel.randomize_va_space":"2","kernel.dmesg_restrict":"1","fs.protected_hardlinks":"1",
              "fs.protected_symlinks":"1","fs.suid_dumpable":"0","net.ipv4.tcp_syncookies":"1"}
    lines=[]
    for key,goal in settings.items():
        try:
            now=Path("/proc/sys",key.replace(".","/")).read_text().strip()
            if now in ("0","1","2") and not (now=="2" and goal=="1"):
                lines.append(key+" = "+goal+"\n")
        except OSError:
            pass
    if lines:
        set_config(ctx,SYS,lambda old:managed(old,"".join(lines)),True)
    if Path("/etc/systemd/coredump.conf.d").is_dir():
        set_config(ctx,CORE,lambda old:managed(old,"[Coredump]\nStorage=none\nProcessSizeMax=0\n"),True)
    if Path("/etc/lightdm").is_dir():
        set_config(ctx,DM,lambda old:managed(old,"[Seat:*]\nallow-guest=false\nautologin-user=\nautologin-guest=false\ngreeter-hide-users=true\n"),True)
        if Path(MAIN_DM).is_file():
            set_config(ctx,MAIN_DM,lightdm)
    if ctx.updates:
        if Path("/usr/bin/unattended-upgrade").is_file():
            set_config(ctx,APT,lambda old:managed(old,
                 'APT::Periodic::Enable "1";\nAPT::Periodic::Update-Package-Lists "1";\n'
                 'APT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "false";\n'),True)
        else:
            ctx.log("SKIP  unattended-upgrades is not installed")
    if "nginx" in ctx.services:
        set_config(ctx,NGINX,nginx_policy)
    if "apache2" in ctx.services:
        set_config(ctx,APACHE,apache_policy)
    if Path(SSH).is_file():
        def verify(tmp):
            if ctx.exec(["/usr/sbin/sshd","-t","-f",str(tmp)]).returncode:
                raise ValueError("sshd rejected candidate")
        try:
            verify(SSH)
            def ssh_edit(old):
                out=ssh_policy(old)
                if getattr(ctx,"strict_ssh",False) or ("# CP Harden SSH settings\npermitrootlogin no\n" in old):
                    out=out.replace("# CP Harden SSH settings\n","# CP Harden SSH settings\npermitrootlogin no\nx11forwarding no\n",1)
                return out
            set_config(ctx,SSH,ssh_edit,False,verify)
        except (ValueError,OSError):
            ctx.log("SKIP  sshd unavailable or current configuration failed validation")
    ctx.log("Service configuration changes take effect at the next reload or boot. No daemon restarted.")



# Local Linux account policy. No shadow entries or command output enter the report.
import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path


def _acct_name(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", name) and name != "root"


def _acct_rows(path, width):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as source:
        m = os.fstat(source.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_nlink != 1 or m.st_mode & 0o022:
            raise ValueError("Unsafe account database")
        rows = {}
        for row in source:
            fields = row.rstrip("\n").split(":")
            if len(fields) != width or not fields[0] or fields[0] in rows or fields[0][0] in "+-":
                raise ValueError("Ambiguous account records")
            rows[fields[0]] = fields
        return rows


def _acct_db():
    users = _acct_rows("/etc/passwd", 7)
    shadow = _acct_rows("/etc/shadow", 9)
    groups = _acct_rows("/etc/group", 4)
    secure = _acct_rows("/etc/gshadow", 4)
    ids = [int(u[2]) for u in users.values()]
    if (len(ids) != len(set(ids)) or len({u.lower() for u in users}) != len(users)
            or users["root"][2] != "0" or len({int(g[2]) for g in groups.values()}) != len(groups)):
        raise ValueError("Ambiguous IDs or names")
    return users, shadow, groups, secure


def _acct_exec(ctx, args):
    exe = os.stat(args[0], follow_symlinks=False)
    if not stat.S_ISREG(exe.st_mode) or exe.st_uid or exe.st_mode & 0o022 or not exe.st_mode & 0o111:
        raise ValueError("Untrusted account utility")
    if args[0] == "/usr/bin/sudo" and not exe.st_mode & stat.S_ISUID:
        raise ValueError("Missing sudo setuid bit")
    return ctx.exec(args)


def _acct_active(ctx, users):
    # Reject even background jobs and lingering sessions. Never terminate sessions.
    busy = {os.environ.get(k, "") for k in ("SUDO_USER", "DOAS_USER")}
    uids = {os.getuid(), os.geteuid(), 0}
    for k in ("SUDO_UID", "PKEXEC_UID"):
        if os.environ.get(k):
            uids.add(int(os.environ[k]))
    loginuid = Path("/proc/self/loginuid")
    if loginuid.is_file():
        uids.add(int(loginuid.read_text()))
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        try:
            with (process / "status").open(encoding="ascii", errors="replace") as status:
                for line in status:
                    if line.startswith("Uid:"):
                        uids.update(int(field) for field in line.split()[1:])
                        break
        except (FileNotFoundError, ProcessLookupError):
            continue
    who = _acct_exec(ctx, ["/usr/bin/who"])
    if who.returncode:
        raise ValueError("Cannot establish session state")
    busy.update(line.split()[0] for line in who.stdout.splitlines() if line.split())
    busy.update(name for name, row in users.items() if int(row[2]) in uids)
    return busy


def _acct_service_users():
    # Also protect stopped units, including local services running as normal UIDs.
    names = set()
    for root in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                 "/usr/lib/systemd/system", "/lib/systemd/system"):
        d = Path(root)
        if not d.is_dir() or d.is_symlink():
            continue
        for p in list(d.glob("*.service")) + list(d.glob("*.service.d/*.conf")):
            if p.parent.is_symlink() or p.is_symlink() or not p.is_file():
                continue
            fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                m = os.fstat(source.fileno())
                if not stat.S_ISREG(m.st_mode) or m.st_size > 1024 * 1024:
                    raise ValueError("Unknown service configuration")
                for line in source:
                    match = re.match(rb"^\s*User\s*=\s*['\"]?([A-Za-z0-9_.-]+)", line)
                    if match:
                        names.add(match[1].decode("ascii").lower())
    return names


def _acct_human(row, services):
    name, passwd, uid, gid, gecos, home, shell = row
    if (not _acct_name(name) or passwd != "x" or not 1000 <= int(uid) < 60000 or int(gid) == 0
            or home != "/home/" + name or not re.fullmatch(r"/(?:usr/)?bin/(?:ba|da|k|tc|c|z|fi)?sh", shell)
            or not os.access(shell, os.X_OK)):
        return False
    reserved = {"nobody", "nfsnobody", "ftp", "www-data", "postgres", "mysql", "mariadb", "nginx",
                "apache", "jenkins", "git", "gitlab", "docker", "sshd", "backup", "games", "sync",
                "clamav", "redis", "tomcat", "prometheus", "elasticsearch", "logstash", "kibana"}
    reserved.update(v.lower() for v in services)
    reserved.update(v.lower().split(".")[0] for v in services)
    if (name.lower() in reserved or uid in reserved
            or re.search(r"(?i)^(?:svc|service|daemon)[_.-]|\b(?:daemon|service account)\b", name + " " + gecos)):
        return False
    try:
        parent, target = os.lstat("/home"), os.lstat(home)
        return (stat.S_ISDIR(parent.st_mode) and not parent.st_uid and not parent.st_mode & 0o022
                and stat.S_ISDIR(target.st_mode) and target.st_uid == int(uid) and bool(target.st_mode & 0o100))
    except OSError:
        return False


def _acct_password(record, day):
    # An empty, externally authenticated, locked, or already expired account is left alone.
    return (bool(re.fullmatch(r"\$[^:$\s]+\$[^\s:]+\$[^\s:$]+|[./A-Za-z0-9]{13}", record[1]))
            and (not record[7] or int(record[7]) > day))


def _acct_anchor(ctx, db, services):
    users, shadow, groups, secure = db
    wanted = set(ctx.users or ()) | set(ctx.admins or ())
    denied = set(ctx.deny_users or ())
    if (not ctx.admins or not set(ctx.users or ()) - set(ctx.admins) or not wanted <= users.keys()
            or not all(_acct_name(n) for n in wanted | denied)
            or not denied.isdisjoint(wanted) or not denied <= users.keys()):
        return False
    sudo, gs = groups["sudo"], secure["sudo"]
    if set(sudo[3].split(",")) != set(gs[3].split(",")):
        return False
    day = int(time.time()) // 86400
    for name in sorted(ctx.admins):
        row = users[name]
        if row[3] != sudo[2] and name not in sudo[3].split(","):
            continue
        auth = shadow[name]
        if not _acct_human(row, services) or not _acct_password(auth, day):
            continue
        if not auth[2] or not 0 < int(auth[2]) <= day or (auth[4] and int(auth[2]) + int(auth[4]) <= day):
            continue
        result = _acct_exec(ctx, ["/usr/bin/sudo", "-n", "-l", "-U", name])
        if result.returncode:
            continue
        # Require an unrestricted root grant and no obvious negative rules.
        if re.search(r"(?m)^\s*\((?:ALL|root)(?:\s*:\s*ALL)?\)\s*(?:(?:NO)?PASSWD:\s*)?ALL\s*$", result.stdout):
            if not re.search(r"(?m)^\s*\(.*\).*!", result.stdout):
                return True
    return False


def _acct_digest(db, change, direction=0):
    # Fingerprint the target with a per-change salt. Predict both forward and
    # inverse states locally, preserving empty expiry fields and group membership.
    users, shadow, groups, secure = db
    name = change["name"]
    auth = list(shadow[name])
    groups_for_name = sorted(g for g, rec in groups.items()
                             if g != "sudo" and (rec[2] == users[name][3] or name in rec[3].split(",")))
    membership = []
    for row in (groups["sudo"], secure["sudo"]):
        members = set(filter(None, row[3].split(",")))
        if change["kind"] == "demote" and direction:
            if direction > 0:
                members.remove(name)
            else:
                members.add(name)
        membership.append(row[:3] + [sorted(members)])
    if change["kind"] == "lock" and direction:
        if direction > 0:
            auth[1], auth[7] = "!" + auth[1], "1"
        else:
            if not auth[1].startswith("!") or auth[7] != "1":
                raise ValueError("Lock has changed")
            auth[1], auth[7] = auth[1][1:], change["expiry"]
    data = [change["salt"], change["kind"], users[name], auth, groups_for_name, membership]
    return hashlib.sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()


def _acct_command(item, undo):
    if item["kind"] == "demote":
        return ["/usr/bin/gpasswd", "-a" if undo else "-d", item["name"], "sudo"]
    expiry = "1970-01-02"
    if undo:
        days = item["expiry"]
        expiry = (datetime.date(1970, 1, 1) + datetime.timedelta(days=int(days))).isoformat() if days else ""
    return ["/usr/sbin/usermod", "-U" if undo else "-L", "-e", expiry, item["name"]]


def _acct_apply(ctx, item, undo):
    name = item["name"]
    if not _acct_name(name) or item["kind"] not in ("demote", "lock"):
        raise ValueError("Bad account journal")
    db = _acct_db()
    observed = _acct_digest(db, item)
    origin, target = (item["after"], item["before"]) if undo else (item["before"], item["after"])
    if undo and observed == target:
        item["status"] = "undone"
        ctx.save()
        return True
    if observed != origin or _acct_digest(db, item, -1 if undo else 1) != target:
        ctx.error("Account state changed. Skipping " + name)
        return False
    if not undo:
        protected = set(ctx.services or ()) | _acct_service_users()
        if not _acct_human(db[0][name], protected) or not _acct_anchor(ctx, db, protected):
            ctx.error("Account eligibility or authorized administrator changed. Account changes stopped.")
            return False
    if name in _acct_active(ctx, db[0]):
        ctx.error("Protected session or process. Skipping " + name)
        return False
    if not undo:
        ctx.state.setdefault("accounts", []).append(item)
        ctx.save()
    result = _acct_exec(ctx, _acct_command(item, undo))
    if _acct_digest(_acct_db(), item) != target:
        ctx.error("Account verification failed for " + name + ". Inspect local state before retrying.")
        return False
    item["status"] = "undone" if undo else "applied"
    ctx.save()
    ctx.log(("Restored " if undo else "Verified ") + item["kind"] + " for " + name)
    if result.returncode:
        ctx.error("Account utility returned a warning for " + name + ". State verified.")
        return False
    return True


def accounts(ctx):
    '''Only explicitly requested local changes. Recovery uses the private journal.'''
    if ctx.mode == "undo":
        for item in reversed(ctx.state.get("accounts", [])):
            if item.get("status") == "undone":
                continue
            try:
                _acct_apply(ctx, item, True)
            except (OSError, KeyError, ValueError, TypeError, OverflowError, subprocess.SubprocessError):
                ctx.error("Cannot verify an account recovery entry. Review the journal locally.")
        return
    if not ctx.accounts or ctx.mode not in ("apply", "preview"):
        return
    try:
        db = _acct_db()
        protected = set(ctx.services or ()) | _acct_service_users()
        if not _acct_anchor(ctx, db, protected):
            ctx.error("Account changes withheld. Check the complete roster, exclusions and an active authorized sudo login.")
            return
        names = set(ctx.users) | set(ctx.admins)
        busy = _acct_active(ctx, db[0])
        count = 0
        for name in sorted(db[0]):
            row = db[0][name]
            if name in ctx.admins or not _acct_human(row, protected):
                continue
            sudo = db[2]["sudo"]
            if name in names:
                if name not in sudo[3].split(","):
                    continue
                if row[3] == sudo[2] or name in db[3]["sudo"][2].split(","):
                    ctx.log("Review primary or delegated sudo group access for " + name)
                    continue
                kind = "demote"
            else:
                if ctx.deny_users and name not in ctx.deny_users:
                    continue
                kind = "lock"
            if name in busy:
                ctx.log("Protected caller, session or process. Skipping " + name)
                continue
            current = _acct_db()
            auth = current[1][name]
            if kind == "lock" and not _acct_password(auth, int(time.time()) // 86400):
                continue
            if current[0][name] != row or auth != db[1][name]:
                ctx.error("Account changed during the audit. Stopping before " + name)
                return
            item = {"name": name, "kind": kind, "expiry": auth[7], "status": "pending",
                    "salt": os.urandom(16).hex()}
            if kind == "lock":
                _acct_command(item, True)  # Validate that the original date is restorable.
            item["before"] = _acct_digest(current, item)
            item["after"] = _acct_digest(current, item, 1)
            count += 1
            if ctx.mode == "preview":
                ctx.log("Would " + ("disable password and expire " if kind == "lock" else "remove supplemental sudo access for ") + name)
            elif not _acct_apply(ctx, item, False):
                return
        if not count:
            ctx.log("No eligible account changes.")
    except (OSError, KeyError, ValueError, TypeError, OverflowError, subprocess.SubprocessError):
        ctx.error("Local account data, sessions or tools could not be verified. Account processing stopped.")


import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess


_FW_NFT = "/usr/sbin/nft"
_FW_SS = "/usr/bin/ss"
_FW_SYSTEM = "/usr/bin/systemctl"
_FW_TABLE = "cp_audit_input"
_FW_FILE = Path("/etc/cp-audit-input.nft")
_FW_UNIT = Path("/etc/systemd/system/cp-audit-input.service")
_FW_LINK = Path("/etc/systemd/system/multi-user.target.wants/cp-audit-input.service")
_FW_ALIASES = {
    "openssh-server": "ssh", "sshd": "ssh", "apache": "apache2", "httpd": "apache2",
    "named": "bind9", "samba": "smbd", "mariadb": "mysql", "ntpd": "ntp",
}
# Map recognized service names to socket owners and supported destination ports.
# Dynamic protocols (FTP data, RPC, etc.) need a scenario-specific policy.
_FW_SERVICES = {
    "ssh": ({"sshd", "sshd-session"}, {"tcp": None}),
    "apache2": ({"apache2", "httpd"}, {"tcp": (80, 443, 8080, 8443)}),
    "nginx": ({"nginx"}, {"tcp": (80, 443, 8080, 8443), "udp": (443,)}),
    "smbd": ({"smbd", "nmbd"}, {"tcp": (139, 445), "udp": (137, 138)}),
    "mysql": ({"mysqld", "mariadbd"}, {"tcp": (3306, 33060)}),
    "postgresql": ({"postgres"}, {"tcp": (5432,)}),
    "bind9": ({"named"}, {"tcp": (53,), "udp": (53,)}),
    "cups": ({"cupsd"}, {"tcp": (631,), "udp": (631,)}),
    "chrony": ({"chronyd"}, {"udp": (123,)}),
    "ntp": ({"ntpd", "ntpsec"}, {"udp": (123,)}),
}


def _fw_run(ctx, *args):
    result = ctx.exec(list(args))
    if result.returncode:
        raise ValueError("command failed: " + Path(args[0]).name + " " + args[1])
    return result.stdout


def _fw_local(ctx):
    # sudo can discard SSH_* variables. Also check the process ancestry and
    # logind sessions so a detached or graphical remote session is protected.
    if ctx.remote or any(os.environ.get(k) for k in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT", "XRDP_SESSION")):
        raise ValueError("use a local VM console")
    pid = os.getpid()
    for _ in range(64):
        if pid == 1:
            break
        data = Path("/proc/%d/status" % pid).read_text()
        if re.search(r"(?im)^Name:\s*.*(?:sshd|xrdp|vnc|telnetd|dropbear|tmux|screen)", data):
            raise ValueError("remote or multiplexed session")
        parent = re.search(r"(?m)^PPid:\s*(\d+)", data)
        if not parent or not int(parent[1]):
            raise ValueError("cannot verify local session")
        pid = int(parent[1])
    else:
        raise ValueError("cannot verify session ancestry")
    for session in Path("/run/systemd/sessions").glob("*"):
        if not session.name.endswith(".ref") and re.search(r"(?m)^REMOTE=(1|yes|true)$", session.read_text()):
            raise ValueError("remote login present")


def _fw_base(ctx):
    for key in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        if Path("/proc/sys/net", key).read_text().strip() != "0":
            raise ValueError("routing enabled")
    for family in ("ip", "ip6"):
        p = Path("/proc/net/" + family + "_tables_names")
        if p.exists() and p.read_text().strip():
            raise ValueError("legacy iptables configuration present")
    if _fw_run(ctx, _FW_NFT, "list", "tables").strip():
        raise ValueError("existing nftables tables require manual review")
    units = _fw_run(ctx, _FW_SYSTEM, "list-unit-files", "--no-pager", "--no-legend", "--type=service")
    if not units.strip():
        raise ValueError("systemd boot state unknown")
    for line in units.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == _FW_UNIT.name or (fields[0] in {
            "ufw.service", "nftables.service", "firewalld.service", "netfilter-persistent.service",
            "iptables.service", "ip6tables.service", "docker.service", "fail2ban.service",
        } and (len(fields) < 2 or fields[1] not in ("disabled", "masked"))):
            raise ValueError("existing firewall manager or conflicting service: " + fields[0])
    for p in (_FW_FILE, _FW_UNIT, _FW_LINK):
        if os.path.lexists(p) or os.path.lexists(str(p) + ".d"):
            raise ValueError("reserved firewall path already exists")


def _fw_ports(ctx):
    names = {re.sub(r"\.service$", "", s.lower()) for s in ctx.services}
    names = {_FW_ALIASES.get(s, s) for s in names}
    if not names or names.difference(_FW_SERVICES):
        raise ValueError("missing or unsupported critical service list")
    lines = _fw_run(ctx, _FW_SS, "-H", "-lntup").splitlines()
    ports, found = {"tcp": set(), "udp": set()}, set()
    for line in lines:
        fields = line.split(None, 6)
        if len(fields) < 6 or fields[0] not in ports:
            raise ValueError("unrecognized socket inventory")
        proto, endpoint = fields[0], fields[4]
        addr, _, value = endpoint.rpartition(":")
        if not addr or not re.fullmatch(r"\d{1,5}", value) or not 1 <= int(value) <= 65535:
            raise ValueError("unsupported listener address")
        port = int(value)
        local = addr.startswith("127.") or addr in ("[::1]", "::1") or addr.startswith("[::ffff:127.")
        owners = set(re.findall(r'\("([^"]+)",pid=', line))
        if not local and (not owners or "systemd" in owners):
            raise ValueError("external listener with unknown or socket-activated owner")
        for service in names | {"ssh"}:
            processes, allowed = _FW_SERVICES[service]
            if not owners.intersection(processes):
                continue
            if local:
                found.add(service)
                continue
            if proto not in allowed or (allowed[proto] is not None and port not in allowed[proto]):
                raise ValueError("unsupported external port for " + service)
            if owners.difference(processes):
                raise ValueError("shared listener needs manual review")
            found.add(service)
            ports[proto].add(port)
    if names - found:
        raise ValueError("could not verify every critical service listener")
    if not any(ports.values()) or sum(map(len, ports.values())) > 24:
        raise ValueError("no verified external ports or excessive port count")
    return {k: sorted(v) for k, v in ports.items()}


def _fw_content(ports):
    rules = [
        "create table inet " + _FW_TABLE,
        "add chain inet " + _FW_TABLE + " input { type filter hook input priority 0; policy drop; }",
    ]
    accepts = [
        'iifname "lo"', "ct state established,related", "meta l4proto { icmp, ipv6-icmp }",
        "meta nfproto ipv4 udp sport 67 udp dport 68", "meta nfproto ipv6 udp sport 547 udp dport 546",
    ]
    for proto in ("tcp", "udp"):
        values = ports[proto]
        if any(type(p) is not int or not 1 <= p <= 65535 for p in values):
            raise ValueError("invalid journal port")
        if values:
            accepts.append(proto + " dport { " + ", ".join(map(str, values)) + " }")
    rules.extend("add rule inet " + _FW_TABLE + " input " + a + " accept" for a in accepts)
    unit = (
        "[Unit]\nDescription=CP Audit local input policy\nDefaultDependencies=no\n"
        "Wants=network-pre.target\nBefore=network-pre.target shutdown.target\n"
        "After=local-fs.target\nConflicts=shutdown.target\n\n[Service]\nType=oneshot\n"
        "RemainAfterExit=yes\nExecStart=" + _FW_NFT + " -f " + str(_FW_FILE) +
        "\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    return {"rules": (_FW_FILE, "\n".join(rules) + "\n"), "unit": (_FW_UNIT, unit),
            "link": (_FW_LINK, str(_FW_UNIT))}


def _fw_parent(p):
    for directory in p.parents:
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise ValueError("unsafe firewall directory")


def _fw_write(kind, p, text):
    _fw_parent(p)
    if kind == "link":
        os.symlink(text, p)
    else:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(text.encode("ascii"))
            out.flush()
            os.fsync(out.fileno())


def _fw_digest(ctx):
    table = _fw_run(ctx, _FW_NFT, "--numeric", "list", "table", "inet", _FW_TABLE)
    if "hook input" not in table or "policy drop" not in table:
        raise ValueError("input policy verification failed")
    return hashlib.sha256(table.encode()).hexdigest()


def _fw_verify(ctx, journal):
    entries = _fw_content(journal["ports"])
    for kind in journal["files"]:
        p, text = entries[kind]
        _fw_parent(p)
        st = p.lstat()
        if st.st_uid or st.st_nlink != 1:
            raise ValueError("firewall file ownership changed")
        if kind == "link":
            ok = stat.S_ISLNK(st.st_mode) and os.readlink(p) == text
        else:
            ok = (stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
                  and st.st_size == len(text) and p.read_bytes() == text.encode("ascii"))
        if not ok:
            raise ValueError("firewall file changed, preserving it")
    if journal.get("active") and journal["active"] != _fw_digest(ctx):
        raise ValueError("live firewall changed, preserving it")
    return entries


def _fw_remove(ctx, journal):
    entries = _fw_verify(ctx, journal)
    if journal.get("pending"):
        tables = _fw_run(ctx, _FW_NFT, "list", "tables").splitlines()
        if any(t.split() == ["table", "inet", _FW_TABLE] for t in tables):
            raise ValueError("interrupted activation, verify the live table manually before undo")
    if journal.get("active"):
        _fw_run(ctx, _FW_NFT, "delete", "table", "inet", _FW_TABLE)
        journal["active"] = ""
        ctx.save()
    while journal["files"]:
        kind = journal["files"][-1]
        entries[kind][0].unlink()
        journal["files"].pop()
        ctx.save()
    del ctx.state["firewall"]
    ctx.save()
    ctx.log("Removed only the journaled input table and boot files")


def firewall(ctx):
    journal = ctx.state.get("firewall")
    if (ctx.mode == "undo" and not journal) or (ctx.mode != "undo" and not ctx.firewall):
        return
    try:
        _fw_local(ctx)
        if ctx.mode == "undo":
            _fw_remove(ctx, journal)
            return
        ports = _fw_ports(ctx)
        if journal:
            _fw_verify(ctx, journal)
            if not journal.get("active") or ports != journal["ports"] or journal["files"] != ["rules", "unit", "link"]:
                raise ValueError("incomplete or changed firewall plan, review the prior journal")
            ctx.log("Verified existing journaled input policy")
            return
        _fw_base(ctx)
        entries = _fw_content(ports)
        for p, _ in entries.values():
            _fw_parent(p)
        ctx.log("Proposed nftables input default deny. TCP %s, UDP %s. Outbound unchanged" %
                (ports["tcp"], ports["udp"]))
        if ctx.mode != "apply":
            return
        journal = {"ports": ports, "files": [], "active": "", "pending": False}
        ctx.state["firewall"] = journal
        ctx.save()
        try:
            for kind, (p, text) in entries.items():
                _fw_write(kind, p, text)
                journal["files"].append(kind)
                ctx.save()
            _fw_verify(ctx, journal)
            _fw_run(ctx, _FW_NFT, "--check", "-f", str(_FW_FILE))
            if _fw_run(ctx, _FW_NFT, "list", "tables").strip() or _fw_ports(ctx) != ports:
                raise ValueError("firewall or listeners changed during setup")
            journal["pending"] = True
            ctx.save()
            _fw_run(ctx, _FW_NFT, "-f", str(_FW_FILE))
        except Exception:
            _fw_remove(ctx, journal)
            raise
        journal["active"] = _fw_digest(ctx)
        journal["pending"] = False
        ctx.save()
        ctx.log("Verified live input policy and separate systemd boot files")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        ctx.error("Firewall skipped or incomplete. " + " ".join(str(exc).split())[:180])



# Linux companion, adapted from the supplied ten-step Bash checklist.
PAM_AUTH="/etc/pam.d/common-auth"
PAM_PASS="/etc/pam.d/common-password"
MAIN_DM="/etc/lightdm/lightdm.conf"
CONFIGS.update((PAM_AUTH,PAM_PASS,MAIN_DM))

def pam_tighten(old,kind):
    rows=old.splitlines(True)
    matches=[i for i,row in enumerate(rows) if re.match(r"^\s*"+kind+r"\s+",row)
             and re.search(r"(?<!\S)pam_unix\.so(?!\S)",row.partition("#")[0])]
    if len(matches)!=1:
        raise ValueError("expected one standard pam_unix rule")
    i=matches[0]
    if "\\" in rows[i] or "#" in rows[i]:
        raise ValueError("complex PAM rule")
    row=re.sub(r"[ \t]+nullok(?:_secure)?(?=[ \t\n]|$)","",rows[i])
    if kind=="password" and not re.search(r"(?m)^\s*password\s+[^#\n]*pam_pwhistory\.so",old):
        if re.search(r"\bremember=",row):
            row=re.sub(r"\bremember=(\d+)\b",lambda m:"remember="+str(max(5,int(m[1]))),row)
        else:
            row=row.rstrip()+" remember=5\n"
    rows[i]=row
    return "".join(rows)

def lightdm(old):
    clean=re.sub(r"(?im)^[ \t]*autologin-user[ \t]*=.*$","autologin-user=",old)
    return re.sub(r"(?im)^[ \t]*(allow-guest|autologin-guest)[ \t]*=.*$",r"\1=false",clean)

def guided(ctx):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("terminal required")
    _fw_local(ctx)
    def ask(prompt):
        return input(prompt+" [y/N] ").strip().lower() in ("yes","y")
    def record(s):
        with (ctx.dir/"guided-actions.txt").open("a",encoding="utf8") as f:
            f.write(s+"\n")
            f.flush()
            os.fsync(f.fileno())
    def manual(args):
        safe_command(Path(args[0]))
        if Path(args[0]).name in ctx.bad:
            raise ValueError("utility mismatch")
        record("Requested "+" ".join(args))
        rc=subprocess.call(args,cwd="/",env={"HOME":"/root","LC_ALL":"C","TERM":"xterm",
                            "PATH":"/usr/sbin:/usr/bin:/sbin:/bin"})
        record("Exit "+str(rc))
        if rc:
            raise ValueError("command failed or cancelled")
    print("Guided companion. Review every change. Packages, root locks, aging, UFW and live service changes require snapshot recovery.")
    print("Check HOST_OVERRIDE, MEDIA_OR_MACRO, PASSWORDLESS_RULE, UID_LIST and PRIVILEGED_GROUP in before.txt.")
    hosts=Path("/etc/hosts")
    data,stamp=inspect_file(hosts)
    if data:
        ctx.log("Hosts file follows. Review local DNS overrides before package operations.")
        for row in data.decode("utf8","replace").splitlines()[:100]:
            ctx.log(row)
        if ask("Back up /etc/hosts and open it in nano for manual review?"):
            (ctx.dir/"hosts.original").write_bytes(data)
            manual(["/usr/bin/nano","--ignorercfiles","/etc/hosts"])
    if "apt" not in ctx.bad and not ({"dpkg","apt-get"} & ctx.bad) and ask("Trust the package sources and refresh APT indexes over the network?"):
        manual(["/usr/bin/apt-get","update"])
        if ask("Install pwquality and unattended-upgrades from the configured sources?"):
            manual(["/usr/bin/apt-get","--no-remove","install","libpam-pwquality","unattended-upgrades"])
            ctx.updates=True
        if ask("Run an interactive APT upgrade without removing packages?"):
            manual(["/usr/bin/apt-get","--no-remove","upgrade"])
    for name in sorted(ctx.prohibited.intersection(SOFTWARE)-ctx.services):
        if ask("Purge explicitly prohibited package "+name+" if APT would remove only this package?"):
            plan=ctx.exec(["/usr/bin/apt-get","-s","purge",name])
            affected=re.findall(r"(?m)^(?:Remv|Purg) (\S+)",plan.stdout)
            if plan.returncode or set(affected)!={name} or re.search(r"(?m)^Inst ",plan.stdout):
                ctx.log("SKIP  Removal plan missing or involves other packages")
            else:
                manual(["/usr/bin/apt-get","purge",name])
    try:
        db=_acct_db()
        anchor=_acct_anchor(ctx,db)
    except (KeyError,ValueError,OSError):
        anchor=False
    if anchor and ask("Confirmed a second working sudo login? Lock the root password?"):
        manual(["/usr/bin/passwd","-l","root"])
        if not _acct_db()[1]["root"][1].startswith(("!","*")):
            ctx.error("Could not verify root password lock")
    if anchor and ask("Apply 90/7/14 aging to eligible listed inactive users with recent passwords?"):
        busy=_acct_active(ctx,db[0])
        for user in sorted(ctx.users-busy-ctx.admins):
            row=_acct_db()[1].get(user)
            if not row or not _acct_human(db[0][user],ctx.services) or not _acct_password(row,int(time.time())//86400):
                continue
            if not row[2].isdigit() or not 7<=int(time.time())//86400-int(row[2])<89:
                ctx.log("SKIP  Aging could block a password change or expire "+user)
                continue
            lo=max(int(row[3] or 0),7)
            hi=min(int(row[4] or 99999),90)
            warn=max(int(row[5] or 0),14)
            if not lo<hi or int(row[2])+hi<=int(time.time())//86400:
                continue
            manual(["/usr/bin/chage","-M",str(hi),"-m",str(lo),"-W",str(warn),user])
            if _acct_db()[1][user][3:6]!=list(map(str,(lo,hi,warn))):
                ctx.error("Aging verification failed for "+user)
    if anchor and not ctx.bad and ask("Remove nullok from standard PAM rules and require 5 previous passwords? Keep a root console open."):
        set_config(ctx,PAM_AUTH,lambda text:pam_tighten(text,"auth"))
        set_config(ctx,PAM_PASS,lambda text:pam_tighten(text,"password"))
    elif not anchor:
        ctx.log("SKIP  Could not verify an alternate sudo account. No root, PAM or existing-user aging changes")
    if "ssh" in ctx.services and anchor and ask("Disable root SSH login and X11 forwarding at next reload?"):
        ctx.strict_ssh=True
    elif "ssh" not in ctx.services and Path(SSH).is_file() and ask("Scenario confirmed SSH unnecessary? Disable and stop ssh.service?"):
        if ctx.exec([_FW_SYSTEM,"is-active","ssh.socket"]).returncode==0:
            ctx.log("SKIP  Socket-activated SSH needs manual review")
        else:
            manual([_FW_SYSTEM,"disable","--now","ssh.service"])
    if ask("Configure UFW on a clean host with verified service ports? This changes live network access."):
        ports=_fw_ports(ctx)
        ufw="/usr/sbin/ufw"
        if not os.path.isfile(ufw) and ask("Install UFW from configured sources?"):
            manual(["/usr/bin/apt-get","--no-remove","install","ufw"])
        status=ctx.exec([ufw,"status"])
        if status.returncode or status.stdout.strip()!="Status: inactive":
            raise ValueError("requires inactive UFW")
        if not re.search(r"(?mi)^ENABLED=no\s*$",Path("/etc/ufw/ufw.conf").read_text()):
            raise ValueError("existing UFW boot settings require review")
        for path in ("/etc/ufw/user.rules","/etc/ufw/user6.rules"):
            if re.search(r"(?m)^### tuple|^-A ",inspect_file(Path(path))[0].decode("utf8")):
                raise ValueError("existing UFW rules require review")
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()!="0" or Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip()!="0":
            raise ValueError("routing enabled")
        if _fw_run(ctx,_FW_NFT,"list","tables").strip():
            raise ValueError("existing firewall tables")
        print("Required ports",ports)
        if ask("Enable inbound deny, outbound allow, logging and the listed ports?"):
            manual([ufw,"default","deny","incoming"])
            manual([ufw,"default","allow","outgoing"])
            for proto,values in ports.items():
                for p in values:
                    manual([ufw,"allow",str(p)+"/"+proto])
            manual([ufw,"logging","on"])
            manual([ufw,"enable"])
            manual([ufw,"status","verbose"])
    print("Review media in before.txt against the README. No automatic media deletion or autoremove.")




# Reversible restrictions for exact names explicitly prohibited by the scenario.
SOFTWARE={
    "john":("/usr/sbin/john","/usr/bin/john"), "hydra":("/usr/bin/hydra",),
    "wireshark":("/usr/bin/wireshark",),"tshark":("/usr/bin/tshark",),
    "nmap":("/usr/bin/nmap",),"zenmap":("/usr/bin/zenmap",),
    "aircrack-ng":("/usr/bin/aircrack-ng",),"hashcat":("/usr/bin/hashcat",),
    "nikto":("/usr/bin/nikto",),"sqlmap":("/usr/bin/sqlmap",),"medusa":("/usr/bin/medusa",),
    "ophcrack":("/usr/bin/ophcrack",),"kismet":("/usr/bin/kismet",),
    "qbittorrent":("/usr/bin/qbittorrent",),"deluge":("/usr/bin/deluge",),
    "gnome-mines":("/usr/bin/gnome-mines","/usr/games/gnome-mines"),
    "gnome-sudoku":("/usr/bin/gnome-sudoku","/usr/games/gnome-sudoku"),
    "transmission-gtk":("/usr/bin/transmission-gtk",)
}

def restrict_mode(p,old,new):
    fd=os.open(str(p),os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    try:
        m=os.fstat(fd)
        if (m.st_dev,m.st_ino)!=tuple(old[:2]) or inspect_file(p,True)[1]!=old:
            raise ValueError("file changed")
        os.fchmod(fd,new)
        os.fsync(fd)
        now=inspect_file(p,True)[1]
        if now!=old[:3]+[new]+old[4:]:
            raise ValueError("unverified mode")
        return now
    finally:
        os.close(fd)

def software(ctx):
    if ctx.mode=="undo":
        for item in reversed(ctx.state.get("tools",[])):
            if item.get("restored"):
                continue
            p=Path(item["path"])
            try:
                if not any(str(p) in v for v in SOFTWARE.values()) or not item.get("after"):
                    raise ValueError("unconfirmed operation")
                if inspect_file(p,True)[1]!=item["before"]:
                    restrict_mode(p,item["after"],item["before"][3])
                item["restored"]=True
                ctx.save()
                ctx.log("RESTORED  "+str(p))
            except (OSError,ValueError) as exc:
                ctx.error(str(p)+" "+str(exc))
        return
    if not ctx.software:
        return
    if not ctx.prohibited:
        ctx.log("SKIP  No explicit supported Prohibited Software list. No packages inferred")
    for name in sorted(ctx.prohibited):
        if name not in SOFTWARE or name in ctx.services:
            ctx.log("SKIP  Unsupported or required package "+name)
            continue
        try:
            manifest=Path("/var/lib/dpkg/info/"+name+".list")
            if not manifest.exists():
                ctx.log("SKIP  No package record for "+name)
                continue
            paths=set(inspect_file(manifest)[0].decode("utf8").splitlines())
            found=False
            for path in SOFTWARE[name]:
                if path not in paths:
                    continue
                p=Path(path)
                b,s=inspect_file(p,True)
                if not s:
                    continue
                found=True
                if not s[3]:
                    ctx.log("OK  Already blocked "+path)
                    continue
                if not s[3]&0o111:
                    continue
                ctx.log(("PLAN  " if ctx.mode=="preview" else "BLOCK  ")+path+" mode 000")
                if ctx.mode=="apply":
                    item=dict(path=path,before=s)
                    ctx.state.setdefault("tools",[]).append(item)
                    ctx.save()
                    item["after"]=restrict_mode(p,s,0)
                    ctx.save()
                    ctx.log("VERIFIED  "+path)
            if not found:
                ctx.log("SKIP  No verified executable path for "+name)
        except (ValueError,OSError) as exc:
            ctx.error(name+" "+str(exc))

def hardening_main():
    os.umask(0o077)
    try:
        ctx=Context(sys.argv[1],sys.argv[2])
        if ctx.mode=="undo":
            steps=(firewall,accounts,software,undo_configs)
            if ctx.state.get("manual"):
                ctx.log("REVIEW  Guided changes require snapshot or manual recovery. See guided-actions.txt")
        else:
            if ctx.mode=="apply":
                ctx.save()
            if ctx.bad and (ctx.accounts or ctx.firewall or (ctx.dir/"enable-guided").exists()):
                ctx.error("Integrity mismatch. Account, firewall and guided actions withheld. Inspect PACKAGE_MISMATCH.")
                ctx.accounts=ctx.firewall=False
                if (ctx.dir/"enable-guided").exists():
                    return 3
            steps=((guided,) if (ctx.dir/"enable-guided").exists() else ())+ (policy_files,software,accounts,firewall)
        for step in steps:
            try:
                step(ctx)
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
                ctx.error(step.__name__+" stopped: "+type(exc).__name__)
        return ctx.status
    except (ValueError,KeyError,OSError,IndexError) as exc:
        print("Cannot establish private hardening state: "+str(exc),file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(hardening_main())
END_PY_14
            if [ "$guided" = yes ]; then : > "$dir/enable-guided" || fail14 'Cannot save mode'; fi
        else
            cat > "$dir/bsd14.sh" <<'END_BSD_14' || fail14 'Cannot save native module'
#!/bin/sh
# Extended FreeBSD guest actions. Run only from the private CP Fix directory.
PATH=/bin:/usr/bin:/sbin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH ENV BASH_ENV AWKPATH AWKLIBPATH TMPDIR
umask 077
set -o pipefail
die() { printf 'ERROR  %s\n' "$*" >&2; exit 2; }
skip() { printf 'SKIP  %s\n' "$*"; }
conflict() { printf 'CONFLICT  %s\n' "$*"; status=3; }
status=0
[ "$#" = 2 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || die 'Expected a local FreeBSD root console'
action=$1
case "$action" in preview|apply|undo) ;; *) die 'Expected preview, apply or undo' ;; esac
dir=$2
trusted() {
    local d
    d=$1
    while [ -n "$d" ]; do
        [ ! -L "$d" ] && [ -d "$d" ] &&
            stat -f '%u:%Op' "$d" | grep -Eq '^0:4[0-7][0-7][0145][0145]$' || return 1
        d=${d%/*}
    done
}
private() { trusted "$1" && [ "$(stat -f '%Op' "$1")" = 40700 ]; }
case "$dir" in /*) ;; *) die 'Absolute run directory required' ;; esac
[ "$dir" != / ] && [ "$(realpath "$dir")" = "$dir" ] && private "$dir" &&
    cd "$dir" || die 'Unsafe run directory'
work=$(mktemp -d "$dir/bsd-work.XXXXXXXXXX") || die 'Cannot prepare scratch directory'
state=$dir/bsd14-state
pending=
cleanup() {
    [ -z "$pending" ] || rm -f -- "$pending"
    case "$work" in "$dir"/bsd-work.??????????) rm -rf -- "$work" ;; esac
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM
if [ "$action" = apply ] && [ ! -e "$state" ]; then
    mkdir -m 700 "$state" || die 'Cannot create journal'
fi
if [ -e "$state" ] || [ -L "$state" ]; then
    private "$state" || die 'Unsafe journal'
elif [ "$action" = undo ]; then
    skip 'No extended action journal'
    exit 0
fi
regular() {
    [ ! -L "$1" ] && [ -f "$1" ] && trusted "${1%/*}" &&
        stat -f '%u:%Op:%l:%z' "$1" | awk -F: '
            $1==0 && $2~/^100[46][04][04]$/ && $3==1 && $4<=2097152 {ok=1}
            END {exit !ok}'
}
if [ "$action" != undo ]; then
    for list in admins users services; do
        regular "$dir/$list" || die "Missing or unsafe $list"
        awk 'length>80 || !/^[a-zA-Z0-9_][a-zA-Z0-9_@.$-]*$/ {exit 1}' "$dir/$list" ||
            die "Invalid $list"
    done
    [ -s "$dir/admins" ] || die 'No authorized administrators'
    if [ -e "$dir/mode-paths" ] || [ -L "$dir/mode-paths" ]; then
        regular "$dir/mode-paths" || die 'Unsafe mode-paths list'
    fi
    for opt in enable-accounts enable-firewall enable-software; do
        if [ -e "$dir/$opt" ] || [ -L "$dir/$opt" ]; then
            regular "$dir/$opt" && [ ! -s "$dir/$opt" ] || die "Unsafe $opt marker"
        fi
    done
    if [ -f "$dir/enable-accounts" ] && [ -e "$dir/deny-users" ]; then
        regular "$dir/deny-users" && awk 'NR>128 || length>32 || !/^[a-zA-Z_][a-zA-Z0-9_.-]*$/ {exit 1}' "$dir/deny-users" ||
            die 'Invalid deny-users list'
    fi
fi
# Only basic POSIX ACLs or the equivalent three-entry FreeBSD NFSv4 ACL.
simple_acl() {
    getfacl -q "$1" 2>/dev/null | awk -v m="mode$2" '
      BEGIN {split("user group other",pos," ");split("owner group everyone",zfs," ");a=b=1}
      NF {
          i++; n=substr(m,4+i,1)+0
          rwx=(n>=4?"r":"-") (n%4>=2?"w":"-") (n%2?"x":"-")
          flag=(n%4>=2?"p":"-")
          tail=(i==1?"--aARWcCos":"--a-R-c--s")
          if(NF!=1 || $1!=pos[i] "::" rwx)a=0
          if(NF!=1 || $1!=zfs[i] "@:" rwx flag tail ":-------:allow")b=0
      }
      END {exit (i!=3 || (!a && !b))}'
}
stamp() {
    local md hash
    regular "$1" && md=$(stat -f '%Lp' "$1") && simple_acl "$1" "$md" &&
        hash=$(sha256 -q "$1") && stat -f "%u:%g:%Op:%d:%i:$hash" "$1"
}
# Replacement is always in the same directory. Preserve owner, mode, group
# and applicable filesystem metadata. Never invent a path from a journal.
replace() {
    local target src prior expected
    target=$1 src=$2 prior=$3
    [ "$(stamp "$target")" = "$prior" ] || return 1
    expected=$(sha256 -q "$src") || return 1
    pending=$(mktemp "${target%/*}/.cpfix.XXXXXXXXXX") || return 1
    if cp -p "$target" "$pending" && cat "$src" > "$pending" &&
       [ "$(sha256 -q "$pending")" = "$expected" ] &&
       [ "$(stat -f '%u:%g:%Op' "$pending")" = "$(stat -f '%u:%g:%Op' "$target")" ] &&
       fsync "$pending" && [ "$(stamp "$target")" = "$prior" ] &&
       mv -f "$pending" "$target"; then
        pending=
        [ "$(sha256 -q "$target")" = "$expected" ] && stamp "$target" >/dev/null
        return $?
    fi
    rm -f -- "$pending"
    pending=
    return 1
}
prepare() {
    local k path
    k=$1 path=$2
    if [ -f "$dir/mode-paths" ]; then
        if grep -Fxq -- "$path" "$dir/mode-paths"; then
            skip "$path reserved for permission repair. Review contents separately"
            return 1
        else
            [ "$?" = 1 ] || die 'Cannot read mode-paths'
        fi
    fi
    if ! stamp "$path" > "$work/$k.meta" 2>/dev/null; then
        skip "$path absent, unsafe ownership, mode, link or ACL"
        return 1
    fi
    cat "$path" > "$work/$k.old" && [ "$(stamp "$path")" = "$(cat "$work/$k.meta")" ] ||
        die "Cannot read stable file $path"
}
save() {
    local k path j
    k=$1 path=$2 j=$state/$1
    cmp -s "$work/$k.old" "$work/$k.new" && return 0
    if [ "$action" = preview ]; then printf 'PLAN  %s  %s\n' "$path" "$3"; return 0; fi
    if [ -e "$j" ] || [ -L "$j" ]; then conflict "$path already has a journal"; return 1; fi
    mkdir "$j" && cp "$work/$k.old" "$j/original" &&
        sha256 -q "$j/original" > "$j/digest" &&
        fsync "$j/original" "$j/digest" || die 'Cannot prepare file journal'
    if ! replace "$path" "$work/$k.new" "$(cat "$work/$k.meta")"; then
        conflict "$path changed or replacement failed. Inspect saved original"
        return 1
    fi
    stamp "$path" > "$j/applied" && fsync "$j/applied" || die "Cannot verify $path"
    printf 'VERIFIED  %s  %s\n' "$path" "$3"
}
undo_ready() {
    local j
    j=$state/$1
    [ -d "$j" ] || return 0
    private "$j" && regular "$j/original" && regular "$j/digest" && regular "$j/applied" &&
        [ "$(sha256 -q "$j/original")" = "$(cat "$j/digest")" ] &&
        [ "$(stamp "$2")" = "$(cat "$j/applied")" ]
}
restore() {
    local j
    j=$state/$1
    [ -d "$j" ] && [ ! -f "$j/restored" ] || return 0
    if undo_ready "$1" "$2" && replace "$2" "$j/original" "$(cat "$j/applied")"; then
        : > "$j/restored" || die 'Cannot mark restoration'
        printf 'RESTORED  %s\n' "$2"
    else
        conflict "$2 changed or recovery data incomplete. Left alone"
    fi
}

tunables() {
    local p key value
    p=/etc/sysctl.conf
    if [ "$action" = undo ]; then restore sysctl "$p"; return; fi
    prepare sysctl "$p" || return
    : > "$work/want"
    for key in kern.sugid_coredump net.inet.ip.sourceroute net.inet.ip.accept_sourceroute; do
        value=$(sysctl -n "$key" 2>/dev/null) || continue
        case "$value" in 0|1) printf '%s\n' "$key" >> "$work/want" ;; esac
    done
    [ -s "$work/want" ] || return
    awk 'NR==FNR {want[$1]=1;list[++n]=$1;next}
        {
          s=$0;sub(/#.*/,"",s);gsub(/[[:space:]]/,"",s);split(s,a,"=")
          if(a[1] in want) {
              if(s !~ /=[01]$/ || ++seen[a[1]]>1) exit 1
              sub(/=[[:blank:]]*1/,"=0")
          }
          print
        }
        END {for(i=1;i<=n;i++)if(!seen[list[i]])print list[i] "=0"}' \
        "$work/want" "$work/sysctl.old" > "$work/sysctl.new" ||
        { skip "$p has conflicting or nonliteral settings"; return; }
    save sysctl "$p" 'Disable privileged core dumps and IPv4 source routing at boot. Check local overrides'
}
login_defaults() {
    local p
    p=/etc/login.conf
    if [ "$action" = undo ]; then
        if [ -f "$state/login/restored" ] && [ -f "$state/logindb/restored" ]; then return; fi
        if undo_ready login "$p" && undo_ready logindb "$p.db"; then
            restore logindb "$p.db"
            restore login "$p"
        else conflict 'Login capability file or database changed. Preserve both'; fi
        return
    fi
    prepare login "$p" || return
    awk '!/^[[:space:]]*#/ {
        gsub(/:passwd_format=[mM][dD]5:/,":passwd_format=sha512:")
        gsub(/:umask=0000?:/,":umask=022:")
    } {print}' "$work/login.old" > "$work/login.new" || die 'Cannot inspect login defaults'
    cmp -s "$work/login.old" "$work/login.new" && return
    prepare logindb "$p.db" || return
    if ! cap_mkdb "$work/login.old" >/dev/null 2>&1 ||
        ! cmp -s "$work/login.old.db" "$work/logindb.old" ||
        ! cap_mkdb "$work/login.new" >/dev/null 2>&1 ||
        ! mv "$work/login.new.db" "$work/logindb.new"; then
        skip 'Login database unavailable, stale or not reproducible'
        return
    fi
    save login "$p" 'Replace MD5 password defaults and unsafe creation masks' || return
    if ! save logindb "$p.db" 'Recompile login capabilities'; then restore login "$p"; fi
}
web_config() {
    local p
    p=/usr/local/etc/nginx/nginx.conf
    if [ "$action" = undo ]; then restore nginx "$p"; return; fi
    grep -Fxq nginx "$dir/services" || return
    prepare nginx "$p" || return
    awk '
      /^[[:blank:]]*#/ {print;next}
      /^[[:blank:]]*http[[:blank:]]*\{[[:blank:]]*server_tokens[[:blank:]]+off;[[:blank:]]*\}[[:blank:]]*$/ {
          print;seen=1;next
      }
      /server_tokens/ {
          if($0 !~ /^[[:blank:]]*server_tokens[[:blank:]]+(on|off)[[:blank:]]*;[[:blank:]]*(#.*)?$/)exit 1
          sub(/server_tokens[[:blank:]]+on/,"server_tokens off")
          seen=1
      }
      /^[[:blank:]]*http[[:blank:]]*\{[[:blank:]]*\}[[:blank:]]*$/ {
          sub(/\{[[:blank:]]*\}/,"{ server_tokens off; }");seen=1
      }
      {print}
      END {if(!seen)exit 1}' "$work/nginx.old" > "$work/nginx.new" ||
        { skip 'NGINX needs manual token settings review'; return; }
    save nginx "$p" 'Suppress version banners. Validate before a manual reload'
}
ssh_config() {
    local p
    p=/etc/ssh/sshd_config
    if [ "$action" = undo ]; then restore sshd "$p"; return; fi
    grep -Fxq sshd "$dir/services" || return
    prepare sshd "$p" || return
    awk 'tolower($0)~/^[[:blank:]]*permitemptypasswords[[:blank:]]+[yY][eE][sS][[:blank:]]*(#.*)?$/ {
        sub(/[yY][eE][sS]/,"no")
    } {print}' "$work/sshd.old" > "$work/sshd.new" || die 'Cannot inspect SSH configuration'
    cmp -s "$work/sshd.old" "$work/sshd.new" && return
    timeout 8 /usr/sbin/sshd -t -f "$work/sshd.new" >/dev/null 2>&1 ||
        { skip 'SSH syntax or host keys unavailable'; return; }
    save sshd "$p" 'Disallow empty passwords. No daemon restart'
}

# Record only a digest of a single local authentication record. Never print
# password material or save a copy of the password database in the journal.
account_digest() {
    awk -F: -v u="$1" -v lock="$2" 'BEGIN{OFS=":"}
        $1==u && NF==10 {if(lock=="yes")$2="*LOCKED*" $2;print;seen++}
        END {if(seen!=1)exit 1}' /etc/master.passwd | sha256 -q
}
inactive() {
    local name id
    name=$1 id=$2
    who 2>/dev/null | awk -v u="$name" '$1==u {exit 1}' &&
    ps -axo uid=,ruid= 2>/dev/null | awk -v uid="$id" '
        $1==uid || $2==uid {active=1} END{exit (!NR || active)}'
}
eligible_account() {
    local u uid x
    u=$1
    case "$u" in root|toor|nobody|daemon|operator|admin|administrator|"$SUDO_USER"|"$DOAS_USER") return 1 ;; esac
    for x in admins users services; do
        awk -v u="$u" 'tolower($1)==tolower(u){exit 1}' "$dir/$x" || return 1
    done
    uid=$(awk -F: -v u="$u" '
        {counts[$3]++}
        tolower($1)==tolower(u) {matches++}
        $1==u && NF==10 && $3~/^[1-9][0-9]*$/ && $3>=1000 && $3<60000 && $4>=1000 &&
            $2~/^[$](1|2a|2b|2y|5|6|y)[$]/ && $5=="" &&
            ($9=="/home/"u || $9=="/usr/home/"u) &&
            $10~/^\/(bin\/(sh|csh|tcsh)|usr\/local\/bin\/(bash|zsh))$/ {id=$3;gid=$4}
        END{if(!id || matches!=1 || counts[id]!=1)exit 1; print id}' /etc/master.passwd) || return 1
    awk -F: -v u="$u" -v id="$uid" '$1==u && $3==id && NF==7 {seen++} END{exit(seen!=1)}' /etc/passwd || return 1
    # Require a private primary group and no supplemental grants.
    awk -F: -v u="$u" 'NR==FNR {if($1==u)gid=$4;next}
        $3==gid {if($1!=u)bad=1;seen++}
        $1!=u && index("," $4 ",","," u ","){bad=1}
        END{exit (bad || seen!=1)}' /etc/passwd /etc/group || return 1
    for x in /etc/sudoers /etc/doas.conf /usr/local/etc/sudoers /usr/local/etc/doas.conf \
             /etc/sudoers.d/* /usr/local/etc/sudoers.d/* /etc/crontab /etc/rc.conf /etc/rc.conf.local; do
        [ -e "$x" ] || [ -L "$x" ] || continue
        regular "$x" && awk -v u="$u" 'index(tolower($0),tolower(u)){exit 1}' "$x" || return 1
    done
    [ ! -e "/var/cron/tabs/$u" ] && inactive "$u" "$uid"
}
accounts() {
    local u j before after uid
    if [ "$action" != undo ]; then
        [ -f "$dir/enable-accounts" ] && [ -s "$dir/deny-users" ] || return 0
    else
        set -- "$state"/account.*
        [ -d "$1" ] || return 0
    fi
    for x in /etc/master.passwd /etc/passwd /etc/group /etc/pwd.db /etc/spwd.db; do
        regular "$x" || { conflict "$x unavailable or unsafe. Cannot manage local locks"; return; }
    done
    if [ "$action" = undo ]; then
        for j in "$state"/account.*; do
            u=${j##*/account.}
            case "$u" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_.-]*) die 'Invalid account journal name' ;; esac
            private "$j" || die 'Unsafe account journal'
            [ ! -f "$j/restored" ] || continue
            uid=$(awk -F: -v u="$u" '$1==u{print $3}' /etc/master.passwd)
            if regular "$j/verified" && regular "$j/before" && inactive "$u" "$uid" &&
                after=$(account_digest "$u" no) && [ "$after" = "$(cat "$j/verified")" ] &&
                /usr/sbin/pw unlock "$u" >/dev/null 2>&1 &&
                before=$(account_digest "$u" no) && [ "$before" = "$(cat "$j/before")" ]; then
                : > "$j/restored" || die 'Cannot record account restoration'
                printf 'RESTORED  local password lock %s\n' "$u"
            else conflict "Account $u changed, active or not verified. Inspect manually"; fi
        done
        return
    fi
    sort -u "$dir/deny-users" > "$work/deny" || die 'Cannot read deny-users'
    while IFS= read -r u; do
        if ! eligible_account "$u"; then
            skip "$u is required, privileged, active, already locked or not a verified ordinary local account"
            continue
        fi
        if [ "$action" = preview ]; then printf 'PLAN  lock local password %s\n' "$u"; continue; fi
        j=$state/account.$u
        before=$(account_digest "$u" no) && after=$(account_digest "$u" yes) ||
            die 'Cannot validate password record'
        mkdir "$j" && printf '%s\n' "$before" > "$j/before" && fsync "$j/before" ||
            die 'Cannot prepare account lock journal'
        if eligible_account "$u" && [ "$(account_digest "$u" no)" = "$before" ] &&
            /usr/sbin/pw lock "$u" </dev/null >/dev/null 2>&1 &&
            [ "$(account_digest "$u" no)" = "$after" ]; then
            printf '%s\n' "$after" > "$j/verified" && fsync "$j/verified" || die 'Cannot record account lock'
            printf 'VERIFIED  local password locked %s. Check other login methods separately\n' "$u"
        else conflict "Could not verify password lock for $u. Inspect manually"; fi
    done < "$work/deny"
}

tunables
login_defaults
web_config
ssh_config
accounts
if [ "$action" != undo ]; then
    [ ! -f "$dir/enable-firewall" ] || skip 'Review PF or IPFW rules manually. No firewall changes'

fi
exit "$status"
END_BSD_14
            cat > "$dir/bsdsoftware14.sh" <<'END_TOOLS_14' || fail14 'Cannot save native module'
#!/bin/sh
PATH=/bin:/usr/bin:/sbin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH ENV BASH_ENV AWKPATH AWKLIBPATH TMPDIR
umask 077
set -o pipefail
die() { printf 'ERROR  %s\n' "$*" >&2; exit 2; }
conflict() { printf 'CONFLICT  %s\n' "$*"; rc=3; }
rc=0
[ "$#" = 2 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || die 'FreeBSD root required'
action=$1 dir=$2
case "$action" in preview|apply|undo) ;; *) die 'Expected preview, apply or undo' ;; esac
tools='hydra john wireshark nmap zenmap aircrack-ng hashcat nikto sqlmap medusa ophcrack kismet qbittorrent deluge'
acl() {
    getfacl -q "$1" 2>/dev/null | awk -v mode="x$2" -v kind="$3" '
    BEGIN {split("user group other",p," ");split("owner group everyone",z," ");a=b=1}
    NF {
        i++; n=substr(mode,i+1,1)+0
        bits=(n>=4?"r":"-") (n%4>=2?"w":"-") (n%2?"x":"-")
        w=(n%4>=2)
        tail=(i==1?"aARWcCos":"a-R-c--s")
        flags=(w?"p":"-") ((w && kind=="dir")?"D":"-") "-"
        if(NF!=1 || $1!=p[i] "::" bits)a=0
        if(NF!=1 || $1!=z[i] "@:" bits flags tail ":-------:allow")b=0
    }
    END {exit (i!=3 || (!a && !b))}'
}
trusted() {
    local d m
    d=$1
    while :; do
        [ ! -L "$d" ] && [ -d "$d" ] && m=$(stat -f '%u:%Op' "$d") || return 1
        case "$m" in 0:40[57][0145][0145]) ;; *) return 1 ;; esac
        acl "$d" "${m#0:40}" dir || return 1
        [ "$d" != / ] || break
        d=${d%/*}
        [ -n "$d" ] || d=/
    done
}
regular() {
    local m
    [ ! -L "$1" ] && [ -f "$1" ] && m=$(stat -f '%u:%Op:%l' "$1") || return 1
    case "$m" in 0:100[46][04][04]:1) ;; *) return 1 ;; esac
    [ "$(stat -f '%z' "$1")" -le 65536 ] && acl "$1" "$(stat -f '%Lp' "$1")" file
}
stamp() {
    local m hash info
    [ ! -L "$1" ] && [ -f "$1" ] && m=$(stat -f '%u:%Op:%l' "$1") || return 1
    case "$m" in 0:100[157][0145][0145]:1|0:100000:1) ;; *) return 1 ;; esac
    m=${m#0:100}; m=${m%:1}
    acl "$1" "$m" file && [ "$(stat -f '%z' "$1")" -le 268435456 ] &&
        info=$(stat -f '%d:%i:%u:%g:%z:%m:%f' "$1") &&
        hash=$(sha256 -q "$1") && printf '%s %s:%s\n' "$m" "$info" "$hash"
}
case "$dir" in /root/cp-harden.??????????) ;; *) die 'Invalid run directory' ;; esac
case "$dir" in *[!a-zA-Z0-9/.-]*) die 'Invalid run directory' ;; esac
[ "$(realpath "$dir")" = "$dir" ] && trusted "$dir" && [ "$(stat -f '%Op' "$dir")" = 40700 ] ||
    die 'Unsafe run directory'
state=$dir/bsd-software
if [ "$action" != undo ]; then
    if [ ! -e "$dir/enable-software" ] && [ ! -L "$dir/enable-software" ]; then exit 0; fi
    regular "$dir/enable-software" && [ ! -s "$dir/enable-software" ] || die 'Unsafe software marker'
    regular "$dir/prohibited" && regular "$dir/services" || die 'Unsafe software or services list'
    awk -v tools=" $tools " 'NR>14 || !/^[a-z0-9-]+$/ || !index(tools," " $0 " ") || seen[$0]++ {exit 1}' \
        "$dir/prohibited" || die 'Invalid prohibited tool list'
    awk 'length>80 || !/^[a-zA-Z0-9_][a-zA-Z0-9_@.$-]*$/ {exit 1}' "$dir/services" || die 'Invalid services list'
    for t in $tools; do
        grep -Fxq "$t" "$dir/prohibited" || continue
        if grep -Eiq "^$t([.]service)?$" "$dir/services"; then
            die "$t is a critical service"
        else
            [ "$?" = 1 ] || die 'Cannot verify services'
        fi
    done
fi
if [ "$action" = apply ] && [ ! -e "$state" ]; then
    mkdir -m 700 "$state" || die 'Cannot create journal'
fi
if [ -e "$state" ] || [ -L "$state" ]; then
    trusted "$state" && [ "$(stat -f '%Op' "$state")" = 40700 ] || die 'Unsafe journal'
elif [ "$action" = undo ]; then
    exit 0
fi
for t in $tools; do
    file=/usr/local/bin/$t j=$state/$t
    if [ "$action" = undo ]; then
        [ -e "$j" ] || [ -L "$j" ] || continue
    else
        grep -Fxq "$t" "$dir/prohibited" || continue
    fi
    if ! trusted /usr/local/bin || ! before=$(stamp "$file"); then
        if [ "$action" = undo ] || [ -e "$j" ]; then conflict "$file missing or unsafe"
        else printf 'SKIP  %s absent or unsafe\n' "$file"; fi
        continue
    fi
    mode=${before%% *} ident=${before#* }
    if [ -e "$j" ] || [ -L "$j" ]; then
        regular "$j" && read -r saved prior < "$j" || die 'Unsafe or incomplete journal'
        case "$saved" in [157][0145][0145]) ;; *) die 'Invalid journal mode' ;; esac
        [ "$ident" = "$prior" ] || { conflict "$file changed since apply"; continue; }
        if [ "$action" = undo ]; then
            [ "$mode" != "$saved" ] || continue
            [ "$mode" = 000 ] || { conflict "$file mode changed"; continue; }
            target=$saved
        else
            [ "$mode" = 000 ] || conflict "$file mode changed"
            continue
        fi
    else
        [ "$action" != undo ] && [ "$mode" != 000 ] || continue
        target=000
        if [ "$action" = preview ]; then printf 'PLAN  %s %s -> 000\n' "$file" "$mode"; continue; fi
        (set -C; printf '%s\n' "$before" > "$j") && fsync "$j" && regular "$j" || die 'Cannot save journal'
    fi
    if trusted /usr/local/bin && [ "$(stamp "$file")" = "$before" ] &&
       chmod "$target" "$file" && [ "$(stamp "$file")" = "$target $ident" ]; then
        printf 'VERIFIED  %s %s -> %s\n' "$file" "$mode" "$target"
    else
        conflict "$file could not be verified"
    fi
done
exit "$rc"
END_TOOLS_14
        fi
    fi
    cd "$dir" || fail14 'Cannot enter run directory'
    echo "Private run directory  $dir"
    rc=0
    extended14() {
        if [ "$os" = FreeBSD ]; then
            /bin/sh ./bsd14.sh "$mode" "$dir" || rc=3
            /bin/sh ./bsdsoftware14.sh "$mode" "$dir" || rc=3
        else
            "$py" -ISB ./harden14.py "$mode" "$dir" || rc=3
        fi
    }
    if [ "$mode" = undo ]; then
        extended14
        if [ -s core-id ]; then
            /bin/sh ./cp-audit.sh --internal-audit --undo "$(cat core-id)" || rc=3
        fi
        if [ -s guided-actions.txt ]; then echo "Review $dir/guided-actions.txt. Guided operations may need snapshot recovery."; fi
        echo "Recovery finished with status $rc"
        exit "$rc"
    fi
    set --
    if [ -n "$doc" ]; then set -- --readme "$doc"; fi
    stage=--auto-plan
    if [ "$mode" = apply ]; then stage=--auto-fix; fi
    echo 'Reading local scenario, checking the system and preparing the plan...'
    /bin/sh ./cp-audit.sh --internal-audit "$stage" --all --json "$dir/before.json" -o "$dir/before.txt" "$@" > audit-console.txt
    rc=$?
    case "$rc" in 0|3) ;; *) tail -20 audit-console.txt; exit "$rc" ;; esac
    awk '/^  (README_(SOURCE|USERS|ADMINS|SERVICES)|MODE |HOST_OVERRIDE )|^HIGH [0-9]|^VERIFIED |^Verified |^SKIPPED |^Skipped /{print}' audit-console.txt
    [ -s admins ] && [ -f users ] && [ -f services ] && [ -f mode-paths ] || fail14 'No validated roster'
    if [ "$mode" = apply ]; then echo "Recovery command   sh $dir/cp-audit.sh --harden --undo $run"; fi
    if [ "$os" = FreeBSD ]; then
        if [ "$accounts" = yes ] && [ -z "$deny" ]; then echo 'SKIP  FreeBSD local password locks need --deny-users NAME,NAME'; fi
        if [ "$updates" = yes ]; then echo 'SKIP  FreeBSD package updates require manual review'; fi
    fi
    if [ "$guided" = yes ]; then
        echo 'Guided mode. Review guided-actions.txt for manual changes.' > actions.txt
        extended14
    else
        extended14 > actions.txt 2>&1
        cat actions.txt
    fi
    if [ "$mode" = preview ]; then
        echo "Preview only. Read $dir/before.txt and $dir/actions.txt"
        exit "$rc"
    fi
    echo 'Rechecking the local system...'
    /bin/sh ./cp-audit.sh --internal-audit --auto-plan --all --compare "$dir/before.json" --json "$dir/after.json" -o "$dir/after.txt" "$@" > /dev/null ||
        { echo "Recheck failed. Inspect $dir and the recovery journal."; exit 3; }
    awk '/^HIGH [0-9]|^Since last/{print}' after.txt
    echo "Review $dir/actions.txt and $dir/after.txt"
    echo "Recovery command   sh $dir/cp-audit.sh --harden --undo $run"
    exit "$rc"
fi


# BEGIN LOCAL READER
# Shared, bounded README discovery. Treat every document as untrusted data.
# No launcher, embedded command, JavaScript or network reference is executed.
scenario_notice() {
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$SC/notes"
}
scenario_path() {
    local cur rest item
    case "$1" in /*) ;; *) return 1 ;; esac
    case "$1" in *[![:print:]]*|*'//'*|*/../*|*/./*|*/..|*/.) return 1 ;; esac
    cur=$ROOT rest=${1#/}
    while [ -n "$rest" ]; do
        item=${rest%%/*}; cur="$cur/$item"
        [ ! -L "$cur" ] || return 1
        case "$rest" in */*) rest=${rest#*/} ;; *) break ;; esac
    done
    return 0
}
scenario_dir() { scenario_path "$1" && [ -d "$ROOT$1" ]; }
scenario_add() {
    local p low ref ext
    p=$1
    [ "${#p}" -le 650 ] || return 0
    case "$p" in *[![:print:]]*) return 0 ;; esac
    if ! scenario_path "$p" || [ ! -f "$ROOT$p" ] || [ ! -r "$ROOT$p" ]; then
        scenario_notice SKIP README_PATH "$p" 'Missing, linked, nonregular or unreadable. No file followed'
        return 0
    fi
    low=$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')
    case "$low" in
        *.desktop|*.url)
            [ "$2" != target ] || return 0
            # Extract only a single local document reference. Never use a shell to interpret it.
            ref=$(head -c 32768 < "$ROOT$p" | awk '
              {sub(/\r$/,"")}
              /^[ \t]*(Exec|URL)[ \t]*=/ {
                sub(/^[^=]*=[ \t]*/,""); line=$0
                if (line~/https?:|ftp:|[`$;&<>|]/) next
                if (match(line,/(^|[ \t"\047=])file:\/\/(localhost)?\//)) {
                    line=substr(line,RSTART+RLENGTH-1)
                } else if (match(line,/(^|[ \t"\047])\/[^ \t"]*\.(html?|txt|pdf|md|HTML?|TXT|PDF|MD)(["\047 \t]|$)/)) {
                    line=substr(line,RSTART);sub(/^[ \t"\047]/,"",line)
                } else if(match(line,/["\047]\/[^"\047]+\.(html?|txt|pdf|md|HTML?|TXT|PDF|MD)["\047]/)){
                    line=substr(line,RSTART+1)
                } else next
                sub(/["\047#?].*$/,"",line);sub(/[ \t]+%.*/,"",line); sub(/[ \t]+$/,"",line)
                gsub(/%20/," ",line); gsub(/\\ /," ",line)
                if(line~/^\/[A-Za-z0-9_\/., +()-]+$/ && tolower(line)~/(\.(html?|md|txt|pdf)|read[ _-]?me)$/ &&
                    tolower(line)~/(read[ _-]?me|scenario|cyberpatriot|\/cyberpat\/|\/instructions)/) dst[line]=1
              }
              END{for(i in dst){n++;v=i} if(n==1)print v}')
            if [ -n "$ref" ]; then
                scenario_add "$ref" target
            else
                scenario_notice SKIP README_SHORTCUT "$p" 'No unambiguous local document. Launcher and external links ignored'
            fi
            return 0 ;;
        *.pdf) ext=pdf ;;
        *.htm|*.html|*.txt|*.md|*.markdown|*.text|*readme|*read-me|*'read me'|*read_me) ext=text ;;
        *) if [ "$2" != explicit ]; then return 0; fi; ext=text ;;
    esac
    printf '%s\t%s\n' "$p" "$ext" >> "$SC/list"
}
scenario_folder() {
    local d f
    d=$1
    scenario_dir "$d" || return 0
    for f in "$ROOT${d%/}/"*[Rr][Ee][Aa][Dd]*[Mm][Ee]*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        sc_count=$((sc_count+1))
        [ "$sc_count" -le 64 ] || return 0
        if [ -d "$f" ] && [ ! -L "$f" ] && [ "${2:-}" != sub ]; then
            scenario_folder "${f#"$ROOT"}" sub
            for f in "$f/index.html" "$f/index.htm"; do
                [ -f "$f" ] && scenario_add "${f#"$ROOT"}" target
            done
        else
            scenario_add "${f#"$ROOT"}" auto
        fi
    done
    return 0
}
scenario_discover() {
    local d h sub count
    sc_count=0
    if [ -n "$SELECT_README" ]; then
        case "$SELECT_README" in /*) scenario_add "$SELECT_README" explicit ;; *) return 1 ;; esac
        return 0
    fi
    for d in /root/Desktop /root /root/Documents /home /usr/home /usr/local/share /usr/share /opt /srv \
        /var/www/html /usr/local/www /etc/skel/Desktop /etc/skel /; do
        scenario_folder "$d"
    done
    count=0
    for d in /home /usr/home /opt /usr/local/www; do
        scenario_dir "$d" || continue
        for h in "$ROOT$d/"*; do
            [ -d "$h" ] && [ ! -L "$h" ] || continue
            count=$((count+1)); if [ "$count" -gt 750 ]; then sc_count=65; return 0; fi
            h=${h#"$ROOT"}
            scenario_folder "$h"
            case "$d" in
                /home|/usr/home)
                    for sub in Desktop Documents; do scenario_folder "$h/$sub"; done ;;
                *) scenario_folder "$h/html" ;;
            esac
        done
    done
    return 0
}
scenario_text() {
    local bytes converter
    if [ "$SC_HOST" = FreeBSD ]; then bytes=$(stat -f %z "$ROOT$1") || return 1
    else bytes=$(stat -c %s "$ROOT$1") || return 1; fi
    [ "$bytes" -gt 0 ] || return 1
    if [ "$2" = pdf ]; then
        [ "$bytes" -le 8388608 ] || return 1
        converter=/usr/bin/pdftotext
        [ "$SC_HOST" != FreeBSD ] || converter=/usr/local/bin/pdftotext
        [ -x "$converter" ] || return 1
        (ulimit -t 10 && ulimit -f 4096 &&
             HOME="$SC" timeout 15 "$converter" -raw -nopgbrk - - < "$ROOT$1" > "$SC/text") 2>/dev/null || return 1
    else
        [ "$bytes" -le 2097152 ] || return 1
        head -c 2097153 < "$ROOT$1" > "$SC/text" || return 1
    fi
    [ -s "$SC/text" ] && [ "$(wc -c < "$SC/text")" -le 2097152 ] || return 1
    LC_ALL=C tr -d '\000' < "$SC/text" > "$SC/clean" && cmp -s "$SC/text" "$SC/clean"
}

scenario_parse() {
    # Output consists of validated category/name pairs and fixed status codes.
    awk -v bsd="$CP_BSD" '
    function trim(v) {sub(/^[ \t\r\f]+/,"",v); sub(/[ \t\r\f]+$/,"",v); return v}
    function heading(v) {
        v=tolower(trim(v))
        sub(/[ \t]*\((only|required|including admins|non-admins|[0-9]+)\)$/,"",v)
        gsub(/[ \t]+/," ",v)
        sub(/^list of /,"",v)
        sub(/[ \t]+(are|include|are as follows|that must remain running|that must be running)$/,"",v)
        if(v~/^(the )?following services (are|are considered) (critical|required)$/)return "services"
        if(v~/^((authorized|authorised|approved|allowed|local) )?(system |local )?(administrators?|admins?)( accounts?| users?)?$/)return "admins"
        if(v~/^((authorized|authorised|approved|allowed) (local |regular |standard |non-admin(istrator)? )?(users?|user accounts?|accounts?)|regular users|standard users|non-admin(istrator)? users|users)$/)return "users"
        if(v~/^((business[ -])?critical|required|essential|mission[ -]critical) (network |system )?services?( and applications)?$/)return "services"
        return ""
    }
    function add(k,v) {
        if (!seen[k,v]++) {
            if(++num[k]>256)bad[k]=1
            else print k "\t" v
        }
    }
    function service(v, t) {
        t=tolower(trim(v))
        if (t ~ /(^|[^a-z])(disabled?|remove|stop|uninstall|prohibited|unauthorized|not|except|unnecessary|no|without|optional)([^a-z]|$)/)return ""
        gsub(/\.service($| )/," ",t)
        gsub(/[^a-z0-9_.@-]+/," ",t);t=" " trim(t) " "
        if(t~/ (openssh(-server)?|sshd?|sftp|secure shell|open-ssh) /)return (bsd?"sshd":"ssh")
        if(t~/ (apache(2|24|2\.4)?|httpd) /)return (bsd?"apache24":"apache2")
        if(t~/ nginx /)return "nginx"
        if(t~/ (samba[0-9]*|smb|smbd|cifs) /)return (bsd?"samba_server":"smbd")
        if(t~/ mariadb(-server)? /)return (bsd?"mysql-server":"mariadb")
        if(t~/ (mysql(-server)?|mysqld) /)return (bsd?"mysql-server":"mysql")
        if(t~/ (postgresql|postgres) /)return "postgresql"
        if(t~/ (bind[0-9]*|named) /)return (bsd?"named":"bind9")
        if(t~/ (redis|redis-server) /)return (bsd?"redis":"redis-server")
        if(t~/ (cups|cupsd) /)return (bsd?"cupsd":"cups")
        if(t~/ (nfs|nfs-server|nfs-kernel-server) /)return (bsd?"nfs_server":"nfs-kernel-server")
        if(t~/ (docker|dockerd) /)return "docker"
        if(t~/ (isc-dhcp-server|dhcpd) /)return (bsd?"isc-dhcpd":"isc-dhcp-server")
        if(t~/ (chrony|chronyd) /)return (bsd?"chronyd":"chrony")
        if(t~/ (ntpd?|ntpsec) /)return (bsd?"ntpd":"ntp")
        if(match(t,/ (vsftpd|proftpd|pure-ftpd|lighttpd|postfix|exim4|dovecot|squid|unbound|elasticsearch|logstash|kibana|filebeat|gitea|jenkins|tomcat[0-9]*|mongod|rsyslog|syslogd|auditd|fail2ban|firewalld|xrdp|snmpd|haproxy|openvpn|wireguard|cockpit|grafana-server|prometheus|memcached|zabbix-server|dnsmasq|gitlab-runner|php[0-9.]*-fpm) /))
            return substr(t,RSTART+1,RLENGTH-2)
        if(v~/^[A-Za-z0-9_][A-Za-z0-9_.@-]*\.service$/ && length(v)<=72){
            sub(/\.service$/,"",v);return v
        }
        return ""
    }
    function consume(v,    a,j,c,w,t,key,p,h,k,cut,svc) {
        v=trim(v);if(!length(v))return
        gsub(/\302\240|&nbsp;|&#160;|&#x[aA]0;/," ",v)
        gsub(/&bull;|&#8226;|\342\200\242|\302\267/," ",v)
        gsub(/&#58;|&colon;/,":",v);gsub(/\342\200[\223\224]/,"-",v)
        gsub(/\*\*|`/,"",v)
        v=trim(v)
        h=(v~/^#+[ \t]/);sub(/^#+[ \t]*/,"",v)
        # Parenthetical heading notes and decorative separators in classroom images.
        gsub(/[ \t]*\([^()]*\)[ \t]*:/,":",v)
        if(v!~/[A-Za-z0-9]/)return
        sub(/^([-*+>]|[0-9]+[.)])[ \t]+/,"",v)
        gsub(/^[= -]+|[= -]+$/,"",v)
        sub(/[ \t]*\|[ \t]*$/,"",v);sub(/^\|[ \t]*/,"",v)
        if(v~/^[-: |]+$/ || v=="")return
        cut=match(v,/[:|]|[ \t]+-[ \t]+/)
        key=(cut?substr(v,1,cut-1):v)
        k=heading(key)
        if(k!=""){
            if(++headers[k]>1 && (num[k] || empty[k]))bad[k]=1
            part=k;passwordnext=0
            if(!cut)return
            v=trim(substr(v,cut+1));sub(/^- +/,"",v)
            if(v=="")return
        } else if(h || forced){part="";passwordnext=0;return}
        if(!part)return
        if(part!="services" && v~/^[a-zA-Z_][a-zA-Z0-9_.-]*[ \t]+[|]/)sub(/[ \t]+[|]/,"|",v)
        t=tolower(v)
        if(t~/^(prohibited|forbidden|banned|unauthorized) (software|applications|packages|programs|tools)[ \t]*:/) {
            part=""; passwordnext=0
            return
        }
        if(t~/^(pass(word|phrase|wd)?|pwd|credentials?|current password|default password)[ \t]*\|/) {bad[part]=1;part="";return}
        if(t~/^(user ?name|login|account|service|name)([ \t]*\||$)/)return
        if(t~/^(pass(word|phrase|wd)?|pwd|credentials?|current password|default password)[ \t]*[:=]/){
            passwordnext=(t~/[:=][ \t]*$/);return
        }
        if(passwordnext){passwordnext=0;return}
        if(t~/^(none|none required|no services|no critical services|n\/a|\(none\))\.?$/) {empty[part]=1;return}
        if(t~/^(note[s]?|important|warning|scenario|instructions?|forensics?|resources?|policies|security policy|prohibited|unauthorized|documentation|additional|end|software|background|scoring|copyright|disclaimer|reminder|operating system|password policy|user management|please|do not|you (are|may|must)|the (following|only|company|system)|this (is|image|system))([ :.-]|$)/){part="";return}
        if(part!="services"){
            # In account tables only the login column can be consumed.
            sub(/[ \t]*\|.*/,"",v)
            gsub(/[ \t]*\([^()]*\)/,"",v)
            sub(/[ \t]*\(.*/,"",v)
            if(t~/^(user ?name|login)[ \t]*[:=]/)sub(/^[^:=]*[:=][ \t]*/,"",v)
            t=tolower(v)
            sub(/[ \t]*\[[^]]*\][ \t]*$/,"",v)
            if(match(t,/[ \t,-]+(pass(word|phrase|wd)?|pwd)[ \t]*[:=]/))v=substr(v,1,RSTART-1)
            sub(/[ \t]+-[ \t].*$/,"",v)
            if(v~/^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*:/)sub(/:.*/,"",v)
            if(v~/[=\/$;&<>\\!]/ && v!~/^[A-Za-z_][A-Za-z0-9_.-]*[$]$/){bad[part]=1;part="";return}
        } else {
            sub(/[ \t]*\|.*/,"",v)
            sub(/[.][ \t]*$/,"",v)
        }
        gsub(/[,;]?[ \t]+[aA][nN][dD][ \t]+/,",",v)
        c=split(v,a,/[,;]/)
        for(j=1;j<=c;j++){
            w=trim(a[j]);if(!w)continue
            if(part=="services"){
                svc=service(w)
                if(svc!="")add(part,svc)
                else uncertain[part]=1
            }else if(w~/^[a-zA-Z_][a-zA-Z0-9_.-]*[$]?$/ && length(w)<=64 &&
                      tolower(w)!~/^(password|passwords|pwd|pass|passwd|username|login|here|and|other|none|readme|important|instructions|services|requirements|questions|unauthorized|forensics|continued|critical|authorized|security|copyright|administrators|users)$/) {
                add(part,w)
            }else{
                bad[part]=1;part="";return
            }
        }
    }
    function flush(){ if(!hidden)consume(buf);buf="";forced=0 }
    function tag(v,  x,closeTag) {
        v=tolower(v);sub(/^<[ \t]*/,"",v);closeTag=(substr(v,1,1)=="/");sub(/^\//,"",v);sub(/[ \t\/>].*/,"",v)
        if(hidden){if(closeTag && v==hidden)hidden="";return}
        if(!closeTag && v~/^(script|style|title|template|noscript|svg)$/){if(!inrow)flush();hidden=v;return}
        if(v=="tr"){
            inrow=0;flush();inrow=!closeTag;return
        }
        if(inrow){if(closeTag && v~/^(td|th)$/)buf=buf "|";return}
        if(v~/^(h[1-6]|br|p|li|div|ul|ol|table|pre|hr|section|dt|dd|article)$/) {
            flush()
            if(!closeTag && v~/^h[1-6]$/)forced=1
            if(closeTag && v~/^(ul|ol|table)$/)part=""
        } else if(closeTag && v~/^(td|th)$/)buf=buf "|"
    }
    {
        if(NR>32000 || length($0)>196608){fail=1;exit}
        sub(/^\357\273\277/,"");gsub(/\r/,"",$0)
        line=$0
        while(length(line)){
            if(comment){q=index(line,"-->");if(!q)break;line=substr(line,q+3);comment=0;continue}
            if(intag){q=index(line,">");if(!q)break;tag(partial substr(line,1,q));line=substr(line,q+1);intag=0;continue}
            q=index(line,"<")
            if(!q){if(!hidden)buf=buf line;break}
            if(!hidden)buf=buf substr(line,1,q-1)
            line=substr(line,q)
            if(substr(line,1,4)=="<!--"){comment=1;continue}
            q=index(line,">")
            if(!q){intag=1;partial=substr(line,1,150);break}
            tag(substr(line,1,q));line=substr(line,q+1)
        }
        if(!inrow)flush()
        if(length(buf)>16384){fail=1;exit}
    }
    END{
        if(fail || intag || comment || hidden || inrow)exit 1
        for(k in headers){
            if(bad[k] || (empty[k] && num[k]) || (!empty[k] && !num[k]))print k "\t!ambiguous"
            else if(empty[k])print k "\t!none"
            if(uncertain[k])print k "\t!partial"
        }
    }' < "$SC/clean"
}

scenario_scan() {
    local p ext field key values found sc_count tab
    SC=$TMP/scenario SC_HOST=$(uname -s)
    mkdir "$SC" || return 1
    : > "$SC/list"; : > "$SC/notes"
    tab=$(printf '\t')
    [ "${DISABLE_README:-0}" = 0 ] || return 0
    scenario_discover || return 1
    sort -u "$SC/list" > "$SC/unique" || return 1
    if [ "$sc_count" -gt 64 ] || [ "$(wc -l < "$SC/unique")" -gt 32 ]; then
        scenario_notice REVIEW README_LIMIT scenario 'Too many candidates to compare safely. Select one using --readme'
        return 0
    fi
    found=0
    while IFS="$tab" read -r p ext; do
        if ! scenario_text "$p" "$ext"; then
            scenario_notice SKIP README_FORMAT "$p" 'Unreadable, empty, oversized or unsupported. PDF needs local pdftotext and selectable text'
            continue
        fi
        # Ignore our own usage guide, which contains examples of scenario headings.
        if head -n 1 "$SC/clean" | grep -Fxq '<!-- CP-AUDIT-USER-GUIDE -->'; then continue; fi
        if ! scenario_parse > "$SC/parsed"; then
            scenario_notice SKIP README_FORMAT "$p" 'Could not safely parse this document'
            continue
        fi
        if [ ! -s "$SC/parsed" ]; then
            scenario_notice SKIP README_FORMAT "$p" 'No recognized scenario headings'
            continue
        fi
        awk '
        {
          v=tolower($0)
          sub(/\r$/,"",v)
          gsub(/^[ \t#*]+|[ \t*]+$/,"",v)
          if(v~/^(prohibited|forbidden|banned|unauthorized) (software|applications|packages|programs|tools)[ \t]*:/){
              sub(/^[^:]+:[ \t]*/,"",v)
              if (++headers>1) ambiguous=1
              active=1
              if(v=="")next
          } else if(!active) next
          sub(/^-[ \t]+/,"",v)
          if(v=="" || v~/[:<>]/){active=0;next}
          num=split(v,a,/,/)
          for(i=1;i<=num;i++){
              gsub(/^[ \t]+|[ \t]+$/,"",a[i])
              if(a[i]!~/^(hydra|john|wireshark|tshark|nmap|zenmap|aircrack-ng|hashcat|nikto|sqlmap|medusa|ophcrack|kismet|qbittorrent|deluge|gnome-mines|gnome-sudoku|transmission-gtk)$/) {active=0;ambiguous=1; break}
              block[a[i]]=1
          }
        }
        END{if(!ambiguous)for(k in block)print k}
        ' "$SC/clean" | sort -u > "$SC/prohibited" || return 1
        found=$((found+1))
        scenario_notice INFO README_SOURCE "$p" 'Local scenario data. Verify against the original before changes'
        for field in users admins services; do
            awk -F '\t' -v k="$field" '$1==k {print $2}' "$SC/parsed" | sort -u > "$SC/section"
            [ -s "$SC/section" ] || continue
            if grep -Fxq '!ambiguous' "$SC/section"; then
                scenario_notice REVIEW README_AMBIGUOUS "$p" "Check $field manually. Incomplete or repeated section"
                : > "$SC/$field.block"
                continue
            fi
            if grep -Fxq '!partial' "$SC/section"; then
                scenario_notice REVIEW README_PARTIAL "$p" "Unresolved $field entries. Only recognized names can be checked"
            fi
            awk '$0!~/^!/' "$SC/section" > "$SC/current"
            if [ ! -f "$SC/$field.first" ]; then
                cp "$SC/current" "$SC/$field.first" || return 1
            elif ! cmp -s "$SC/current" "$SC/$field.first"; then
                scenario_notice REVIEW README_CONFLICT "$field" 'Different lists in local copies. Automatic comparison withheld. Use --readme to select one'
                : > "$SC/$field.block"
            fi
        done
    done < "$SC/unique"
    if [ "$found" = 0 ]; then
        scenario_notice SKIP README_MISSING scenario 'No usable local README. General audit continues'
        return 0
    fi
    for field in users admins services; do
        case " $MANUAL_FIELDS " in
            *" $field "*) scenario_notice INFO README_OVERRIDE "$field" 'Explicit command-line value takes priority'; continue ;;
        esac
        [ ! -f "$SC/$field.block" ] || continue
        if [ ! -f "$SC/$field.first" ]; then
            scenario_notice SKIP README_SECTION "$field" 'No explicit list found. No policy inferred'
            continue
        fi
        cp "$SC/$field.first" "$SC/$field" || return 1
        key=$(printf '%s' "$field" | tr 'a-z' 'A-Z')
        values=$(paste -sd, "$SC/$field")
        if [ -z "$values" ]; then values='(explicitly none)'; fi
        scenario_notice INFO "README_$key" "$field" "$values"
    done
    return 0
}

# END LOCAL READER
if [ "$os" = Linux ] && [ "$1" = --playbook ]; then
    shift
    umask 077
    scratch=/tmp
    if [ "$(id -u)" = 0 ]; then scratch=/root; fi
    dir=$(mktemp -d "$scratch/cp-playbook.XXXXXXXXXX") || exit 2
    trap 'rm -rf -- "$dir"' EXIT
    trap 'exit 130' HUP INT TERM
    cat > "$dir/playbook.sh" <<'END_OF_LOCAL_CP_PLAYBOOK' || exit 2
#!/bin/bash
# =============================================================================
#  cp-audit.sh  —  READ-ONLY Linux audit for CyberPatriot PRACTICE images only
# =============================================================================
#  AI-assisted practice material. Check current competition rules.
#  Do not use during a competition round.
#
#  Live, local checks for Debian and Linux Mint. Findings are heuristic.
#  This audit writes only private scratch data and a new report.
#  Use a trusted directory for the report. Review it locally.
#  You decide what to fix after reading the README.

#
#  Usage:
#    sudo sh cp-audit.sh --playbook [options]
#
#  Options:
#    -u FILE   authorized users, one per line (include admins)   [from README]
#    -a FILE   authorized administrators, one per line           [from README]
#    -c LIST   critical services from README, comma-separated, e.g. ssh,apache
#    For offline trees, use cp-audit.sh --root DIR without --playbook.
#    -o FILE   save to a NEW file (default ./cp-audit-report.txt, no overwriting)
#    -f        fast: skip slow checks (package hash verification, full-disk scans)
#    -n        no colour
#
#  Markers:
#    [!!]  likely vulnerability            [??]  review against the README
#    [ok]  looks fine                       [..]  information
#
#  Ported from the supplied Bash playbook. Service checks assume apt/dpkg.

# =============================================================================

set -u
shopt -s nullglob lastpipe   # lastpipe: findings inside '| while read' loops still count
umask 077
unset CDPATH GLOBIGNORE ENV BASH_ENV POSIXLY_CORRECT
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C SYSTEMD_PAGER=cat SYSTEMD_COLORS=0
die() { printf '%s\n' "$1" >&2; exit 2; }

AUTH_USERS="" AUTH_ADMINS="" CRIT="" ROOT="/" REPORT="./cp-audit-report.txt" FAST=0 COLOR=1 UNAUTH=""
while getopts ":u:a:c:r:o:fnh" opt; do
  case $opt in
    u) AUTH_USERS=$OPTARG ;;   a) AUTH_ADMINS=$OPTARG ;;   c) CRIT=$OPTARG ;;
    r) ROOT=$OPTARG ;;         o) REPORT=$OPTARG ;;        f) FAST=1 ;;
    n) COLOR=0 ;;              h) sed -n '2,28p' "$0"; exit 0 ;;
    *) echo "unknown option; use -h"; exit 2 ;;
  esac
done

shift "$((OPTIND-1))"
(( $# == 0 )) || die 'Unknown positional arguments. Use -h.'
[[ $ROOT == / ]] || die 'For offline audits, use sh cp-audit.sh --root DIR without --playbook.'
R="" LIVE=1
[[ -z $CRIT || $CRIT =~ ^[a-zA-Z0-9_][a-zA-Z0-9_@.-]*(,[a-zA-Z0-9_][a-zA-Z0-9_@.-]*)*$ ]] || die 'Invalid -c list. Use comma-separated service names.'
for list in "$AUTH_USERS" "$AUTH_ADMINS"; do
  [[ -z $list || ( -f $list && -r $list ) ]] || die 'A supplied user or admin list is missing or unreadable.'
  if [[ -n $list ]]; then
    awk '{sub(/#.*/,""); gsub(/^[[:space:]]+|[[:space:]]+$/,"")}
         NF && $0 !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*[$]?$/ {exit 1}' < "$list" || die 'Use one account name per line in -u and -a files.'
  fi
done
exec </dev/null
[[ $REPORT && $REPORT != */ && ! $REPORT =~ [[:cntrl:]] ]] || die 'Invalid report path.'
[[ $REPORT == /* ]] || REPORT="$PWD/$REPORT"
REPORT_DIR=$(realpath -e -- "${REPORT%/*}/") || die 'Invalid report directory.'
REPORT="$REPORT_DIR/${REPORT##*/}"
[[ -d $REPORT_DIR && -w $REPORT_DIR ]] || die 'The report directory must exist and be writable.'
[[ ! -e $REPORT && ! -L $REPORT ]] || die 'Report already exists. Select a new path with -o FILE.'
TMP=$(mktemp -d /run/cp-audit.XXXXXXXXXX 2>/dev/null || mktemp -d /tmp/cp-audit.XXXXXXXXXX) || die 'Cannot create private scratch directory.'
PUBLISH=""
cleanup_playbook() {
  if [[ -n $PUBLISH ]]; then rm -f -- "$PUBLISH"; fi
  rm -rf -- "$TMP"
}
trap cleanup_playbook EXIT
trap 'exit 130' HUP INT TERM
export HOME="$TMP" TMPDIR="$TMP"
[[ -z $AUTH_USERS || $AUTH_USERS == /* ]] || AUTH_USERS="$PWD/$AUTH_USERS"
[[ -z $AUTH_ADMINS || $AUTH_ADMINS == /* ]] || AUTH_ADMINS="$PWD/$AUTH_ADMINS"
SELF=$(readlink -f -- "$0" 2>/dev/null || printf '%s' "$0")
# A private working directory also prevents expansion of untrusted relative names.
cd -- "$TMP" || die 'Cannot enter scratch directory.'

: > "$TMP/rep" || die 'Cannot create private report.'
if [[ $COLOR == 1 && -t 1 ]]; then
  C_R=$'\e[1;31m' C_Y=$'\e[1;33m' C_G=$'\e[32m' C_B=$'\e[1;36m' C_D=$'\e[2m' C_0=$'\e[0m'
else C_R="" C_Y="" C_G="" C_B="" C_D="" C_0=""; fi

NBAD=0 NREV=0
out() {
  local plain="${2//[[:cntrl:]]/ }" color=""
  case "$plain" in
    '[!!]'*) color=$C_R ;; '[??]'*) color=$C_Y ;; '[ok]'*) color=$C_G ;;
    '==='*) color=$C_B ;; '     '*) color=$C_D ;;
  esac
  printf '%s%s%s\n' "$color" "$plain" "$C_0"
  printf '%s\n' "$plain" >> "$TMP/rep" || die 'Report write failed.'
}
hdr()  { out "" ""; out "${C_B}=== $* ===${C_0}" "=== $* ==="; }
bad()  { NBAD=$((NBAD+1)); out "${C_R}[!!]${C_0} $*" "[!!] $*"; }
rev()  { NREV=$((NREV+1)); out "${C_Y}[??]${C_0} $*" "[??] $*"; }
ok()   { out "${C_G}[ok]${C_0} $*" "[ok] $*"; }
info() { out "[..] $*" "[..] $*"; }
fix()  { out "${C_D}     fix: $*${C_0}" "     fix: $*"; }
why()  { out "${C_D}     why: $*${C_0}" "     why: $*"; }
ind()  { while IFS= read -r l; do out "       $l" "       $l"; done; }   # indent piped lines
lim()  { head -n "${1:-25}"; }                                          # cap long lists

P() { printf '%s%s' "$R" "$1"; }                     # path inside the audited root
rel() { cat; }
stripR() { cat; }

nocomment() { grep -Ev '^[[:space:]]*(#|;|$)' "$@" 2>/dev/null; }
have() { command -v "$1" >/dev/null 2>&1; }
perm() { stat -c '%a' "$1" 2>/dev/null; }
owner() { stat -c '%u:%g' "$1" 2>/dev/null; }
# true if "other" can write (mode & 0002) or group can write (mode & 0020) when $2=g
o_w() { local m; m=$(stat -c '%a' "$1" 2>/dev/null) || return 1; (( 8#$m & 0002 )); }
g_w() { local m; m=$(stat -c '%a' "$1" 2>/dev/null) || return 1; (( 8#$m & 0020 )); }
o_r() { local m; m=$(stat -c '%a' "$1" 2>/dev/null) || return 1; (( 8#$m & 0004 )); }

SUSP='(\b(nc|ncat|netcat|socat)\b[^|;&]*([[:space:]]-[a-zA-Z]*[lec]|exec|/bin/(ba)?sh)|/dev/(tcp|udp)/|\bbash -i\b|\bsh -i\b|mkfifo|python[0-9.]* -c|perl -e .*socket|php -r|ruby -rsocket|(curl|wget)[^|;]*\|[[:space:]]*(sudo )?(ba)?sh|\$\((curl|wget)[^)]*\)|base64 (-d|--decode)|LD_PRELOAD|alias (sudo|su|passwd|ssh|apt|apt-get|dpkg|chattr|ps|netstat|ss|crontab|systemctl|service|useradd|usermod|userdel|kill|id|whoami)=|chmod (u?\+s|[0-7]?4[0-7]{3})|/dev/shm/|/tmp/\.)'

# ----------------------------------------------------------------------------
# Package index (dpkg). Paths normalised for merged-/usr systems.
# ----------------------------------------------------------------------------
norm() { sed -E 's#^/(bin|sbin|lib|lib32|lib64|libx32)(/|$)#/usr/\1\2#'; }
DPKG=0
if [[ -f $(P /var/lib/dpkg/status) ]]; then
  DPKG=1
  cat "$(P /var/lib/dpkg/info)"/*.list 2>/dev/null | norm | sort -u > "$TMP/owned"
  awk -v RS= '/\nStatus: install ok installed/ || /^Status: install ok installed/ {
        if (match($0,/(^|\n)Package: [^\n]+/)) { s=substr($0,RSTART,RLENGTH); sub(/.*Package: /,"",s); print s } }' \
      "$(P /var/lib/dpkg/status)" | sort -u > "$TMP/installed"
  awk -v RS= '/(^|\n)Status: hold / { if (match($0,/(^|\n)Package: [^\n]+/)) { s=substr($0,RSTART,RLENGTH); sub(/.*Package: /,"",s); print s } }' \
      "$(P /var/lib/dpkg/status)" | sort -u > "$TMP/held"
fi
# read a list of paths (relative to root) on stdin; print those NOT owned by any package
not_owned() { [[ $DPKG == 1 ]] || { cat; return; }
  local t; t=$(mktemp -p "$TMP") || die "Scratch allocation failed."; cat > "$t"
  paste -d'\t' <(norm < "$t") "$t" | awk -F'\t' 'FILENAME==ARGV[1]{o[$0]=1;next} !($1 in o){print $2}' "$TMP/owned" -; }
installed() { [[ $DPKG == 1 ]] && grep -qxF "$1" "$TMP/installed"; }
notaudit() { while IFS= read -r f; do [[ $f == /* && -f $f && ! -L $f ]] || continue; grep -qE 'READ-ONLY Linux audit for CyberPatriot|likely vulnerabilities: [0-9]+ +\[\?\?\] to review' "$f" 2>/dev/null || printf '%s\n' "$f"; done; }   # drop copies of this audit and its old reports

# home directories of real accounts (passwd field 6), existing ones only
homes() { awk -F: '($3==0 || ($3>=1000 && $3<60000)) && $6 ~ /^\/(root|home\/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)$/ {print $6}' /etc/passwd | sort -u |
          while read -r h; do [[ -d $h && ! -L $h ]] && printf '%s\n' "$h"; done; }

# ============================================================================
if [[ -n ${CP_SCENARIO:-} && -f $CP_SCENARIO ]]; then
  hdr "SCENARIO"
  while IFS=$'\t' read -r level rule field detail; do
    if [[ $level == INFO ]]; then info "$rule  $field  $detail"; else rev "$rule  $field  $detail"; fi
  done < "$CP_SCENARIO"
fi
hdr "SYSTEM"
# ============================================================================
OSNAME=$(awk '/^PRETTY_NAME=/{sub(/^[^=]*=/,"");gsub(/["\047]/,"");print; exit}' /etc/os-release 2>/dev/null)
OSNAME=${OSNAME:-unknown}
info "OS: $OSNAME   mode: live Linux practice playbook"
[[ $LIVE == 1 && $EUID -ne 0 ]] && bad "Not running as root: many checks will be incomplete. Re-run with sudo."
DM=$(cat "$(P /etc/X11/default-display-manager)" 2>/dev/null)
info "Display manager: ${DM:-none/unknown}"
[[ $DPKG == 1 ]] || rev "No dpkg database: package checks skipped (not Debian/Ubuntu/Mint?)"
info "Reminder: read the README and answer forensics questions BEFORE changing anything."

# ============================================================================
hdr "USERS AND GROUPS"
# ============================================================================
PW=$(P /etc/passwd); SH=$(P /etc/shadow); GR=$(P /etc/group)

x=$(awk -F: '$3==0 && $1!="root"{print $1}' "$PW")
[[ -n $x ]] && { bad "Accounts with UID 0 (root powers): $x"; why "UID 0 = root, whatever the name"; fix "give them a unique UID >= 1000 if authorized (usermod -u NEWUID name), or delete if not"; } || ok "Only root has UID 0"
x=$(cut -d: -f3 "$PW" | sort | uniq -d | tr '\n' ' ')
[[ -n $x ]] && bad "Duplicate UIDs: $x  ($(awk -F: -v d=" $x" 'index(d," "$3" "){printf "%s(%s) ",$1,$3}' "$PW"))"
x=$(cut -d: -f1 "$PW" | sort | uniq -d | tr '\n' ' '); [[ -n $x ]] && bad "Duplicate user names: $x"
x=$(cut -d: -f3 "$GR" | sort | uniq -d | tr '\n' ' '); [[ -n $x ]] && rev "Duplicate GIDs: $x"
x=$(awk -F: '$4==0 && $1!="root"{print $1}' "$PW"); [[ -n $x ]] && bad "Primary group is root (GID 0): $x"
x=$(awk -F: '$1!="root" && $3==0 {print $1} $1=="root" && $3!=0 {print "(root GID is " $3 ")"}' "$GR" | tr '\n' ' ')
[[ -n $x ]] && bad "Group with GID 0 besides root: $x"

HUMANS=$(awk -F: '($3>=1000 && $3<60000) || ($3==0 && $1!="root") {print $1}' "$PW")
info "Human accounts (UID 1000-59999): $(printf '%s\n' "$HUMANS")"

x=$(awk -F: '$3>0 && $3<1000 && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1"("$3","$7")"}' "$PW")
[[ -n $x ]] && { rev "System accounts (UID<1000) with a login shell: $(printf '%s\n' "$x")"; why "a hidden user often has a low UID so it disappears from the GUI user list; postgres normally has /bin/bash"; }
x=$(awk -F: '$3>0 && $3<1000 && $6 ~ /^\/home\// {print $1":"$3":"$6":"$7}' "$PW" | while IFS=: read -r n u hd s; do [[ -d $(P "$hd") || ! $s =~ (nologin|false)$ ]] && printf '%s(%s) ' "$n" "$u"; done)
[[ -n $x ]] && bad "Low-UID accounts with a home in /home (hidden users?): $(printf '%s\n' "$x")"
x=$(awk -F: '($3>=1000 || $3==0) && $1!="root" && ($6=="/tmp" || $6=="/var/tmp" || $6=="/") {print $1"("$6")"}' "$PW"); [[ -n $x ]] && bad "Accounts whose home is /tmp or / (attacker-made?): $x"
x=$(awk -F: '$3>=1000 && $3<60000 && $7 ~ /(nologin|false)$/ {print $1}' "$PW")
[[ -n $x ]] && rev "Human accounts that cannot log in (shell nologin/false): $(printf '%s\n' "$x")  - is that intended?"

norm_list() { tr -d '\r' < "$1" | sed 's/#.*//; s/[[:space:]]//g' | grep -v '^$' | sort -u; }
if [[ -n $AUTH_USERS && -f $AUTH_USERS ]]; then
  norm_list "$AUTH_USERS" > "$TMP/au"; [[ -n $AUTH_ADMINS && -f $AUTH_ADMINS ]] && norm_list "$AUTH_ADMINS" >> "$TMP/au"
  sort -u -o "$TMP/au" "$TMP/au"
  x=$(comm -23 <(echo "$HUMANS" | sort -u) "$TMP/au" | tr '\n' ' ')
  UNAUTH=$x
  [[ -n ${x// } ]] && { rev "Review accounts missing from the authorized list: $x"; } || ok "Every human account is in the README"
  x=$(comm -13 <(echo "$HUMANS" | sort -u) "$TMP/au" | tr '\n' ' ')
  [[ -n ${x// } ]] && rev "In README but missing on the system (create?): $x"
else
  if [[ ${CP_MERGED:-0} != 1 ]]; then info "No complete user list. Verify the README manually."; fi
fi

if [[ -r $SH ]]; then
  x=$(awk -F: '$2=="" {print $1}' "$SH"); [[ -n $x ]] && { bad "Accounts with NO password (empty field): $(printf '%s\n' "$x")"; fix "passwd NAME  (set a strong one)"; }
  x=$(awk -F: '$2 ~ /^\$1\$/ {print $1}' "$SH"); [[ -n $x ]] && bad "Passwords hashed with MD5 (\$1\$, weak): $(printf '%s\n' "$x") - reset these passwords"
  x=$(awk -F: 'length($2)==13 && $2 !~ /^[!*$]/ {print $1}' "$SH"); [[ -n $x ]] && bad "Passwords hashed with DES (very weak): $(printf '%s\n' "$x")"
  x=$(awk -F: 'FILENAME==ARGV[1]{u[$1]=$3;next} ($1 in u) && u[$1]>0 && u[$1]<1000 && $2 !~ /^[!*]/ && $2!="" {print $1}' "$PW" "$SH")
  [[ -n $x ]] && { bad "System accounts that have a real password: $(printf '%s\n' "$x")"; fix "usermod -L NAME   (or passwd -l NAME)"; }
  x=$(awk -F: '$2 ~ /[^.\/0-9A-Za-z$!*]/ {print $1}' "$SH"); [[ -n $x ]] && bad "Password hash looks CORRUPTED (invalid characters) for: $(printf '%s\n' "$x") - that user cannot log in"
  if [[ -r $(P /etc/gshadow) ]]; then x=$(awk -F: '$2!="" && $2!="!" && $2!="*" && $2!="!*" && $2!="!!" {print $1}' "$(P /etc/gshadow)"); [[ -n $x ]] && { bad "Groups with a group PASSWORD (anyone with it can 'newgrp' into them): $(printf '%s\n' "$x")"; fix "sudo gpasswd -r GROUP"; }; fi
  # an account in passwd with NO shadow line is a different problem from an empty password: every password login for it fails
  x=$(awk -F: 'FILENAME==ARGV[1]{s[$1]=1;next} $2=="x" && !($1 in s) {print $1}' "$SH" "$PW"); [[ -n $x ]] && { rev "In /etc/passwd but missing from /etc/shadow (password logins for them fail; pwck -r shows it): $(printf '%s\n' "$x")"; fix "sudo pwconv  (recreates missing shadow lines), then set or lock the password"; }
  if grep -q '^root:' "$SH"; then
    rh=$(awk -F: '$1=="root"{print $2}' "$SH")
    case $rh in "!"*|"*"*) ok "root password is locked" ;; "") bad "root has an EMPTY password" ;; *) rev "root has a usable password (lock it with 'passwd -l root' unless README needs it)" ;; esac
  fi
  awk -F: 'FILENAME==ARGV[1]{u[$1]=$3;next} ($1 in u) && u[$1]>=1000 && u[$1]<60000 {printf "%s:min=%s,max=%s,warn=%s  ", $1,($4 ~ /^[0-9]*$/ ? $4 : "?"),($5 ~ /^[0-9]*$/ ? $5 : "?"),($6 ~ /^[0-9]*$/ ? $6 : "?")}' "$PW" "$SH" > "$TMP/age"
  [[ -s $TMP/age ]] && info "Per-user password aging -> $(cat "$TMP/age")"
  x=$(awk -F: 'FILENAME==ARGV[1]{u[$1]=$3;next} ($1 in u) && u[$1]>=1000 && u[$1]<60000 && ($5=="" || $5>90) {print $1}' "$PW" "$SH")
  [[ -n $x ]] && rev "Users whose max password age is >90 days or unset: $(printf '%s\n' "$x")  (login.defs only applies to NEW passwords; fix existing users with: chage -M 90 -m 7 -W 14 NAME)"
  info "This script cannot judge password strength: change every weak password you see in the README (except the auto-login user's)."
else
  rev "Cannot read /etc/shadow (run as root) - password checks skipped"
fi

# groups ------------------------------------------------------------------
members() { # group name -> secondary members + users whose primary GID is that group
  local g=$1 gid; gid=$(awk -F: -v g="$g" '$1==g{print $3}' "$GR"); [[ $gid =~ ^[0-9]+$ ]] || return
  { awk -F: -v g="$g" '$1==g{n=split($4,a,",");for(i=1;i<=n;i++)if(a[i]!="")print a[i]}' "$GR"
    awk -F: -v gid="$gid" '$4==gid{print $1}' "$PW"; } | sort -u | tr '\n' ' '; }
ADMINS_NOW=""
for g in sudo admin wheel; do m=$(members $g); [[ -n $m ]] && { info "Members of '$g' (administrators): $m"; ADMINS_NOW="$ADMINS_NOW $m"; }; done
if [[ -n $AUTH_ADMINS && -f $AUTH_ADMINS ]]; then
  norm_list "$AUTH_ADMINS" > "$TMP/aa"
  x=$(comm -23 <(printf '%s\n' "$ADMINS_NOW" | tr ' ' '\n' | grep -v '^$' | sort -u) "$TMP/aa" | grep -vx root | tr '\n' ' ')
  [[ -n ${x// } ]] && { rev "Review additional administrators against the README: $x"; } || ok "Admin group membership matches README"
  x=$(comm -13 <(printf '%s\n' "$ADMINS_NOW" | tr ' ' '\n' | grep -v '^$' | sort -u) "$TMP/aa" | tr '\n' ' ')
  [[ -n ${x// } ]] && rev "README admins who are NOT administrators: $x  (gpasswd -a NAME sudo)"
fi
for g in lxd docker disk shadow root nopasswdlogin kmem; do
  m=$(members $g); m=${m//root /}; [[ -z ${m// } ]] && continue
  case $g in
    nopasswdlogin) bad "Group nopasswdlogin has members (log in with NO password on LightDM): $m" ;;
    lxd|docker)    rev "Group '$g' (= root-equivalent) members: $m  - fine for real admins, not for normal users" ;;
    *)             bad "Group '$g' (gives root-level access) has members: $m" ;;
  esac
done
for g in adm lpadmin sambashare; do m=$(members $g); [[ -n $m ]] && info "Members of '$g': $m"; done

# sudoers ------------------------------------------------------------------
SUDOFILES=("$(P /etc/sudoers)")
while read -r inc; do
  d=$(awk '{print $2}' <<<"$inc"); kind=$(awk '{print $1}' <<<"$inc")
  case $d in /etc/sudoers.d|/etc/sudoers.d/*) [[ $d != *..* ]] || continue ;; *) rev "Review nonstandard sudoers include manually (skipped)"; continue ;; esac
  # sudo skips a file whose NAME ends in ~ or contains a dot; test the name only (every path under /etc/sudoers.d has a dot)
  if [[ $kind == *includedir ]]; then for f in "$(P "$d")"/*; do b=${f##*/}; [[ $b == *~ || $b == *.* ]] || SUDOFILES+=("$f"); done
  else SUDOFILES+=("$(P "$d")"); fi
done < <(grep -E '^[#@]include(dir)?[[:space:]]' "$(P /etc/sudoers)" 2>/dev/null)
for f in "${SUDOFILES[@]}"; do
  [[ -f $f ]] || continue; r=${f#"$R"}
  [[ $(perm "$f") =~ ^4[04]0$ ]] || bad "$r permissions are $(perm "$f") (should be 440)"
  [[ $(owner "$f") == 0:0 ]] || bad "$r is not owned by root:root"
  body=$(grep -Ev '^[[:space:]]*($|#[^i@]|#$)' "$f" | grep -Ev '^[#@]include')
  # files a package installed (Mint's mintupdate/mintdrivers) give NOPASSWD for single helper programs: only flag those if they grant ALL
  pkgown=0; [[ $DPKG == 1 && -z $(printf '%s\n' "$r" | not_owned) ]] && pkgown=1
  grep -nE 'NOPASSWD|!authenticate' <<<"$body" | while read -r l; do
    [[ $pkgown == 1 ]] && ! grep -qE 'NOPASSWD:[[:space:]]*ALL[[:space:]]*$|!authenticate' <<<"$l" && continue
    bad "$r: no password needed (entry ${l%%:*})"; done
  grep -nE '^[[:space:]]*Defaults.*(!env_reset|env_keep.*(LD_|PYTHON|PERL)|!use_pty|visiblepw|timestamp_timeout=-1|!requiretty|rootpw)' <<<"$body" |
    while read -r l; do bad "$r: weakening Defaults (entry ${l%%:*})"; done
  grep -nE '^[[:space:]]*[^%#[:space:]][^[:space:]]*[[:space:]]+[^=]+=' <<<"$body" | grep -vE '^[0-9]+:[[:space:]]*(root|ALL|Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\b' |
    while read -r l; do rev "$r: rule for an individual user (entry ${l%%:*})"; done
  grep -nE '^[[:space:]]*%' <<<"$body" | grep -vE '^[0-9]+:[[:space:]]*%(sudo|admin|wheel)[[:space:]]' | while read -r l; do rev "$r: rule for a non-admin group (entry ${l%%:*})"; done
done
if [[ -r $(P /etc/sudoers) ]]; then
  cat "${SUDOFILES[@]}" 2>/dev/null | grep -vE '^[[:space:]]*#[^i@]|^[[:space:]]*$' | grep -qE '^[[:space:]]*%(sudo|admin|wheel)[[:space:]]+' || bad "No active sudoers rule for %sudo/%admin/%wheel: sudo is probably BROKEN. Recover with 'pkexec bash' (polkit), then visudo and restore '%sudo ALL=(ALL:ALL) ALL'"
fi
[[ ${#SUDOFILES[@]} -gt 1 ]] && info "sudoers.d files: $(printf '%s\n' "${SUDOFILES[@]:1}" | rel | tr '\n' ' ')"

# polkit -------------------------------------------------------------------
for f in "$(P /etc/polkit-1/rules.d)"/* "$(P /etc/polkit-1/localauthority)"/*/*.pkla "$(P /var/lib/polkit-1/localauthority)"/*/*.pkla; do
  r=${f#"$R"}; grep -q . <<<"$(echo "$r" | not_owned)" || continue
  if grep -qE 'Result\.YES|ResultAny=yes|ResultActive=yes' "$f"; then bad "polkit rule grants actions without a password: $r"; else rev "Custom polkit rule: $r"; fi
done

# display manager ----------------------------------------------------------
declare -A SEENLDM=()
# LightDM files only matter when LightDM is installed (Ubuntu 24.04 uses GDM; an image may leave an inert LightDM file behind)
LDMON=1; [[ $DPKG == 1 ]] && ! installed lightdm && LDMON=0
ldm() { if [[ $LDMON == 1 ]]; then bad "$1"; else rev "$1 (LightDM is not installed, so this file does nothing here; fix it anyway if the README or scoring mentions LightDM)"; fi; }
for f in "$(P /etc/lightdm/lightdm.conf)" "$(P /etc/lightdm)"/lightdm.conf.d/*.conf "$(P /usr/share/lightdm/lightdm.conf.d)"/*.conf; do
  [[ -f $f ]] || continue; rp=$(readlink -f "$f"); [[ $rp =~ ^/[A-Za-z0-9._/-]+$ ]] || continue; [[ -n ${SEENLDM[$rp]:-} ]] && continue; SEENLDM[$rp]=1; r=${f#"$R"}
  nocomment "$f" | grep -iE '^[[:space:]]*allow-guest[[:space:]]*=[[:space:]]*true' >/dev/null && ldm "Guest account enabled: $r (allow-guest=true)"
  nocomment "$f" | grep -iE '^[[:space:]]*(autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]+|autologin-guest[[:space:]]*=[[:space:]]*true)' | while read -r l; do ldm "Automatic login: $r"; done
  nocomment "$f" | grep -iE '^[[:space:]]*autologin-user-timeout[[:space:]]*=[[:space:]]*0*[[:space:]]*$' | while read -r l; do rev "Autologin happens instantly: $r"; done
  nocomment "$f" | grep -iE '^[[:space:]]*greeter-hide-users[[:space:]]*=[[:space:]]*false' >/dev/null && rev "Login screen shows user list: $r"
done
if [[ $DM == *lightdm* ]] && ! cat "$(P /etc/lightdm/lightdm.conf)" "$(P /etc/lightdm)"/lightdm.conf.d/*.conf "$(P /usr/share/lightdm/lightdm.conf.d)"/*.conf 2>/dev/null | nocomment | grep -qiE 'allow-guest[[:space:]]*=[[:space:]]*false'; then
  rev "LightDM: allow-guest=false is not set anywhere (often scored)"; fix "add 'allow-guest=false' under [Seat:*] in /etc/lightdm/lightdm.conf"
fi
for f in "$(P /etc/gdm3/custom.conf)" "$(P /etc/gdm3/daemon.conf)" "$(P /etc/gdm/custom.conf)"; do
  [[ -f $f ]] || continue
  nocomment "$f" | grep -iE '^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=[[:space:]]*true' | while read -r l; do bad "GDM automatic login: ${f#"$R"}"; done
done

# ============================================================================
hdr "PASSWORD AND LOGIN POLICY (PAM, login.defs)"
# ============================================================================
LD=$(P /etc/login.defs)
ldv() { awk -v k="$1" '$1==k{v=($2 ~ /^[A-Za-z0-9_-]+$/ ? $2 : "invalid")} END{print v}' "$LD" 2>/dev/null; }
v=$(ldv PASS_MAX_DAYS); [[ ! $v =~ ^[0-9]{1,8}$ || 10#$v -gt 90 ]] && { bad "PASS_MAX_DAYS=${v:-unset} (CP target <= 90; some images want <= 30)"; fix "login.defs: PASS_MAX_DAYS 90 (then chage existing users)"; } || ok "PASS_MAX_DAYS=$v"
v=$(ldv PASS_MIN_DAYS); [[ ! $v =~ ^[0-9]{1,8}$ || 10#$v -lt 1 ]] && { bad "PASS_MIN_DAYS=${v:-unset} (CP target 7-10)"; } || ok "PASS_MIN_DAYS=$v"
v=$(ldv PASS_WARN_AGE); [[ ! $v =~ ^[0-9]{1,8}$ || 10#$v -lt 7 ]] && rev "PASS_WARN_AGE=${v:-unset} (CP target 7-14)" || ok "PASS_WARN_AGE=$v"
v=$(ldv ENCRYPT_METHOD); case ${v^^} in SHA512|YESCRYPT) ok "ENCRYPT_METHOD=$v" ;; *) bad "ENCRYPT_METHOD=${v:-unset} (use SHA512 or YESCRYPT; never MD5/DES/SHA256)" ;; esac
v=$(ldv LOGIN_RETRIES); [[ ! $v =~ ^[0-9]{1,8}$ || 10#$v -gt 5 ]] && rev "LOGIN_RETRIES=${v:-unset} in login.defs (some images want 3-5)"
for k in FAILLOG_ENAB LOG_UNKFAIL_ENAB SYSLOG_SU_ENAB SYSLOG_SG_ENAB; do v=$(ldv $k); [[ ${v,,} == no ]] && rev "login.defs $k=no (logging disabled)"; done

CP_=$(P /etc/pam.d/common-password); CA=$(P /etc/pam.d/common-auth); CAc=$(P /etc/pam.d/common-account)
if [[ -f $CP_ ]]; then
  pq=$(nocomment "$CP_" | grep -E 'pam_(pwquality|cracklib)\.so')
  if [[ -z $pq ]]; then bad "No password complexity module in common-password"; fix "apt install libpam-pwquality  (cracklib no longer exists on Ubuntu 24.04)"
  else
    ok "Complexity module present in common-password"
    # effective minlen: module args override pwquality.conf
    mlen=$(grep -oE 'minlen=[0-9]+' <<<"$pq" | tail -1 | cut -d= -f2)
    [[ -z $mlen ]] && mlen=$(cat "$(P /etc/security/pwquality.conf)" "$(P /etc/security/pwquality.conf.d)"/*.conf 2>/dev/null | nocomment | awk -F= '{gsub(/[[:space:]]/,"")} $1=="minlen"{v=$2} END{print v}')
    [[ ! $mlen =~ ^[0-9]{1,8}$ || 10#$mlen -lt 10 ]] && rev "Minimum password length = low, invalid or missing (CP images usually want >= 10-12)" || ok "minlen=$mlen"
    cred=$(cat <(printf '%s\n' "$pq") "$(P /etc/security/pwquality.conf)" "$(P /etc/security/pwquality.conf.d)"/*.conf 2>/dev/null | nocomment | grep -cE '(u|l|d|o)credit[[:space:]]*=[[:space:]]*-[1-9]|minclass[[:space:]]*=[[:space:]]*[2-4]')
    [[ $cred -eq 0 ]] && rev "No character-class rules (ucredit/lcredit/dcredit/ocredit=-1 or minclass)"
  fi
  nocomment "$CP_" | grep -qE 'remember=[1-9]|pam_pwhistory\.so' || rev "No password history (remember=5 on pam_unix line, or pam_pwhistory)"
  nocomment "$CP_" | grep -E 'pam_unix\.so' | grep -qE '\bmd5\b|\bbigcrypt\b|\bdescrypt\b' && bad "pam_unix in common-password uses a weak hash (md5/bigcrypt)"
  nocomment "$CP_" | grep -qE 'nullok' && bad "common-password contains nullok"
fi
if [[ -f $CA ]]; then
  nocomment "$CA" | grep -E 'pam_unix\.so' | grep -q nullok && { bad "common-auth: nullok (accounts with empty passwords can log in)"; fix "delete the word nullok from the pam_unix.so line"; } || ok "common-auth: no nullok"
  # order / control-flag sanity for the auth stack
  awk '!/^[[:space:]]*(#|$)/ && $1=="auth"{print NR": "$0}' "$CA" > "$TMP/ca"
  first_unix=$(grep -n 'pam_unix\.so' "$TMP/ca" | head -1 | cut -d: -f1)
  if [[ -n $first_unix ]]; then
    head -n $((first_unix-1)) "$TMP/ca" | grep -E 'pam_permit\.so' | while read -r l; do bad "common-auth: pam_permit BEFORE pam_unix (anyone gets in)"; done
  fi
  grep -E '(sufficient|\[[^]]*success=(ok|done)[^]]*\])[[:space:]]+pam_(permit|rootok|succeed_if|exec|wheel)\.so' "$TMP/ca" | while read -r l; do bad "common-auth: suspicious 'sufficient' module"; done
  grep -E 'pam_unix\.so' "$TMP/ca" | grep -E 'default=(ok|done|[1-9])|[[:space:]]optional[[:space:]]' | while read -r l; do bad "common-auth: pam_unix failure is ignored/skipped"; done
  grep -q 'pam_deny\.so' "$TMP/ca" || bad "common-auth: no pam_deny.so (failed passwords may still be accepted)"
  grep -E 'pam_exec\.so' "$TMP/ca" | while read -r l; do bad "common-auth: pam_exec runs a program at login"; done
  if grep -qE 'pam_(faillock|tally2)\.so' "$TMP/ca"; then ok "Account lockout module present ($(grep -oE 'pam_(faillock|tally2)' "$TMP/ca" | sort -u | tr '\n' ' '))"
  else rev "No account lockout (pam_faillock on Ubuntu 22.04+, pam_tally2 on 20.04 and older) - often scored"; fi
  fl=$(P /etc/security/faillock.conf); [[ -f $fl ]] && { v=$(nocomment "$fl" | awk -F= '{gsub(/[[:space:]]/,"")} $1=="deny"{d=$2} END{print d}'); [[ $v =~ ^[0-9]+$ ]] && info "faillock.conf deny=$v"; }
fi
# every PAM file: things that should never be there
for f in "$(P /etc/pam.d)"/*; do
  r=${f#"$R"}; b=$(basename "$f")
  nocomment "$f" | grep -nE '^[[:space:]]*-?auth[[:space:]]+(sufficient|\[[^]]*success=(ok|done))[^#]*pam_permit\.so' | while read -r l; do bad "$r: 'sufficient pam_permit' = no password needed"; done
  nocomment "$f" | grep -nE 'pam_exec\.so' | while read -r l; do rev "$r: pam_exec"; done
  case $b in su|su-l|chfn|chsh|runuser|runuser-l|chpasswd|newusers|chage|passwd|sudo-i|polkit-1|lightdm-autologin|gdm-autologin) ;;
    *) nocomment "$f" | grep -nE 'auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so' | while read -r l; do bad "$r: pam_rootok (unexpected here)"; done ;; esac
  nocomment "$f" | grep -nE 'pam_succeed_if\.so.*user[[:space:]]*(=|in)' | grep -E 'sufficient|success=' | while read -r l; do bad "$r: lets a specific user skip auth"; done
done

# ============================================================================
hdr "SOFTWARE AND UPDATES"
# ============================================================================
if [[ $DPKG == 1 ]]; then
  [[ -s $TMP/held ]] && { bad "Packages on HOLD (never updated): $(tr '\n' ' ' < "$TMP/held")"; fix "apt-mark unhold PKG"; } || ok "No held packages"
  BADPKG="john john-data hydra hydra-gtk nmap zenmap ncrack aircrack-ng ophcrack ophcrack-cli wireshark wireshark-qt wireshark-gtk tshark nikto sqlmap medusa ettercap-graphical ettercap-text-only ettercap-common kismet fcrackzip hashcat dsniff yersinia netcat-traditional ncat pnscan masscan zmap bettercap responder metasploit-framework crunch cewl pdfcrack rarcrack sucrack hping3 macchanger dnsrecon wifite reaver pixiewps arpwatch weplab telnetd inetutils-telnetd telnetd-ssl rsh-server rsh-redone-server nis yp-tools tftpd-hpa atftpd tftpd talkd inetutils-talkd ftp-ssl vnc4server tightvncserver x11vnc xrdp deluge deluge-gtk transmission-gtk transmission-daemon qbittorrent frostwire vuze ktorrent freeciv freeciv-client-gtk3 minetest supertux openarena wesnoth sauerbraten nexuiz aisleriot gnome-mahjongg gnome-mines gnome-sudoku gnome-chess gnome-robots kpat pyrdp kmines kmahjongg ksudoku kpat knights kblocks kbounce kdiamond kfourinline kgoldrunner killbots kjumpingcube klickety klines knavalbattle knetwalk kolf kollision konquest kreversi kshisen ksirk ksnakeduel kspaceduel ksquares ktuberling kubrick lskat palapeli picmi bovo granatier gnome-2048 gnome-nibbles gnome-tetravex quadrapassel five-or-more four-in-a-row hitori iagno lightsoff swell-foop tali gameconqueror scanmem nbtscan netdiscover dirb gobuster ffuf wfuzz hash-identifier thc-ipv6 p0f fern-wifi-cracker doona"
  x=""; for p in $BADPKG; do installed "$p" && x="$x $p"; done
  [[ -n $x ]] && { bad "Hacking tools / prohibited / games installed:$x"; fix "apt purge PKG  (unless README says it is required)"; } || ok "No known hacking tools/games installed"
  for p in netcat-openbsd socat tcpdump telnet ftp; do installed "$p" && info "$p is installed (often default; remove only if policy says so)"; done
  for p in google-chrome-stable chromium chromium-browser brave-browser opera-stable microsoft-edge-stable torbrowser-launcher; do installed "$p" && rev "Extra web browser installed: $p (remove if the README names another default browser)"; done
  SERVERS="openssh-server apache2 nginx lighttpd vsftpd proftpd-basic proftpd-core pure-ftpd samba bind9 postfix exim4-daemon-light exim4-daemon-heavy dovecot-core mysql-server mysql-server-8.0 mariadb-server postgresql cups snmpd squid nfs-kernel-server rpcbind avahi-daemon xinetd openbsd-inetd inetutils-inetd docker.io docker-ce containerd redis-server mongodb-org elasticsearch kibana logstash filebeat php-fpm tomcat9 jenkins gitea"
  for p in $SERVERS; do
    installed "$p" || ls "$(P /var/lib/dpkg/info)/$p".list >/dev/null 2>&1 || continue
    installed "$p" || continue
    if [[ -n $CRIT ]]; then
      hit=0; IFS=, read -ra cs <<<"$CRIT"; for c in "${cs[@]}"; do c=${c,,}; c=${c// }; [[ -n $c && ( $p == *"$c"* || $c == *"$p"* ) ]] && hit=1; done
      if [[ $hit == 1 ]]; then info "Server '$p' - CRITICAL per README: harden it, never remove it"
      else rev "Server '$p' installed. Verify its role and dependencies in the README"; fi
    else rev "Server software installed: $p. Verify the required role"; fi
  done
  # apt sources
  srcs=$(cat "$(P /etc/apt/sources.list)" "$(P /etc/apt/sources.list.d)"/*.list 2>/dev/null | nocomment)
  srcs822=$(cat "$(P /etc/apt/sources.list.d)"/*.sources 2>/dev/null | nocomment)
  grep -iE 'kali\.org|parrotsec|parrot\.sh|blackarch' <<<"$srcs$srcs822" | head -2 | while read -r l; do bad "APT source from a hacking distro (Kali/Parrot) - violates 'official packages only' (entry omitted)"; done
  grep -qiE 'trusted=yes' <<<"$srcs" && bad "APT source with [trusted=yes] (no signature check)"
  grep -qiE '^Trusted:[[:space:]]*yes' <<<"$srcs822" && bad "APT .sources entry with 'Trusted: yes'"
  # a security repo counts only if an ACTIVE entry's suite is *-security (or Debian 10's */updates);
  # one-line .list: the word after the URL is the suite. deb822 .sources (Ubuntu 24.04+): one stanza per blank-line-separated block,
  # and 'Enabled: no' switches a stanza off while its text stays in the file
  secl=$(grep -E '^[[:space:]]*deb[[:space:]]' <<<"$srcs" | awk '{for(i=2;i<NF;i++) if ($i ~ /^[a-z+]+:\/\//) { if ($(i+1) ~ /-security|\/updates/) print; break }}')
  sec822=""; for f in "$(P /etc/apt/sources.list.d)"/*.sources; do
    sec822+=$(awk -v F="${f#"$R"}" 'BEGIN{RS=""} {n=split($0,L,"\n"); en=1; su=""; for(i=1;i<=n;i++){l=L[i]; if(l ~ /^[[:space:]]*#/) continue; ll=tolower(l); if(ll ~ /^enabled:[[:space:]]*no/) en=0; if(ll ~ /^suites:/) su=ll}
      if(!en && su!="") print "OFF " F ": " su; else if(su ~ /-security|\/updates/) print "SEC " F ": " su}' "$f")$'\n'
  done
  grep '^OFF ' <<<"$sec822" | while read -r _ l; do rev "APT stanza switched off with 'Enabled: no' (entry omitted) (if it is the security or main repo, delete that line)"; done
  # sources for a DIFFERENT release (e.g. jammy lines on a noble machine) break "official packages for this OS only"
  osc=$(grep -hE '^(VERSION_CODENAME|UBUNTU_CODENAME|DEBIAN_CODENAME)=' "$(P /etc/os-release)" "$(P /usr/lib/os-release)" 2>/dev/null | cut -d= -f2 | tr -d '"' | sort -u | tr '\n' ' ')
  if [[ -n $osc ]]; then
    KNOWN=' trusty xenial bionic focal jammy kinetic lunar mantic noble oracular plucky questing jessie stretch buster bullseye bookworm trixie sid una uma ulyana ulyssa vanessa vera victoria virginia wilma xia faye elsie gigi '
    { grep -E '^[[:space:]]*deb[[:space:]]' <<<"$srcs" | awk '{for(i=2;i<NF;i++) if ($i ~ /^[a-z+]+:\/\//) { print $(i+1); break }}'
      for f in "$(P /etc/apt/sources.list.d)"/*.sources; do awk 'BEGIN{RS=""} {n=split($0,L,"\n"); en=1; su=""; for(i=1;i<=n;i++){l=L[i]; if(l ~ /^[[:space:]]*#/) continue; ll=tolower(l); if(ll ~ /^enabled:[[:space:]]*no/) en=0; if(ll ~ /^suites:/) {sub(/^suites:[[:space:]]*/,"",ll); su=ll}} if(en) print su}' "$f"; done
    } | tr ' ' '\n' | sed -E 's#[-/](security|updates|backports|proposed)$##' | grep -v '^$' | sort -u | while read -r c; do
      [[ $KNOWN == *" $c "* && " $osc" != *" $c "* ]] && bad "APT source for a different release: '$c' on a ${osc% } system (official packages for THIS release only)"
    done
  fi
  if [[ -n "$srcs$srcs822" && -z $secl ]] && ! grep -q '^SEC ' <<<"$sec822"; then bad "No SECURITY repository enabled in APT sources (Ubuntu: CODENAME-security; Debian 11+: CODENAME-security; Debian 10: buster/updates)"; fix "Software & Updates > Updates tab (Mint: Software Sources), or restore the *-security entry; in a .sources file the suite goes on the 'Suites:' line"; fi
  { grep -oE 'https?://[^ /]+' <<<"$srcs"; grep -oiE '^URIs:.*' <<<"$srcs822" | grep -oE 'https?://[^ /]+'; } | sed -E 's#^https?://##; s#^.*@##; s@[?#].*@@' | grep -E '^[A-Za-z0-9.-]+(:[0-9]+)?$' | sort -u |
    grep -vE '(archive|security|ports|esm)\.ubuntu\.com|ubuntu\.com|deb\.debian\.org|security\.debian\.org|debian\.org|linuxmint\.com|mirrors?\.' |
    while read -r h; do rev "Unusual APT source host: $h"; done
  # apt.conf.d: automatic updates + dangerous options/hooks (later files override earlier)
  aptval() { cat "$(P /etc/apt/apt.conf.d)"/* 2>/dev/null | grep -v '^[[:space:]]*//' | grep -oE "$1[[:space:]]+\"[^\"]*\"" | tail -1 | grep -oE '"[^"]*"' | tr -d '"'; }
  u1=$(aptval 'APT::Periodic::Update-Package-Lists'); u2=$(aptval 'APT::Periodic::Unattended-Upgrade')
  [[ $u1 == 1 ]] && ok "Auto-check for updates daily" || bad "APT::Periodic::Update-Package-Lists = 'not daily or missing' (want \"1\")"
  [[ $u2 =~ ^[1-9][0-9]*$ ]] && ok "Unattended security upgrades on" || bad "APT::Periodic::Unattended-Upgrade = 'disabled or missing' (want \"1\")"
  if grep -qi '^ID=linuxmint' "$(P /etc/os-release)" 2>/dev/null; then [[ -e $(P /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled) ]] && ok "Mint Update Manager: automatic upgrades on" || bad "Mint Update Manager automatic upgrades are off (Update Manager > Edit > Preferences > Automation, or the flag file /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled)"; fi
  [[ $u1 == 1 && $u2 =~ ^[1-9][0-9]*$ ]] || fix "Software & Updates > Updates: check daily, install security updates automatically (writes /etc/apt/apt.conf.d/20auto-upgrades)"
  # Do not run APT. Inspect local metadata only.
  la=$(find /var/lib/apt/lists -maxdepth 1 -name '*Release' -printf '%TY-%Tm-%Td\n' 2>/dev/null | sort | tail -1)
  info "Newest local APT release metadata: ${la:-unknown}. Review pending updates manually."

  cat "$(P /etc/apt/apt.conf.d)"/* 2>/dev/null | grep -iE 'AllowUnauthenticated[[:space:]]+"?(1|true)|AllowInsecureRepositories[[:space:]]+"?(1|true)|AllowDowngradeToInsecure' | while read -r l; do bad "APT allows unsigned packages (entry omitted)"; done
  for f in "$(P /etc/apt/apt.conf.d)"/*; do r=${f#"$R"}
    grep -nE '(Pre|Post)-Invoke|Pre-Install-Pkgs' "$f" >/dev/null || continue
    if [[ -n $(echo "$r" | not_owned) ]]; then grep -nE '(Pre|Post)-Invoke|Pre-Install-Pkgs' "$f" | while read -r l; do if grep -qE "$SUSP|/tmp/|nc |curl|wget" <<<"$l"; then bad "APT hook (runs as root on every apt run) in non-package file $r (entry ${l%%:*})"; else rev "APT hook in non-package file $r (entry ${l%%:*})"; fi; done
    elif grep -nE '(Pre|Post)-Invoke' "$f" | grep -qE "$SUSP"; then bad "Suspicious APT hook in $r"; fi
  done
  # what was installed after the OS (great way to see what the image maker added)
  ext=$(P /var/lib/apt/extended_states)
  if [[ -f $(P /var/log/installer/initial-status.gz) ]]; then
    awk -v RS= '/Auto-Installed: 1/{ if (match($0,/Package: [^\n]+/)) print substr($0,RSTART+9,RLENGTH-9) }' "$ext" 2>/dev/null | sort -u > "$TMP/auto"
    gzip -dc "$(P /var/log/installer/initial-status.gz)" | sed -n 's/^Package: //p' | sort -u > "$TMP/initial"
    x=$(comm -23 "$TMP/installed" "$TMP/auto" | comm -23 - "$TMP/initial" | grep -vE '^(linux-|lib)' | tr '\n' ' ')
    [[ -n $x ]] && { rev "Manually installed after OS install (review each):"; echo "$x" | fold -s -w 110 | ind; }
  fi
  events=$(zgrep -h '^Commandline:' /var/log/apt/history.log* 2>/dev/null | grep -vcE 'apt-get (-y )?(update|upgrade|dist-upgrade)|unattended')
  [[ $events == 0 ]] || info "APT history: $events manual or unusual commands. See /var/log/apt/history.log* locally."

fi
x=$(ls "$(P /var/lib/snapd/snaps)" 2>/dev/null | sed -E 's/_[0-9]+\.snap$//' | sort -u | grep -vE '^(core[0-9]*|snapd|bare|gtk-common-themes|gnome-[0-9-]+|snap-store|snapd-desktop-integration|firefox|firmware-updater|partial)$' | tr '\n' ' ')
[[ -n ${x// } ]] && rev "Non-default snaps: $x  (snap remove NAME if not needed)"
x=$(ls "$(P /var/lib/flatpak/app)" 2>/dev/null | tr '\n' ' '); [[ -n $x ]] && rev "Flatpak apps: $x"
{ find "$(P /usr/local/bin)" "$(P /usr/local/sbin)" "$(P /usr/games)" "$(P /usr/local/games)" -maxdepth 1 \( -type f -o -type l \) 2>/dev/null; find "$(P /opt)" -mindepth 1 -maxdepth 1 2>/dev/null; } | rel | not_owned |
  while read -r f; do grep -qsiE 'linuxmint|Linux Mint' "$R$f" && [[ $f == /usr/local/bin/* ]] && continue; echo "$f"; done > "$TMP/loc0"
if [[ $(wc -l < "$TMP/loc0") -gt 30 ]]; then
  # many look-alike files: group identical contents so decoys collapse into one line
  while read -r f; do [[ -f $R$f ]] && echo "$(md5sum < "$R$f" | cut -c1-32) $f"; done < "$TMP/loc0" | sort > "$TMP/locsum"
  awk '{c[$1]++; n[$1]=n[$1]" "$2} END{for(k in c) if(c[k]>=5) print c[k], k, n[k]}' "$TMP/locsum" | while read -r cnt sum names; do
    rev "$cnt programs in /usr/local or /opt have IDENTICAL contents (decoys/rogue services?) e.g. $(echo $names | cut -d' ' -f1-4 | stripR)"; echo "$sum" >> "$TMP/decoysums"; done
  awk 'FILENAME==ARGV[1]{d[$1]=1;next} !($1 in d){print $2}' "${TMP}/decoysums" "$TMP/locsum" 2>/dev/null > "$TMP/loc0b" || cut -d' ' -f2 "$TMP/locsum" > "$TMP/loc0b"
  mv "$TMP/loc0b" "$TMP/loc0"
fi
lim 30 < "$TMP/loc0" > "$TMP/loc"
[[ -s $TMP/loc ]] && { rev "Programs not installed by apt (/usr/local, /opt, /usr/games):"; ind < "$TMP/loc"; }

# package integrity --------------------------------------------------------
if [[ $DPKG == 1 && $FAST == 0 ]]; then
  if [[ $LIVE == 1 ]] && have dpkg; then
    dpkg --verify 2>/dev/null | grep -v ' missing ' > "$TMP/verify"
    grep -v ' c /' "$TMP/verify" | awk '{print $NF}' | lim 40 > "$TMP/vbin"
    grep ' c /' "$TMP/verify" | awk '{print $NF}' > "$TMP/vconf"
  else
    rev "dpkg is unavailable. Package verification skipped."
    : > "$TMP/vbin"; : > "$TMP/vconf"

  fi
  if [[ -s $TMP/vbin ]]; then
    while read -r f; do [[ -f $R$f ]] || continue; sum=$(md5sum < "$R$f" 2>/dev/null | cut -c1-32); rp=${f#/}
      grep -qhF "$sum  $rp" "$(P /var/lib/dpkg/info)"/*.md5sums 2>/dev/null || grep -qhF "$sum  ${rp#usr/}" "$(P /var/lib/dpkg/info)"/*.md5sums 2>/dev/null || echo "$f"; done < "$TMP/vbin" > "$TMP/vbin2"; mv "$TMP/vbin2" "$TMP/vbin"; fi
  grep -vE '^/(usr/)?(bin|sbin|lib|lib64|libexec)/|^/etc/' "$TMP/vbin" > "$TMP/vcosm"; grep -E '^/(usr/)?(bin|sbin|lib|lib64|libexec)/|^/etc/' "$TMP/vbin" > "$TMP/vbin2"; mv "$TMP/vbin2" "$TMP/vbin"
  [[ -s $TMP/vcosm ]] && { info "Modified non-program package files (icons, menus, docs - usually distro tweaks): $(wc -l < "$TMP/vcosm") (list in report)"; sed 's/^/       /' "$TMP/vcosm" >> "$TMP/rep"; }
  if [[ -s $TMP/vbin ]]; then bad "Package programs/libraries/system files that were MODIFIED (trojaned binary? replaced PAM module?):"; ind < "$TMP/vbin"; fix "apt install --reinstall PKG   (dpkg -S /path shows the package)"
  else ok "No modified package binaries/libraries"; fi
  if [[ -f $(P /var/lib/ucf/hashfile) ]]; then
    while read -r sum f; do [[ -f $R$f ]] || continue; [[ $(md5sum < "$R$f" | cut -c1-32) == "$sum" ]] || echo "$f"; done < "$(P /var/lib/ucf/hashfile)" >> "$TMP/vconf"
  fi
  if [[ -s $TMP/vconf ]]; then info "Config files changed from package defaults ($(wc -l < "$TMP/vconf")) - this is a map of where the image maker edited:"; lim 60 < "$TMP/vconf" | fold -w 110 | ind; fi
fi

# ============================================================================
hdr "SERVICES, NETWORK AND FIREWALL"
# ============================================================================
if [[ $LIVE == 1 ]] && have ss; then
  ss -H -tulpn 2>/dev/null | awk '{print $1, $5, $7}' | sort -u > "$TMP/listen"
  info "Listening ports (proto  address:port  process):"; ind < "$TMP/listen"
  grep -E ':(4444|1337|31337|6667|5555|12345|54321|9001|1234|8888)[[:space:]]|"(nc|ncat|netcat|socat|python[0-9.]*|perl|ruby|php|bash|sh)"' "$TMP/listen" | while read -r l; do bad "Suspicious listener: $l"; done
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    [[ $exe == *" (deleted)" || $exe == /tmp/* || $exe == /dev/shm/* || $exe == /var/tmp/* ]] && bad "Process ${p#/proc/} runs from a suspicious/deleted file: $exe"
  done
  ps -eo pid,uid,args 2>/dev/null | grep -E "$SUSP" | grep -v grep | awk '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {print "PID " $1 ", UID " $2}' | lim 10 | while read -r l; do bad "Suspicious process: $l"; done
fi
# enabled services/timers (offline-safe: read the .wants symlinks)
find "$(P /etc/systemd/system)" -path '*.wants/*' \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) -printf '%f\n' 2>/dev/null | sort -u > "$TMP/enabled"
info "Enabled units: $(grep -c . "$TMP/enabled") (full list in report)"; printf '       %s\n' "$(tr '\n' ' ' < "$TMP/enabled")" >> "$TMP/rep"
unit_on() { local u; for u in "$@"; do if [[ $LIVE == 1 ]] && have systemctl && systemctl is-active --quiet "$u" 2>/dev/null; then return 0; fi; grep -qxF -- "$u" "$TMP/enabled" && return 0; done; return 1; }
for st in auditd:auditd.service fail2ban:fail2ban.service clamav-freshclam:clamav-freshclam.service rsyslog:rsyslog.service; do pk=${st%%:*}; un=${st#*:}; installed "$pk" && { unit_on "$un" || bad "Security tool '$pk' is installed but not enabled/running (systemctl enable --now ${un%.service})"; }; done
if [[ -d $(P /etc/apparmor.d) ]]; then unit_on apparmor.service && ok "AppArmor service enabled" || bad "AppArmor is not enabled/running (systemctl enable --now apparmor)"; fi
if [[ -n $CRIT ]]; then
  IFS=, read -ra cs <<<"$CRIT"
  for c in "${cs[@]}"; do c=${c,,}; c=${c// }; case $c in
    *ssh*|sftp) units="ssh.service sshd.service"; { ! unit_on $units && grep -q '^ssh.socket$' "$TMP/enabled"; } && rev "SSH is only socket-activated (ssh.socket); scoring often expects the service itself: systemctl enable --now ssh"; ports="22 OpenSSH $(grep -hiE '^[[:space:]]*Port[[:space:]]' "$(P /etc/ssh/sshd_config)" "$(P /etc/ssh/sshd_config.d)"/*.conf 2>/dev/null | awk '{print $2}')" ;;
    *apache*|*http*|*web*) units="apache2.service httpd.service"; ports="80 443 Apache WWW" ;;
    *nginx*) units="nginx.service"; ports="80 443 Nginx WWW" ;;
    *ftp*) units="vsftpd.service proftpd.service pure-ftpd.service"; ports="21 vsftpd ftp" ;;
    *samba*|*smb*) units="smbd.service"; ports="139 445 Samba" ;;
    *mysql*|*maria*) units="mysql.service mariadb.service"; ports="" ;;
    *postgres*) units="postgresql.service"; ports="" ;;
    *postfix*|*mail*|*smtp*) units="postfix.service"; ports="25 Postfix" ;;
    *dovecot*|*imap*) units="dovecot.service"; ports="143 993 Dovecot" ;;
    *bind*|*dns*) units="named.service bind9.service"; ports="53 Bind9" ;;
    *elastic*) units="elasticsearch.service"; ports="" ;;
    *kibana*) units="kibana.service"; ports="" ;;
    *logstash*) units="logstash.service"; ports="" ;;
    *filebeat*) units="filebeat.service"; ports="" ;;
    *redis*) units="redis-server.service redis.service"; ports="" ;;
    *) units="${c%.service}.service"; ports="" ;; esac
    [[ -z $units ]] && continue
    ports=$(echo $ports)   # trim stray spaces
    unit_on $units && ok "Critical service '$c' is active or enabled" || bad "Critical service '$c' is NOT enabled/running (systemctl enable --now ${units%% *})"
    if [[ -n $ports && -f $(P /etc/ufw/user.rules) ]]; then hit=0; for pt in $ports; do grep -qE "### tuple ### allow .*(\b$pt\b|$pt)" "$(P /etc/ufw)"/user.rules 2>/dev/null && hit=1; done
      [[ $hit == 1 ]] || rev "UFW has no allow rule for critical service '$c' (e.g. ufw allow ${ports##* } or the port) - enabling UFW without it can cut the service off"; fi
  done
fi
for s in telnet rsh rlogin rexec nfs-server nfs-kernel-server rpcbind snmpd tftpd-hpa xinetd inetd openbsd-inetd vncserver x11vnc xrdp squid nis ypbind; do
  grep -q "^${s}[.@]" "$TMP/enabled" && rev "Risky service enabled: $s"
done
# unit files and drop-ins that no package installed
{ find "$(P /etc/systemd/system)" "$(P /usr/lib/systemd/system)" "$(P /lib/systemd/system)" "$(P /usr/local/lib/systemd/system)" "$(P /etc/systemd/user)" "$(P /usr/lib/systemd/user)" -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' \) 2>/dev/null
  find "$(P /etc/systemd/system)" "$(P /usr/lib/systemd/system)" "$(P /lib/systemd/system)" -mindepth 2 -maxdepth 2 -path '*.d/*.conf' 2>/dev/null; } | rel | sort -u | not_owned > "$TMP/units"
# a unit that is a symlink into /opt, /home, /tmp... is a real unit file living somewhere odd
find "$(P /etc/systemd/system)" -maxdepth 1 -type l -name '*.service' 2>/dev/null | while read -r l; do tg=$(readlink "$l"); case $tg in /dev/null|/lib/systemd/*|/usr/lib/systemd/*|../*|"") continue ;; esac; [[ $tg == /* ]] && echo "$tg" && info "Service ${l#"$R"} is a symlink to $tg"; done >> "$TMP/units.links"
[[ -s $TMP/units.links ]] && grep -v '^\[' "$TMP/units.links" | grep '^/' >> "$TMP/units"
# group units whose ExecStart program has identical contents (decoy farms), flag direct backdoor commands
: > "$TMP/units.rest"; : > "$TMP/unitsum"
while read -r u; do
  [[ $u == /* && -f $u ]] || continue; case $(basename "$u") in snap.*|snap-*) continue ;; esac
  ex=$(grep -hE '^[[:space:]]*ExecStart=' "$R$u" 2>/dev/null | head -1 | sed -E 's/^[[:space:]]*ExecStart=[-@+!]*//')
  prog=$(awk '{print $1}' <<<"$ex")
  if grep -qE "$SUSP" <<<"$ex"; then bad "Service runs a backdoor/listener: $u (ExecStart omitted)"; continue; fi
  if [[ -n $prog && $prog == /* && -n $(echo "$prog" | not_owned) ]]; then
    if [[ $prog =~ ^/(usr/share|var|tmp|dev/shm|etc|home|root|lib|usr/lib)/ ]] || grep -qE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<<"$ex"; then
      bad "Service runs an unpackaged program from an odd place or with an IP argument (C2 agent?): $u (ExecStart omitted)"; continue; fi; fi
  if [[  $prog == /* && -f $R$prog && ! $prog =~ ^/(usr/)?(bin|sbin|lib)/ ]]; then echo "$(md5sum < "$R$prog" | cut -c1-32) $u" >> "$TMP/unitsum"; else echo "$u" >> "$TMP/units.rest"; fi
done < "$TMP/units"
awk '{c[$1]++} END{for(k in c) print c[k], k}' "$TMP/unitsum" | while read -r cnt sum; do
  if [[ $cnt -ge 5 ]]; then rev "$cnt non-package services run programs with IDENTICAL contents (decoy/rogue service farm) - disable them all if the README doesn't need them: $(awk -v k="$sum" '$1==k{print $2}' "$TMP/unitsum" | head -6 | xargs -n1 basename 2>/dev/null | tr '\n' ' ')..."
    awk -v k="$sum" '$1==k{print "       "$2}' "$TMP/unitsum" >> "$TMP/rep"
  else awk -v k="$sum" '$1==k{print $2}' "$TMP/unitsum" >> "$TMP/units.rest"; fi
done
while read -r u; do
  [[ $u == /* && -f $u ]] || continue
  if grep -qiE 'CyberPatriot|CSSClient|/opt/engine|aeacus|scoring|minos' "$R$u" 2>/dev/null; then info "Scoring engine unit (do NOT touch): $u"; continue; fi

  if grep -qE "$SUSP" "$R$u" 2>/dev/null; then bad "Unit file not from any package, suspicious: $u"
  else rev "Unit file not from any package: $u"; fi
done < "$TMP/units.rest"
for h in $(homes); do for f in "$(P "$h")"/.config/systemd/user/*.service "$(P "$h")"/.config/systemd/user/*.timer; do rev "Per-user systemd unit: ${f#"$R"}"; done; done

# firewall
if [[ -f $(P /etc/ufw/ufw.conf) ]]; then
  grep -qiE '^ENABLED=yes' /etc/ufw/ufw.conf && info "UFW configured on. Verify live status separately." || rev "UFW disabled or unspecified in ufw.conf"

  grep -qE '^DEFAULT_INPUT_POLICY="(DROP|REJECT)"' "$(P /etc/default/ufw)" 2>/dev/null || bad "UFW default incoming policy is not deny"
  grep -qiE '^LOGLEVEL=off' "$(P /etc/ufw/ufw.conf)" && rev "UFW logging is off (ufw logging on)"
  grep -hE '^### tuple ### allow' "$(P /etc/ufw)"/user.rules "$(P /etc/ufw)"/user6.rules 2>/dev/null | sed 's/### tuple ### //;s/[[:space:]]*#.*$//' | sort -u | while read -r l; do
    src=$(awk '{print $6}' <<<"$l")   # tuple: allow PROTO DPORT DST SPORT SRC DIR
    if [[ -n $src && $src != 0.0.0.0/0 && $src != ::/0 && $src != any ]]; then rev "UFW allows a specific source: $src - whose network is that? (attackers allow their own subnet)"
    else info "UFW allows an unrestricted source. Review /etc/ufw/user*.rules"; fi; done
elif [[ -f $(P /etc/firewalld/firewalld.conf) ]]; then info "firewalld present (Fedora): check 'firewall-cmd --state' and --list-all"
else bad "No UFW installed (apt install ufw && ufw enable)"; fi

# SSH
if [[ -f $(P /etc/ssh/sshd_config) ]]; then
  # file parser: follow Include in order; FIRST value wins; stop at first Match (approximation)
  sshparse() {
    local f=$1 depth=$2 line k v g i
    local -a globs
    if (( depth > 10 || ++nconf > 128 )); then printf '%s\n' '__LIMIT__'; return 1; fi
    [[ -f $f && -r $f && ! -L $f ]] || { printf "%s\n" "__LIMIT__"; return 0; }
    while IFS= read -r line; do
      line=${line%%#*}; line=${line/=/ }; read -r k v <<<"$line"; [[ -z ${k:-} ]] && continue
      if [[ ${k,,} == include ]]; then
        read -ra globs <<<"$v"
        for g in "${globs[@]}"; do
          [[ $g == /* ]] || g=/etc/ssh/$g
          [[ $g == /etc/ssh/* && $g != *..* && $g =~ ^[A-Za-z0-9_./*?-]+$ ]] || { printf "%s\n" "__LIMIT__"; continue; }
          for i in $g; do sshparse "$i" "$((depth+1))" || return 1; done
        done
      elif [[ ${k,,} == match ]]; then printf '%s\n' '__MATCH__'; return 1
      elif [[ $k =~ ^[A-Za-z]+$ ]]; then printf '%s %s\n' "${k,,}" "$v"; fi
    done < "$f"
    return 0
  }
  nconf=0
  sshparse /etc/ssh/sshd_config 0 > "$TMP/sshF"
  grep -q '__LIMIT__' "$TMP/sshF" && rev "SSH parser skipped unreadable files, symlinks or excessive includes. Read the complete config manually."

  rootT=""; : > "$TMP/sshT"
  if [[ $LIVE == 1 ]] && have sshd && have timeout; then
    if ! timeout 10 sshd -t 2>"$TMP/sshdt"; then
      # sshd -t fails for several reasons; only a real syntax error means "fix the config".
      # /run/sshd missing = socket-activated and idle (Ubuntu 24.04, Mint 22). Bad host-key perms are flagged on their own line below.
      # Tested on real sshd: one unreadable host key among good ones only prints a warning ("Unable to load host key" included);
      # sshd stops only with "no hostkeys available". An idle socket-activated SSH has no /run/sshd, so -t exits early.
      if grep -q 'Missing privilege separation directory' "$TMP/sshdt"; then info "sshd -t could not run: /run/sshd is missing (normal for idle socket-activated SSH); reading the config files instead"
      elif grep -qi 'no hostkeys available' "$TMP/sshdt"; then bad "sshd will NOT start: no usable host key (no hostkeys available) - chmod 600 /etc/ssh/ssh_host_*_key (see below), then sudo sshd -t"
      else rev "sshd -t failed. Inspect SSH configuration syntax locally before restarting."; fi
    fi
    timeout 10 sshd -T 2>/dev/null > "$TMP/sshT"
    [[ -s $TMP/sshT ]] && rootT=$(timeout 10 sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1=="permitrootlogin"{print $2}')
  fi
  [[ -s $TMP/sshT ]] || cp "$TMP/sshF" "$TMP/sshT"      # offline, or sshd -T unavailable: use the file parser
  eff() { awk -v k="${1,,}" '$1==k{$1="";sub(/^ +/,"");print $0;exit}' "$TMP/sshT"; }
  # Protocol was removed from modern sshd -T output; check the files for it
  grep -hiE '^[[:space:]]*Protocol[[:space:]]+([^#]*,)?[[:space:]]*1' "$(P /etc/ssh/sshd_config)" "$(P /etc/ssh/sshd_config.d)"/*.conf 2>/dev/null | head -1 | while read -r l; do bad "SSH config includes obsolete Protocol 1 (obsolete; scoring engines look for it)"; done
  sp=$(awk '$1=="port"{print $2}' "$TMP/sshT" | sort -un | tr '\n' ' '); sp=${sp% }
  info "SSH listens on port(s): ${sp:-22 (default)} (forensics questions often ask this)"
  [[ -n $sp && $sp != 22 ]] && rev "SSH listens on extra or non-standard port(s): $sp - READMEs normally want port 22 only; a second Port line is a classic backdoor listener"
  prl=$(eff PermitRootLogin); prl=${prl:-prohibit-password}
  case ${prl,,} in no) ok "SSH PermitRootLogin no" ;; yes) bad "SSH PermitRootLogin yes" ;; *) rev "SSH PermitRootLogin $prl (set 'no')" ;; esac
  [[ -n $rootT && $rootT != "${prl,,}" ]] && bad "A Match block changes PermitRootLogin to '$rootT' for root (sshd -T -C user=root...)"
  [[ $(eff PermitEmptyPasswords) == yes ]] && bad "SSH PermitEmptyPasswords yes"
  [[ $(eff X11Forwarding) == yes ]] && rev "SSH X11Forwarding yes (set no)"
  [[ $(eff HostbasedAuthentication) == yes ]] && bad "SSH HostbasedAuthentication yes"
  [[ $(eff IgnoreRhosts) == no ]] && bad "SSH IgnoreRhosts no"
  [[ $(eff PermitUserEnvironment) == yes ]] && bad "SSH PermitUserEnvironment yes"
  [[ $(eff StrictModes) == no ]] && bad "SSH StrictModes no"
  [[ $(eff UsePAM) == no ]] && rev "SSH UsePAM no"
  v=$(eff MaxAuthTries); v=${v:-6}; [[ ! $v =~ ^[0-9]{1,8}$ || 10#$v -gt 4 ]] && rev "SSH MaxAuthTries high or invalid (CP images usually want 3-4)"
  [[ $(eff PermitTunnel) == yes ]] && rev "SSH PermitTunnel yes"
  [[ $(eff GatewayPorts) == yes ]] && rev "SSH GatewayPorts yes"
  [[ $(eff LogLevel) == QUIET ]] && rev "SSH LogLevel QUIET (no logs)"
  for k in ForceCommand AuthorizedKeysCommand AuthorizedPrincipalsCommand; do v=$(eff $k); [[ -n $v && $v != none ]] && rev "SSH $k is set (command omitted)"; done
  v=$(eff ChrootDirectory); [[ $v == / ]] && bad "SSH ChrootDirectory / (SFTP users can browse the whole filesystem)"
  grep -hnE '^[[:space:]]*#[[:space:]]*ForceCommand' "$(P /etc/ssh/sshd_config)" "$(P /etc/ssh/sshd_config.d)"/*.conf 2>/dev/null | grep -v 'cvs server' | while read -r l; do rev "Commented-out ForceCommand in sshd config - if the README says SFTP only, it should be active"; done
  v=$(eff AuthorizedKeysFile); [[ -n $v && $v != ".ssh/authorized_keys .ssh/authorized_keys2" && $v != ".ssh/authorized_keys" ]] && rev "SSH AuthorizedKeysFile is non-default"
  v=$(eff Ciphers; eff MACs); grep -qiE '3des|arcfour|cbc|hmac-md5|-96' <<<"$v" && rev "SSH allows weak ciphers/MACs"
  grep -hiE '^[[:space:]]*(AllowUsers|DenyUsers|AllowGroups|DenyGroups)[[:space:]].*,' "$(P /etc/ssh/sshd_config)" "$(P /etc/ssh/sshd_config.d)"/*.conf 2>/dev/null | while read -r l; do bad "SSH access list uses commas: names must be SPACE-separated (comma list matches nobody)"; done
  cat "$(P /etc/ssh/sshd_config)" "$(P /etc/ssh/sshd_config.d)"/*.conf 2>/dev/null | sed -n '/^[[:space:]]*Match[[:space:]]/q;p' | nocomment | awk '{k=tolower($1); $1=""; sub(/^[[:space:]]+/,""); v[k]=(c[k] ? v[k]"|" : "") $0; c[k]++} END{for(k in c) if(c[k]>1 && k!="include" && k!="hostkey" && k!="acceptenv" && k!="subsystem" && k!="port" && k!="listenaddress") print k, v[k]}' |
    while read -r k vals; do bad "SSH setting '$k' appears more than once - sshd uses the FIRST, some checks inspect every line. Confirm effective settings"; done
  grep -q '__MATCH__' "$TMP/sshF" && rev "sshd_config contains Match blocks. Review conditional access rules."
  for f in /etc/ssh/sshd_config.d/*.conf; do info "SSH drop-in: $f"; done

  v=$(grep -E '^SSHD_OPTS=' "$(P /etc/default/ssh)" 2>/dev/null | cut -d= -f2- | tr -d '"'); [[ -n $v ]] && bad "/etc/default/ssh has SSHD_OPTS (command-line options override sshd_config)"
  # sshd ignores a host key that group or others can read (Debian/Ubuntu/Mint: 640 too). Fedora/RHEL allow 640 with group ssh_keys.
  for k in "$(P /etc/ssh)"/ssh_host_*_key; do m=$(perm "$k") || continue; (( 8#$m & 8#077 )) || continue
    kg=$(awk -F: -v g="$(stat -c %g "$k")" '$3==g{print $1}' "$GR" 2>/dev/null); [[ $m == 640 && $kg == ssh_keys ]] && continue
    bad "SSH private host key ${k#"$R"} has mode $m (group/others can read it, so sshd ignores the key; chmod 600)"; done
  o_w "$(P /etc/ssh/sshd_config)" && bad "sshd_config is world-writable"
else
  info "No readable sshd_config found"
fi
for h in $(homes); do for f in "$(P "$h")"/.ssh/authorized_keys "$(P "$h")"/.ssh/authorized_keys2; do
  [[ -f $f && -s $f && ! -L $f ]] || continue; n=$(grep -cvE '^[[:space:]]*(#|$)' "$f")
  [[ $n == 0 ]] && continue; [[ $h == /root ]] && bad "root has $n SSH authorized key(s): ${f#"$R"}" || rev "${f#"$R"}: $n key(s)"
  grep -qE 'command=|environment=' "$f" && rev "${f#"$R"} has command=/environment= options"
done; done

# sysctl: compute what the FILES set (boot-time value) and, live, what is active now
declare -A SYSWANT=(
 [kernel.randomize_va_space]=2 [net.ipv4.tcp_syncookies]=1 [net.ipv4.ip_forward]=0
 [net.ipv4.conf.all.accept_redirects]=0 [net.ipv4.conf.default.accept_redirects]=0
 [net.ipv4.conf.all.secure_redirects]=0 [net.ipv4.conf.all.send_redirects]=0 [net.ipv4.conf.default.send_redirects]=0
 [net.ipv4.conf.all.accept_source_route]=0 [net.ipv4.conf.default.accept_source_route]=0
 [net.ipv4.conf.all.rp_filter]=1 [net.ipv4.conf.all.log_martians]=1 [net.ipv4.icmp_echo_ignore_broadcasts]=1
 [net.ipv4.icmp_ignore_bogus_error_responses]=1 [net.ipv6.conf.all.accept_redirects]=0 [net.ipv6.conf.all.accept_source_route]=0
 [kernel.dmesg_restrict]=1 [kernel.kptr_restrict]=2 [kernel.yama.ptrace_scope]=1 [fs.protected_hardlinks]=1
 [fs.protected_symlinks]=1 [fs.suid_dumpable]=0 [kernel.sysrq]=0 [kernel.unprivileged_bpf_disabled]=1 [kernel.perf_event_paranoid]=2
 [vm.mmap_min_addr]=65536 )
# upstream kernel defaults, used offline when no file sets the key
declare -A SYSDEF=(
 [kernel.randomize_va_space]=2 [net.ipv4.tcp_syncookies]=1 [net.ipv4.ip_forward]=0
 [net.ipv4.conf.all.accept_redirects]=1 [net.ipv4.conf.default.accept_redirects]=1 [net.ipv4.conf.all.secure_redirects]=1
 [net.ipv4.conf.all.send_redirects]=1 [net.ipv4.conf.default.send_redirects]=1 [net.ipv4.conf.all.accept_source_route]=0
 [net.ipv4.conf.default.accept_source_route]=0 [net.ipv4.conf.all.rp_filter]=0 [net.ipv4.conf.all.log_martians]=0
 [net.ipv4.icmp_echo_ignore_broadcasts]=1 [net.ipv4.icmp_ignore_bogus_error_responses]=1 [net.ipv6.conf.all.accept_redirects]=1
 [net.ipv6.conf.all.accept_source_route]=0 [kernel.dmesg_restrict]=0 [kernel.kptr_restrict]=0 [kernel.yama.ptrace_scope]=1
 [fs.protected_hardlinks]=0 [fs.protected_symlinks]=0 [fs.suid_dumpable]=0 [kernel.sysrq]=16 [kernel.unprivileged_bpf_disabled]=2
 [kernel.perf_event_paranoid]=2 [vm.mmap_min_addr]=4096 )
SYSEXTRA=" kernel.sysrq kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid net.ipv4.conf.all.secure_redirects net.ipv4.icmp_ignore_bogus_error_responses net.ipv6.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route "
declare -A SYSFILE SYSFROM
mapfile -t sfiles < <(for d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do for f in "$(P "$d")"/*.conf; do echo "$(basename "$f") $f"; done; done | sort -k1,1 -s | awk '!seen[$1]++{print $2}')
[[ -L $(P /etc/sysctl.d/99-sysctl.conf) ]] || sfiles+=("$(P /etc/sysctl.conf)")
for f in "${sfiles[@]}"; do [[ -f $f ]] || continue
  while IFS='=' read -r k v; do k=$(tr -d '[:space:]' <<<"${k#-}"); k=${k//\//.}; v=$(tr -d '[:space:]' <<<"$v"); [[ $k =~ ^[a-zA-Z0-9_.-]+$ ]] || continue; [[ $v =~ ^-?[0-9]+$ ]] || v=non_numeric; SYSFILE[$k]=$v; SYSFROM[$k]=${f#"$R"}; done < <(nocomment "$f" | grep '=')
done
for k in $(printf '%s\n' "${!SYSWANT[@]}" | sort); do
  want=${SYSWANT[$k]}; fv=${SYSFILE[$k]:-}; lv=""
  [[ $LIVE == 1 ]] && lv=$(sysctl -n "$k" 2>/dev/null)
  good() { case $k in kernel.kptr_restrict|kernel.yama.ptrace_scope|kernel.perf_event_paranoid|kernel.unprivileged_bpf_disabled|vm.mmap_min_addr) [[ -n $1 && $1 =~ ^[0-9]{1,12}$ && 10#$1 -ge $want ]] ;; *) [[ $1 == "$want" ]] ;; esac; }
  flag() { if [[ $SYSEXTRA == *" $k "* ]]; then rev "$@"; else bad "$@"; fi; }
  if [[ $LIVE == 1 ]]; then
    if good "$lv"; then good "$fv" || [[ -z $fv ]] || rev "sysctl $k=$lv now, but ${SYSFROM[$k]} sets $fv at boot"
    else flag "sysctl $k=${lv:-?} (want $want)${fv:+  [files set $fv in ${SYSFROM[$k]}]}"; fi
  else
    if [[ -z $fv ]]; then dv=${SYSDEF[$k]:-}; good "$dv" || rev "sysctl $k not set in any file; upstream default ${dv:-?} may be insecure, distro kernels differ (want $want; check live: sysctl $k)"
    elif ! good "$fv"; then flag "sysctl $k=$fv set by ${SYSFROM[$k]} (want $want)"; fi
  fi
done
v=${SYSFILE[net.ipv6.conf.all.disable_ipv6]:-}; [[ $LIVE == 1 ]] && v=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
[[ $v == 1 ]] || rev "IPv6 is enabled (some images score net.ipv6.conf.all.disable_ipv6=1 and ...default.disable_ipv6=1 when IPv6 isn't needed)"
cat "$(P /etc/security/limits.conf)" "$(P /etc/security/limits.d)"/*.conf 2>/dev/null | nocomment | grep -qE '^[^[:space:]]+[[:space:]]+hard[[:space:]]+nproc' || rev "No hard process limit in /etc/security/limits.conf (e.g. '* hard nproc 2500' - fork-bomb protection)"
info "sysctl precedence: files in /etc/sysctl.d, /usr/lib/sysctl.d... are applied in filename order; the LAST setting wins. /etc/sysctl.conf is applied as 99-sysctl.conf."

# hosts / resolv / inetd / exports
nocomment "$(P /etc/hosts)" | awk '{for(i=2;i<=NF && $i !~ /^#/;i++) print $1, $i}' | grep -vE ' (localhost|localhost\.localdomain|ip6-[a-z]+|'"$(tr -cd 'a-zA-Z0-9.-' < /etc/hostname 2>/dev/null)"')(\.|$)' | while read -r l; do rev "/etc/hosts entry: $l (redirects that name)"; done
nocomment "$(P /etc/inetd.conf)" | while read -r l; do bad "inetd service enabled (entry omitted)"; done
for f in "$(P /etc/xinetd.d)"/*; do grep -qiE 'disable[[:space:]]*=[[:space:]]*no' "$f" && bad "xinetd service enabled: ${f#"$R"}"; done
nocomment "$(P /etc/exports)" | while read -r l; do [[ $l == *no_root_squash* ]] && bad "NFS export with no_root_squash (entry omitted)" || rev "NFS export (entry omitted)"; done
nocomment "$(P /etc/hosts.equiv)" | while read -r l; do bad "/etc/hosts.equiv trusts (entry omitted)"; done
for h in $(homes); do for f in .rhosts .netrc .forward .shosts; do [[ -e $(P "$h/$f") ]] && rev "$h/$f exists (old trust/credential file)"; done; done

# ============================================================================
hdr "PERSISTENCE / BACKDOORS"
# ============================================================================
nocomment "$(P /etc/crontab)" | grep -vE '^[A-Z_]+=|run-parts|/etc/cron\.|anacron' | while read -r l; do
  grep -qE "$SUSP" <<<"$l" && bad "/etc/crontab: suspicious job (command omitted)" || rev "/etc/crontab extra job (command omitted)"; done
{ for d in cron.d cron.hourly cron.daily cron.weekly cron.monthly; do find "$(P /etc/$d)" -maxdepth 1 -type f ! -name .placeholder 2>/dev/null; done; } | rel | not_owned | while read -r f; do
  grep -qE "$SUSP" "$R$f" && bad "Cron file not from any package, suspicious: $f" || rev "Cron file not from any package: $f"; done
for f in "$(P /var/spool/cron/crontabs)"/* "$(P /var/spool/cron)"/[a-z]*; do [[ -f $f ]] || continue
  nocomment "$f" | grep -vE '^[A-Z_]+=' | while read -r l; do grep -qE "$SUSP" <<<"$l" && bad "User crontab $(basename "$f"): suspicious job (command omitted)" || rev "User crontab $(basename "$f"): scheduled job (command omitted)"; done; done
# what do cron jobs actually run? resolve the program (bare names via PATH) and read it
BD='ufw (disable|reset)|systemctl (stop|disable|mask)|iptables .*-j (DROP|REJECT)|chattr \+i|userdel|passwd -d|rm -rf /|PF_INET|SOCK_STREAM|IO::Socket|open\(STD(IN|OUT|ERR), *">&|pentestmonkey|reverse[ _-]?shell|socket\.socket|pty\.spawn|/dev/tcp/|fsockopen'
{ nocomment "$(P /etc/crontab)" | awk '!/^[A-Z_]+=/{ $1=$2=$3=$4=$5=$6=""; print }'
  cat "$(P /etc/cron.d)"/* 2>/dev/null | nocomment | awk '!/^[A-Z_]+=/{ $1=$2=$3=$4=$5=$6=""; print }'
  cat "$(P /var/spool/cron/crontabs)"/* 2>/dev/null | nocomment | awk '!/^[A-Z_]+=/{ $1=$2=$3=$4=$5=""; print }'; } |
  awk '{ i=1; if ($1 ~ /^(bash|sh|dash|python3?|perl|ruby|php)$/ || $1 ~ /\/(bash|sh|dash|python3?|perl|ruby|php)$/) i=2; print $i }' | grep -v '^$' | sort -u | while read -r t; do
  if [[ $t != /* ]]; then for pd in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do [[ -f $R$pd/$t ]] && { t=$pd/$t; break; }; done; fi
  [[ $t == /* && -f $R$t ]] || continue
  [[ -z $(echo "$t" | not_owned) ]] && continue          # a normal packaged program
  if grep -aqE "$SUSP|$BD" "$R$t"; then bad "Cron runs a backdoor/sabotage program $t"
  else rev "Cron runs a program no package installed: $t ($(file -b "$R$t" | cut -c1-40)) - read it"; fi; done
for f in "$(P /var/spool/cron/atjobs)"/*; do [[ $(basename "$f") == .SEQ ]] || rev "Pending 'at' job: ${f#"$R"}"; done
nocomment "$(P /etc/anacrontab)" | grep -vE '^[A-Z_]+=|run-parts|/etc/cron\.' | while read -r l; do rev "/etc/anacrontab extra (entry omitted)"; done
f=$(P /etc/rc.local); [[ -f $f ]] && nocomment "$f" | grep -vE '^exit 0$' | while read -r l; do bad "/etc/rc.local runs at boot (entry omitted)"; done
find "$(P /etc/init.d)" -maxdepth 1 -type f 2>/dev/null | rel | not_owned | while read -r f; do if grep -qiE 'CyberPatriot|CSSClient|aeacus' "$R$f" || [[ $f == */CSSClient ]]; then info "Scoring client (do NOT stop or remove): $f"; else rev "init.d script not from any package: $f"; fi; done
find "$(P /etc/update-motd.d)" -maxdepth 1 -type f 2>/dev/null | rel | not_owned | while read -r f; do rev "MOTD script not from any package (runs as ROOT at every SSH login): $f"; done
grep -lE "$SUSP" "$(P /etc/update-motd.d)"/* 2>/dev/null | rel | while read -r f; do bad "Suspicious MOTD script: $f"; done
f=$(P /etc/ld.so.preload); [[ -s $f ]] && bad "/etc/ld.so.preload is not empty (loads a library into EVERY program)"
find "$(P /etc/ld.so.conf.d)" -type f 2>/dev/null | rel | not_owned | while read -r f; do rev "ld.so.conf.d file not from any package: $f"; done
nocomment "$(P /etc/environment)" | grep -E 'LD_PRELOAD|LD_LIBRARY_PATH|PATH=.*(\.|/tmp)' | while read -r l; do bad "/etc/environment (entry omitted)"; done
find "$(P /etc/profile.d)" -maxdepth 1 -type f 2>/dev/null | rel | not_owned | while read -r f; do rev "profile.d script not from any package (runs at every login): $f"; done
grep -nHE "$SUSP" "$(P /etc/profile)" "$(P /etc/bash.bashrc)" "$(P /etc/profile.d)"/* "$(P /etc/zsh)"/* 2>/dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' | rel | while read -r l; do bad "Suspicious line in system shell startup file: ${l%%:*}"; done
for h in $(homes); do
  for rc in .bashrc .bash_profile .bash_login .profile .bash_logout .zshrc .zprofile .xprofile .xsessionrc .xinitrc; do
    f=$(P "$h/$rc"); [[ -f $f ]] || continue
    grep -nE "$SUSP" "$f" | grep -vE '^[0-9]+:[[:space:]]*#' | while read -r l; do bad "$h/$rc: ${l%%:*}"; done
    grep -nE "^[[:space:]]*alias[[:space:]]+[A-Za-z0-9_.-]+=['\"][^'\"]*(;|&&|\bbash |\bsh |python|/tmp/|\\$\()" "$f" | grep -vE 'alias alert=' | while read -r l; do bad "$h/$rc: alias runs extra commands (entry ${l%%:*})"; done
    ref=$(P "/etc/skel/$rc"); [[ $h == /root && -f $(P "/usr/share/base-files/dot${rc}") ]] && ref=$(P "/usr/share/base-files/dot${rc}")
    if [[ -f $ref ]]; then diff <(nocomment "$ref") <(nocomment "$f") | grep '^>' | sed 's/^> //' | grep -vE "$SUSP" | lim 5 | while read -r l; do rev "$h/$rc differs from /etc/skel (entry omitted)"; done; fi
  done
  grep -lE '^[[:space:]]*(export[[:space:]]+)?(PROMPT_COMMAND|trap[[:space:]])' "$(P "$h")"/.bashrc "$(P "$h")"/.profile "$(P "$h")"/.bash_profile 2>/dev/null | rel | while read -r f; do rev "$f sets PROMPT_COMMAND/trap (runs a command at every prompt) - read it"; done
  for f in "$(P "$h")"/.config/autostart/*.desktop; do rev "Autostart entry: ${f#"$R"}"; done
done
find "$(P /etc/xdg/autostart)" -name '*.desktop' 2>/dev/null | rel | not_owned | while read -r f; do rev "System autostart entry not from any package: $f"; done
for f in "$(P /etc/udev/rules.d)"/*.rules; do grep -nE 'RUN\+?=' "$f" | grep -v 'snap-device-helper' | while read -r l; do rev "udev rule runs a program: ${f#"$R"}: ${l%%:*}"; done; done
find "$(P /etc/NetworkManager/dispatcher.d)" "$(P /etc/network)"/if-*.d "$(P /etc/ppp)"/ip-*.d -maxdepth 1 -type f 2>/dev/null | rel | not_owned | while read -r f; do
  if grep -qE "$SUSP" "$R$f"; then bad "Network hook script runs a backdoor (fires when an interface comes up): $f"
  else rev "Network hook script not from any package: $f"; fi; done
cat "$(P /etc/modules)" "$(P /etc/modules-load.d)"/*.conf 2>/dev/null | nocomment | while read -r l; do info "Kernel module loaded at boot: ${l%%[[:space:]]*}"; done
find "$(P /etc/modprobe.d)" -name '*.conf' -type f 2>/dev/null | rel | not_owned | while read -r f; do grep -hE '^[[:space:]]*install[[:space:]]+[^[:space:]]+[[:space:]]+/' "$R$f" | grep -vE '/bin/(false|true)([[:space:]]|$)' | while read -r l; do rev "modprobe 'install' runs a command ($f) (entry omitted)"; done; done
if [[ $FAST == 0 ]]; then
  find "$(P /lib/modules)" "$(P /usr/lib/modules)" -name '*.ko*' 2>/dev/null | rel | sort -u | not_owned | grep -v '/updates/dkms/' | lim 10 | while read -r f; do bad "Kernel module not from any package (rootkit?): $f"; done
fi
# executables in temp dirs, odd hidden names
find "$(P /tmp)" "$(P /var/tmp)" "$(P /dev/shm)" -xdev -type f \( -perm -u+x -o -name '*.sh' -o -name '*.py' -o -name '*.elf' \) 2>/dev/null | grep -Fvx -- "$SELF" | rel | lim 15 | while read -r f; do rev "Executable/script in a temp directory: $f"; done
[[ $FAST == 0 ]] && find "$R/" -xdev \( -name '...' -o -name '. ' -o -name '.. ' -o -name ' ' \) 2>/dev/null | rel | lim 10 | while read -r f; do bad "Deliberately hidden name: '$f'"; done
# reverse-shell / backdoor strings in likely places (text files < 1 MB)
SCAN=(); for d in /etc /opt /usr/local /srv /var/www /var/spool /var/tmp /tmp /root /home; do [[ -d $(P $d) ]] && SCAN+=("$(P $d)"); done
find "${SCAN[@]}" -xdev -type f -size -1024k ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/dist-packages/*' ! -path '*/site-packages/*' ! -path '*/node_modules/*' ! -name '*.log' -print0 2>/dev/null > "$TMP/scanlist"
xargs -r -0 grep -IlE '/dev/tcp/|bash -i >&|nc -e|ncat -e|socat exec|mkfifo /tmp|import pty;|pty\.spawn|0<&196|PF_INET.*SOCK_STREAM|open\(STDIN, *">&|pentestmonkey' -- < "$TMP/scanlist" 2>/dev/null > "$TMP/bdhits"
# fsockopen( alone is normal in PHP libraries (Roundcube's IMAP client uses it); a PHP reverse shell pairs it with running commands
xargs -r -0 grep -IlZE 'fsockopen\(' -- < "$TMP/scanlist" 2>/dev/null |
  xargs -r -0 grep -IlE '(proc_open|shell_exec|passthru|popen|pcntl_exec)[[:space:]]*\(|[^_[:alnum:]>](system|exec)[[:space:]]*\(' -- 2>/dev/null >> "$TMP/bdhits"
sort -u "$TMP/bdhits" | grep -vxF "$SELF" | notaudit | rel | lim 20 | while read -r f; do bad "Backdoor/reverse-shell pattern in: $f"; done
# .env files in web roots: secrets readable if the server ever serves them
find "$(P /var/www)" "$(P /srv)" -maxdepth 5 -type f \( -name '.env' -o -name '.env.*' -o -name '*.env' \) 2>/dev/null | while read -r e; do
  grep -qiE '^[[:space:]]*[A-Z0-9_]*(PASS|SECRET|TOKEN|KEY)[A-Z0-9_]*[[:space:]]*=[[:space:]]*[^[:space:]]' "$e" && bad "Secrets in a web-root env file: ${e#"$R"} (move it outside the web root, rotate the secrets)"; done
# PHP webshells
WEB=(); for d in /var/www /srv /usr/share/nginx /usr/share/wordpress; do [[ -d $(P $d) ]] && WEB+=("$(P $d)"); done
if [[ ${#WEB[@]} -gt 0 ]]; then
  find "${WEB[@]}" -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.inc' \) -print0 2>/dev/null | xargs -r -0 grep -lE '(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)[[:space:]]*\([[:space:]]*(@?\$_(GET|POST|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|str_rot13)' -- 2>/dev/null | rel | lim 15 | while read -r f; do bad "PHP webshell pattern: $f"; done
  # named webshells (WhiteWinterWolf, c99, r57, b374k, weevely) don't always match the pattern above
  find "${WEB[@]}" -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.inc' \) -print0 2>/dev/null | xargs -r -0 grep -IliE 'webshell|c99shell|r57shell|b374k|weevely' -- 2>/dev/null | rel | lim 15 | while read -r f; do bad "Known webshell name inside: $f (a web page that runs commands for anyone who opens it)"; done
fi

# ============================================================================
hdr "PLANTED FILES AND FORENSICS LEADS"
# ============================================================================
# files in system directories that no package installed (attackers hide here: /usr/lib/libsocket.so ...)
if [[ $DPKG == 1 && $FAST == 0 ]]; then
  find "$(P /usr/bin)" "$(P /usr/sbin)" "$(P /usr/lib)" "$(P /usr/lib64)" "$(P /usr/libexec)" "$(P /usr/local/lib)" "$(P /etc)" -xdev -type f 2>/dev/null |
    rel | grep -vE '__pycache__|\.pyc$|/usr/lib/modules/.*/modules\.|/usr/lib/locale/|\.cache$|/usr/lib/udev/hwdb\.bin|/gconv-modules\.cache|/usr/lib/python3/dist-packages/.*\.(dist|egg)-info/|/etc/(ssl/certs|alternatives|ld\.so\.cache|machine-id|hostname|shadow|gshadow|passwd|group|subuid|subgid)|/usr/lib/firmware/|/etc/apparmor\.d/cache/|/usr/lib/x86_64-linux-gnu/gdk-pixbuf|/usr/lib/x86_64-linux-gnu/gio/modules/giomodule\.cache|/etc/console-setup/|/etc/NetworkManager/system-connections/' |
    not_owned | grep -vE '/(dist|site)-packages/|/node_modules/' > "$TMP/planted"   # pip/npm libraries: summarised below instead of grepped one by one
  while read -r f; do
    [[ $f == /* && -f $f && ! -L $f ]] || continue; ft=$(file -b -- "$R$f" 2>/dev/null)
    if [[ $(basename "$f") =~ \.so(\.[0-9]+)*$ && -s $R$f && $ft != *ELF* && $ft != *symbolic* ]]; then bad "Disguised file: $f is named like a library but is '$ft'"
    elif [[ $ft == *text* ]] && grep -qE '/dev/(tcp|udp)/|socket\.socket|pty\.spawn|nc -e|ncat -e|bash -i|sh -i|fsockopen|exec\(.*base64|mkfifo|PF_INET.*SOCK_STREAM|IO::Socket::INET|open\(STDIN, *">&|pentestmonkey|reverse[ _-]?shell' "$R$f" 2>/dev/null; then bad "Backdoor code in non-package file: $f"
    elif [[ $f =~ ^/usr/(s?bin)/[^/]+$ || $f == /usr/libexec/* ]]; then rev "Program not installed by any package: $f ($ft)"
    fi
  done < "$TMP/planted"
  find "$(P /usr/bin)" "$(P /usr/sbin)" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | rel | not_owned | while read -r d; do bad "Directory inside ${d%/*} (programs live there, folders don't): $d ($(ls "$R$d" | head -4 | tr '\n' ' '))"; done
  info "Non-package files in system dirs: $(grep -c . "$TMP/planted") (list in report)"; sed 's/^/       /' "$TMP/planted" | head -200 >> "$TMP/rep"
fi
# Python packages installed with pip (not apt): library code is full of socket/pty calls, so list the packages and name the attack tools
PIPS=$(for d in "$(P /usr/local/lib)"/python3*/{dist,site}-packages "$(P /root)"/.local/lib/python3*/site-packages "$(P /home)"/*/.local/lib/python3*/site-packages; do
         [[ -d $d ]] && find "$d" -maxdepth 1 -type d -name '*.dist-info' -printf '%f\n'; done 2>/dev/null | sed -E 's/-[0-9][^-]*\.dist-info$//' | tr 'A-Z_' 'a-z-' | sort -u)
if [[ -n $PIPS ]]; then
  info "pip packages installed outside apt: $(echo $PIPS)"
  x=$(grep -xE 'pwntools|pwn|impacket|scapy|sqlmap|sslyze|nassl|ropgadget|capstone|unicorn|ldapdomaindump|bloodhound|crackmapexec|netexec|responder|mitm6|pypykatz|lsassy|certipy|certipy-ad|pwncat|pwncat-cs|theharvester|wfuzz|dirsearch|shodan|hashid|name-that-hash|mitmproxy|coercer' <<<"$PIPS" | tr '\n' ' ')
  [[ -n $x ]] && { bad "Attack/exploit tools installed with pip: $x"; fix "pip3 uninstall PKG (as the user or root that installed it); pip3 list shows what is there"; }
fi
# hidden files/dirs in system locations that no package installed
find "$(P /usr/lib)" "$(P /usr/bin)" "$(P /usr/sbin)" "$(P /usr/local)" "$(P /var/lib)" "$(P /etc)" "$(P /opt)" "$(P /srv)" "$(P /var/www)" "$(P /var/spool)" "$(P /var/tmp)" "$(P /tmp)" "$(P /root)" -xdev -maxdepth 3 -name '.*' 2>/dev/null | rel |
  grep -vE '/\.(placeholder|keep|gitkeep|gitignore|updated|pwd\.lock|lock|java|mono|build-id|ICE-unix|X11-unix|XIM-unix|font-unix|Test-unix|X[0-9]+-lock|bash_history|bashrc|profile|cache|config|local|ssh|gnupg|wget-hsts|lesshst|viminfo|sudo_as_admin_successful|selected_editor|dbus|pki|mozilla|snap|npm|python_history|mysql_history|psql_history|rnd|xsession-errors|pam_environment|Xauthority|ICEauthority|bash_logout|vim|nano|gtkrc-2\.0|dmrc|face|goutputstream.*|htaccess|well-known|hidden|gvfs|irb_history|netrwhist)$|/etc/\.(pwd\.lock|etckeeper|git)$|/etc/skel/|/var/lib/(dpkg|apt|ucf)/|/\.git/|/var/lib/snapd/' | not_owned | lim 20 |
  while read -r f; do if [[ -d $R$f ]]; then bad "Hidden directory in a system location: $f ($(ls -A "$R$f" 2>/dev/null | head -3 | tr '\n' ' '))"; else rev "Hidden file in a system location: $f ($(file -b "$R$f" | cut -c1-50))"; fi; done
# unusual hidden files directly in home folders (not the normal dotfiles)
for h in $(homes); do find "$(P "$h")" -maxdepth 1 -name '.*' -type f 2>/dev/null | rel |
  grep -vE '/\.(bash_history|bashrc|bash_logout|bash_profile|profile|zshrc|zsh_history|viminfo|lesshst|wget-hsts|sudo_as_admin_successful|selected_editor|python_history|mysql_history|psql_history|Xauthority|ICEauthority|xsession-errors(\.old)?|dmrc|face|gtkrc-2\.0|gtkrc-xfce|pam_environment|xinputrc|xprofile|xsessionrc|Xresources|Xdefaults|motd_shown|node_repl_history|gitconfig|inputrc|nanorc|vimrc|emacs|esd_auth|recently-used|bash_aliases|cloud-locale-test\.skip)$' |
  while read -r f; do rev "Unusual hidden file in a home folder: $f ($(file -b "$R$f" | cut -c1-40))"; done; done
# documents disguised with a wrong extension (a diary saved as norun.flag...)
find "$(P /home)" "$(P /root)" -xdev -type f -size +0 -size -20M ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/snap/*' ! -path '*/.config/libreoffice/*' ! -path '*/.thunderbird/*' ! -path '*/firefox.tmp/*' ! -path '*/.local/lib/*' ! -path '*/node_modules/*' ! -path '*/.npm/*' ! -path '*/go/pkg/*' -print0 2>/dev/null |
  xargs -0 -r file -N --mime-type -F '|' -- 2>/dev/null | awk -F'|' '$2 ~ /opendocument|msword|officedocument|ms-excel|ms-powerpoint|application\/pdf|x-sqlite3|pgp-encrypted|x-7z|application\/zip/ {print $1"|"$2}' |
  while IFS='|' read -r f mt; do mt=${mt# }; ext=${f##*.}; ext=${ext,,}
    case $mt in *opendocument*) ok_ext="odt ods odp odg odb ott ots otp odf" ;; *msword*) ok_ext="doc dot" ;; *officedocument*) ok_ext="docx xlsx pptx xlsm docm pptm" ;; *ms-excel*) ok_ext="xls xlt" ;; *ms-powerpoint*) ok_ext="ppt pps" ;; *pdf*) ok_ext="pdf" ;; *sqlite3*) ok_ext="sqlite sqlite3 db" ;; *zip*) ok_ext="zip jar xpi crx" ;; *7z*) ok_ext="7z" ;; *) ok_ext="" ;; esac
    [[ " $ok_ext " == *" $ext "* ]] || rev "File content doesn't match its name (hidden document?): ${f#"$R"} is $mt"; done 2>/dev/null | lim 10
# hidden data in extended attributes (getfattr -d FILE); live only: unpacked images usually lose xattrs
if [[ $LIVE == 1 ]] && have python3; then
  python3 -ISB -c 'import os
for top in ("/home","/root","/opt","/srv","/var/www"):
    for d, ds, fs in os.walk(top):
        ds[:] = [x for x in ds if x not in (".cache","snap",".mozilla","node_modules",".local")]
        for n in fs:
            p = os.path.join(d, n)
            try:
                for a in os.listxattr(p, follow_symlinks=False):
                    if a.startswith("user."):
                        print(p, "(user attribute)")

            except OSError:
                pass' 2>/dev/null | lim 15 | while read -r l; do rev "Hidden extended attribute: $l"; done
fi
# other users' shell histories are forensic gold
for h in $(homes); do for hf in .bash_history .zsh_history .python_history .mysql_history; do f=$(P "$h/$hf"); [[ -s $f && ! -L $f ]] || continue
  info "Shell history to read: $h/$hf ($(wc -l < "$f") lines)"
  # a password typed on a command line is saved here in plain text (values masked in this report)
  grep -nE -- "(mysql|mariadb|mysqldump)[^|;]* -p[^[:space:]]|sshpass -p|--password[= ][^[:space:]]|curl[^|;]* -u [^[:space:]]+:[^[:space:]]|IDENTIFIED BY '[^']+'|PASSWORD[[:space:]]*=[[:space:]]*[^[:space:]]" "$f" 2>/dev/null | lim 3 |
    cut -d: -f1 | while read -r l; do [[ $l =~ ^[0-9]+$ ]] && bad "Potential command-line password saved in $h/$hf at line $l (value omitted)"; done

done; done
# hacking tools left in home folders (installers by name, scripts by content)
find "$(P /home)" "$(P /root)" -xdev -type f -iregex '.*\(metasploit\|nmap\|hydra\|john\|aircrack\|ophcrack\|wireshark\|hashcat\|sqlmap\|nikto\|burpsuite\|zenmap\|mimikatz\|kali\).*' ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/go/src/*' ! -path '*/go/pkg/mod/*' ! -path '*/.cargo/*' ! -path '*/.rustup/*' 2>/dev/null | rel | lim 8 | while read -r f; do bad "Hacking tool file in a home folder: $f"; done
find "$(P /home)" "$(P /root)" -xdev -type f \( -name '*.py' -o -name '*.sh' -o -name '*.pl' -o -name '*.rb' \) -size -1024k ! -path '*/.cache/*' ! -path '*/.local/lib/*' ! -path '*/site-packages/*' ! -path '*/node_modules/*' ! -path '*/go/src/*' ! -path '*/go/pkg/mod/*' ! -path '*/.cargo/*' ! -path '*/.rustup/*' -print0 2>/dev/null |
  xargs -r -0 grep -IliE 'pentest|exploit|payload|brute.?force|wordlist|enumeration script|meterpreter|keylogger|reverse shell' -- 2>/dev/null | grep -vxF "$SELF" | notaudit | rel | lim 8 | while read -r f; do rev "Script with hacking-tool wording in a home folder: $f"; done
# odd files in home folders (wrong extension, disk images, executables)
find "$(P /home)" "$(P /root)" -xdev -maxdepth 3 -type f -regextype posix-extended -iregex '.*\.(iso|img|bin|exe|dat|elf|msi|deb|run|apk|jar)$' ! -path '*/.cache/*' ! -path '*/.local/*' ! -path '*/.mozilla/*' ! -path '*/snap/*' 2>/dev/null | rel | lim 10 | while read -r f; do rev "Unusual file in a home folder: $f ($(file -b "$R$f" | cut -c1-40))"; done
# login history and last installed packages (common forensics questions)
recent=$(zcat -f /var/log/auth.log* 2>/dev/null | grep -ac 'sshd.*Accepted ')
info "Accepted SSH logins in available /var/log/auth.log* files: $recent"
have last && last -n 6 -f "$(P /var/log/wtmp)" 2>/dev/null | grep -vE '^$|^wtmp' | while read -r l; do info "Login history: ${l:0:110}"; done
zcat -f /var/log/dpkg.log* 2>/dev/null | awk '$3=="install" && $4 ~ /^[a-zA-Z0-9:+.-]+$/ {print $4}' | tail -n 4 | while read -r l; do info "Recent package install (dpkg.log): $l"; done
# shell history disabled = someone covering tracks
for h in $(homes); do f=$(P "$h/.bash_history"); [[ -L $f && $(readlink "$f") == /dev/null ]] && rev "$h/.bash_history is linked to /dev/null (history disabled)"; done
# macro-enabled office documents (malware droppers) and LibreOffice user macros
find "$(P /home)" "$(P /root)" "$(P /tmp)" "$(P /opt)" -xdev -type f -regextype posix-extended -iregex '.*\.(xlsm|xltm|xlam|docm|dotm|pptm|potm|ppam|sldm|odt|ods)$' ! -path '*/.config/*' 2>/dev/null | rel | lim 10 | while read -r f; do
  [[ $f == /* ]] || continue; case ${f,,} in *.odt|*.ods) unzip -l "$R$f" 2>/dev/null | grep -qi 'Basic/' && bad "Document with embedded macros: $f" ;; *) bad "Macro-enabled Office document (possible malware dropper): $f" ;; esac; done
for h in $(homes); do for x in "$(P "$h")"/.config/libreoffice/*/user/basic/*/*.xba; do
  grep -vE '^[[:space:]]*(REM|Sub Main|End Sub|<|$|\*)' "$x" | grep -qE '[A-Za-z]' && rev "LibreOffice user macro with code: ${x#"$R"}"; done; done
# Count download records without collecting URLs, credentials or filenames.
if have python3 && have timeout; then
  while IFS= read -r -d '' db; do
    count=$(timeout 8 python3 -ISB -c 'import sqlite3,sys,pathlib
u=pathlib.Path(sys.argv[1]).as_uri()
c=sqlite3.connect(u+"?mode=ro&immutable=1", uri=True)
c.execute("pragma trusted_schema=off")
print(c.execute("select count(*) from moz_annos where content like \"file://%\"").fetchone()[0])' "$db" 2>/dev/null)
    [[ $count =~ ^[1-9][0-9]*$ ]] && info "Firefox profile has $count local download records. Review $db locally."
  done < <(find /home /root -xdev -type f -name places.sqlite -print0 2>/dev/null)
fi

# timeline: most recently changed files (run at the START, before your own changes pile up)
TL=(); for d in /etc /usr/bin /usr/sbin /usr/lib /opt /srv /var/www /var/spool /root /home /tmp /var/tmp /usr/local; do [[ -d $(P $d) ]] && TL+=("$(P $d)"); done
if [[ $LIVE == 1 ]]; then TLFMT='%C@ %CY-%Cm-%Cd %CH:%CM %p\n'; TLT=(\( -type f -o -type d \)); else TLFMT='%T@ %TY-%Tm-%Td %TH:%TM %p\n'; TLT=(-type f); fi   # live: ctime also catches chmod/chown
find "${TL[@]}" -xdev "${TLT[@]}" -printf "$TLFMT" 2>/dev/null |
  grep -vE '/\.cache/|/\.mozilla/|/snap/|/\.local/share/|/\.config/(pulse|dconf|ibus|libreoffice)|/var/spool/(cups|anacron|postfix)|/etc/ld\.so\.cache|__pycache__|/\.npm/|/var/lib/|/var/log/|/tmp/\.[A-Za-z]+-unix|/etc/cups/subscriptions' |
  grep -vF -e "$TMP" -e " $SELF" -e " $(readlink -f "$REPORT" 2>/dev/null || echo "$REPORT")" |   # not the audit's own files
  sort -n | tail -n 30 | cut -d' ' -f2- | rel > "$TMP/tl"
[[ -s $TMP/tl ]] && { info "Most recently changed files (newest last) - the image maker's last edits are often vulnerabilities:"; stripR < "$TMP/tl" | ind; }

# ============================================================================
hdr "FILE PERMISSIONS AND FILES"
# ============================================================================
chk() { local f; f=$(P "$1"); [[ -e $f ]] || return; local m; m=$(perm "$f")
  case $2 in
    noow)  o_w "$f" && bad "$1 is world-writable ($m)" ;;
    nogw)  { o_w "$f" || g_w "$f"; } && bad "$1 is group/world-writable ($m)" ;;
    noor)  { o_r "$f" || o_w "$f"; } && bad "$1 is readable by everyone ($m)" ;;
  esac; }
for f in /etc/passwd /etc/group /etc/crontab /etc/hosts /etc/login.defs /etc/ssh/sshd_config /etc/pam.d /etc/sudoers.d /etc/systemd/system /boot/grub/grub.cfg /etc/profile /etc/bash.bashrc /etc/environment /etc/fstab /etc/default/grub; do chk $f nogw; done
for f in /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow- /etc/security/opasswd /root; do chk $f noor; done
[[ -e $(P /etc/shadow) && $(stat -c '%u' "$(P /etc/shadow)") != 0 ]] && bad "/etc/shadow is not owned by root"
for h in $(homes); do [[ $h == / ]] && continue; d=$(P "$h"); u=$(awk -F: -v h="$h" '$6==h{print $3; exit}' "$PW")
  [[ $(stat -c '%u' "$d") != "$u" ]] && bad "Home $h is owned by UID $(stat -c '%u' "$d"), not its user"
  o_w "$d" && bad "Home $h is world-writable ($(perm "$d"))"
  o_r "$d" && echo "$h" >> "$TMP/rhomes"
done
[[ -s $TMP/rhomes ]] && rev "Home folders readable by everyone (750/700 is better): $(tr '\n' ' ' < "$TMP/rhomes")"
if [[ $FAST == 0 ]]; then
  find "$R/" -xdev -type f -perm -0002 ! -path "$R/proc/*" ! -path "$R/sys/*" ! -path "$R/dev/*" ! -path "$R/run/*" ! -path "$R/tmp/*" ! -path "$R/var/tmp/*" ! -path "$R/var/crash/*" 2>/dev/null | rel | lim 20 > "$TMP/ww"
  [[ -s $TMP/ww ]] && { bad "World-writable files (anyone can change them):"; ind < "$TMP/ww"; fix "chmod o-w FILE"; }
  find "$R/" -xdev -type d -perm -0002 ! -perm -1000 ! -path "$R/proc/*" ! -path "$R/sys/*" 2>/dev/null | rel | lim 10 | while read -r d; do bad "World-writable directory without sticky bit: $d"; done
  # tmpfiles.d recreates /tmp and /var/tmp at every boot: a mode without the sticky bit there undoes a manual chmod 1777
  grep -hE '^[[:space:]]*[dDvq][[:space:]]+/(var/)?tmp[[:space:]]+[0-7]+' "$(P /etc/tmpfiles.d)"/*.conf 2>/dev/null | awk '$3 !~ /^1/ {print}' |
    while read -r l; do bad "tmpfiles.d recreates a temp dir without the sticky bit at every boot (use 1777)"; done
  # SUID / SGID
  find "$R/" -xdev -type f \( -perm -4000 -o -perm -2000 \) ! -path "$R/proc/*" ! -path "$R/snap/*" 2>/dev/null | rel | sort > "$TMP/suid"
  GTFO='/(bash|sh|dash|zsh|ksh|csh|tcsh|fish|find|vim?|vim\.[a-z]+|nano|pico|ed|less|more|most|man|awk|gawk|mawk|nawk|sed|perl|perl5[.0-9]*|python[0-9.]*|ruby[0-9.]*|lua[0-9.]*|php[0-9.]*|node|nodejs|tclsh|wish|expect|env|nice|ionice|time|timeout|stdbuf|taskset|xargs|cp|mv|dd|tee|cat|head|tail|tac|nl|cut|sort|uniq|od|xxd|base64|base32|hexdump|strings|tar|zip|unzip|gzip|7z|cpio|rsync|scp|sftp|ssh|nc|ncat|netcat|socat|nmap|wget|curl|openssl|gdb|strace|ltrace|git|make|docker|systemctl|journalctl|chmod|chown|mount|busybox|pkexec_|ip|tcpdump|flock|watch|script|rlwrap|setarch|start-stop-daemon|install|diff|file|date|run-parts|capsh|emacs|view|rview|rvim|choom|nohup)$'
  KNOWN='/(su|sudo|sudoedit|passwd|chsh|chfn|gpasswd|newgrp|mount|umount|fusermount3?|pkexec|ping|ping6|traceroute6\.iputils|chage|expiry|crontab|at|wall|write|ssh-agent|bsd-write|dotlockfile|mlocate|plocate|locate|unix_chkpwd|pam_extrausers_chkpwd|ssh-keysign|dbus-daemon-launch-helper|polkit-agent-helper-1|Xorg\.wrap|snap-confine|pppd|ntfs-3g|vmware-user-suid-wrapper|chrome-sandbox|camel-lock-helper-1\.2|utempter|gnome-pty-helper|lppasswd|mount\.cifs|mount\.nfs|kismet_cap_[a-z_]+|exim4|sendmail|postdrop|postqueue|procmail|lockfile|ssh-agent|screen|uuidd|staprun|ksu|usernetctl|userhelper|newuidmap|newgidmap|spice-client-glib-usb-acl-helper|lxc-user-nic|qemu-bridge-helper|Xorg|X|nvidia-modprobe|mail-lock|mail-unlock|mail-touchlock|cockpit-session|dmcrypt-get-device|seunshare|wireshark|dumpcap|landscape-sysinfo|bwrap|firejail|doas|write\.ul|ssh-keysign|sg)$'
  while read -r f; do
    [[ -z $f ]] && continue; m=$(perm "$R$f")
    if grep -qE "$KNOWN" <<<"$f"; then :
    elif grep -qE "$GTFO" <<<"$f"; then bad "SUID/SGID on a program that gives a root shell: $f ($m)"; fix "chmod u-s,g-s $f"
    else rev "Unusual SUID/SGID file: $f ($m)"; fi
  done < "$TMP/suid"
  [[ -s $TMP/suid ]] && info "SUID/SGID files total: $(wc -l < "$TMP/suid")"
  # file capabilities (live only; extracted images usually lose xattrs)
  if [[ $LIVE == 1 ]] && have getcap; then
    getcap -r / 2>/dev/null | grep -vE '^/(proc|sys)' > "$TMP/caps"
    grep -E 'cap_(setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|chown|fowner|sys_module)' "$TMP/caps" | while read -r l; do bad "Dangerous file capability: $l"; fix "setcap -r FILE"; done
    grep -vE 'cap_(setuid|setgid|sys_admin|dac_override|dac_read_search|sys_ptrace|chown|fowner|sys_module)' "$TMP/caps" | grep -vE '/(ping|mtr-packet|gnome-keyring-daemon|gst-ptp-helper|traceroute6\.iputils|arping|clockdiff|dumpcap|kismet_cap_[a-z_]+|systemd-detect-virt)( |=)' | while read -r l; do rev "File capability: $l"; done
  elif [[ $LIVE == 0 ]]; then info "File capabilities not checked offline (run 'getcap -r / 2>/dev/null' on the live machine)"; fi
  # extra ACLs on system files, and firewall rules outside UFW (live only: extraction drops ACLs)
  if [[ $LIVE == 1 ]] && have getfacl; then getfacl -R -s -p /usr/bin /usr/sbin /etc /root /opt 2>/dev/null | sed -n 's/^# file: //p' | lim 10 | while read -r f; do bad "Extra ACL on $f (getfacl -p $f; remove with setfacl -b $f)"; done; fi
  if [[ $LIVE == 1 ]] && have iptables; then iptables -S 2>/dev/null | grep -E -- '-j (DROP|REJECT)' | grep -v ufw | lim 8 | while read -r l; do rev "iptables rule outside UFW (can block critical services)"; done; fi
  if [[ $LIVE == 0 ]]; then info "File ACLs and iptables rules not checked offline (live: getfacl -R -s -p /usr/bin /etc; iptables -S)"; fi
  # unowned files (offline-safe: compare against the image's own passwd/group)
  find "$R/" -xdev \( -path "$R/proc" -o -path "$R/sys" \) -prune -o -printf '%U %G %p\n' 2>/dev/null |
    awk -v pw="$PW" -v gr="$GR" 'BEGIN{FS=":";while((getline l<pw)>0){split(l,a,":");u[a[3]]=1}while((getline l<gr)>0){split(l,a,":");g[a[3]]=1};FS=" "}
         !($1 in u) || !($2 in g) {sub(/^[^ ]+ [^ ]+ /,""); print}' | rel | lim 10 > "$TMP/unowned"
  [[ -s $TMP/unowned ]] && { rev "Files owned by a deleted user/group (left behind by removed accounts):"; ind < "$TMP/unowned"; }
fi
# media and sensitive files (prohibited files are usually in /home but not always)
MEDIA='\.(mp3|mp4|m4a|m4v|wav|flac|ogg|oga|aac|wma|wmv|avi|mkv|mov|flv|webm|mpg|mpeg|3gp|aiff?|opus|mid|midi)$'
if [[ $FAST == 0 ]]; then
{ find "$R/" -xdev \( -path "$R/proc" -o -path "$R/sys" -o -path "$R/usr/share" -o -path "$R/usr/lib" -o -path "$R/snap" -o -path "$R/var/lib/snapd" -o -path "*/go/src" -o -path "*/go/pkg/mod" -o -path "*/.cargo" -o -path "*/.rustup" \) -prune -o -type f -regextype posix-extended -iregex ".*$MEDIA" -print 2>/dev/null; } | rel | not_owned | grep -vE '/\.cache/|/\.local/share/(Trash|gvfs)' | lim 40 > "$TMP/media"
[[ -s $TMP/media ]] && { bad "Audio/video files not from any package (prohibited media?):"; ind < "$TMP/media"; fix "check README; delete prohibited media (rm FILE)"; } || ok "No stray audio/video files"
else info "Full filesystem media scan skipped (-f)."; fi
find "$(P /home)" "$(P /root)" "$(P /srv)" "$(P /var/www)" "$(P /opt)" -xdev -type f -regextype posix-extended -iregex '.*\.(jpe?g|png|gif|bmp|webp|tiff?)$' ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/.local/share/*' ! -path '*/.local/lib/*' ! -path '*/.icons/*' ! -path '*/.config/*' ! -path '*/node_modules/*' ! -path '*/.npm/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '*/.rustup/*' ! -path '*/.cargo/*' ! -path '*/snap/*' ! -path '*/rbenv/*' ! -path '*/nvm/*' ! -path '*/go/src/*' ! -path '*/go/pkg/mod/*' ! -path '*/.claude/*' ! -path '*/.ccr/*' ! -path '*/wp-content/themes/*' ! -path '*/wp-includes/*' ! -path '*/wp-admin/*' 2>/dev/null | rel | lim 15 > "$TMP/img"
[[ -s $TMP/img ]] && { rev "Image files in home/web/opt dirs (prohibited? or forensics evidence):"; ind < "$TMP/img"; }
find "$(P /home)" "$(P /root)" "$(P /srv)" "$(P /var/www)" "$(P /opt)" "$(P /tmp)" -xdev -type f ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/.local/share/*' ! -path '*/.local/lib/*' ! -path '*/.icons/*' ! -path '*/.config/*' ! -path '*/node_modules/*' ! -path '*/.npm/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '*/.rustup/*' ! -path '*/.cargo/*' ! -path '*/snap/*' ! -path '*/rbenv/*' ! -path '*/nvm/*' ! -path '*/go/src/*' ! -path '*/go/pkg/mod/*' ! -path '*/.claude/*' ! -path '*/.ccr/*' -regextype posix-extended -iregex '.*/[^/]*(passwords?|passwd|pwds?|creds?|credentials|secrets?|wallet)[^/]*\.(txt|csv|xlsx?|ods|docx?|odt|json|bak|old)$|.*\.(kdbx|kdb|ppk|pcap|pcapng|cap)$' 2>/dev/null | rel | lim 15 > "$TMP/sens"
find "$(P /home)" "$(P /root)" "$(P /srv)" "$(P /var/www)" "$(P /opt)" "$(P /tmp)" -xdev -type f -size -64k ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/.local/share/*' ! -path '*/.local/lib/*' ! -path '*/.icons/*' ! -path '*/.config/*' ! -path '*/node_modules/*' ! -path '*/.npm/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '*/.rustup/*' ! -path '*/.cargo/*' ! -path '*/snap/*' ! -path '*/rbenv/*' ! -path '*/nvm/*' ! -path '*/go/src/*' ! -path '*/go/pkg/mod/*' ! -path '*/.claude/*' ! -path '*/.ccr/*' -print0 2>/dev/null | xargs -r -0 grep -l -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' 2>/dev/null | rel | lim 10 >> "$TMP/sens"
find "$(P /srv)" "$(P /var/www)" "$(P /home)" "$(P /opt)" "$(P /tmp)" -xdev -type f -size -5120k ! -path '*/.cache/*' ! -path '*/.mozilla/*' ! -path '*/snap/*' ! -path '*/node_modules/*' ! -path '*/vendor/*' -print0 2>/dev/null |
  xargs -r -0 grep -laiE 'social.?security|credit.?card.?(number|num|no)|\bssn\b|(^|[^0-9-])[0-9]{3}-[0-9]{2}-[0-9]{4}([^0-9-]|$)' -- 2>/dev/null | grep -vxF "$SELF" |
  while IFS= read -r f; do [[ $f == /* ]] || continue; case $(file -b --mime-type "$f" 2>/dev/null) in image/*|audio/*|video/*) ;; *) printf '%s\n' "$f" ;; esac; done |   # 'ssn' turns up by chance inside compressed pictures
  rel | lim 8 >> "$TMP/sens.pii"
[[ -s $TMP/sens.pii ]] && { rev "Files that look like personal data (SSNs, card numbers) - PII on a share or web root?:"; ind < "$TMP/sens.pii"; }
[[ -s $TMP/sens ]] && { rev "Possibly sensitive files (plaintext passwords, keys, captures):"; ind < "$TMP/sens"; }

# Firefox: settings image makers love to turn off (safe browsing, pop-up blocker, add-on warnings)
while IFS= read -r -d '' pf; do
  r=${pf#"$R"}
  grep -oE 'user_pref\("(browser\.safebrowsing\.(malware|phishing|downloads)\.enabled|dom\.disable_open_during_load|xpinstall\.whitelist\.required|browser\.safebrowsing\.downloads\.remote\.block_(potentially_unwanted|uncommon))", false\)' "$pf" | sed -E 's/user_pref\("([^"]+)".*/\1/' | sort -u | while read -r k; do
    case $k in *malware*|*phishing*|*downloads.enabled|*open_during_load*) bad "Firefox: $k = false in $r" ;; *) rev "Firefox: $k = false in $r" ;; esac; done
  grep -qE 'user_pref\("security\.OCSP\.enabled", 0\)' "$pf" && rev "Firefox: security.OCSP.enabled = 0 (certificate revocation checks off) in $r"
done < <(find /home /root -xdev -type f \( -path '*/.mozilla/firefox/*/prefs.js' -o -path '*/.mozilla/firefox/*/user.js' \) -print0 2>/dev/null)
for pol in "$(P /etc/firefox/policies/policies.json)" "$(P /usr/lib/firefox/distribution/policies.json)" "$(P /usr/lib/firefox-esr/distribution/policies.json)"; do [[ -f $pol ]] && info "Firefox enterprise policy file: ${pol#"$R"} (read it)"; done

# ============================================================================
hdr "CRITICAL SERVICE CONFIGURATION (only what is installed)"
# ============================================================================
cfgv() { grep -Evh '^[[:space:]]*(#|;|$)' "$@" 2>/dev/null | tr -d '\r'; }   # -h: no filename prefixes with -r
pkg_any() { [[ $DPKG == 0 ]] && return 0; local p; for p in "$@"; do installed "$p" && return 0; done; return 1; }
ipath() { local f=$1 t n=0; while [[ -L $f && $n -lt 10 ]]; do t=$(readlink "$f"); if [[ $t == /* ]]; then f=$R$t; else f=$(dirname "$f")/$t; fi; n=$((n+1)); done; printf '%s' "$f"; }   # follow links inside the image
if [[ -d $(P /etc/apache2) ]] && pkg_any apache2; then
  A=$(cfgv "$(P /etc/apache2)"/apache2.conf "$(P /etc/apache2)"/conf-enabled/*.conf "$(P /etc/apache2)"/sites-enabled/*)
  grep -qiE '^[[:space:]]*ServerTokens[[:space:]]+Prod' <<<"$A" || rev "Apache: ServerTokens is not Prod"
  grep -qiE '^[[:space:]]*ServerSignature[[:space:]]+Off' <<<"$A" || rev "Apache: ServerSignature is not Off"
  grep -qiE '^[[:space:]]*TraceEnable[[:space:]]+Off' <<<"$A" || rev "Apache: TraceEnable is not Off"
  grep -iE '^[[:space:]]*Options[[:space:]].*([^-]|^)\bIndexes' <<<"$A" | grep -v -- '-Indexes' | head -3 | while read -r l; do rev "Apache directory listing enabled"; done
  for m in status info userdir autoindex cgi cgid dav dav_fs include proxy; do [[ -e $(P /etc/apache2/mods-enabled/$m.load) ]] && rev "Apache module enabled: $m (needed?)"; done
  find "$(P /var/www)" -xdev \( -user 33 -o -group 33 -perm -g+w \) -type f 2>/dev/null | rel | lim 5 | while read -r f; do rev "Web file writable by www-data: $f"; done
  find "$(P /var/www)" -name .htaccess 2>/dev/null | rel | while read -r f; do info "Has .htaccess: $f"; done
fi
if [[ -d $(P /etc/nginx) ]] && pkg_any nginx nginx-core nginx-full nginx-light; then
  NF=("$(P /etc/nginx)"/nginx.conf "$(P /etc/nginx)"/conf.d/*.conf); for f in "$(P /etc/nginx)"/sites-enabled/*; do NF+=("$(ipath "$f")"); done
  N=$(cfgv "${NF[@]}")
  grep -qE 'server_tokens[[:space:]]+off' <<<"$N" || rev "nginx: server_tokens is not off"
  grep -qE 'autoindex[[:space:]]+on' <<<"$N" && bad "nginx: autoindex on (directory listing)"
  grep -qE '^[[:space:]]*user[[:space:]]+root[[:space:]]*;' <<<"$N" && bad "nginx: worker processes run as root (user root;) - use www-data"
  grep -qE 'access_log[[:space:]]+off' <<<"$N" && rev "nginx: access_log off (requests are not recorded)"
  grep -qE 'ssl_protocols[^;]*TLSv1(\.1)?[[:space:];]' <<<"$N" && bad "nginx: ssl_protocols allows TLSv1/TLSv1.1 (keep TLSv1.2 TLSv1.3)"
  # off-by-slash: 'location /static {' (no trailing slash) + 'alias /dir/static/;' lets /static../ reach the parent folder
  awk '/^[[:space:]]*location[[:space:]]+\/[^[:space:]{]*[^\/[:space:]{][[:space:]]*\{/ {loc=$2; inloc=1; next}
       inloc && /alias[[:space:]]+[^;]*\/[[:space:]]*;/ {gsub(/^[[:space:]]+/,""); print "location " loc " -> " $0}
       /\}/ {inloc=0}' <<<"$N" | while read -r l; do bad "nginx: alias path traversal (location has no trailing slash, alias has one)"; done
fi
if [[ -d $(P /etc/docker) ]] || pkg_any docker.io docker-ce containerd.io docker-compose-plugin; then
  dj=$(P /etc/docker/daemon.json)
  if [[ -f $dj ]]; then
    grep -qE '"insecure-registries"[[:space:]]*:[[:space:]]*\[[[:space:]]*"' "$dj" && bad "Docker trusts insecure (unverified) registries in /etc/docker/daemon.json"
    grep -qE '"tcp://' "$dj" && ! grep -qE '"tlsverify"[[:space:]]*:[[:space:]]*true' "$dj" && bad "Docker API exposed over TCP without TLS (${dj#"$R"}) - anyone who reaches it is root"
  fi
  find "$(P /opt)" "$(P /srv)" "$(P /home)" "$(P /root)" "$(P /var/www)" -maxdepth 4 -type f \( -name 'docker-compose*.y*ml' -o -name 'compose*.y*ml' \) 2>/dev/null | while read -r cf; do r=${cf#"$R"}
    grep -nE '^[[:space:]]*privileged:[[:space:]]*true' "$cf" | while read -r l; do bad "Container runs privileged (full host access): $r:${l%%:*}"; done
    grep -nE 'docker\.sock' "$cf" | while read -r l; do bad "Docker socket mounted into a container (= root on the host): $r:${l%%:*}"; done
    awk '/^[[:space:]]*cap_add:[[:space:]]*\[/ { if ($0 ~ /SYS_ADMIN|ALL|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH/) print NR":"$0; next }
         /^[[:space:]]*cap_add:/ {c=1; next} c && /^[[:space:]]*-/ { if ($0 ~ /SYS_ADMIN|ALL|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH/) print NR":"$0; next } {c=0}' "$cf" |
      while read -r l; do bad "Dangerous capability added to a container: $r:${l%%:*}"; done
    grep -nE '^[[:space:]]*(pid|ipc|network_mode|userns_mode):[[:space:]]*"?host"?' "$cf" | while read -r l; do bad "Container shares a host namespace: $r:${l%%:*}"; done
    grep -nE '^[[:space:]]*-[[:space:]]*"?/:' "$cf" | while read -r l; do bad "Host root filesystem mounted into a container: $r:${l%%:*}"; done
    grep -oE '^[[:space:]]*image:[[:space:]]*[^[:space:]]+' "$cf" | awk '{print $2}' | tr -d '"'"'"'' | grep -E '^[^/]*[.:][^/]*/' |
      grep -vE '^(docker\.io|registry-1\.docker\.io|ghcr\.io|quay\.io|mcr\.microsoft\.com|public\.ecr\.aws|gcr\.io)/' | while read -r i; do rev "Container image from an unusual registry: review $r"; done
  done
  for dc in "$(P /root)"/.docker/config.json "$(P /home)"/*/.docker/config.json; do
    [[ -f $dc ]] && grep -qE '"auth"[[:space:]]*:' "$dc" && rev "Docker registry login stored in ${dc#"$R"} (base64, not encrypted) - docker logout"; done
fi
for ini in "$(P /etc/php)"/*/*/php.ini; do r=${ini#"$R"}; [[ $r == */cli/* ]] && continue
  I=$(cfgv "$ini"); iv() { awk -F= -v k="$1" '{gsub(/[[:space:]]/,"",$1)} $1==k{gsub(/^[[:space:]]+|[[:space:]]+$/,"",$2);v=$2} END{print tolower(v)}' <<<"$I"; }
  [[ $(iv expose_php) == on ]] && rev "$r: expose_php On"
  [[ $(iv allow_url_include) == on ]] && bad "$r: allow_url_include On (remote code inclusion)"
  [[ $(iv allow_url_fopen) == on ]] && rev "$r: allow_url_fopen On"
  [[ $(iv display_errors) == on ]] && rev "$r: display_errors On"
  [[ -z $(iv disable_functions) ]] && rev "$r: disable_functions is empty (exec,shell_exec,system,passthru,...)"
done
if [[ -d $(P /etc/mysql) ]] && pkg_any mysql-server mysql-server-8.0 mariadb-server mariadb-server-10.3 mariadb-server-10.5 mariadb-server-10.6 mariadb-server-10.11 default-mysql-server; then
  M=$(cfgv -r "$(P /etc/mysql)")
  grep -qiE 'skip[-_]grant[-_]tables' <<<"$M" && bad "MySQL/MariaDB: skip-grant-tables (NO authentication!) in $(grep -rliE 'skip[-_]grant[-_]tables' "$(P /etc/mysql)" | rel | tr '\n' ' ')"
  grep -qiE 'local[-_]infile[[:space:]]*=[[:space:]]*(1|on)' <<<"$M" && bad "MySQL: local_infile enabled"
  b=$(grep -iE '^[[:space:]]*bind[-_]address' <<<"$M" | tail -1); [[ -z $b || $b == *0.0.0.0* || $b == *'*'* ]] && rev "MySQL: bind-address absent or wildcard (127.0.0.1 unless remote access is required)"
  grep -qiE 'secure[-_]file[-_]priv[[:space:]]*=[[:space:]]*("")?[[:space:]]*$' <<<"$M" && rev "MySQL: secure_file_priv is empty"
  info "MySQL: review accounts locally for anonymous access, empty authentication or remote root. No database connection attempted."

fi
for f in "$(P /etc/postgresql)"/*/main/pg_hba.conf; do nocomment "$f" | awk '$NF=="trust" || $(NF-1)=="trust"' | while read -r l; do bad "PostgreSQL trust (no password) in ${f#"$R"} (entry omitted)"; done; done
for f in "$(P /etc/postgresql)"/*/main/postgresql.conf; do nocomment "$f" | grep -E "listen_addresses[[:space:]]*=[[:space:]]*'\*'" >/dev/null && rev "PostgreSQL listens on all addresses: ${f#"$R"}"; done
if [[ -f $(P /etc/samba/smb.conf) ]] && pkg_any samba; then
  S=$(cfgv "$(P /etc/samba/smb.conf)")
  grep -iE '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*yes' <<<"$S" >/dev/null && bad "Samba: guest/public share access"
  grep -iE '^[[:space:]]*null passwords[[:space:]]*=[[:space:]]*yes' <<<"$S" >/dev/null && bad "Samba: null passwords = yes"
  grep -iE '^[[:space:]]*usershare allow guests[[:space:]]*=[[:space:]]*yes' <<<"$S" >/dev/null && rev "Samba: usershare allow guests = yes"
  grep -iE '^[[:space:]]*(server )?min protocol[[:space:]]*=[[:space:]]*(NT1|LANMAN|CORE)' <<<"$S" >/dev/null && bad "Samba: SMB1 allowed (min protocol NT1)"
  grep -iE '^[[:space:]]*(ntlm auth|lanman auth)[[:space:]]*=[[:space:]]*yes' <<<"$S" >/dev/null && rev "Samba: NTLMv1/LANMAN auth enabled"
  grep -iE '^[[:space:]]*restrict anonymous[[:space:]]*=[[:space:]]*0' <<<"$S" >/dev/null && rev "Samba: restrict anonymous = 0"
  grep -iE '^[[:space:]]*(server )?smb encrypt[[:space:]]*=[[:space:]]*(off|disabled|no)' <<<"$S" >/dev/null && rev "Samba: encryption disabled"
  grep -iE '^[[:space:]]*path[[:space:]]*=[[:space:]]*/(etc|root|)?[[:space:]]*$' <<<"$S" | while read -r l; do bad "Samba share exposes a system path: $l"; done
  info "Samba users live: sudo pdbedit -L  (remove unauthorized: smbpasswd -x NAME)"
fi
if [[ -f $(P /etc/vsftpd.conf) ]] && pkg_any vsftpd; then
  V=$(cfgv "$(P /etc/vsftpd.conf)"); vv() { awk -F= -v k="$1" '$1==k{v=$2} END{print toupper(v)}' <<<"$V"; }
  [[ $(vv anonymous_enable) == YES ]] && bad "vsftpd: anonymous_enable=YES"
  [[ $(vv anon_upload_enable) == YES ]] && bad "vsftpd: anon_upload_enable=YES"
  [[ $(vv anon_mkdir_write_enable) == YES ]] && bad "vsftpd: anon_mkdir_write_enable=YES"
  [[ $(vv chroot_local_user) == YES ]] || rev "vsftpd: chroot_local_user is not YES"
  [[ $(vv ssl_enable) == YES ]] || rev "vsftpd: ssl_enable is not YES (plaintext passwords)"
  [[ $(vv write_enable) == YES ]] && info "vsftpd: write_enable=YES (required by README?)"
  [[ $(vv allow_anon_ssl) == YES ]] && bad "vsftpd: allow_anon_ssl=YES"
  [[ $(vv local_enable) == NO ]] && rev "vsftpd: local_enable=NO (local users can't log in; usually want YES)"
  [[ $(vv chroot_list_enable) == YES && -s $(P /etc/vsftpd.chroot_list) ]] && rev "vsftpd: users EXEMPT from chroot in /etc/vsftpd.chroot_list (review the list)"
  [[ -z $(vv ftpd_banner) ]] && rev "vsftpd: no ftpd_banner (default banner reveals the software)"
  mn=$(vv pasv_min_port); mx=$(vv pasv_max_port); [[ ! $mn =~ ^[0-9]{1,5}$ || ! $mx =~ ^[0-9]{1,5}$ || 10#$mx -lt 10#$mn || $((10#$mx-10#$mn)) -gt 1000 ]] && rev "vsftpd: passive port range is wide, invalid or absent (e.g. 50000-50100)"
  info "vsftpd: after editing, run 'systemctl restart vsftpd && systemctl status vsftpd' - one misspelled option and vsftpd refuses to start"
fi
if [[ -d $(P /etc/proftpd) ]] && pkg_any proftpd-basic proftpd-core; then
  Pf=$(cfgv -r "$(P /etc/proftpd)")
  grep -qiE '^[[:space:]]*<Anonymous' <<<"$Pf" && bad "ProFTPD: <Anonymous> block enabled"
  grep -qiE '^[[:space:]]*RootLogin[[:space:]]+on' <<<"$Pf" && bad "ProFTPD: RootLogin on"
fi
[[ -f $(P /etc/pure-ftpd/conf/NoAnonymous) && $(tr -d '[:space:]' < "$(P /etc/pure-ftpd/conf/NoAnonymous)") != yes ]] && bad "Pure-FTPd: anonymous allowed"
if [[ -f $(P /etc/postfix/main.cf) ]] && pkg_any postfix; then
  PF=$(cfgv "$(P /etc/postfix/main.cf)")
  grep -qE '^mynetworks[[:space:]]*=.*0\.0\.0\.0/0' <<<"$PF" && bad "Postfix: mynetworks 0.0.0.0/0 (open relay)"
  grep -qE '^disable_vrfy_command[[:space:]]*=[[:space:]]*yes' <<<"$PF" || rev "Postfix: disable_vrfy_command not yes"
  grep -qE '^smtpd_relay_restrictions.*permit[[:space:]]*$' <<<"$PF" && rev "Postfix: relay restrictions end in 'permit'"
fi
if [[ -d $(P /etc/dovecot) ]] && pkg_any dovecot-core; then
  D=$(cfgv -r "$(P /etc/dovecot)")
  grep -qiE 'disable_plaintext_auth[[:space:]]*=[[:space:]]*no|auth_allow_cleartext[[:space:]]*=[[:space:]]*yes' <<<"$D" && bad "Dovecot: plaintext auth allowed"
  grep -qiE '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*no' <<<"$D" && bad "Dovecot: ssl = no"
  grep -qiE '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*yes' <<<"$D" && rev "Dovecot: ssl = yes (still allows plaintext; ssl = required forces encryption)"
  grep -qiE '^[[:space:]]*auth_debug_passwords[[:space:]]*=[[:space:]]*yes' <<<"$D" && bad "Dovecot: auth_debug_passwords = yes (logs plaintext passwords)"
  grep -qiE '^[[:space:]]*auth_verbose_passwords[[:space:]]*=[[:space:]]*(yes|plain|sha1)' <<<"$D" && rev "Dovecot: auth_verbose_passwords logs password data"
fi
if [[ -d $(P /etc/bind) ]] && pkg_any bind9; then
  B=$(cfgv -r "$(P /etc/bind)")
  grep -qE 'allow-transfer[[:space:]]*\{[[:space:]]*any' <<<"$B" && bad "BIND: zone transfers allowed to anyone"
  grep -qE 'version[[:space:]]+' <<<"$B" || rev "BIND: version string not hidden (version \"none\";)"
fi
[[ -f $(P /etc/redis/redis.conf) ]] && { nocomment "$(P /etc/redis/redis.conf)" | grep -qE '^protected-mode[[:space:]]+no' && bad "Redis: protected-mode no"; nocomment "$(P /etc/redis/redis.conf)" | grep -qE '^requirepass' || rev "Redis: no requirepass"; }
f=$(P /etc/elasticsearch/elasticsearch.yml)
if [[ -f $f ]]; then
  grep -qE '^xpack\.security\.enabled:[[:space:]]*false' "$f" && bad "Elasticsearch: xpack.security.enabled false (no login needed)"
  grep -qE '^network\.host:[[:space:]]*"?(0\.0\.0\.0|_site_|_global_)' "$f" && rev "Elasticsearch listens on all interfaces (network.host 0.0.0.0) - localhost is enough when Kibana/Logstash run on the same box"
  grep -qE '^xpack\.security\.http\.ssl\.enabled:[[:space:]]*true' "$f" || rev "Elasticsearch HTTP is not encrypted (xpack.security.http.ssl.enabled not true) - passwords cross the network in clear text"
  grep -qE '^action\.destructive_requires_name:[[:space:]]*false' "$f" && rev "Elasticsearch: action.destructive_requires_name false - one wildcard request can delete every index (set true)"
fi
f=$(P /etc/kibana/kibana.yml)
[[ -f $f ]] && grep -qE '^server\.host:[[:space:]]*"?(0\.0\.0\.0|::)"?[[:space:]]*$' "$f" && rev "Kibana listens on all interfaces (server.host 0.0.0.0) - use localhost when a proxy such as nginx fronts it"
for f in "$(P /etc/logstash/conf.d)"/*.conf; do
  grep -qE '^[[:space:]]*password[[:space:]]*=>' "$f" && info "Logstash pipeline stores a password in plain text: ${f#"$R"} (forensics questions ask for these; the user is on the 'user =>' line)"
done
for rc in "$(P /var/www/html/config/config.inc.php)" "$(P /etc/roundcube/config.inc.php)" "$(P /var/lib/roundcube/config/config.inc.php)"; do
  [[ -f $rc ]] || continue; RC=$(cfgv "$rc"); rd=$(dirname "$(dirname "$rc")")
  grep -qE "enable_installer'\][[:space:]]*=[[:space:]]*true" <<<"$RC" && bad "Roundcube: enable_installer = true (${rc#"$R"})"
  [[ -d $rd/installer ]] && bad "Roundcube installer folder is still present: ${rd#"$R"}/installer (delete it)"
  grep -qE "db_dsnw'\].*mode=0?[0-7][0-7][2367]" <<<"$RC" && bad "Roundcube: database opened world-writable (db_dsnw mode=...)"
  h=$(grep -oE "imap_host'\][[:space:]]*=[[:space:]]*'[^']*'" <<<"$RC" | cut -d"'" -f3); [[ -n $h && $h != ssl://* && $h != tls://* ]] && rev "Roundcube: imap_host is not encrypted (use ssl://localhost:993 or tls://localhost:143)"
done
[[ -f $(P /etc/docker/daemon.json) ]] && grep -qE 'tcp://(0\.0\.0\.0)?:?2375' "$(P /etc/docker/daemon.json)" && bad "Docker API exposed without TLS on 2375"
find "$(P /var/www)" "$(P /srv)" "$(P /usr/share/wordpress)" -name wp-config.php 2>/dev/null | while read -r f; do o_r "$f" && rev "${f#"$R"} is world-readable (contains the DB password)"; grep -qE "WP_DEBUG'?,[[:space:]]*true" "$f" && rev "${f#"$R"}: WP_DEBUG true"; done

# ============================================================================
hdr "SUMMARY"
# ============================================================================
NBAD=$(grep -c '^\[!!\]' "$TMP/rep"); NREV=$(grep -c '^\[??\]' "$TMP/rep")
out "${C_R}[!!] likely vulnerabilities: $NBAD${C_0}   ${C_Y}[??] to review: $NREV${C_0}" "[!!] likely vulnerabilities: $NBAD   [??] to review: $NREV"

info "Order of work: README -> forensics -> users/admins -> updates (start early) -> this list -> re-run this script."
info "Never 'fix' a critical service by removing it. After every change to a service, restart it and confirm it still works."
# Publish only after the report is complete. A same-filesystem hard link cannot
# truncate an existing target or follow its final symlink, even if it just appeared.
PUBLISH=$(mktemp -- "$REPORT_DIR/.cp-audit.XXXXXXXXXX") || die 'Cannot stage report.'
LC_ALL=C tr -cd '\11\12\40-\176' < "$TMP/rep" > "$PUBLISH" || die 'Report write failed.'
ln -T -- "$PUBLISH" "$REPORT" || die 'Report creation failed. Choose a new name on a filesystem supporting hard links.'
printf 'Report saved to %s\n' "$REPORT"
exit 0
END_OF_LOCAL_CP_PLAYBOOK
    TMP=$dir ROOT= SELECT_README= DISABLE_README=0 CP_BSD=0 MANUAL_FIELDS=
    for arg do
        case "$arg" in
          -h) DISABLE_README=1 ;;
          -u*) MANUAL_FIELDS="$MANUAL_FIELDS users" ;;
          -a*) MANUAL_FIELDS="$MANUAL_FIELDS admins" ;;
          -c*) MANUAL_FIELDS="$MANUAL_FIELDS services" ;;
        esac
    done
    if scenario_scan; then
        if [ -f "$SC/users" ] && { [ -f "$SC/admins" ] || [ "$MANUAL_FIELDS" != "${MANUAL_FIELDS%admins*}" ]; }; then set -- "$@" -u "$SC/users"; fi
        if [ -f "$SC/admins" ]; then set -- "$@" -a "$SC/admins"; fi
        if [ -s "$SC/services" ]; then set -- "$@" -c "$(paste -sd, "$SC/services")"; fi
    fi
    /usr/bin/env -i CP_SCENARIO="$dir/scenario/notes" PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /bin/bash --noprofile --norc "$dir/playbook.sh" "$@"
    exit $?
fi
#!/bin/sh
# CP Audit 1.4. FreeBSD edition for isolated practice systems.
# Uses /bin/sh and FreeBSD base utilities. No installer or external runtime.
PATH=/bin:/usr/bin:/sbin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH ENV BASH_ENV AWKPATH AWKLIBPATH TMPDIR
umask 077
set -o pipefail

die() { printf 'cp-audit: %s\n' "$*" >&2; exit 2; }
usage() {
    cat <<HELP
CP Audit 1.4   |   native FreeBSD   |   practice only
  sh "${0##*/}" [--all] [--json FILE] [--compare FILE]
  sh "${0##*/}" --apply [--kernel]
  sh "${0##*/}" --undo RUN_ID

  --harden [--preview]   Run the integrated hardener (see --harden --help)
  --readme /PATH         Select one local document, absolute path within the guest
  --no-readme            Disable automatic scenario discovery
  --audit                Report only, the default
  -f, --fast             Skip extended disk and package integrity scans
  --all                  Print all observations
  -u, --users FILE       Ordinary users from the image README
  -a, --admins FILE      Authorized wheel members
  -g, --group G=A,B      Expected group members, repeatable
  -c, --critical A,B     Required services, for example sshd,nginx
  --json FILE            Create a private pre-change JSON report
  --compare FILE         Compare to a native report from the same profile
  -n                     Plain output (already the default)
  -o FILE                Also create a private pre-change text report
  -r, --root DIR         Inspect a static read-only FreeBSD mount
  --apply                Tighten listed modes and verify, as root
  --kernel               Also set listed runtime values until reboot
  --undo RUN_ID          Undo verified changes that still match
Read the README and preserve evidence before applying changes.
HELP
}
[ "$(uname -s)" = FreeBSD ] || die 'Use this edition in FreeBSD. For Linux use cp-audit.sh.'
TAB=$(printf '\t')
AUTO=no ROOT= LIVE=1 FAST=0 ALL=0 ACTION= KERNEL=0 RUN_ID= USERS= ADMINS= CRITICAL= REPORT= BEFORE= TEXT= LOCK=
base=/tmp
if [ "$(id -u)" = 0 ] && [ -d /root ] && [ ! -L /root ] &&
    stat -f '%u %Op' /root | grep -Eq '^0 40[57][051][051]$'; then
    base=/root
elif ! stat -f '%u %Op' /tmp | grep -Eq '^0 41[0-7]{3}$'; then
    die 'Cannot create trusted scratch space. Verify /root or sticky /tmp.'
fi
TMP=$(mktemp -d "$base"/cp-audit.XXXXXXXXXX) || die 'Private scratch directory unavailable'
cleanup() {
    if [ -n "$LOCK" ]; then rmdir -- "$LOCK"; fi
    case "$TMP" in /root/cp-audit.??????????|/tmp/cp-audit.??????????) rm -rf -- "$TMP" ;; esac
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
TMPDIR=$TMP
export TMPDIR
GROUPS_FILE=$TMP/groups
for f in groups rows cfg modes kernels; do : > "$TMP/$f" || die 'Could not prepare scratch files'; done

action() {
    [ -z "$ACTION" ] || die 'Select only one of --audit, --apply, --undo'
    ACTION=$1
}
clean_path() {
    case "$1" in *[![:print:]]*|'') return 1 ;; *) return 0 ;; esac
}
# Do not follow an image link outside the offline root, even through a parent.
safe_path() {
    local cur rest item
    case "$1" in /*) ;; *) return 1 ;; esac
    clean_path "$1" || return 1
    cur=$ROOT
    rest=${1#/}
    while [ -n "$rest" ]; do
        item=${rest%%/*}
        case "$item" in .|..|'') return 1 ;; esac
        cur="$cur/$item"
        [ ! -L "$cur" ] || return 1
        case "$rest" in */*) rest=${rest#*/} ;; *) break ;; esac
    done
    return 0
}
safe_file() { safe_path "$1" && [ -f "$ROOT$1" ] && [ -r "$ROOT$1" ]; }
safe_dir() { safe_path "$1" && [ -d "$ROOT$1" ]; }

note() {
    # Never print line breaks or terminal escapes from the image.
    case "$3$4" in
        *[![:print:]]*) printf '%s\t%s\t' "$1" "$2" >> "$TMP/rows"
            printf '%s' "$3" | tr -c '[:print:]' '?' >> "$TMP/rows"
            printf '\t' >> "$TMP/rows"
            printf '%s' "$4" | tr -c '[:print:]' '?' >> "$TMP/rows"
            printf '\n' >> "$TMP/rows" ;;
        *) printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$TMP/rows" ;;
    esac
}
rows() {
    awk -F '\t' 'BEGIN{OFS="\t"}
       NF==4 && $1~/^(HIGH|FIX|REVIEW|SKIP|INFO)$/ && $2~/^[A-Z_0-9]+$/ {
         gsub(/[^ -~]/,"?",$3);gsub(/[^ -~]/,"?",$4);print $1,$2,$3,$4
       }' >> "$TMP/rows"
}
record() {
    case "$1" in
        */master.passwd|*/shadow|*/spwd.db|*/ssh_host_*_key|*/authorized_keys*|*/.ssh/*) return 0 ;;
        /etc/*|/usr/local/etc/*|/var/cron/*|/boot/*) clean_path "$1" && printf '%s\n' "$1" >> "$TMP/cfg" ;;
    esac
    return 0
}
read_names() {
    [ -f "$1" ] && [ -r "$1" ] || die 'Cannot read name list'
    awk 'NR==1{sub(/^\357\273\277/,"")}
         {sub(/#.*/,"");gsub(/[,\r]/," ")
          for(i=1;i<=NF;i++){
             if($i !~ /^[a-zA-Z_][a-zA-Z0-9_.-]*[$]?$/ || length($i)>64) exit 1
             print $i
          }}' < "$1" | sort -u > "$2" || die 'Invalid name in account list'
}
one_group() {
    printf '%s\n' "$1" | awk -F= '
        function valid(n){return n~/^[A-Za-z_][A-Za-z0-9_.-]*[$]?$/ && length(n)<=64}
        NF!=2 || !valid($1){exit 1}
        {c=split($2,a,",");for(i=1;i<=c;i++)if(!valid(a[i]))exit 1;print}
    ' >> "$GROUPS_FILE" || die 'Invalid group list. Expected group=user,user'
}
SELECT_README= DISABLE_README=0 MANUAL_FIELDS= CP_BSD=1
while [ $# -gt 0 ]; do
    opt=$1; shift
    case "$opt" in
        --help|-h) usage; exit 0 ;;
        --version) echo '1.4 (native FreeBSD)'; exit 0 ;;
        --all) ALL=1 ;;
        --no-readme) DISABLE_README=1 ;;
        --readme)
            [ $# -gt 0 ] && clean_path "$1" || die 'Expected a local README path'
            case "$1" in /*) SELECT_README=$1 ;; *) die 'Use an absolute README path inside the guest' ;; esac
            shift ;;
        -n) : ;;
        --fast|-f|-fn|-nf) FAST=1 ;;
        --kernel) KERNEL=1 ;;
        --audit) action audit ;;
        --auto-fix) action apply; AUTO=apply; KERNEL=1 ;;
        --auto-plan) action audit; AUTO=preview ;;
        --apply) action apply ;;
        -u|--users|-a|--admins|-g|--group|-c|--critical|-o|-r|--root|--json|--compare|--undo)
            [ $# -gt 0 ] && clean_path "$1" || die "Expected a value for $opt"
            case "$opt" in
                -u|--users) USERS=$TMP/users; read_names "$1" "$USERS" ;;
                -a|--admins) ADMINS=$TMP/admins; read_names "$1" "$ADMINS" ;;
                -g|--group) one_group "$1" ;;
                -c|--critical)
                    MANUAL_FIELDS="services"
                    CRITICAL=$(printf '%s\n' "$1" | awk -F, '{
                      for(i=1;i<=NF;i++){
                        gsub(/^[ ]+|[ ]+$/,"",$i)
                        if($i !~ /^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$/ || length($i)>80)exit 1
                        printf "%s%s",(i>1?",":""),$i
                      }}') || die 'Invalid service name' ;;
                --undo) action undo; RUN_ID=$1 ;;
                -o) TEXT=$1 ;;
                -r|--root)
                    [ "$LIVE" -eq 1 ] && [ -d "$1" ] || die 'Expected one accessible offline directory'
                    ROOT=$(realpath -- "$1") || die 'Cannot resolve offline path'
                    [ "$ROOT" != / ] && clean_path "$ROOT" || die 'Choose a mounted image directory'
                    LIVE=0 ;;
                --json) REPORT=$1 ;;
                --compare) BEFORE=$1 ;;
            esac
            shift ;;
        *) die 'Unknown option. Run with --help.' ;;
    esac
done
[ -z "$SELECT_README" ] || [ "$DISABLE_README" = 0 ] || die 'Select --readme or --no-readme'
ACTION=${ACTION:-audit}
[ "$KERNEL" -eq 0 ] || [ "$ACTION" = apply ] || die '--kernel requires --apply'
[ "$LIVE" -eq 1 ] || [ "$ACTION" = audit ] || die 'Offline images are read-only'
[ "$ACTION" != undo ] || [ -z "$REPORT$BEFORE$TEXT" ] || die 'Run a separate audit after --undo'
if [ "$LIVE" -eq 0 ]; then
    safe_file /etc/passwd && { safe_path /etc/master.passwd && [ -f "$ROOT/etc/master.passwd" ] || safe_file /bin/freebsd-version; } ||
        die 'Expected a FreeBSD root with local account files'
    SYSTEM='FreeBSD (offline)'
else
    SYSTEM="FreeBSD $(uname -r)"
    if [ "$(id -u)" != 0 ]; then
        [ "$ACTION" = audit ] || die 'Changes require a root console inside the practice guest'
        note SKIP PRIVILEGES system 'Partial audit. Run as root for protected files.'
    fi
fi
if [ -n "$BEFORE" ]; then
    [ -f "$BEFORE" ] && [ -r "$BEFORE" ] || die 'Cannot read the previous report'
    BEFORE=$(realpath -- "$BEFORE") || die 'Invalid comparison path'
fi
destination() {
    local parent
    [ ! -e "$1" ] && [ ! -L "$1" ] || die 'Report path exists. Choose a new filename.'
    parent=$(realpath -- "$(dirname -- "$1")") || die 'Report directory unavailable'
    [ -d "$parent" ] && clean_path "$parent" && [ -n "${1##*/}" ] || die 'Invalid report destination'
    if [ "$LIVE" -eq 0 ]; then
        case "$parent/" in "$ROOT/"*) die 'Keep the report outside the image' ;; esac
    fi
    printf '%s/%s\n' "$parent" "${1##*/}"
}
if [ -n "$REPORT" ]; then REPORT=$(destination "$REPORT") || exit 2; fi
if [ -n "$TEXT" ]; then TEXT=$(destination "$TEXT") || exit 2; fi
[ -z "$TEXT" ] || [ "$TEXT" != "$REPORT" ] || die 'Choose different text and JSON paths'

load_scenario() {
    [ -z "$USERS" ] || MANUAL_FIELDS="$MANUAL_FIELDS users"
    [ -z "$ADMINS" ] || MANUAL_FIELDS="$MANUAL_FIELDS admins"
    if scenario_scan; then
        rows < "$SC/notes"
        if [ -f "$SC/users" ]; then USERS=$SC/users; fi
        if [ -f "$SC/admins" ]; then ADMINS=$SC/admins; fi
        if [ -f "$SC/services" ]; then CRITICAL=$(paste -sd, "$SC/services"); fi
    else note SKIP README_ERROR scenario 'Could not determine scenario. General checks continue'
    fi
}

# Process password records in memory. Never serialize the password column.
identities() {
    local db p
    : > "$TMP/id.homes"
    set --
    for db in master.passwd passwd group; do
        p="/etc/$db"
        if safe_file "$p" && [ -r "$ROOT$p" ] && [ -s "$ROOT$p" ]; then
            set -- "$@" "source=$db" "$ROOT$p"
            if [ "$db" != master.passwd ]; then record "$p"; fi
        else
            note SKIP ACCOUNT_DATABASE "$p" 'Missing, empty, linked or unreadable'
        fi
    done
    if [ -n "$USERS" ]; then set -- "$@" source=users "$USERS"; fi
    if [ -n "$ADMINS" ]; then set -- "$@" source=admins "$ADMINS"; fi
    set -- "$@" source=expect "$GROUPS_FILE" /dev/null
    if ID_HOMES="$TMP/id.homes" awk -F: -v check_users="${USERS:+yes}" -v check_admins="${ADMINS:+yes}" '
    BEGIN { OFS="\t"; secret="/etc/master.passwd"; pub="/etc/passwd"; groups="/etc/group" }
    function valid(s) { return length(s)<=128 && s ~ /^[A-Za-z0-9_.-][A-Za-z0-9_.$-]*$/ }
    function number(s) { return length(s)<=10 && s ~ /^[0-9]+$/ }
    function add(g,u,    pair) {
        pair=g SUBSEP u
        if (!valid(u) || pair in members) return
        members[pair]=1
        if (g=="wheel" && u!="root" && !(u=="toor" && locked_toor)) admins[u]=1
        if (u!="root" && g ~ /^(wheel|sudo|admin|docker|lxd|disk|shadow|libvirt|operator|root|kmem)$/)
            grants[g]=grants[g] (grants[g]!="" ? ", " : "") u
    }
    /^[[:space:]]*([#;]|$)/ { next }
    source=="master.passwd" {
        if (NF<2 || !valid($1)) {
            print "REVIEW","ACCOUNT_FORMAT",secret ":" FNR,"Malformed or external record"
            next
        }
        auth_read=1
        if ($1 in auth) print "HIGH","DUPLICATE_AUTH",secret,$1
        auth[$1]=($2=="" ? "empty" : ($2 ~ /^[*!]/ ? "locked" : "set"))
        if (auth[$1]=="empty") print "HIGH","EMPTY_PASSWORD",secret,$1
        if (NF==10 && number($3) && number($4)) {
            master_uid[$1]=$3+0
            master_gid[$1]=$4+0
        }
        next
    }
    source=="passwd" {
        if (NF!=7 || !valid($1) || !number($3) || !number($4)) {
            print "REVIEW","ACCOUNT_FORMAT",pub ":" FNR,"Malformed or external record"
            next
        }
        passwd_read=1
        name=$1
        uid=$3+0
        gid=$4+0
        if (name in account) print "HIGH","DUPLICATE_NAME",pub,name
        account[name]=uid
        if ((name in master_uid) && (master_uid[name]!=uid || master_gid[name]!=gid))
            print "HIGH","ACCOUNT_MISMATCH",pub,name " has different IDs in master.passwd"
        if (auth_read && !(name in auth)) print "HIGH","MISSING_AUTH",secret,name " has no entry"
        if ($2 !~ /^([*!]+|x)$/) print "HIGH","PUBLIC_PASSWORD_FIELD",pub,name
        lower=tolower(name)
        if ((lower in folded) && folded[lower]!=name) print "REVIEW","CASE_COLLISION",name,folded[lower]
        folded[lower]=name
        primary[gid]=primary[gid] "," name
        if (name=="toor" && uid==0 && auth[name]=="locked") {
            locked_toor=1
            print "INFO","BSD_TOOR",secret,"Conventional UID 0 alias, password locked. Review login keys separately"
            next
        }
        if (uid in seen_uid) print "HIGH","DUPLICATE_UID",name,"Shares UID " uid " with " seen_uid[uid]
        else seen_uid[uid]=name
        if (uid==0 && name!="root") print "HIGH","EXTRA_UID_ZERO",pub,name
        if (uid>=1000 && uid<65534 && name!="nobody" && name!="nfsnobody" && !(name in human)) {
            human[name]=1
            users=users (users!="" ? ", " : "") name
        }
        login=($7 !~ /(^|\/)(false|nologin|sync|halt|shutdown)$/)
        if (uid>0 && uid<1000 && login) print "REVIEW","SYSTEM_SHELL",name,"Low UID " uid " with a login shell"
        if ((uid==0 || uid>=1000 || login) && ($6 ~ /^\/(usr\/)?home\/.+/ || $6=="/root") &&
            $6 !~ /[[:cntrl:]]|(^|\/)\.\.?(\/|$)/) {
            home=$6
            sub(/\/+$/,"",home)
            if (!(home in home_seen)) {
                home_seen[home]=name
                printf "%s\t%.0f\t%s\n",name,uid,home > ENVIRON["ID_HOMES"]
            } else if (home_seen[home]!=name)
                print "REVIEW","SHARED_HOME",home,name " also uses the home of " home_seen[home]
        }
        next
    }
    source=="group" {
        if (NF!=4 || !valid($1) || !number($3)) {
            print "REVIEW","GROUP_FORMAT",groups ":" FNR,"Malformed or external record"
            next
        }
        if ($2!="" && $2 !~ /^[*!]/) print "REVIEW","GROUP_PASSWORD",groups,$1
        if ($1 in present) print "REVIEW","DUPLICATE_GROUP",groups,$1
        present[$1]=1
        n=split($4 primary[$3+0],list,",")
        for (i=1;i<=n;i++) add($1,list[i])
        next
    }
    source=="users" { allowed[$0]=1; next }
    source=="admins" { if ($0!="root") wanted_admin[$0]=1; next }
    source=="expect" {
        split($0,spec,"=")
        g=spec[1]
        requested[g]=1
        n=split(spec[2],list,",")
        for (i=1;i<=n;i++) if (list[i]!="") expected[g,list[i]]=1
    }
    END {
        if (passwd_read && (!("root" in account) || account["root"]!=0))
            print "HIGH","ROOT_RECORD",pub,"Missing root with UID 0"
        if ("root" in auth) print "INFO","ROOT_STATE",secret,auth["root"]
        if (passwd_read) for (u in auth) if (!(u in account)) print "REVIEW","ORPHAN_AUTH",secret,u
        print "INFO","UID_LIST",pub,(users!="" ? users : "No usual user UIDs")
        for (g in grants) print (g=="wheel" || g=="sudo" ? "INFO" : "REVIEW"),"PRIVILEGED_GROUP",g,grants[g]
        if (!("wheel" in present)) print "REVIEW","MISSING_GROUP",groups,"wheel"
        if (check_admins=="yes") {
            for (u in admins) if (!(u in wanted_admin)) print "REVIEW","UNLISTED","admins",u
            for (u in wanted_admin) {
                if (!(u in admins)) print "REVIEW","MISSING","admins",u
                allowed[u]=1
            }
        } else for (u in admins) allowed[u]=1
        if (check_users=="yes") {
            for (u in human) if (!(u in allowed)) print "REVIEW","UNLISTED","users",u
            for (u in allowed) if (!(u in account)) print "REVIEW","MISSING","users",u
        }
        for (g in requested) if (!(g in present)) print "REVIEW","MISSING_GROUP",groups,g
        for (pair in expected) if (!(pair in members)) {
            split(pair,key,SUBSEP)
            print "REVIEW","MISSING",key[1],key[2]
        }
        for (pair in members) {
            split(pair,key,SUBSEP)
            if ((key[1] in requested) && !(pair in expected)) print "REVIEW","UNLISTED",key[1],key[2]
        }
    }' "$@" > "$TMP/id.rows"; then
        rows < "$TMP/id.rows"
    else
        note SKIP ACCOUNT_DATABASE /etc/passwd 'Could not finish account checks'
    fi
    id_privilege_rules
    id_home_checks
}

id_privilege_rules() {
    local base file p
    for base in /etc /usr/local/etc; do
        set -- "$base/sudoers" "$base/doas.conf"
        if safe_dir "$base/sudoers.d"; then
            for file in "$ROOT$base/sudoers.d/"*; do
                case "${file##*/}" in *.*|*~) continue;; esac
                set -- "$@" "${file#"$ROOT"}"
            done
        fi
        for p do
            safe_file "$p" || continue
            record "$p"
            if ! [ -r "$ROOT$p" ]; then
                note SKIP READ "$p" 'Cannot read privilege policy'
                continue
            fi
            ID_SOURCE="$p" awk '
            BEGIN { OFS="\t" }
            {
                s=tolower($0)
                loc=ENVIRON["ID_SOURCE"] ":" FNR
                if (s ~ /^[[:space:]]*[@#]include(dir)?[[:space:]]/) {
                    if (s !~ /\/(usr\/local\/)?etc\/sudoers\.d[[:space:]]*$/)
                        print "REVIEW","SUDO_INCLUDE",loc,"Verify nonstandard include"
                    next
                }
                if (s ~ /^[[:space:]]*[#;]/) next
                sub(/[[:space:]]+#.*/,"",s)
                if (s ~ /(^|[^a-z0-9_])(nopasswd[[:space:]]*:|(nopass|!authenticate)([^a-z0-9_]|$))/)
                    print (s ~ /nopasswd[[:space:]]*:[[:space:]]*all([[:space:],]|$)/ ? "HIGH" : "REVIEW"),"PASSWORDLESS_RULE",loc,"Check whether the rule is authorized"
                if (s ~ /(^|[^a-z0-9_])(setenv[[:space:]]*:|!env_reset|!use_pty|timestamp_timeout[[:space:]]*=[[:space:]]*-1)/)
                    print "REVIEW","SUDO_DEFAULTS",loc,"Review environment or authentication settings"
            }' "$ROOT$p" | rows
        done
    done
}

id_home_mode() {
    local data owner mode
    if ! data=$(stat -f '%u %OLp' "$ROOT$1" 2>/dev/null); then
        note SKIP STAT "$1" 'Unable to inspect ownership or permissions'
        return
    fi
    owner=${data% *}
    mode=${data#* }
    if [ "$owner" != 0 ] && [ "$owner" != "$2" ]; then
        note HIGH HOME_ACCESS "$1" 'Owner differs from root and account UID'
    fi
    case "$mode" in
        *[2367]?|*[2367]) note HIGH HOME_ACCESS "$1" 'Group or world write enabled' ;;
    esac
}

id_home_checks() {
    local login idnumber home p parent tab
    tab=$(printf '\t')
    set --
    while IFS="$tab" read -r login idnumber home; do
        # Older FreeBSD installs commonly use /home as a link to /usr/home.
        case "$home" in
            /home/*)
                if [ -L "$ROOT/home" ]; then
                    case "$(readlink "$ROOT/home" 2>/dev/null || :)" in
                        /usr/home|usr/home) home="/usr$home" ;;
                        *) note REVIEW HOME_LINK /home 'Check home directory link'; continue ;;
                    esac
                fi ;;
        esac
        parent=${home%/*}
        if [ -n "$parent" ] && ! safe_dir "$parent"; then continue; fi
        for p in "$home" "$home/.ssh"; do
            if [ -L "$ROOT$p" ]; then
                note REVIEW HOME_LINK "$p" 'Check link destination'
                break
            fi
            safe_dir "$p" || break
            id_home_mode "$p" "$idnumber"
        done
        safe_dir "$home/.ssh" || continue
        for p in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
            if [ -L "$ROOT$p" ]; then
                note REVIEW HOME_LINK "$p" 'Check link destination'
                continue
            fi
            safe_file "$p" || continue
            id_home_mode "$p" "$idnumber"
            if [ ! -r "$ROOT$p" ]; then
                note SKIP LOGIN_KEYS "$p" 'Unable to read login key file'
                continue
            fi
            set -- "$@" "holder=$login" "$ROOT$p"
        done
    done < "$TMP/id.homes"
    if [ "$#" -eq 0 ]; then return 0; fi
    # Compare encoded public keys in memory, excluding option strings and comments.
    if ID_ROOT="$ROOT" awk '
    BEGIN { OFS="\t"; offset=length(ENVIRON["ID_ROOT"])+1 }
    /^[[:space:]]*(#|$)/ { next }
    {
        loc=substr(FILENAME,offset)
        count[loc]++
        owner[loc]=holder
        if ($0 ~ /(^|[ ,\t])command[[:space:]]*=/)
            print "REVIEW","FORCED_COMMAND",loc ":" FNR,"Verify key restriction"
        quoted=0
        for (i=1;i<NF;i++) {
            if (!quoted && $i ~ /^(ssh-|sk-|ecdsa-)/) {
                blob=$(i+1)
                sub(/=+$/,"",blob)
                if (length(blob)>=24 && blob ~ /^[A-Za-z0-9+\/]+$/ && !((blob,holder) in seen)) {
                    seen[blob,holder]=1
                    owners[blob]=owners[blob] (owners[blob]!="" ? ", " : "") holder
                    total[blob]++
                }
                break
            }
            token=$i
            gsub(/\\./,"",token)
            if (gsub(/"/,"",token)%2) quoted=!quoted
        }
    }
    END {
        for (loc in count) print "REVIEW","LOGIN_KEYS",loc,count[loc] " entries for " owner[loc] ". Verify authorization"
        for (k in total) if (total[k]>1)
            print "REVIEW","REUSED_LOGIN_KEY","authorized_keys","Same public key across " owners[k]
    }' "$@" > "$TMP/id.keys"; then
        rows < "$TMP/id.keys"
    else
        note SKIP LOGIN_KEYS authorized_keys 'Could not finish key comparisons'
    fi
}

id_ssh_parse() {
    ID_SOURCE="$1" awk -v effective="$2" '
    BEGIN { OFS="\t" }
    /^[[:space:]]*(#|$)/ { next }
    {
        loc=ENVIRON["ID_SOURCE"] (effective ? "" : ":" FNR)
        s=tolower($0)
        sub(/#.*/,"",s)
        sub(/^[[:space:]]+/,"",s)
        sub(/[[:space:]]+$/,"",s)
        if (!match(s,/[[:space:]=]+/)) next
        k=substr(s,1,RSTART-1)
        v=substr(s,RSTART+RLENGTH)
        gsub(/^"|"$/,"",v)
        if (k=="port" && v ~ /^[0-9]+$/) print "INFO","SSH_PORT",loc,v
        if ((v=="yes" && k ~ /^(permitrootlogin|permitemptypasswords|permituserenvironment|hostbasedauthentication|gatewayports|x11forwarding)$/) ||
            (v=="no" && k ~ /^(ignorerhosts|strictmodes|pubkeyauthentication)$/) ||
            (k=="loglevel" && v=="quiet") || (k=="maxauthtries" && v ~ /^[0-9]+$/ && v+0>6)) {
            risk=(effective && k ~ /^(permitrootlogin|permitemptypasswords|strictmodes)$/ ? "HIGH" : "REVIEW")
            print risk,(effective ? "SSH_EFFECTIVE" : "SSH_TEXT"),loc,k " " v
        }
        if (!effective && (k ~ /^(authorizedkeyscommand|authorizedprincipalscommand|forcecommand|match)$/ ||
            (k=="include" && v!="/etc/ssh/sshd_config.d/*.conf")))
            print "REVIEW","SSH_SCOPE",loc,k " may change access for specific users"
        if (!effective && k ~ /^(allowusers|allowgroups)$/ && v ~ /,/)
            print "REVIEW","SSH_LIST",loc,"Review comma-separated entries"
    }' < "$3" | rows
}

ssh_audit() {
    local base dir file p found
    found=0
    for base in /etc/ssh /usr/local/etc/ssh; do
        set -- "$base/sshd_config"
        dir="$base/sshd_config.d"
        if safe_dir "$dir"; then
            for file in "$ROOT$dir/"*.conf; do set -- "$@" "${file#"$ROOT"}"; done
        fi
        for p do
            safe_file "$p" || continue
            found=1
            if [ ! -r "$ROOT$p" ]; then
                note SKIP SSH_TEXT "$p" 'Cannot read SSH configuration'
                continue
            fi
            record "$p"
            id_ssh_parse "$p" 0 "$ROOT$p"
        done
    done
    if [ "$found" -eq 0 ]; then
        note INFO SSH /etc/ssh/sshd_config 'No server configuration found'
    fi
    if [ "$LIVE" = 1 ] && [ -x /usr/sbin/sshd ]; then
        if timeout 12 /usr/sbin/sshd -T > "$TMP/id.ssh" 2>/dev/null && [ -s "$TMP/id.ssh" ]; then
            id_ssh_parse 'sshd -T' 1 "$TMP/id.ssh"
        else
            note SKIP SSH_EFFECTIVE /etc/ssh/sshd_config 'No effective result. Verify host keys and run sshd -t'
        fi
    fi
}

# The same fixed scope is rebuilt during rollback. Never treat a journal as shell input.
# Services come only from the built-in map. Never interpret a README as code.
service_paths() {
    while read -r service path; do
        case ",$CRITICAL," in
            *,"$service",*) printf '%s\n' "$path" ;;
            *) if [ "$ACTION" = undo ]; then printf '%s\n' "$path"; fi ;;
        esac
    done <<'SERVICE_CONFIGS'
sshd /etc/ssh/sshd_config
nginx /usr/local/etc/nginx/nginx.conf
apache24 /usr/local/etc/apache24/httpd.conf
samba_server /usr/local/etc/smb4.conf
mysql-server /usr/local/etc/mysql/my.cnf
mysql-server /usr/local/etc/my.cnf
named /usr/local/etc/namedb/named.conf
vsftpd /usr/local/etc/vsftpd.conf
proftpd /usr/local/etc/proftpd.conf
cupsd /usr/local/etc/cups/cupsd.conf
postfix /usr/local/etc/postfix/main.cf
postfix /usr/local/etc/postfix/master.cf
dovecot /usr/local/etc/dovecot/dovecot.conf
redis /usr/local/etc/redis.conf
dnsmasq /usr/local/etc/dnsmasq.conf
lighttpd /usr/local/etc/lighttpd.conf
squid /usr/local/etc/squid/squid.conf
chronyd /usr/local/etc/chrony.conf
unbound /usr/local/etc/unbound/unbound.conf
SERVICE_CONFIGS
}
auto_check() {
    [ "$AUTO" != no ] || return 0
    [ "$LIVE" = 1 ] && [ "$FAST" = 0 ] && [ -z "$MANUAL_FIELDS" ] &&
        [ -s "$SC/admins" ] && [ -f "$SC/users" ] && [ -f "$SC/services" ] &&
        awk -F '\t' '$2~/^README_/ && $1!="INFO" {err=1} $2=="README_SOURCE"{sources++}
             END{exit(err || sources!=1)}' "$TMP/rows" &&
        awk 'NR==FNR {a[$0]=1;next} $0 in a {exit 1}' "$SC/admins" "$SC/users" ||
        die 'No fixes applied. Need one clear README with separate admins, users and critical services. Use --readme /absolute/path to select it.'
}
home_targets() {
    local login uid home
    : > "$TMP/auto.homes"
    if [ "$AUTO" = no ] && [ "$ACTION" != undo ]; then return 0; fi
    safe_file /etc/passwd || return 0
    awk -F: 'NF==7 && $1~/^[A-Za-z_][A-Za-z0-9_.-]*$/ && $3~/^[1-9][0-9]*$/ && $3>=1000 && $3<60000 &&
            ($6=="/home/" $1 || $6=="/usr/home/" $1) {print $1,$3,$6}' "$ROOT/etc/passwd" |
    while read -r login uid home; do
        if [ "$ACTION" != undo ]; then
            grep -Fxq -- "$login" "$SC/admins" "$SC/users" || continue
        fi
        if [ "$home" = "/home/$login" ] && [ -L /home ]; then
            case "$(readlink /home)" in /usr/home|usr/home) home="/usr$home" ;; *) continue ;; esac
        fi
        safe_dir "$home" && trusted_parents "$home" || continue
        if [ "$ACTION" != undo ]; then
            # Tightening a home can make a previously ignored login key effective.
            if [ -e "$home/.ssh" ] || [ -L "$home/.ssh" ]; then continue; fi
            case ",$CRITICAL," in *,sshd,*) continue ;; esac
            if safe_file /etc/ssh/sshd_config &&
                grep -Eiq '^[[:space:]]*(AuthorizedKeysFile|Include)[[:space:]]' /etc/ssh/sshd_config; then continue; fi
        fi
        printf '%s:%s\n' "$home" "$uid" >> "$TMP/auto.homes"
        printf '%s\n' "$home"
    done
}
auto_eligible() {
    case "$1" in
        /etc|/usr/bin|/usr/sbin|/usr/lib|/usr/local/etc|/usr/local/bin|/usr/local/sbin|/tmp|/var/tmp|/etc/ssh|\
        /etc/passwd|/etc/group|/etc/pwd.db|/etc/master.passwd|/etc/spwd.db|/etc/sysctl.conf|/etc/login.conf|\
        /etc/hosts|/home/*|/usr/home/*) return 0 ;;
        *) grep -Fxq -- "$1" "$TMP/auto.services" ;;
    esac
}

mode_targets() {
    local d f p
    for p in /etc /bin /sbin /usr/bin /usr/sbin /usr/lib /usr/local/etc /usr/local/bin \
        /usr/local/sbin /root /tmp /var/tmp /etc/ssh /etc/passwd /etc/group /etc/pwd.db \
        /etc/master.passwd /etc/spwd.db /etc/crontab /etc/rc.conf /etc/rc.conf.local \
        /etc/sysctl.conf /etc/login.conf /etc/hosts /etc/pf.conf /etc/profile /etc/rc.local \
        /etc/inetd.conf /boot/loader.conf /etc/ssh/sshd_config /etc/sudoers /etc/doas.conf \
        /usr/local/etc/sudoers /usr/local/etc/doas.conf; do
        printf '%s\n' "$p"
    done
    for d in /etc/cron.d /etc/rc.d /etc/rc.conf.d /etc/pam.d /etc/ssh/sshd_config.d \
        /etc/sudoers.d /usr/local/etc/sudoers.d /usr/local/etc/rc.d /usr/local/etc/pam.d \
        /boot/loader.conf.d /etc/ssh; do
        safe_dir "$d" || continue
        [ "$d" = /etc/ssh ] || printf '%s\n' "$d"
        for f in "$ROOT$d/"*; do
            case "${f##*/}" in *[!A-Za-z0-9._+-]*) continue ;; esac
            if [ "$d" = /etc/ssh ]; then case "$f" in */ssh_host_*_key) ;; *) continue ;; esac; fi
            [ -f "$f" ] && [ ! -L "$f" ] && printf '%s\n' "${f#"$ROOT"}"
        done
    done
    return 0
}
mode_goal() {
    local m mask
    m=$((0$2))
    case "$1" in
        /tmp|/var/tmp)
            [ "$3" = 4 ] || return 1
            if [ $((m & 2)) -ne 0 ]; then m=$((m | 01000)); fi ;;
        *)
            [ $((m & 07000)) = 0 ] || return 1
            mask=0755
            if [ "$3" = 10 ]; then
                case "$1" in
                    /etc/master.passwd|/etc/spwd.db|/etc/ssh/ssh_host_*_key) mask=0600 ;;
                    */sudoers|*/sudoers.d/*|*/doas.conf) mask=0640 ;;
                esac
            fi
            m=$((m & mask)) ;;
    esac
    GOAL=$(printf '%04o' "$m")
}
metadata() { stat -f '%N%t%Op%t%u%t%g%t%d%t%i%t%l%t%Fm' "$@"; }
permissions() {
    local p f kind md uid gid dev ino links stamp old mark
    service_paths > "$TMP/auto.services" || die 'Cannot select service configs'
    { mode_targets; cat "$TMP/auto.services"; home_targets; } | sort -u > "$TMP/allowed" || die 'Cannot enumerate mode targets'
    [ "$ACTION" != undo ] || return 0
    : > "$TMP/stats"
    set --
    while IFS= read -r p; do
        if ! safe_path "$p"; then
            note REVIEW LINK "$p" 'Linked component. No automatic change'
            continue
        fi
        [ -f "$ROOT$p" ] || [ -d "$ROOT$p" ] || continue
        set -- "$@" "$ROOT$p"
        if [ $# -ge 120 ]; then
            metadata "$@" >> "$TMP/stats" 2>/dev/null || note SKIP STAT "$p" 'Some metadata unavailable'
            set --
        fi
    done < "$TMP/allowed"
    if [ $# -gt 0 ]; then
        metadata "$@" >> "$TMP/stats" 2>/dev/null || note SKIP STAT system 'Some metadata unavailable'
    fi
    while IFS="$TAB" read -r f md uid gid dev ino links stamp; do
        p=${f#"$ROOT"}
        kind=${md%????}
        old=${md#"$kind"}
        case "$kind" in 4) stamp=D ;; 10) ;; *) continue ;; esac
        if [ "$AUTO" != no ] && ! auto_eligible "$p"; then
            if mode_goal "$p" "$old" "$kind" && [ "$old" != "$GOAL" ]; then
                note REVIEW MANUAL_MODE "$p" "Mode $old. Outside automatic scope"
            fi
            continue
        fi
        if [ "$kind" = 10 ]; then
            case "$p" in /etc/master.passwd|/etc/spwd.db)
                if [ $((0$old & 4)) != 0 ]; then note HIGH PUBLIC_AUTH "$p" 'Password database is world-readable'; fi ;;
            esac
        fi
        case "$p" in
            /home/*|/usr/home/*)
                [ "$kind" = 4 ] && grep -Fxq -- "$p:$uid" "$TMP/auto.homes" || continue ;;
            *)
        if [ "$uid" != 0 ]; then note HIGH OWNER "$p" "Expected root, observed UID $uid. Check manually"; continue; fi ;;
        esac
        if ! mode_goal "$p" "$old" "$kind"; then
            note REVIEW SPECIAL_MODE "$p" "Mode $old or object type needs manual review"
            continue
        fi
        if [ "$old" != "$GOAL" ]; then
            if [ "$kind" = 10 ] && [ "$links" != 1 ]; then
                note REVIEW HARDLINK "$p" 'Multiple links. No automatic change'
                continue
            fi
            if ! plain_acl "$ROOT$p" "$old"; then
                note REVIEW MODE_ACL "$p" "Mode $old. Review nonstandard or unreadable ACL manually"
                continue
            fi
            mark="$dev:$ino:$gid:$stamp"
            if [ "$uid" != 0 ]; then mark="$mark:$uid"; fi
            printf 'M\t%s\t%s\t%s\t%s\n' "$p" "$old" "$GOAL" "$mark" >> "$TMP/modes" || die 'Cannot write plan'
            note FIX MODE "$p" "$old -> $GOAL"
        fi
    done < "$TMP/stats"
}
trusted_parents() {
    local d
    d=${1%/*}
    while [ -n "$d" ]; do
        [ ! -L "$d" ] && [ -d "$d" ] &&
            stat -f '%u %Op' "$d" | grep -Eq '^0 4[0-7][0-7][0145][0145]$' || return 1
        d=${d%/*}
    done
}
# Accept exactly the three ordinary POSIX entries or their base FreeBSD ZFS
# equivalents. Reject named principals, inherited rights, extra rights and denies.
plain_acl() {
    getfacl -q "$1" 2>/dev/null | awk -v m="mode$2" '
      function perm(n) {
          return (n>=4?"r":"-") (n%4>=2?"w":"-") (n%2?"x":"-")
      }
      BEGIN {
          split("user group other",pos," ");split("owner group everyone",zfs," ")
          posok=1;zok=1
      }
      NF {
          i++
          bits=substr(m,5+i,1)+0
          rwx=perm(bits)
          flag=(bits%4>=2?"p":"-")
          tail=(i==1?"--aARWcCos":"--a-R-c--s")
          if(NF!=1 || $1!=pos[i] "::" rwx)posok=0
          if(NF!=1 || $1!=zfs[i] "@:" rwx flag tail ":-------:allow")zok=0
      }
      END {exit (i!=3 || (!posok && !zok))}'
}
matches_mode() {
    local f md uid gid dev ino links stamp kind
    safe_path "$1" && trusted_parents "$1" || return 1
    metadata "$1" > "$TMP/now" || return 1
    IFS="$TAB" read -r f md uid gid dev ino links stamp < "$TMP/now" || return 1
    kind=${md%????}
    case "$kind" in 4) stamp=D ;; 10) [ "$links" = 1 ] || return 1 ;; *) return 1 ;; esac
    case "$1" in
        /home/*|/usr/home/*)
            [ "$kind" = 4 ] && grep -Fxq -- "$1:$uid" "$TMP/auto.homes" || return 1
            stamp="$stamp:$uid" ;;
        *) [ "$uid" = 0 ] || return 1 ;;
    esac
    [ "${md#"$kind"}" = "$2" ] && [ "$dev:$ino:$gid:$stamp" = "$3" ] || return 1
    plain_acl "$1" "$2"
}
kernel_allowed() {
    case "$1:$2" in
        net.inet.ip.redirect:0|net.inet.icmp.drop_redirect:1|net.inet.ip.sourceroute:0|\
        net.inet.ip.accept_sourceroute:0|net.inet6.ip6.redirect:0|kern.sugid_coredump:0) return 0 ;;
        *) return 1 ;;
    esac
}
matches() {
    case "$1" in
        M) matches_mode "$2" "$3" "$4" ;;
        K) [ "$(sysctl -n "$2" 2>/dev/null)" = "$3" ] ;;
        *) return 1 ;;
    esac
}
operate() {
    local store todo journal kind p old new mark extra from to result n random boot
    store=/root/.cp-audit
    trusted_parents "$store" || die 'Check the owner and mode of /root'
    if [ "$ACTION" = apply ]; then
        cat "$TMP/modes" > "$TMP/todo" || die 'Plan unavailable'
        if [ "$KERNEL" = 1 ]; then cat "$TMP/kernels" >> "$TMP/todo" || die 'Runtime plan unavailable'; fi
        [ -s "$TMP/todo" ] || { echo 'No eligible changes.'; return 0; }
        [ -d "$store" ] || mkdir -m 700 "$store" || die 'Cannot create journal directory'
    fi
    safe_dir "$store" && [ "$(stat -f '%u:%Op' "$store")" = 0:40700 ] || die 'Need a private root-owned journal directory'
    mkdir "$store/lock" 2>/dev/null || die 'Journal locked. Check for another run or an interrupted operation.'
    LOCK=$store/lock
    boot=$(sysctl -n kern.boottime | awk '{print $4+0}')
    if [ "$ACTION" = apply ]; then
        random=$(od -An -N6 -tx1 /dev/urandom | tr -d '[:space:]') || die 'No random run identifier'
        RUN_ID="$(date -u +%Y%m%dT%H%M%S)-$random"
        journal=$store/$RUN_ID.tsv
        (set -C; printf 'CP-FREEBSD-1.1\t%s\n' "$boot" > "$journal") || die 'Cannot start journal'
        if [ "$AUTO" = apply ] && [ "$REPORT" = "$PWD/before.json" ]; then
            case "$PWD" in /root/cp-harden.??????????)
                (set -C; printf '%s\n' "$RUN_ID" > core-id) || die 'Cannot record permission journal' ;;
            esac
        fi
        printf 'Recovery command   sh %s --undo %s\n' "$(realpath "$0")" "$RUN_ID"
    else
        printf '%s\n' "$RUN_ID" | grep -Eq '^[0-9]{8}T[0-9]{6}-[a-f0-9]{12}$' || die 'Invalid native run identifier'
        journal=$store/$RUN_ID.tsv
        safe_file "$journal" && [ "$(stat -f '%u:%Op:%l' "$journal")" = 0:100600:1 ] || die 'No valid private recovery journal'
        IFS="$TAB" read -r kind priorboot < "$journal" && [ "$kind" = CP-FREEBSD-1.1 ] || die 'Invalid journal header'
        # A write-ahead record is not proof that a change went through.
        awk -F '\t' '
            NR==1 {next}
            ($1=="M" || $1=="K") && NF==5 {line=$0;next}
            $0=="VERIFIED" && line!="" {print line;line="";next}
            $0=="FAILED" && line!="" {line="";next}
            {exit 1}
            END{if(line!="") print "Unconfirmed final journal entry, inspect manually" > "/dev/stderr"}
        ' "$journal" | tail -r > "$TMP/todo" || die 'Cannot read journal'
    fi
    result=0 n=0
    while IFS="$TAB" read -r kind p old new mark extra; do
        [ -z "$extra" ] || die 'Malformed journal'
        case "$kind:$old:$new" in
            M:[0-7][0-7][0-7][0-7]:[0-7][0-7][0-7][0-7])
                if ! grep -Fxq -- "$p" "$TMP/allowed" || ! safe_path "$p"; then
                    echo "Skipped missing or linked path  $p"; result=3; continue
                fi
                if [ -d "$p" ]; then type=4; else type=10; fi
                mode_goal "$p" "$old" "$type" && [ "$GOAL" = "$new" ] || die 'Invalid permission plan' ;;
            K:[012]:[01])
                kernel_allowed "$p" "$new" || die 'Invalid kernel plan'
                if [ "$ACTION" = undo ] && [ "$priorboot" != "$boot" ]; then
                    echo "Skipped runtime value after reboot  $p"; continue
                fi ;;
            *) die 'Unrecognized journal entry' ;;
        esac
        if [ "$ACTION" = undo ]; then from=$new to=$old; else from=$old to=$new; fi
        if ! matches "$kind" "$p" "$from" "$mark"; then
            if [ "$ACTION" = undo ] && matches "$kind" "$p" "$to" "$mark"; then
                echo "Already restored  $p"; continue
            fi
            echo "Skipped  $p  (changed, unsafe parent, link or unsupported ACL)"
            result=3; continue
        fi
        if [ "$ACTION" = apply ]; then
            printf '%s\t%s\t%s\t%s\t%s\n' "$kind" "$p" "$old" "$new" "$mark" >> "$journal" &&
                fsync "$journal" || die 'Cannot persist recovery data. Stopping.'
        fi
        if [ "$kind" = M ]; then chmod -h "$to" "$p"; else sysctl "$p=$to" >/dev/null; fi
        if [ $? -eq 0 ] && matches "$kind" "$p" "$to" "$mark"; then
            if [ "$ACTION" = apply ]; then
                echo VERIFIED >> "$journal" && fsync "$journal" || die 'Check last change manually. Could not commit journal.'
            fi
            echo "Verified  $p  $from -> $to"; n=$((n+1))
        else
            if [ "$ACTION" = apply ]; then
                echo FAILED >> "$journal" && fsync "$journal" || die 'Check last change manually. Cannot update journal.'
            fi
            echo "Failed or not verified  $p"; result=3
        fi
    done < "$TMP/todo"
    printf 'Verified %d changes. Journal %s\n' "$n" "$journal"
    return "$result"
}


# Read configuration as data. The only strings read back as paths come from
# physical walks of known directories, or checked absolute startup references.
scan_queue() {
    local kind p
    kind=$1
    p=$2
    case "$p" in *[[:cntrl:]]*) return 0 ;; esac
    if safe_file "$p"; then
        if [ -r "$ROOT$p" ]; then
            printf '%s\t%s\n' "$kind" "$p" >> "$TMP/scan.list"
            case "$p" in
                /etc/*|/usr/local/etc/*|/boot/*|/var/cron/tabs/*) record "$p" ;;
            esac
        else
            note SKIP READ "$p" 'Unreadable configuration'
        fi
    fi
    return 0
}

# Exclude control characters before emitting line-delimited paths. Never use
# an image file name as shell syntax or pass it to a command as an option.
scan_collect() {
    local kind depth d file p
    kind=$1
    depth=$2
    shift 2
    for d do
        shift
        if safe_dir "$d"; then set -- "$@" "$ROOT$d"; fi
    done
    [ "$#" -gt 0 ] || return 0
    if ! find -s -P "$@" -maxdepth "$depth" \
        \( -type d \( -name .git -o -name node_modules -o -name .cache \) -prune \) -o \
        \( -type f ! -regex '.*[[:cntrl:]].*' -size -2097153c -print \) \
        > "$TMP/scan.tree" 2>/dev/null; then
        note SKIP DIRECTORY "$kind" 'Some configuration directories could not be read'
    fi
    while IFS= read -r file; do
        p=${file#"$ROOT"}
        case "$kind:$p" in
            start:*|pam:*) scan_queue "$kind" "$p" ;;
            app:*.conf|app:*.cnf|app:*.ini|app:*.cf|app:*.yml|app:*/sites-available/*)
                scan_queue app "$p" ;;
            web:*/wp-config.php|web:*/compose.y*ml|web:*/docker-compose.y*ml)
                scan_queue app "$p" ;;
            web:*.php|web:*.phtml|web:*.php5) scan_queue web "$p" ;;
            pg:*/pg_hba.conf) scan_queue app "$p" ;;
            browser:*/prefs.js|browser:*/user.js) scan_queue browser "$p" ;;
        esac
    done < "$TMP/scan.tree"
}

scan_configs() {
    local p home name uid tab
    tab=$(printf '\t')
    : > "$TMP/scan.list"
    : > "$TMP/scan.refs"
    scan_collect pam 1 /etc/pam.d /usr/local/etc/pam.d
    if ! safe_file /etc/login.conf.db; then
        note REVIEW LOGIN_DB /etc/login.conf 'Verify compiled login capabilities'
    fi
    if safe_file /etc/login.conf; then record /etc/login.conf; fi
    scan_queue console /etc/ttys
    scan_queue hosts /etc/hosts
    for p in /etc/crontab /etc/anacrontab /etc/rc.local /etc/profile /etc/rc.conf \
        /etc/rc.conf.local /etc/inetd.conf /boot/loader.conf /etc/csh.cshrc /etc/ld.so.preload \
        /etc/periodic.conf /etc/periodic.conf.local /etc/devd.conf /usr/local/etc/periodic.conf; do
        scan_queue start "$p"
    done
    scan_collect start 3 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly \
        /etc/cron.monthly /etc/profile.d /etc/xdg/autostart /etc/rc.conf.d /etc/periodic \
        /var/cron/tabs /usr/local/etc/cron.d /usr/local/etc/rc.d /usr/local/etc/periodic \
        /boot/loader.conf.d /usr/local/etc/xdg/autostart /usr/local/etc/devd
    if [ -f "$TMP/id.homes" ]; then
        while IFS="$tab" read -r name uid home; do
            case "$home" in /home/?*|/usr/home/?*|/root) ;; *) continue ;; esac
            case "$home" in
                /home/*) if [ -L "$ROOT/home" ]; then
                    case "$(readlink "$ROOT/home" 2>/dev/null || :)" in
                        /usr/home|usr/home) home="/usr$home" ;;
                        *) continue ;;
                    esac
                fi ;;
            esac
            safe_dir "$home" || continue
            for p in .profile .bashrc .cshrc .zshrc .ssh/rc .login .xinitrc; do
                scan_queue start "$home/$p"
            done
            scan_collect start 1 "$home/.config/autostart"
            scan_collect browser 2 "$home/.mozilla/firefox"
        done < "$TMP/id.homes"
    fi
    for p in /etc /usr/local/etc; do
        for name in php.ini vsftpd.conf smb4.conf redis.conf my.cnf docker/daemon.json \
            roundcube/config.inc.php postgresql/pg_hba.conf; do
            scan_queue app "$p/$name"
        done
        scan_collect app 5 "$p/nginx" "$p/apache2" "$p/apache24" "$p/php" "$p/mysql" \
            "$p/redis" "$p/samba" "$p/dovecot" "$p/postfix" "$p/postgresql" \
            "$p/elasticsearch" "$p/kibana" "$p/vsftpd" "$p/php-fpm.d"
    done
    scan_collect pg 3 /var/db/postgres /var/db/postgresql
    scan_collect web 8 /var/www /usr/local/www /opt /srv
    # Group each target by distinct startup files, even if a line occurs twice.
    SCAN_ROOT="$ROOT" SCAN_REFS="$TMP/scan.refs" awk -F '\t' '
        BEGIN { OFS="\t"; root=ENVIRON["SCAN_ROOT"]; refs=ENVIRON["SCAN_REFS"] }
        function alert(level,code,msg) { print level,code,loc,msg }
        function app(code) { alert("REVIEW",code,"Verify active configuration against service requirements") }
        function startup(x, rest,ref) {
            if (p=="/etc/ld.so.preload")
                alert("HIGH","GLOBAL_PRELOAD","Check system-wide library injection")
            if (x ~ /(^|[^a-z0-9_])(nc|ncat|netcat|socat)[ \t]+|\/dev\/(tcp|udp|shm)\/|(^|[^a-z0-9_])(ba)?sh[ \t]+-i([^a-z0-9_]|$)|base64[ \t]+(-d|--decode)|((curl|wget)[ \t]+.*\|[ \t]*(ba)?sh([^a-z0-9_]|$))/)
                alert("HIGH","STARTUP_COMMAND","Inspect network utility, shell or encoded startup action")
            if (x ~ /ld_preload[ \t]*=|ld_library_path[ \t]*=.*\/(home|tmp)\/|alias[ \t]+(sudo|su|ssh|passwd|ls|cd)(=|[ \t]+)/ &&
                x !~ /^alias[ \t]+ls=[\047"]?ls[ \t]+--color(=auto)?[\047"]?$/)
                alert("REVIEW","ENV_OVERRIDE","Review loader or command substitution")
            if (x ~ /(^\*|^@|[ \t]root[ \t]|^command=|^exec[ \t]).*\/(home|tmp|var\/tmp|dev\/shm)\//)
                alert("REVIEW","STARTUP_LOCATION","Inspect use of user or temporary storage")
            if (p !~ /cron|\/rc\.|\/periodic|\/inetd\.conf$/) return
            rest=raw
            while (match(rest, /(^|[ \t=\047";@!-])\/(opt|home|root|tmp|usr\/home|usr\/local|var\/tmp|dev\/shm)\/[A-Za-z0-9_.\/+-]+/)) {
                ref=substr(rest,RSTART,RLENGTH)
                rest=substr(rest,RSTART+RLENGTH)
                sub(/^[^\/]/,"",ref)
                if (length(ref)>380 || ref ~ /\/\.\.?($|\/)|\/\//) continue
                if (!seen[ref,p]++) print ref,p,n >> refs
            }
        }
        function service(x) {
            if (x ~ /^anonymous_enable[ \t]*=[ \t]*(yes|1|true)([ \t]|$)/) app("FTP_ANON")
            if (x ~ /^autoindex[ \t]+on|^options[ \t].*[ \t+][+]?indexes([ \t]|$)/) app("WEB_LISTING")
            if (x ~ /^user([ \t]+|[ \t]*=[ \t]*)root([ \t;]|$)/) app("WEB_ROOT")
            if (x ~ /^ssl_protocols[ \t].*(sslv[23]|tlsv1(\.1)?)[; \t]/) app("WEB_TLS")
            if (x ~ /^access_log[ \t]+off/) app("WEB_LOGS")
            if (x ~ /^(display_errors|expose_php|allow_url_include)[ \t]*=[ \t]*(on|1|true)([ \t;]|$)/) app("PHP_DEBUG")
            if (x ~ /^(guest ok|public|guest only)[ \t]*=[ \t]*yes/) app("SAMBA_GUEST")
            if (x ~ /^path[ \t]*=[ \t]*\/[ \t]*$/) app("ROOT_SHARE")
            if (x ~ /^skip[-_]grant[-_]tables[ \t]*$|^bind[-_]address[ \t]*=[ \t]*(0\.0\.0\.0|::|\*)|^protected-mode[ \t]+no/) app("OPEN_DB")
            if (x ~ /^local[-_]infile[ \t]*=[ \t]*(1|true|on)([ \t]|$)/) app("DB_LOCAL_FILE")
            if (x ~ /^(host|local)[^ \t]*[ \t].*[ \t]trust([ \t]|$)/) app("POSTGRES_TRUST")
            if (x ~ /^disable_plaintext_auth[ \t]*=[ \t]*no|^ssl[ \t]*=[ \t]*no|^smtpd_tls_security_level[ \t]*=[ \t]*none/) app("MAIL_TLS")
            if (x ~ /enable_installer.*=[ \t]*true/) app("WEBMAIL_INSTALLER")
            if (x ~ /^xpack\.security\.enabled[ \t]*:[ \t]*false/) app("SEARCH_AUTH")
            if (x ~ /^privileged[ \t]*:[ \t]*true|^pid[ \t]*:[ \t]*["\047]?host|docker\.sock:|^-[ \t]*sys_admin|insecure-registries/) app("CONTAINER_PRIVILEGE")
            if (x ~ /wp_debug.*true/) app("DEBUG_MODE")
        }
        NF==2 && !processed[$2]++ {
            kind=$1; p=$2; file=root p; n=0; size=0
            while ((ok=(getline raw < file))>0) {
                ++n
                size+=length(raw)+1
                if (size>2097152) {
                    print "SKIP","TRUNCATED",p,"Only first 2 MiB checked"
                    break
                }
                raw=substr(raw,1,4096)
                sub(/^[ \t]+/,"",raw)
                if (raw ~ /^([#;]|$)/) continue
                loc=p ":" n
                x=tolower(raw)
                if (kind=="start") startup(x)
                if (kind=="app") service(x)
                if (kind=="pam") {
                    sub(/#.*/,"",x)
                    if (x ~ /(^|[ \t])nullok(_secure)?([ \t]|$)|pam_(exec|script|debug)\.so/)
                        alert("REVIEW","PAM_OPTION","Check empty-password or external module behavior")
                    if (x ~ /^auth[ \t]+sufficient[ \t]+.*pam_permit\.so/)
                        alert("HIGH","PAM_PERMIT","Review authentication control flow")
                    if (p=="/etc/pam.d/passwd" && x ~ /pam_passwdqc/) quality=1
                    if (p=="/etc/pam.d/su" && x ~ /pam_group/) su=1
                }
                if (kind=="console") {
                    sub(/#.*/,"",x)
                    if (x ~ /^console[ \t].*[ \t]secure([ \t]|$)/)
                        alert("REVIEW","CONSOLE","Check physical console policy")
                }
                if (kind=="hosts") {
                    sub(/#.*/,"",x)
                    if (x ~ /[ \t].*(debian|ubuntu|mint|freebsd|github|update|security|microsoft|mozilla)/)
                        alert("REVIEW","HOST_OVERRIDE","Verify local override of an update or vendor name")
                }
                if (kind=="browser" && x ~ /(browser\.safebrowsing\.[^"]+|dom\.security\.https_only_mode|signon\.management\.page\.breach-alerts\.enabled)",[ \t]*false/)
                    alert("REVIEW","BROWSER_PREF","Disabled browser protection")
                if (kind=="web" && x ~ /(^|[^a-z_])(system|exec|shell_exec|assert|passthru|eval|popen)[ \t]*\([ \t]*(\$_(post|get|request|cookie)|base64_decode[ \t]*\()/)
                    alert("HIGH","WEB_CODE","Inspect direct request-to-command or dynamic code flow")
            }
            if (ok<0) print "SKIP","READ",p,"Could not read configuration"
            close(file)
        }
        END {
            if (!quality) print "REVIEW","QUALITY","/etc/pam.d/passwd","No pam_passwdqc reference"
            if (!su) print "REVIEW","SU_CONTROL","/etc/pam.d/su","Review restrictions on su"
        }
    ' "$TMP/scan.list" | rows
    scan_targets
}

scan_targets() {
    local ref from line count tab target parent meta unsafe size level num
    tab=$(printf '\t')
    num=0
    awk -F '\t' '
        BEGIN {OFS="\t"}
        NF==3 { n[$1]++; if (!($1 in source)) {source[$1]=$2; line[$1]=$3} }
        END {for (r in n) print r,source[r],line[r],n[r]}
    ' "$TMP/scan.refs" | sort > "$TMP/scan.targets"
    while IFS="$tab" read -r ref from line count; do
        safe_file "$ref" || continue
        target=$ROOT$ref
        if [ "$num" -ge 500 ]; then
            note SKIP LIMIT startup 'Stopped after 500 distinct startup targets'
            break
        fi
        num=$((num+1))
        if [ "$count" -gt 1 ]; then
            note REVIEW SHARED_STARTUP "$ref" "Referenced by $count startup files"
        fi
        # stat the file and each component in one invocation, from leaf to root.
        set -- "$target"
        parent=${ref%/*}
        while [ -n "$parent" ]; do
            set -- "$@" "$ROOT$parent"
            parent=${parent%/*}
        done
        if ! stat -f '%u %Op %z' "$@" > "$TMP/scan.parents" 2>/dev/null; then
            note SKIP STARTUP_TRUST "$ref" 'Could not verify path ownership'
            continue
        fi
        meta=$(awk -v part="$ref" '
            NR==1 { size=$3 }
            !bad && ($1!=0 || $2 ~ /[2367][0-7]$/ || $2 ~ /[2367]$/) { bad=part }
            { sub(/\/[^\/]*$/,"",part) }
            END { print size ":" bad }
        ' "$TMP/scan.parents")
        size=${meta%%:*}
        unsafe=${meta#*:}
        if [ -n "$unsafe" ]; then
            case "$from" in /etc/*) level=HIGH ;; *) level=REVIEW ;; esac
            note "$level" STARTUP_TRUST "$from:$line" "Verify owner/write access to $unsafe"
        fi
        if [ "$size" -lt 1048576 ] && [ -r "$target" ] && \
            grep -EiqI '(^|[^a-z0-9_])(nc|ncat|netcat|socat)[[:space:]]+|/dev/(tcp|udp|shm)/|(^|[^a-z0-9_])(ba)?sh[[:space:]]+-i([^a-z0-9_]|$)|base64[[:space:]]+(-d|--decode)|(curl|wget)[[:space:]]+.*\|[[:space:]]*(ba)?sh([^a-z0-9_]|$)' "$target" 2>/dev/null; then
            note HIGH STARTUP_TARGET "$ref" "Referenced by $from. Inspect command behavior"
        fi
    done < "$TMP/scan.targets"
    printf '%s\n' "$num" > "$TMP/startup_targets"
}

scan_files() {
    local spec base depth path bin kind uid mode size leaf level hash matched tab magic samples
    tab=$(printf '\t')
    : > "$TMP/scan.inventory"
    : > "$TMP/scan.candidates"
    : > "$TMP/scan.shells"
    for spec in /etc:6 /usr/local/bin:3 /usr/local/sbin:3 /usr/bin:1 /usr/sbin:1 \
        /bin:1 /sbin:1 /usr/lib:2 /opt:5 /srv:5 /var/tmp:3 /tmp:3 /var/lib:1 \
        /root:5 /home:7 /usr/home:7; do
        base=${spec%:*}
        depth=${spec##*:}
        safe_dir "$base" || continue
        # Filesystems mounted below /home, e.g. ZFS home datasets, are in scope.
        # Skip symbolic links. Batch stat so a large tree needs few subprocesses.
        if ! find -s -P "$ROOT$base" -mindepth 1 -maxdepth "$depth" \
            \( -path "$TMP" -prune \) -o \
            \( -type d \( -name .git -o -name .cache -o -name node_modules -o \
              -name site-packages -o -name __pycache__ -o -name .cargo \) -prune \) -o \
            \( \( -type f -o -type d \) ! -regex '.*[[:cntrl:]].*' ! -path "$TMP/*" \
              -exec stat -f '%u%t%Op%t%z%t%N' {} + \) \
            >> "$TMP/scan.inventory" 2>/dev/null; then
            note SKIP DIRECTORY "$base" 'Part of this filesystem could not be inspected'
        fi
    done
    # Take a snapshot of FIX paths before appending additional rows.
    awk -F '\t' '$1=="FIX" {print $3}' "$TMP/rows" > "$TMP/scan.fix"
    SCAN_ROOT="$ROOT" SCAN_TMP="$TMP" awk -F '\t' '
        BEGIN {
            OFS="\t"; root=ENVIRON["SCAN_ROOT"]; tmp=ENVIRON["SCAN_TMP"]
            out=tmp "/scan.candidates"; cnt=tmp "/entries"; world=tmp "/writable_home_entries"
        }
        FILENAME==ARGV[1] { fix[$0]=1; next }
        NF==4 {
            p=substr($4,length(root)+1)
            if (p !~ /^\// || index($4,root)!=1 && root!="") next
            ++total
            leaf=p; sub(/^.*\//,"",leaf)
            mode=substr($2,length($2)-3)
            dir=(substr($2,1,length($2)-4)+0==4)
            user=(p ~ /^\/((usr\/)?home|root)\//)
            if (mode ~ /[2367]$/ && !(dir && mode ~ /^[1357]/) && !(p in fix)) {
                if (user) {
                    home=p
                    if (p ~ /^\/root\//) home="/root"
                    else {
                        match(p,/^\/(usr\/)?home\/[^\/]+/)
                        home=substr(p,1,RLENGTH)
                    }
                    if (!exposed[home]++) first[home]=p
                    count++
                } else {
                    level=(p ~ /^\/(var\/)?tmp\// ? "REVIEW":"HIGH")
                    print level,"WORLD_WRITE",p,"Check owner and expected access"
                }
            }
            if (dir) {
                if (leaf ~ /^\./ && p ~ /^\/(usr\/lib|etc|var\/lib|opt)\// &&
                    leaf !~ /^\.(git|java|pwd.lock|build-id|dwz|Sent|Trash)$/ && p !~ /^\/etc\/skel\//)
                    print "REVIEW","HIDDEN_DIR",p,"Verify directory purpose"
                next
            }
            if (mode ~ /^[2-7]/ && substr(mode,2) ~ /[1357]/) {
                unusual=(user || p ~ /^\/(opt|usr\/local|var\/tmp|tmp|srv)\//)
                level=(unusual ? "REVIEW":"INFO")
                print level,"SET_ID",p,"UID " $1 ", mode " mode
                if (mode ~ /^[4-7]/ && $1==0)
                    print "suid",p,$3,level >> out
            }
            if (user || p ~ /^\/(srv|opt|tmp|var\/tmp|etc)\//) {
                leaf=tolower(leaf)
                if (leaf ~ /\.(mp3|mp4|mkv|avi|ogg|m4a|flac|wav|webm|mov|torrent|xlsm|docm|pptm)$/)
                    print "REVIEW","MEDIA_OR_MACRO",p,"Check role before moving or deleting"
                if (leaf ~ /(passw(or)?ds?|credentials?|secrets?|\.env)(\.(txt|csv|bak|old|ods|xlsx)|~)$|^\.env$/)
                    print "REVIEW","SENSITIVE_NAME",p,"Review exposure without copying contents"
                if (user && leaf ~ /^(forensic|readme)/ && p ~ /\/Desktop\//)
                    print "INFO","SCENARIO_FILE",p,"Read before changing the image"
                if (user && leaf ~ /\.(jpg|jpeg|png|txt)$/ && $3>16)
                    print "magic",p,$3,"REVIEW" >> out
            }
        }
        END {
            for (h in exposed)
                print "REVIEW","HOME_WORLD_WRITE",h,exposed[h] " writable entries. First example " first[h]
            print count+0 > world
            print total+0 > cnt
        }
    ' "$TMP/scan.fix" "$TMP/scan.inventory" | rows
    for base in /bin /usr/bin /usr/local/bin; do
        for bin in sh bash csh tcsh dash ksh zsh fish; do
            path=$base/$bin
            safe_file "$path" || continue
            size=$(stat -f '%z' "$ROOT$path" 2>/dev/null) || continue
            [ "$size" -gt 0 ] && [ "$size" -lt 8388608 ] || continue
            hash=$(sha256 -q "$ROOT$path" 2>/dev/null) || continue
            printf '%s\t%s\n' "$hash" "$path" >> "$TMP/scan.shells"
        done
    done
    samples=0
    while IFS="$tab" read -r kind path size level; do
        safe_file "$path" || continue
        case "$kind" in
            suid)
                matched=
                if [ "$size" -gt 0 ] && [ "$size" -lt 8388608 ]; then
                    if hash=$(sha256 -q "$ROOT$path" 2>/dev/null); then
                        matched=$(awk -v h="$hash" '$1==h { print $2; exit }' "$TMP/scan.shells")
                    else
                        note SKIP SETUID_SHELL "$path" 'Unable to hash executable'
                    fi
                fi
                if [ -n "$matched" ]; then
                    note HIGH SETUID_SHELL "$path" "Root setuid executable matches $matched byte for byte"
                elif [ "$level" = REVIEW ]; then
                    case "${path##*/}" in
                        sudo|doas|sudoedit|pkexec) ;;
                        *) note HIGH LOCAL_SETUID "$path" 'Verify provenance of root setuid executable' ;;
                    esac
                fi ;;
            magic)
                samples=$((samples+1))
                if [ "$samples" -eq 501 ]; then
                    note SKIP LIMIT /home 'Header scan capped at 500 text and image files'
                fi
                [ "$samples" -le 500 ] || continue
                magic=$(od -An -N 8 -tx1 "$ROOT$path" 2>/dev/null | tr -d '[:space:]') || continue
                case "$magic" in
                    504b0304*|255044462d*|7f454c46*|4d5a9000*)
                        note REVIEW DISGUISED_FILE "$path" 'Header suggests archive, document or program' ;;
                esac ;;
        esac
    done < "$TMP/scan.candidates"
    return 0
}

# Never source rc.conf, run service scripts, bootstrap pkg or fetch catalogues.
runtime() {
    local p f d key want have pf fw svc process status enabled level
    : > "$TMP/flags"
    cat > "$TMP/policy" <<'BASELINE'
security.bsd.see_other_uids 0 review
security.bsd.see_other_gids 0 review
net.inet.ip.redirect 0 eligible
net.inet.icmp.drop_redirect 1 eligible
net.inet.ip.sourceroute 0 eligible
net.inet.ip.accept_sourceroute 0 eligible
net.inet6.ip6.redirect 0 eligible
kern.sugid_coredump 0 eligible
BASELINE
    set -- /etc/rc.conf /etc/rc.conf.local
    if safe_dir /etc/rc.conf.d; then
        for f in "$ROOT/etc/rc.conf.d/"*; do set -- "$@" "${f#"$ROOT"}"; done
    fi
    for p do
        safe_file "$p" && [ -r "$ROOT$p" ] || continue
        record "$p"
        awk '/^[ \t]*[A-Za-z0-9_]+_enable[ \t]*=/ {
             s=$0; sub(/^[ \t]*/,"",s); split(s,a,/[ \t]*=[ \t]*/)
             gsub(/["\047]/,"",a[2]); sub(/[ \t#].*/,"",a[2]); sub(/_enable$/,"",a[1])
             if(toupper(a[2]) ~ /^(YES|NO|TRUE|FALSE|0|1)$/)print a[1],toupper(a[2])
        }' < "$ROOT$p" >> "$TMP/flags" || note SKIP READ "$p" 'Could not read service flags'
    done
    awk 'BEGIN{OFS="\t"}
         {if($1 in seen && seen[$1]!=$2) conflict[$1]=1; seen[$1]=$2}
         END{for(k in seen)if(conflict[k] || k~/^(pf|firewall|sshd|auditd|syslogd|inetd|telnetd|rpcbind|sendmail|ntpd|local_unbound)$/){
           risk=conflict[k] || (k~/^(inetd|telnetd|rpcbind)$/ && seen[k]=="YES") || (k=="syslogd" && seen[k]=="NO")
           print (risk?"REVIEW":"INFO"),"RC_FLAG",k,(conflict[k]?"Conflicting entries. ":"") "Last explicit value " seen[k] ". Verify runtime separately"
         }}' "$TMP/flags" | rows
    if safe_file /etc/inetd.conf; then
        awk 'BEGIN{OFS="\t"} tolower($1)~/^(ftp|telnet|shell|login|exec|tftp)$/ {
          print "REVIEW","INETD","/etc/inetd.conf:" NR,"Verify required legacy service"
        }' "$ROOT/etc/inetd.conf" | rows
    fi
    set -- "$TMP/policy"
    for p in /etc/sysctl.conf /etc/sysctl.conf.local; do
        if safe_file "$p"; then set -- "$@" "$ROOT$p"; record "$p"; fi
    done
    for d in /etc/sysctl.d /usr/local/etc/sysctl.d; do
        safe_dir "$d" || continue
        for f in "$ROOT$d/"*.conf; do
            p=${f#"$ROOT"}
            if safe_file "$p"; then set -- "$@" "$f"; record "$p"; fi
        done
    done
    CP_ROOT="$ROOT" awk 'BEGIN{OFS="\t"}
        NR==FNR{expect[$1]=$2;next}
        {sub(/#.*/,"");gsub(/[ \t]/,"");split($0,a,"=");k=a[1];v=a[2]
          if(k in expect && v~/^-?[0-9]+$/){
            if(v!=expect[k])print "REVIEW","SYSCTL_FILE",substr(FILENAME,length(ENVIRON["CP_ROOT"])+1) ":" FNR,k "=" v " (check precedence)"
            if(k in val && val[k]!=v)print "REVIEW","SYSCTL_CONFLICT",k,"Multiple persistent values"
            val[k]=v
          }
        }' "$@" | rows
    note INFO BASE_INTEGRITY FreeBSD 'Verify the base system separately against trusted release media'
    if [ "$LIVE" = 0 ]; then
        note SKIP LIVE_ONLY offline 'No live processes, firewall, effective SSH, service, kernel or socket checks'
        note SKIP PKG /var/db/pkg 'Check installed packages in the running guest'
    else
        while read -r key want level; do
            if ! have=$(sysctl -n "$key" 2>/dev/null); then
                note SKIP KERNEL "$key" 'Unavailable'
            elif [ "$have" != "$want" ]; then
                note REVIEW KERNEL "$key" "Live $have. Suggested $want for a standalone lab"
                case "$level:$have" in eligible:[012])
                    printf 'K\t%s\t%s\t%s\t-\n' "$key" "$have" "$want" >> "$TMP/kernels" ;;
                esac
            fi
        done < "$TMP/policy"
        if timeout 12 sockstat -4 -6 -l > "$TMP/sockets" 2>/dev/null; then
            awk 'BEGIN{OFS="\t"} $1!="USER" && NF>=6 {print "INFO","LISTENER",$2,$5 " " $6}' "$TMP/sockets" | rows
        else note SKIP LISTENER sockstat 'Cannot read listening sockets'
        fi
        pf=$(timeout 8 pfctl -si 2>/dev/null || :)
        fw=$(sysctl -n net.inet.ip.fw.enable 2>/dev/null || :)
        case "$pf:$fw" in
            *"Status: Enabled"*|*:1) note INFO FIREWALL 'pf / ipfw' 'Enabled indication found. Verify rules' ;;
            *) note REVIEW FIREWALL 'pf / ipfw' 'No active indication, or insufficient privileges' ;;
        esac
        ps -axo comm= > "$TMP/procs" 2>/dev/null || note SKIP PROCESSES ps 'Cannot inspect running processes'
        if [ -x /usr/local/sbin/pkg ] && [ -f /var/db/pkg/local.sqlite ]; then
            if timeout 20 /usr/local/sbin/pkg -o REPO_AUTOUPDATE=false query '%n' > "$TMP/pkgs" 2>/dev/null; then
                wc -l < "$TMP/pkgs" > "$TMP/packages"
                awk 'BEGIN{OFS="\t"} /^(john|hydra|nmap|wireshark|sqlmap|nikto|aircrack-ng|telnetd|vsftpd|proftpd|steam|transmission|qbittorrent|deluge|netcat|ncat|socat|hashcat|tcpdump|ettercap|kismet|xinetd|rsh-server|telnet-server)(-|$)/{print "REVIEW","PACKAGE","pkg",$0}' "$TMP/pkgs" | rows
                if [ "$FAST" = 0 ]; then
                    timeout 180 /usr/local/sbin/pkg -o REPO_AUTOUPDATE=false check -s -a >/dev/null 2>&1 ||
                        note REVIEW PKG_VERIFY 'pkg check -s -a' 'Check failed, timed out or returned differences'
                fi
            else note SKIP PKG pkg 'Local query failed'
            fi
        else note SKIP PKG pkg 'Optional local package manager or database missing. No install attempted'
        fi
    fi
    printf '%s\n' "$CRITICAL" | tr ',' '\n' > "$TMP/services"
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if [ "$LIVE" = 0 ]; then note SKIP SERVICE "$svc" 'Check running state in the guest'; continue; fi
        case "$svc" in ssh) key=sshd ;; apache) key=apache24 ;; mysql|mysql-server) key=mysql_server ;; *) key=$svc ;; esac
        case "$key" in apache24) process=httpd ;; mysql_server) process=mysqld ;; samba_server) process=smbd ;; postgresql) process=postgres ;; *) process=$key ;; esac
        enabled=$(awk -v s="$key" '$1==s{v=$2} END{print (v==""?"unknown":v)}' "$TMP/flags")
        status=unconfirmed
        awk -F/ -v p="$process" '$NF==p {seen=1} END{exit !seen}' "$TMP/procs" && status=seen
        level=REVIEW
        [ "$enabled:$status" = YES:seen ] && level=INFO
        note "$level" SERVICE "$svc" "rc flag $enabled, process $status"
    done < "$TMP/services"
}


fingerprints() {
    local p
    : > "$TMP/hash.list"
    for p in /etc/hosts /etc/profile /etc/inetd.conf /etc/pf.conf /etc/login.conf \
        /etc/rc.conf /etc/rc.conf.local /etc/sysctl.conf /boot/loader.conf; do
        record "$p"
    done
    sort -u "$TMP/cfg" > "$TMP/files" || die 'Could not prepare comparison list'
    set --
    while IFS= read -r p; do
        safe_file "$p" || continue
        set -- "$@" "$ROOT$p"
        if [ "$#" -ge 80 ]; then
            sha256 -r "$@" >> "$TMP/hash.list" 2>/dev/null || note SKIP DIGEST config 'Some fingerprints missing'
            set --
        fi
    done < "$TMP/files"
    if [ "$#" -gt 0 ]; then
        sha256 -r "$@" >> "$TMP/hash.list" 2>/dev/null || note SKIP DIGEST config 'Some fingerprints missing'
    fi
    CP_ROOT=$ROOT awk '{
        path=substr($0,66+length(ENVIRON["CP_ROOT"]))
        if(path~/^\// && substr($0,65,1)==" ")print path "\t" substr($0,1,64)
    }' "$TMP/hash.list" > "$TMP/digests" || die 'Cannot record digests'
}
make_json() {
    local profile now
    profile=$({
        printf '1.4 %s %s %s %s %s\n' "$SYSTEM" "$FAST" "$CRITICAL" "${USERS:+u}" "${ADMINS:+a}"
        if [ -n "$USERS" ]; then cat "$USERS"; fi
        echo '---'
        if [ -n "$ADMINS" ]; then cat "$ADMINS"; fi
        echo '---'
        sort "$GROUPS_FILE"
    } | sha256 -q) || die 'Cannot prepare profile'
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    awk -F '\t' -v profile="$profile" -v os="$SYSTEM" -v now="$now" -v fast="$FAST" '
    function quote(v, s,i,c){
        s="\""
        for(i=1;i<=length(v);i++){
            c=substr(v,i,1)
            if(c=="\""||c=="\\") s=s "\\"
            s=s (c~/[ -~]/ ? c : "?")
        }
        return s "\""
    }
    function item(s){if(num++)printf ",\n";printf "%s",s}
    function section(n){
        while(indexnum<n){
            if(indexnum)printf "\n],\n"
            ++indexnum;num=0
            printf "%s:%s\n",quote(head[indexnum]),(indexnum==4?"{":"[")
        }
    }
    BEGIN{
        head[1]="findings";head[2]="permission_plan";head[3]="optional_runtime_plan";head[4]="configuration_sha256"
        print "{"
        print "\"version\":\"1.4\","
        print "\"context\":{\"profile\":" quote(profile) ",\"os\":" quote(os) ",\"fast\":" (fast?"true":"false") "},"
        print "\"utc\":" quote(now) ","
        section(1)
    }
    FILENAME==ARGV[1] {
        item("{\"level\":" quote($1) ",\"rule\":" quote($2) ",\"path\":" quote($3) ",\"detail\":" quote($4) "}")
        cnt[$1]++;next
    }
    FILENAME==ARGV[2] || FILENAME==ARGV[3] {
        section($1=="M"?2:3)
        item("{" quote($1=="M"?"path":"sysctl") ":" quote($2) ",\"old\":" quote($3) ",\"new\":" quote($4) "}")
        next
    }
    FILENAME==ARGV[4] {section(4);item(quote($1) ":" quote($2));next}
    END{
        section(4)
        print "\n},"
        printf "\"counts\":{\"HIGH\":%d,\"FIX\":%d,\"REVIEW\":%d,\"SKIP\":%d,\"INFO\":%d}\n",cnt["HIGH"],cnt["FIX"],cnt["REVIEW"],cnt["SKIP"],cnt["INFO"]
        print "}"
    }' "$TMP/sorted" "$TMP/modes" "$TMP/kernels" "$TMP/digests" > "$TMP/result.json" || die 'Cannot build report'
}
compare() {
    awk '
      FNR==1 {part=0; ++file}
      /^"context":/ {ctx[file]=$0}
      /^"version":"1.4",$/ {version[file]=1}
      /^"findings":\[$/ {part=1;got[file]=1;next}
      /^"configuration_sha256":\{$/ {part=2;cfg[file]=1;next}
      /^[\]}]/ {part=0;next}
      /^"counts":/ {finished[file]=1}
      {sub(/,$/,""); gsub(/[^ -~]/,"?")}
      part==1 && /^\{"level":/ {if(file==1)old[$0]=1;else cur[$0]=1}
      part==2 && /^"\// {
         path=substr($0,2,length($0)-69)
         val=substr($0,length($0)-64,64)
         if(file==1)prev[path]=val;else current[path]=val
      }
      END{
         if(file!=2 || !ctx[1] || ctx[1]!=ctx[2] || !version[1] || !got[1] || !cfg[1] || !finished[1])exit 1
         for(p in current)if(current[p]!=prev[p])
             print "CONFIG " (prev[p]?"changed":"newly read") "  " p
         for(p in prev)if(!(p in current))print "CONFIG no longer read  " p
         for(k in cur)if(!(k in old)){added++;print "+  " k}
         for(k in old)if(!(k in cur)){gone++;print "-  " k}
         printf "Since last audit   +%d new   -%d no longer observed\n",added,gone
      }' "$BEFORE" "$TMP/result.json" || die 'Compare an unmodified native report with the same version, OS and audit options'
}
show_report() {
    local key
    printf 'CP AUDIT  1.4   |   %s   |   %s   |   practice only\n' "$SYSTEM" "$SCOPE"
    echo 'Pre-change findings. Preserve evidence and required services.'
    awk -F '\t' '$2~/^README_(USERS|ADMINS|SERVICES|SOURCE|OVERRIDE)$/ {printf "  %-22s  %s  %s\n",$2,$3,$4}' "$TMP/sorted"
    if [ -n "$BEFORE" ]; then compare; fi
    awk -F '\t' -v all="$ALL" '
      BEGIN {split("HIGH FIX REVIEW SKIP INFO",lv," ")}
      $2~/^README_(USERS|ADMINS|SERVICES|SOURCE|OVERRIDE)$/ {next}
      {n[$1]++; if(!all && (($1=="REVIEW" && n[$1]>45)||($1=="INFO" && n[$1]>18)))next
       idx=$1 SUBSEP n[$1]
       row[idx]=sprintf("  %-22s  %s  %s",$2,$3,$4)}
      END{
        for(i=1;i<=5;i++)printf "%s %d   ",lv[i],n[lv[i]]
        print ""
        for(i=1;i<=5;i++){
          k=lv[i];if(!n[k])continue; print "\n" k
          for(j=1;j<=n[k];j++){idx=k SUBSEP j;if(!(idx in row))break;print row[idx]}
          if(j<=n[k])printf "  + %d more. Use --all or --json for all findings.\n",n[k]-j+1
        }
      }' "$TMP/sorted" || die 'Cannot format report'
    printf '\nCoverage'
    for key in entries startup_targets writable_home_entries packages; do
        if [ -s "$TMP/$key" ]; then printf '  %s=%d' "$key" "$(cat "$TMP/$key")"; fi
    done
    printf '  fingerprints=%d\n' "$(wc -l < "$TMP/digests")"
    if [ -s "$TMP/kernels" ]; then
        if [ "$AUTO" != no ]; then echo 'Temporary kernel plan (lost at reboot)'; else echo 'Optional runtime changes with --apply --kernel (lost at reboot)'; fi
        awk -F '\t' '{print "  " $2 "  " $3 " -> " $4}' "$TMP/kernels"
    fi
    if [ "$ACTION" = audit ]; then echo 'Audit complete. No remediation requested.'; fi
}
publish() {
    local tmpfile
    tmpfile=$(mktemp "${2%/*}/.cp-report.XXXXXXXXXX") || die 'Cannot create private report'
    if ! cat "$1" > "$tmpfile" || ! ln -h "$tmpfile" "$2"; then
        rm -f -- "$tmpfile"
        die 'Cannot save report. Choose a new filename on a native filesystem.'
    fi
    rm -f -- "$tmpfile"
    printf 'Saved private report  %s\n' "$2"
}
if [ "$ACTION" = undo ]; then permissions; operate; exit $?; fi
# FreeBSD-specific policy observations. Never enqueue changes to these settings.
extra_bsd() {
    local p f d key value now
    p=/etc/login.conf
    if safe_file "$p"; then
        awk 'BEGIN { OFS="\t" }
            /^[[:space:]]*#/ { next }
            tolower($0) ~ /(^|:)[[:blank:]]*passwd_format[[:blank:]]*=[[:blank:]]*md5[[:blank:]]*(:|$)/ {
                print "HIGH","MD5_POLICY","/etc/login.conf:" FNR,"MD5 password format declared. Check the login class and compiled database"
            }' < "$ROOT$p" | rows || note SKIP READ "$p" 'Cannot inspect password format policy'
    fi

    # In master.passwd, change and expire are absolute Unix times. Compare
    # against the audit clock, including when inspecting an offline image.
    p=/etc/master.passwd
    if safe_file "$p"; then
        now=$(date +%s) || now=
        [ -n "$now" ] || note SKIP CLOCK "$p" 'Cannot compare account deadlines'
        awk -F: -v now="$now" 'BEGIN { OFS="\t"; path="/etc/master.passwd" }
            function deadline(field,rule,    status,level) {
                if (field=="" || field~/^0+$/) return
                if (field !~ /^[0-9]+$/ || length(field)>19) {
                    print "REVIEW",rule,path,$1 " has an invalid timestamp"
                    return
                }
                if (now=="") return
                if (field+0 <= now+0) { status="deadline passed"; level="REVIEW" }
                else if (field+0 <= now+604800) { status="due within seven days"; level="REVIEW" }
                else { status="future deadline"; level="INFO" }
                print level,rule,path,$1 " " status " (Unix time " field ", relative to audit clock)"
            }
            NF==10 && length($1)<=128 && $1~/^[A-Za-z0-9_.-][A-Za-z0-9_.$-]*$/ && $3~/^[0-9]+$/ && $4~/^[0-9]+$/ {
                if ($2~/^[$]1[$]/)
                    print "HIGH","MD5_PASSWORD",path,$1 " uses MD5-crypt. Plan a password reset"
                else if ($2~/^[*]LOCKED[*][$]1[$]/)
                    print "REVIEW","MD5_PASSWORD",path,$1 " has a locked MD5-crypt record. Reset before unlocking"
                deadline($6,"PASSWORD_EXPIRY")
                deadline($7,"ACCOUNT_EXPIRY")
            }' < "$ROOT$p" | rows || note SKIP READ "$p" 'Cannot inspect password formats and deadlines'
    fi

    # Inspect literal settings only. The last line seen may not be effective.
    set --
    for p in /etc/rc.conf /etc/rc.conf.local /etc/sysctl.conf /etc/sysctl.conf.local \
            /boot/loader.conf /boot/loader.conf.local; do
        if safe_file "$p"; then set -- "$@" "$ROOT$p"; record "$p"; fi
    done
    for d in /etc/rc.conf.d /etc/sysctl.d /usr/local/etc/sysctl.d /boot/loader.conf.d; do
        safe_dir "$d" || continue
        for f in "$ROOT$d/"*; do
            p=${f#"$ROOT"}
            case "$p" in /etc/rc.conf.d/*|*.conf) ;; *) continue ;; esac
            if safe_file "$p"; then set -- "$@" "$f"; record "$p"; fi
        done
    done
    if [ "$#" -gt 0 ]; then
        CP_ROOT="$ROOT" awk 'BEGIN { OFS="\t" }
            {
                path=substr(FILENAME,length(ENVIRON["CP_ROOT"])+1)
                rc=(path ~ /^\/etc\/rc[.]conf/)
                sub(/^[[:space:]]+/,"")
                if (rc) sub(/^export[[:blank:]]+/,"")
                key=$0; sub(/[[:space:]]*=.*/,"",key)
                if (rc && key !~ /^(gateway_enable|ipv6_gateway_enable|kern_securelevel_enable|kern_securelevel)$/) next
                if (!rc && key !~ /^(net[.]inet[.]ip[.]forwarding|net[.]inet6[.]ip6[.]forwarding|kern[.]securelevel)$/) next
                if (!sub(/^[^=]*=[[:blank:]]*/,"")) next
                sub(/[[:blank:]]+#.*/,""); sub(/[[:space:]]+$/,"")
                if ($0~/^"[^"]*"$/ || $0~/^\047[^\047]*\047$/) $0=substr($0,2,length($0)-2)
                value=toupper($0)
                secure=(key ~ /^kern[._]securelevel/)
                rule=(secure ? "SECURELEVEL_CONFIG" : "FORWARDING_CONFIG")
                loc=path ":" FNR
                if (key ~ /_enable$/) valid=(value ~ /^(YES|NO|ON|OFF|TRUE|FALSE|0|1)$/)
                else if (secure) valid=(value ~ /^(-1|[0-3])$/)
                else valid=(value ~ /^[01]$/)
                if (!valid) {
                    print "REVIEW",rule,loc,key " has a nonliteral or unexpected value. Verify manually"
                    next
                }
                enabled=(value ~ /^(YES|TRUE|ON)$/ || value+0 > 0)
                level=((secure && !enabled) || (!secure && enabled) ? "REVIEW" : "INFO")
                print level,rule,loc,key "=" value ". Verify boot order and host role"
            }' "$@" | rows || note SKIP READ FreeBSD 'Cannot inspect routing and securelevel configuration'
    fi
    [ "$LIVE" = 1 ] || return 0
    for key in net.inet.ip.forwarding net.inet6.ip6.forwarding kern.securelevel; do
        if ! value=$(sysctl -n "$key" 2>/dev/null); then
            note SKIP KERNEL "$key" 'Unavailable'
            continue
        fi
        case "$key:$value" in
            kern.securelevel:-1|kern.securelevel:0)
                note REVIEW SECURELEVEL_LIVE "$key" "Live $value. Check host policy before raising securelevel" ;;
            kern.securelevel:[123])
                note INFO SECURELEVEL_LIVE "$key" "Live $value. Restrictions can affect maintenance" ;;
            *.forwarding:1)
                note REVIEW FORWARDING_LIVE "$key" 'Enabled. Confirm a routing role is required' ;;
            *.forwarding:0)
                note INFO FORWARDING_LIVE "$key" 'Disabled' ;;
            *) note REVIEW KERNEL "$key" 'Unexpected live value. Check manually' ;;
        esac
    done
}

load_scenario
auto_check
identities
permissions
if [ "$AUTO" != no ] && [ "$REPORT" = "$PWD/before.json" ]; then
    case "$PWD" in /root/cp-harden.??????????)
        for key in admins users services prohibited; do
            (set -C; cat "$SC/$key" > "$key") || die 'Cannot record validated lists'
        done
        (set -C; cut -f2 "$TMP/modes" > mode-paths) || die 'Cannot record mode targets'
        ;;
    esac
fi
ssh_audit
scan_configs
if [ "$FAST" = 0 ]; then SCOPE=full; scan_files; else SCOPE=fast; fi
extra_bsd
runtime
if [ "$AUTO" != no ]; then
    awk -F '\t' '$2=="kern.sugid_coredump"' "$TMP/kernels" > "$TMP/runtime.auto" &&
        mv "$TMP/runtime.auto" "$TMP/kernels" || die 'Cannot filter runtime plan'
    echo 'README-guided mode and temporary kernel plan. Other findings require review.'
fi
fingerprints
sort -u "$TMP/rows" > "$TMP/sorted" || die 'Could not sort findings'
if [ -n "$REPORT$BEFORE" ]; then make_json; fi
show_report > "$TMP/report.txt" || die 'Cannot produce report'
cat "$TMP/report.txt" || die 'Failed to display report'
if [ -n "$REPORT" ]; then publish "$TMP/result.json" "$REPORT"; fi
if [ -n "$TEXT" ]; then publish "$TMP/report.txt" "$TEXT"; fi
if [ "$ACTION" = apply ]; then operate; exit $?; fi
exit 0

exit $?
: <<'END_OF_CP_ENTRY'
# """
SCENARIO_PROGRAM = SHELL_BODY.split("# BEGIN LOCAL READER\n",1)[1].split("# END LOCAL READER",1)[0]
PLAYBOOK_PROGRAM = SHELL_BODY.split("<<'END_OF_LOCAL_CP_PLAYBOOK' || exit 2\n",1)[1].split("\nEND_OF_LOCAL_CP_PLAYBOOK\n",1)[0]

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("Cannot complete audit: " + clean(exc), file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("Interrupted. Check any recovery journal printed above.", file=sys.stderr)
        sys.exit(130)

END_OF_CP_ENTRY = 0
END_OF_CP_ENTRY
