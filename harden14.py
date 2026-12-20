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
