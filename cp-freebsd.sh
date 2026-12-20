#!/bin/sh
# CP Audit 1.3. FreeBSD edition for isolated practice systems.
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
CP Audit 1.3   |   native FreeBSD   |   practice only
  sh "${0##*/}" [--all] [--json FILE] [--compare FILE]
  sh "${0##*/}" --apply [--kernel]
  sh "${0##*/}" --undo RUN_ID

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
        --version) echo '1.3 (native FreeBSD)'; exit 0 ;;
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
                if (leaf ~ /\.(mp3|mp4|mkv|avi|ogg|m4a|flac|webm|mov|torrent|xlsm|docm|pptm)$/)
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
        printf '1.3 %s %s %s %s %s\n' "$SYSTEM" "$FAST" "$CRITICAL" "${USERS:+u}" "${ADMINS:+a}"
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
        print "\"version\":\"1.3\","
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
      /^"version":"1.3",$/ {version[file]=1}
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
    printf 'CP AUDIT  1.3   |   %s   |   %s   |   practice only\n' "$SYSTEM" "$SCOPE"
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
