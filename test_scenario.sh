#!/bin/sh
# Offline tests for scenario discovery. Run in a Linux or FreeBSD guest.
# sh test_scenario.sh ./cp-audit.sh [linux|freebsd]
set -eu
umask 077
PATH=/bin:/usr/bin:/sbin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH

fail() { printf 'FAILED  %s\n' "$*" >&2; exit 1; }
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || fail 'Usage  sh test_scenario.sh ./cp-audit.sh [linux|freebsd]'
script=$(realpath "$1") || fail 'Cannot resolve path to script.'
[ -f "$script" ] && [ -r "$script" ] || fail 'Cannot read audit script.'
case ${2:-$(uname -s)} in
    linux|Linux) os=linux; ssh=ssh; apache=apache2 ;;
    freebsd|FreeBSD) os=freebsd; ssh=sshd; apache=apache24 ;;
    *) fail 'Choose linux or freebsd.' ;;
esac
sandbox=$(mktemp -d /tmp/cp-scenario.XXXXXXXXXX) || fail 'Cannot make the test directory.'
cleanup() {
    cd / || return
    case "$sandbox" in /tmp/cp-scenario.??????????) rm -rf "$sandbox" ;; esac
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM
cd "$sandbox"
root=$sandbox/guest
desk=$root/home/ava/Desktop
other=$root/home/sam/Desktop
mkdir -p "$root/etc" "$root/root" "$desk" "$other" "$root/home/extra"
cat > "$root/etc/passwd" <<'EOF'
root:*:0:0::/root:/bin/sh
ava:*:1001:1001::/home/ava:/bin/sh
sam:*:1002:1002::/home/sam:/bin/sh
extra:*:1003:1003::/home/extra:/bin/sh
EOF
if [ "$os" = linux ]; then
    printf '%s\n' ID=debian VERSION_ID=12 > "$root/etc/os-release"
    sed 's/:\*:/:x:/' "$root/etc/passwd" > "$root/etc/public"
    mv "$root/etc/public" "$root/etc/passwd"
    awk -F: '{print $1 ":!:20000:1:90:7:::"}' "$root/etc/passwd" > "$root/etc/shadow"
    printf '%s\n' 'root:x:0:' 'sudo:x:27:ava' > "$root/etc/group"
else
    awk -F: '{print $1 ":*:" $3 ":" $4 "::0:0::" $6 ":" $7}' "$root/etc/passwd" > "$root/etc/master.passwd"
    printf '%s\n' 'wheel:*:0:root,ava' > "$root/etc/group"
fi
for name in ava sam extra; do
    awk -F: -v who="$name" '$1==who {print $1 ":*:" $4 ":"}' "$root/etc/passwd" >> "$root/etc/group"
done

runs=0
audit() {
    runs=$((runs + 1))
    json="$sandbox/result-$runs.json"
    sh "$script" --root "$root" --all -f --json "$json" "$@" > console 2>&1 ||
        fail "Audit $runs did not finish."
    [ ! -e "$sandbox/executed" ] || fail "Audit $runs executed fixture text."
    grep -Eq '"findings"[[:space:]]*:' "$json" || fail "Audit $runs did not create JSON findings."
    if grep -Eq 'NeverPrint[0-9]+|OutsideRoster' console "$json"; then
        fail "Audit $runs disclosed a private value or followed an external symlink."
    fi
}
expect() { grep -Eq "^[[:space:]]*$1[[:space:]]+$2" console || fail "Audit $runs expected $1 matching $2"; }
absent() { if grep -Eq "^[[:space:]]*($1)[[:space:]]+" console; then fail "Audit $runs unexpectedly reported $1"; fi; }
passed() { printf 'ok %s  %s\n' "$runs" "$1"; }
services() {
    expect README_SERVICES ".*($apache,[[:space:]]*$ssh|$ssh,[[:space:]]*$apache)([^[:alnum:]_]|$)"
    expect SERVICE "$ssh[[:space:]]"
    expect SERVICE "$apache[[:space:]]"
}
# Use a pair of actual and expected names so that a skipped comparison cannot pass.
roster() {
    expect README_ADMINS '.*(^|[[:space:]=])ava([^[:alnum:]_]|$)'
    expect README_USERS '.*(sam,[[:space:]]*tracy|tracy,[[:space:]]*sam)([^[:alnum:]_]|$)'
    expect MISSING 'users[[:space:]]+tracy$'
    expect UNLISTED 'users[[:space:]]+extra$'
    if grep -Eq '^[[:space:]]*(MISSING|UNLISTED)[[:space:]]+(admins|users)[[:space:]]+(ava|sam)$' console; then
        fail "Audit $runs incorrectly flagged a listed account."
    fi
    grep -q '"README_USERS"' "$json" || fail "Audit $runs omitted scenario findings from JSON."
}

audit
expect README_MISSING '.*'
absent 'MISSING|UNLISTED|README_USERS|README_ADMINS|README_SERVICES'
passed 'No scenario leaves account policy unspecified'

cat > "$desk/README.txt" <<'EOF'
Practice image
Read the forensics questions first.

Authorized Administrators:
ava (password: NeverPrint101)

Authorized Users:
sam
    Password: NeverPrint102
tracy
sam

Critical Services:
SSH
Apache
EOF
printf '\nNotes:\n$(touch %s/executed)\n' "$sandbox" >> "$desk/README.txt"
audit
expect README_SOURCE '.*README\.txt'
roster
services
absent 'README_CONFLICT'
if grep -Eq '^[[:space:]]*README_USERS.*sam.*sam' console; then fail 'Repeated account in normalized list.'; fi
passed 'Plain text, repeated names, private password annotations and service aliases'

cp "$desk/README.txt" "$other/README.txt"
audit
roster
absent 'README_CONFLICT'
passed 'Equivalent desktop copies agree'

sed 's/^tracy$/morgan/' "$desk/README.txt" > "$other/README.txt"
audit
expect README_CONFLICT '.*'
absent 'MISSING|UNLISTED'
expect README_ADMINS '.*ava'
services
passed 'Conflicting user lists suspend only the disputed comparison'

audit --readme /home/ava/Desktop/README.txt
roster
absent 'README_CONFLICT'
passed 'Explicit in-image selection resolves the conflict'

rm "$desk/README.txt" "$other/README.txt"
cat > "$desk/README.md" <<'EOF'
# Practice server
## Authorized Administrators
- ava

## Authorized Users
- sam
- tracy

## Critical Services
- SSH
- Apache
EOF
audit
expect README_SOURCE '.*README\.md'
roster
services
passed 'Markdown headings and lists'

printf '%s\n' ava extra > allowed
printf '%s\n' sam > admins
audit -u "$sandbox/allowed" -a "$sandbox/admins" -c nginx
absent README_CONFLICT
expect MISSING 'admins[[:space:]]+sam$'
expect UNLISTED 'admins[[:space:]]+ava$'
if grep -Eq '^[[:space:]]*(MISSING|UNLISTED)[[:space:]]+users[[:space:]]' console; then
    fail 'Discovered users overrode the explicit account lists.'
fi
expect SERVICE 'nginx[[:space:]]'
if grep -Eq "^[[:space:]]*SERVICE[[:space:]]+($ssh|$apache)[[:space:]]" console; then
    fail 'Discovered services overrode the explicit service list.'
fi
passed 'Explicit user, administrator and service arguments take precedence'

audit --no-readme
absent 'README_USERS|README_ADMINS|README_SERVICES|MISSING|UNLISTED|SERVICE'
passed 'Scenario discovery can be disabled'

rm "$desk/README.md"
mkdir -p "$root/var/lib/classroom"
cat > "$root/var/lib/classroom/README.html" <<'EOF'
<!DOCTYPE html>
<html><body><h1>Practice server</h1>
<h2>Authorized Administrators:</h2>
<ul><li>ava (password: NeverPrint201)</li></ul>
<h2>Authorized Users:</h2>
<ul><li>sam</li><li>tracy</li></ul>
<h2>Critical Services:</h2>
<ul><li>SSH</li><li>Apache</li></ul>
</body></html>
EOF
printf '%s\n' '[Desktop Entry]' 'Type=Link' 'Name=ReadMe' \
    'URL=file:///var/lib/classroom/README.html' "Exec=/usr/bin/touch $sandbox/executed" > "$desk/ReadMe.desktop"
audit
expect README_SOURCE '.*(README\.html|ReadMe\.desktop)'
roster
services
passed 'Local desktop shortcut and HTML lists without running the launcher'

rm "$desk/ReadMe.desktop" "$root/var/lib/classroom/README.html"
printf '%s\n' 'Authorized Users:' 'OutsideRoster' > "$sandbox/external.txt"
ln -s "$sandbox/external.txt" "$desk/README.txt"
audit
absent 'README_USERS|MISSING|UNLISTED'
passed 'A scenario symlink cannot escape the offline image'
rm "$desk/README.txt"
cat > "$desk/Read Me.html" <<'EOF'
<html><head><script>Authorized Administrators: OutsideRoster</script></head><body>
<h3>Authorized Administrators:</h3>
<table>
<tr><th>Username</th><th>Password</th></tr>
<tr>
<td>ava</td>
<td>
NeverPrint303
</td>
</tr>
</table>
<h2>Authorized Users</h2>
<table><tr><td>sam</td><td>NeverPrint304</td></tr>
<tr><td>tracy</td><td>NeverPrint305</td></tr></table>
<h2>Critical Services</h2><p>OpenSSH Server and Apache Web Server</p>
</body></html>
EOF
audit
roster
services
passed 'Multiline HTML table with private password cells and ignored script data'

rm "$desk/Read Me.html"
printf '%s\r\n' 'Authorized Admins: ava (you)' 'Authorized Users: sam (primary), tracy' \
    'The following services are critical: sshd, Apache2' > "$desk/ReadMe.txt"
audit
roster
services
passed 'Inline lists, account annotations, Windows line endings and service aliases'

printf '%s\n' 'Authorized Administrators: ava' 'Authorized Users:' 'Not a clear username or list' \
    'Required Services: SSH, Apache, unknown platform' > "$desk/ReadMe.txt"
audit
expect README_AMBIGUOUS '.*users'
absent 'README_USERS|MISSING|UNLISTED'
expect README_PARTIAL '.*services'
services
passed 'Unclear roster withheld while known services remain checkable'

printf '%s\n' 'Authorized Administrators: ava' 'Authorized Users: None' \
    'Required Services: None' > "$desk/ReadMe.txt"
audit
expect README_USERS '.*explicitly none'
expect UNLISTED 'users[[:space:]]+sam$'
absent 'SERVICE|MISSING'
passed 'Explicitly empty list distinguished from a missing section'

cat > "$desk/ReadMe.txt" <<'HTML'
<html><head><title>Authorized Users: NeverPrint812</title><style>p{margin:0}</style>
<body><h2>Authorized Administrators (you are here):</h2><p>ava</p>
<h3>Authorized Users</h3><ul><li>sam</li><li>tracy</li></ul>
<h3>Critical Services</h3><div>OpenSSH</div><div>Apache</div>
</body></html>
HTML
audit
roster
services
passed 'Malformed open head, ignored title and style, parenthetical heading'
cat > "$desk/ReadMe.txt" <<'TXT'
Authorized Administrators:
════════════════════
ava - primary administrator
Password: NeverPrint998
Authorized Users:
──────────────────────────
sam - programmer
tracy - marketing
Critical Services:
════════════════════
OpenSSH - required for access
Apache
TXT
audit
roster
services
passed 'Box separators and dashed account annotations'
cat > "$desk/ReadMe.txt" <<'TXT'
Authorized Administrators (passwords below):
ava
Password:
-----------
NeverPrint889
Authorized Users (regular accounts):
sam
tracy
Required Services: Apache, ssh
TXT
audit
roster
services
passed 'Heading notes, password on following line and no disclosure'
printf '%s\n' '<!-- CP-AUDIT-USER-GUIDE -->' 'Authorized Users: NeverPrint500' > "$desk/README.md"
audit
roster
services
absent README_CONFLICT
passed 'Local user guide cannot supply its demonstration roster'
printf 'Passed all %d %s scenario tests.\n' "$runs" "$os"
