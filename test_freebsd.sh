#!/bin/sh
# Offline regression tests for the FreeBSD launcher. Run with sh test_freebsd.sh [script].
set -eu
PATH=/bin:/usr/bin:/sbin:/usr/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH
umask 077

fail() { printf 'FAILED  %s\n' "$*" >&2; exit 1; }
count=0
pass() { count=$((count + 1)); printf 'ok %d  %s\n' "$count" "$*"; }

[ "$(uname -s)" = FreeBSD ] || fail 'Run these tests on FreeBSD.'
[ "$#" -le 1 ] || fail 'Usage  sh test_freebsd.sh [path/to/cp-audit.sh]'
if [ "$#" -eq 1 ]; then
    script=$(realpath "$1")
else
    script=$(realpath "$(dirname "$0")/cp-audit.sh")
fi
[ -f "$script" ] && [ -r "$script" ] || fail 'Cannot read the audit script.'
sandbox=$(mktemp -d /tmp/cpaudit-test.XXXXXXXXXX)
cleanup() {
    cd / || return
    case "$sandbox" in
        /tmp/cpaudit-test.??????????) rm -rf "$sandbox" ;;
    esac
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM
cd "$sandbox"
image="$sandbox/image"
mkdir -p image/etc/ssh/sshd_config.d image/usr/local/etc/sudoers.d \
    image/home/ann/.ssh image/home/lee/.ssh image/root outside \
    image/etc/cron.d image/usr/local/bin

# The shell must treat these inputs as data. No real logins or keys are used.
cat > image/etc/passwd <<'EOF'
root:*:0:0::/root:/bin/sh
toor:*:0:0::/root:/bin/sh
ann:*:1001:41::/home/ann:/bin/sh
lee:*:1002:0::/home/lee:/bin/sh
EOF
cat > image/etc/master.passwd <<'EOF'
root:plain_test_marker_9284:0:0::0:0::/root:/bin/sh
toor:*:0:0::0:0::/root:/bin/sh
ann:*:1001:41::0:0::/home/ann:/bin/sh
lee:*:1002:0::0:0::/home/lee:/bin/sh
EOF
printf '%s\n' 'wheel:*:0:root' 'editors:*:41:lee' > image/etc/group
printf '%s\n' ann > users.txt
printf '%s\n' lee > admins.txt
printf '%s\n' '127.0.0.1 localhost' > image/etc/hosts
printf 'probe="$(echo unexpected > %s/ran-config)"\n' "$sandbox" > image/etc/rc.conf
printf '%s\n' 'Port 22' 'Port 2222' > image/etc/ssh/sshd_config
printf '%s\n' 'PermitRootLogin yes' > image/etc/ssh/sshd_config.d/lab.conf
printf '%s\n' 'Port 65431' > outside/sshd_config
ln -s "$sandbox/outside/sshd_config" image/etc/ssh/sshd_config.d/escape.conf
ln -s "$sandbox/outside" image/usr/local/etc/ssh
printf '%s\n' 'ann ALL=(ALL) NOPASSWD: /opt/hidden_command_9284' > image/usr/local/etc/sudoers.d/lab
printf '%s\n' '%PDF-1.7 inert sample' > image/home/ann/photo.jpg
printf '%s\n' 'Inert sample' > image/usr/local/bin/worker
printf '%s\n' '@daily root /usr/local/bin/worker' > image/etc/cron.d/one
printf '%s\n' '@weekly root /usr/local/bin/worker' > image/etc/cron.d/two
blob=AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
for who in ann lee; do
    printf 'ssh-ed25519 %s %s\n' "$blob" "$who" > "image/home/$who/.ssh/authorized_keys"
done

audit() {
    /bin/sh "$script" --root "$image" --all "$@" > out.txt
}
profile() {
    audit -u users.txt -a admins.txt -g editors=ann,lee "$@"
}
reject() {
    if audit "$@" 2> rejected.txt; then fail "Accepted invalid arguments $*"; fi
}
expect() { grep -Eq "$1" out.txt || fail "Expected $1"; }
absent() { if grep -Eq "$1" out.txt; then fail "Unexpected match $1"; fi; }

profile --json "$sandbox/before.json"
expect 'BSD_TOOR'
absent 'EXTRA_UID_ZERO|DUPLICATE_UID'
pass 'Locked toor remains distinct from an unexpected UID 0 account'
absent '[[:space:]](UNLISTED|MISSING|MISSING_GROUP)[[:space:]]'
pass 'Primary wheel membership and mixed primary and supplemental group members'
expect 'SSH_PORT.*[[:space:]]22([^0-9]|$)'
expect 'SSH_PORT.*[[:space:]]2222([^0-9]|$)'
expect 'SSH_TEXT.*lab\.conf'
pass 'Both ports and a setting in an SSH configuration fragment'
absent 'SSH_PORT.*65431'
[ ! -e ran-config ] || fail 'Configuration text was executed'
pass 'No execution of rc.conf or following SSH links outside the image'
expect 'PASSWORDLESS_RULE'
expect 'REUSED_LOGIN_KEY'
if grep -Eq "plain_test_marker_9284|hidden_command_9284|$blob" out.txt before.json; then
    fail 'Sensitive fixture contents appeared in a report'
fi
pass 'Rule and shared-key detection without copying sensitive contents'
expect 'SHARED_STARTUP.*worker'
expect 'DISGUISED_FILE.*photo\.jpg'
pass 'Repeated startup target and mismatched file signature'
grep -Eq '"findings"[[:space:]]*:' before.json || fail 'Missing JSON findings'
[ "$(stat -f '%Lp' before.json)" = 600 ] || fail 'Report is not private'
original=$(sha256 -q before.json)
reject --json "$sandbox/before.json"
[ "$(sha256 -q before.json)" = "$original" ] || fail 'Report was overwritten'
pass 'Private report and overwrite protection'
printf '%s\n' '127.0.0.1 localhost lab-alias' > image/etc/hosts
profile --compare "$sandbox/before.json"
expect 'CONFIG.*changed.*/etc/hosts'
pass 'Configuration drift relative to the saved profile'

audit -f -g editors=ann,absentmember
expect 'MISSING.*editors.*absentmember'
expect 'UNLISTED.*editors.*lee'
pass 'Both directions of a group mismatch'
printf '%s\n' 'Ann:*:1001:41::/home/Ann:/bin/sh' 'extra:*:0:0::/root:/bin/sh' >> image/etc/passwd
printf '%s\n' 'extra::0:0::0:0::/root:/bin/sh' >> image/etc/master.passwd
audit -f
expect 'CASE_COLLISION'
expect 'DUPLICATE_UID'
expect 'EXTRA_UID_ZERO.*extra'
pass 'Case, UID collision and unexpected UID 0 detection'
expect 'MISSING_AUTH.*Ann'
expect 'EMPTY_PASSWORD.*extra'
absent 'EMPTY_PASSWORD.*Ann|MISSING_AUTH.*extra'
pass 'Absent authentication record distinguished from an empty password'
reject --apply
reject --kernel
reject -c 'sshd;false'
pass 'Offline changes and invalid service arguments rejected'
reject -f --compare "$sandbox/before.json"
reject --json "$image/rejected.json"
reject -o "$image/rejected.txt"
[ ! -e "$image/rejected.json" ] && [ ! -e "$image/rejected.txt" ] || fail 'Wrote inside the image'
pass 'Cannot mix report profiles or publish into the offline image'
printf '%s\n' 'net.inet.ip.redirect=1' 'net.inet.ip.redirect=0' > image/etc/sysctl.conf
/bin/sh "$script" -fn -r "$image" -o "$sandbox/check.txt" -c sshd --all > out.txt
expect 'SYSCTL_CONFLICT'
expect 'SERVICE.*sshd'
[ "$(stat -f '%Lp' check.txt)" = 600 ] || fail 'Text report is not private'
reject -o "$sandbox/check.txt"
pass 'Original short options, private text report and contradictory settings'
chmod 0666 image/etc/hosts
audit -f
if [ "$(id -u)" = 0 ]; then
    expect 'MODE.*hosts.*0666.*0644'
else
    expect 'OWNER.*hosts'
fi
[ "$(stat -f '%Lp' image/etc/hosts)" = 666 ] || fail 'Changed offline mode'
pass 'Offline mode check preserves a writable regular file'
printf '%s\n' 'legacy:*:1003:41::/home/legacy:/bin/sh' \
    'retired:*:1004:41::/home/retired:/bin/sh' \
    'modern:*:1005:41::/home/modern:/bin/sh' >> image/etc/passwd
printf '%s\n' 'legacy:$1$md5salt$hidden_legacy_9284:1003:41::1:4102444800::/home/legacy:/bin/sh' \
    'retired:*LOCKED*$1$md5salt$hidden_locked_9284:1004:41::0:1::/home/retired:/bin/sh' \
    'modern:$6$shasalt$hidden_modern_9284:1005:41:::::/home/modern:/bin/sh' >> image/etc/master.passwd
cat > image/etc/login.conf <<'EOF'
# default:passwd_format=md5:
default:passwd_format=sha512:
legacy:\
    :passwd_format=md5:\
    :tc=default:
EOF
printf '%s\n' 'gateway_enable="YES" # fixture' 'kern_securelevel_enable="NO"' \
    'kern_securelevel="-1"' '# ipv6_gateway_enable=YES' >> image/etc/rc.conf
printf 'gateway_enable="$(echo hidden_dynamic_9284 > %s/ran-config)"\n' "$sandbox" > image/etc/rc.conf.local
mkdir -p image/etc/sysctl.d
printf '%s\n' 'net.inet6.ip6.forwarding = 1' 'kern.securelevel=2' > image/etc/sysctl.d/lab.conf
printf '%s\n' 'net.inet.ip.forwarding=1' > outside/escape.conf
ln -s "$sandbox/outside/escape.conf" image/etc/sysctl.d/escape.conf
audit -f --json "$sandbox/extra.json"
expect 'MD5_POLICY.*/etc/login\.conf:4([^0-9]|$)'
absent 'MD5_POLICY.*/etc/login\.conf:[12]([^0-9]|$)'
expect 'MD5_PASSWORD.*legacy'
expect 'MD5_PASSWORD.*retired.*locked'
absent 'MD5_PASSWORD.*modern'
if grep -Eq 'md5salt|shasalt|hidden_(legacy|locked|modern|dynamic)_9284' out.txt extra.json; then
    fail 'Password or command material in the report'
fi
pass 'MD5 login policy, active and locked records, and password redaction'
expect 'PASSWORD_EXPIRY.*legacy.*passed'
expect 'ACCOUNT_EXPIRY.*legacy.*future'
expect 'ACCOUNT_EXPIRY.*retired.*passed'
absent 'PASSWORD_EXPIRY.*retired|(ACCOUNT|PASSWORD)_EXPIRY.*modern'
pass 'Password and account deadlines distinguish elapsed, future and unset times'
expect 'FORWARDING_CONFIG.*gateway_enable=YES'
expect 'FORWARDING_CONFIG.*/etc/rc\.conf\.local.*nonliteral'
expect 'FORWARDING_CONFIG.*net\.inet6\.ip6\.forwarding=1'
absent 'FORWARDING_CONFIG.*(ipv6_gateway_enable|escape\.conf)|FORWARDING_LIVE'
pass 'IPv4 and IPv6 forwarding settings exclude comments, symlinks and live state'
expect 'SECURELEVEL_CONFIG.*kern_securelevel_enable=NO'
expect 'SECURELEVEL_CONFIG.*kern_securelevel=-1'
expect 'SECURELEVEL_CONFIG.*kern\.securelevel=2'
absent 'SECURELEVEL_LIVE'
[ ! -e ran-config ] || fail 'Configuration text was executed'
pass 'Startup and sysctl securelevel declarations are inspected without execution'

printf 'Passed all %d FreeBSD tests.\n' "$count"
