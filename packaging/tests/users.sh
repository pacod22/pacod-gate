#!/bin/sh
# Tests that the processes work under users of their own, and that each one reaches only its files.
# Runs as root in a container that is thrown away: it adds users and writes to /var/lib.
#
# Usage: users.sh <program>
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
cp "$1" /usr/bin/pacod-gate
root=/var/lib/pacod-gate
fail() { echo "FAILED: $1"; exit 1; }
groupadd pacod-gate
for user in pacod-gate pacod-gate-dns pacod-gate-dhcp pacod-gate-gateway; do useradd -g pacod-gate -d $root -s /usr/sbin/nologin $user; done
# The same content as in the file for systemd.
grep '^d ' "$(dirname "$0")/../systemd/pacod-gate.tmpfiles" | while read -r _ path mode user group _; do
	install -d -m "$mode" -o "$user" -g "$group" "$path"
done
as() { user=$1; shift; setpriv --reuid "pacod-gate-$user" --regid pacod-gate --clear-groups --no-new-privs "$@"; }

umask 077
cat > /root/config.toml <<'C'
[server]
listen = ["127.0.0.1:53"]
api = ["127.0.0.1:8443"]
[[upstream]]
url = "udp://192.0.2.53"
[[rule]]
match = "blocked.example"
action = "block"
C
# Without `control`, by the administrator, from a file that nobody else can read.
pacod-gate apply /root/config.toml
[ -z "$(find $root -user root)" ] || fail "files of root in the store"

setpriv --reuid pacod-gate --regid pacod-gate --clear-groups --no-new-privs pacod-gate control &
control=$!
setpriv --reuid pacod-gate-dns --regid pacod-gate --clear-groups --no-new-privs \
	--inh-caps -all,+net_bind_service --ambient-caps -all,+net_bind_service \
	--bounding-set -all,+net_bind_service pacod-gate dns &
sleep 2
pacod-gate status | grep -q 'dns: running' || fail "dns is not running"
for what in 'control: running' 'machine: load ' ' MB memory free' ' MB disk free'; do
	pacod-gate status | grep -q "$what" || fail "the status lacks $what"
done
if pacod-gate status | grep 'without protection'; then fail "a protection is missing"; fi
pacod-gate apply /root/config.toml | grep -q 'version 2 is active' || fail "no change through control"
pacod-gate explain blocked.example --client 127.0.0.1 | grep -q 'blocked by rule 1' || fail "not blocked"
[ -z "$(find $root -user root)" ] || fail "files of root in the store"
# Root has made both changes: one without `control`, one with it.
[ "$(pacod-gate audit | grep -c 'command line (uid 0): apply')" = 2 ] || fail "the audit log does not name root"

# What an intruder in the DNS or DHCP process could try. Without the protection of the program: only the
# users count here.
pacod-gate user code admin --role administrator > /dev/null || fail "no code for the first user"
[ -s $root/control/tls/key.pem ] || fail "the API has no key"
echo '[]' | setpriv --reuid pacod-gate --regid pacod-gate --clear-groups tee $root/control/users.json > /dev/null
as dns touch $root/log/allowed || fail "dns cannot write its log"
as dhcp touch $root/dhcp/allowed || fail "dhcp cannot write its leases"
echo key | as gateway tee $root/gateway/authority > /dev/null || fail "gateway cannot write its state"
as gateway chmod 600 $root/gateway/authority
for process in dns dhcp gateway; do
	as $process pacod-gate apply - < /root/config.toml && fail "$process can use the API"
	for path in $root/new $root/versions/new $root/lists/new $root/control/new; do
		as $process touch "$path" 2>/dev/null && fail "$process can write $path"
	done
	as $process sh -c "echo > $root/versions/00000001/config.toml" 2>/dev/null && fail "$process can change a version"
	for path in $root/control/audit/head $root/control/tls/key.pem $root/control/users.json; do
		as $process cat "$path" > /dev/null 2>&1 && fail "$process can read $path"
	done
done
as dhcp touch $root/dns/new $root/log/new 2> /dev/null && fail "dhcp can write where only dns may"
as gateway touch $root/dns/new $root/log/new $root/dhcp/new 2> /dev/null && fail "gateway can write where only others may"
for process in dns dhcp; do
	as $process cat $root/gateway/authority > /dev/null 2>&1 && fail "$process can read the key of the gateway"
	as $process touch $root/gateway/new 2> /dev/null && fail "$process can write into the directory of the gateway"
done
setpriv --reuid pacod-gate --regid pacod-gate --clear-groups cat $root/gateway/authority > /dev/null 2>&1 && fail "control can read the key of the gateway"
as dns touch $root/dhcp/new 2> /dev/null && fail "dns can write the leases"
# A backup by root, and back again: with `control` and without it. Only root can read the file.
passphrase='a passphrase of this test'
echo "$passphrase" | pacod-gate backup /root/backup > /tmp/last || fail "no backup through control"
[ "$(stat -c '%a %U' /root/backup)" = '600 root' ] || fail "others can read the backup"
echo "$passphrase" | pacod-gate restore /root/backup | grep -q 'version 3 is active' || fail "no restore through control"
kill "$control"; wait "$control" || true
echo "$passphrase" | pacod-gate backup /root/second > /tmp/last || fail "no backup without control"
echo "$passphrase" | pacod-gate restore /root/second | grep -q 'version 4 is active' || fail "no restore without control"
[ "$(stat -c '%a %U' /root/second)" = '600 root' ] || fail "others can read the second backup"
[ -z "$(find $root -user root)" ] || fail "files of root in the store after a restore"
echo "users: everything as expected"
