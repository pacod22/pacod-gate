#!/bin/sh
# Installation, update and removal from a signed package source, with OpenRC.
# Runs as root in a container of Alpine that is thrown away; needs NET_ADMIN.
#
# Usage: apk.sh <program>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/common.sh"
program=$(realpath "$1")
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798329600}"
apk add --quiet abuild openssl openrc nftables
ask() { nslookup -type=a "$1" 127.0.0.1; }
# A container has no network service of its own.
echo 'rc_provide="loopback net"' >> /etc/rc.conf
mkdir -p /run/openrc; touch /run/openrc/softlevel

keys=$(mktemp -d); source=$(mktemp -d); chmod 755 "$source"
new_key() { openssl genrsa -out "$keys/$1.rsa" 2048 2>/dev/null; openssl rsa -in "$keys/$1.rsa" -pubout -out "$keys/$1.rsa.pub" 2>/dev/null; }
new_key right; new_key wrong
export PACKAGER_PRIVKEY=$keys/right.rsa
addgroup -S pacod-gate; for user in pacod-gate pacod-gate-dns pacod-gate-dhcp pacod-gate-gateway; do adduser -S -D -H -G pacod-gate $user; done
# The build needs the key; the installation must not have it yet.
cp "$keys/right.rsa.pub" /etc/apk/keys/
for revision in 0 1; do
	"$here/../build.sh" apk "$program" $revision "$source" > /tmp/build 2>&1 || { cat /tmp/build; fail "build"; }
	"$here/../build.sh" apk "$program" $revision "$keys/again" > /dev/null 2>&1
done
arch=$(apk --print-arch)
for file in "$source/$arch"/*.apk; do cmp "$file" "$keys/again/$arch/${file##*/}" || fail "two builds differ"; done
for user in pacod-gate-gateway pacod-gate-dhcp pacod-gate-dns pacod-gate; do deluser $user; done; delgroup pacod-gate 2>/dev/null || true
mv "$source/$arch"/*-r1.apk "$keys/"
"$here/../repository.sh" apk "$source"
rm /etc/apk/keys/right.rsa.pub
cp /etc/apk/repositories "$keys/repositories"
echo "$source" >> /etc/apk/repositories

echo "== a source without a trusted key is refused"
apk update 2>&1 | grep -q 'UNTRUSTED' || fail "an unknown key was accepted"
apk add pacod-gate 2>/dev/null && fail "installed without a trusted key"
cp "$keys/right.rsa.pub" /etc/apk/keys/

echo "== installation"
apk update --quiet
apk add --quiet pacod-gate || fail "installation"
start_provider
rc-service pacod-gate-control start; rc-service pacod-gate-dns start
rc-update --quiet add pacod-gate-control default; rc-update --quiet add pacod-gate-dns default
check_installed
# Without [[dhcp]] it opens nothing: it must never answer in the network of this container.
rc-service pacod-gate-dhcp start
until_ok "the DHCP server runs" pgrep -x -f '/usr/bin/pacod-gate dhcp'
sleep 2
dhcp=$(pgrep -x -f '/usr/bin/pacod-gate dhcp')
[ "$(stat -c %U "/proc/$dhcp")" = pacod-gate-dhcp ] || fail "the DHCP server has another user"
grep -qi '^CapEff:.*0000000000002400$' "/proc/$dhcp/status" || { grep Cap "/proc/$dhcp/status"; fail "the rights of the DHCP server"; }
gateway() { rc-service pacod-gate-gateway "$1"; }
check_gateway gateway
check_api rc-service pacod-gate-control restart
firewall() { rc-service pacod-gate-firewall "$1"; }
check_firewall firewall
grep -q 'rc-update add pacod-gate-firewall' /tmp/last || fail "nobody says that the rules are missing after a restart"
rc-update --quiet add pacod-gate-firewall default
echo yes | pacod-gate firewall activate > /tmp/last
if grep -q 'rc-update' /tmp/last; then fail "the service is enabled, but activate does not see it"; fi
echo 'control_args=" "' >> /etc/conf.d/pacod-gate-control

echo "== a changed package and a changed index are refused"
mkdir "$keys/good"; cp "$source/$arch"/* "$keys/good/"
mv "$keys"/pacod-gate-*-r1.apk "$source/$arch/"
"$here/../repository.sh" apk "$source"
cp "$source/$arch"/*-r1.apk "$source/$arch/APKINDEX.tar.gz" "$keys/"
printf 'x' | dd of="$(ls "$source/$arch"/*-r1.apk)" bs=1 seek=200000 conv=notrunc 2>/dev/null
apk update --quiet
apk upgrade pacod-gate 2>/dev/null && fail "a changed package was accepted"
apk list -I pacod-gate 2>/dev/null | grep -q -- '-r0 ' || fail "a changed package was installed"
cmp "$program" /usr/bin/pacod-gate || fail "a changed package left files"
cp "$keys"/*-r1.apk "$source/$arch/"
(PACKAGER_PRIVKEY=$keys/wrong.rsa; export PACKAGER_PRIVKEY; "$here/../repository.sh" apk "$source")
apk update 2>&1 | grep -q 'UNTRUSTED' || fail "an index with a wrong signature was accepted"
cp "$keys/APKINDEX.tar.gz" "$source/$arch/"

echo "== update"
before=$(pgrep -x -f '/usr/bin/pacod-gate (dns|control ?)' | sort | tr '\n' ' ')
apk update --quiet; apk upgrade --quiet pacod-gate
apk list -I pacod-gate 2>/dev/null | grep -q -- '-r1 ' || fail "the new revision is not installed"
after=$(pgrep -x -f '/usr/bin/pacod-gate (dns|control ?)' | sort | tr '\n' ' ')
echo "processes before: $before after: $after"
for process in $before; do case " $after" in *" $process "*) fail "an old process still runs" ;; esac; done
check_updated "$before" "$after"
grep -q 'control_args=" "' /etc/conf.d/pacod-gate-control || fail "own settings are lost"

echo "== removal"
apk del --quiet pacod-gate
sleep 1
if pgrep -f /usr/bin/pacod-gate; then fail "processes are still running"; fi
if has_rules; then fail "the rules of the firewall are left"; fi
[ ! -e /usr/bin/pacod-gate ] && [ ! -e /etc/init.d/pacod-gate-dns ] || fail "files are left"
if rc-update show | grep pacod-gate; then fail "the services are still enabled"; fi
[ -e /var/lib/pacod-gate/current ] || fail "configuration and lists are lost"
kill $provider
echo "apk: everything as expected"
