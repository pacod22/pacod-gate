#!/bin/sh
# Installation, update, removal and purge from a signed package source, with systemd.
# Runs as root on a machine that is thrown away and was started with systemd.
#
# Usage: deb.sh <program>, with NO_DHCP=1 where nobody may start a DHCP server
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/common.sh"
program=$(realpath "$1")
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1798329600}" DEBIAN_FRONTEND=noninteractive
[ -d /run/systemd/system ] || fail "systemd is not running"
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential debhelper apt-utils gnupg openssl bind9-dnsutils iproute2 nftables netcat-openbsd procps > /dev/null
ask() { dig +short +time=1 +tries=1 @127.0.0.1 "$1" A; }

keys=$(mktemp -d); source=$(mktemp -d); chmod 755 "$source"
export GNUPGHOME="$keys/gnupg"; mkdir -m 700 "$GNUPGHOME"
for name in right wrong; do
	gpg --batch --quiet --passphrase '' --quick-generate-key "$name@test.invalid" rsa3072 sign 2d
done
for revision in 1 2; do
	for place in "$source" "$keys/again"; do
		"$here/../build.sh" deb "$program" $revision "$place" > /tmp/build 2>&1 || { cat /tmp/build; fail "build"; }
	done
done
for file in "$source"/*.deb; do cmp "$file" "$keys/again/${file##*/}" || fail "two builds differ"; done
mv "$source"/*-2_*.deb "$keys/"
"$here/../repository.sh" apt "$source" right@test.invalid 2> /dev/null
trusted=/usr/share/keyrings/pacod-gate-test.gpg
echo "deb [signed-by=$trusted] file:$source stable main" > /etc/apt/sources.list.d/pacod-gate-test.list
# Only this source, and an error if it is not accepted.
update() { apt-get update -qq -o Dir::Etc::SourceList=/dev/null -o APT::Update::Error-Mode=any > /tmp/update 2>&1; }

echo "== a source with another key is refused"
gpg --batch --export wrong@test.invalid > $trusted; chmod 644 $trusted
if update; then fail "a wrong key was accepted"; fi
if apt-get install -y -qq pacod-gate > /dev/null 2>&1; then fail "installed with a wrong key"; fi
cp "$source/pacod-gate.gpg" $trusted

echo "== installation"
update || { cat /tmp/update; fail "the source is refused"; }
apt-get install -y -qq pacod-gate > /tmp/install 2>&1 || { cat /tmp/install; fail "installation"; }
systemctl is-enabled --quiet pacod-gate-control pacod-gate-dns || fail "the services are not enabled"
if systemctl is-enabled --quiet pacod-gate-dhcp || systemctl is-active --quiet pacod-gate-dhcp; then
	fail "the DHCP server runs although nobody asked for it"
fi
if systemctl is-enabled --quiet pacod-gate-gateway || systemctl is-active --quiet pacod-gate-gateway; then
	fail "the URL gateway runs although nobody asked for it"
fi
start_provider
check_installed
systemctl start pacod-gate-dhcp
until_ok "dhcp waits for its configuration" sh -c 'journalctl -u pacod-gate-dhcp | grep -q "waiting for \[\[dhcp\]\]"'
gateway() { systemctl "$1" pacod-gate-gateway; }
check_gateway gateway
check_api systemctl restart pacod-gate-control
firewall() { systemctl "$1" pacod-gate-firewall; }
check_firewall firewall
systemctl is-enabled --quiet pacod-gate-firewall || fail "the rules are missing after a restart"
pids() { systemctl show -P MainPID pacod-gate-control pacod-gate-dns pacod-gate-dhcp pacod-gate-gateway | grep . | tr '\n' ' '; }

echo "== a changed package and a changed index are refused"
mkdir "$keys/good"
mv "$keys"/*-2_*.deb "$source/"
"$here/../repository.sh" apt "$source" right@test.invalid 2> /dev/null
cp -r "$source/." "$keys/good/"
update || fail "the source is refused"
printf 'x' | dd of="$(ls "$source"/pool/*-2_*.deb)" bs=1 seek=200000 conv=notrunc 2> /dev/null
if apt-get install -y -qq pacod-gate > /dev/null 2>&1; then fail "a changed package was accepted"; fi
cp "$keys"/good/pool/* "$source/pool/"
for file in "$source"/dists/stable/main/binary-*/Packages; do echo >> "$file"; rm "$file.gz"; done
rm -rf /var/lib/apt/lists/*pacod* /var/lib/apt/lists/*_tmp.*
if update; then fail "a changed index was accepted"; fi
cp -r "$keys/good/." "$source/"
dpkg-query -W -f '${Version}' pacod-gate | grep -q -- '-1$' || fail "a refused package was installed"

echo "== update"
before=$(pids)
update || { cat /tmp/update; fail "the source is refused"; }
apt-get install -y -qq pacod-gate > /tmp/install 2>&1 || { cat /tmp/install; fail "update"; }
dpkg-query -W -f '${Version}' pacod-gate | grep -q -- '-2$' || fail "the new revision is not installed"
after=$(pids)
echo "processes before: $before after: $after"
for process in $before; do case " $after" in *" $process "*) fail "an old process still runs" ;; esac; done
check_updated "$before" "$after"
systemctl is-active --quiet pacod-gate-dhcp || fail "the DHCP server does not run after the update"
systemctl is-active --quiet pacod-gate-gateway || fail "the URL gateway does not run after the update"
if systemctl is-enabled --quiet pacod-gate-dhcp; then fail "the update has enabled the DHCP server"; fi
[ -n "${NO_DHCP:-}" ] || sh "$here/dhcp-service.sh"

echo "== removal keeps the data, purge deletes it"
apt-get remove -y -qq pacod-gate > /dev/null 2>&1
if pgrep -f /usr/bin/pacod-gate; then fail "processes are still running"; fi
if has_rules; then fail "the rules of the firewall are left"; fi
[ ! -e /usr/bin/pacod-gate ] || fail "the program is left"
[ -e /var/lib/pacod-gate/current ] || fail "configuration and lists are lost"
apt-get purge -y -qq pacod-gate > /dev/null 2>&1
[ ! -e /var/lib/pacod-gate ] || fail "purge left data"
[ ! -e /etc/pacod-gate/firewall.json ] || fail "purge left the rules of the firewall"
kill $provider
rm /etc/apt/sources.list.d/pacod-gate-test.list
echo "deb: everything as expected"
