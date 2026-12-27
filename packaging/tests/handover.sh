#!/bin/sh
# Pi-hole hands its devices over to pacod-gate, and no device gets another address. With the real program
# of Pi-hole, as another machine in the same network. As dhcp.sh, only in a container WITHOUT network that
# is thrown away. Takes 3 minutes, because devices ask another server only when their lease is almost over.
#
# Usage: handover.sh <program> <pihole-FTL of version 6> <a gravity.db>
set -eu
DNS='"10.77.0.1:53"'
. "$(dirname "$0")/dhcp-common.sh"
ftl=$2 database=$3

# On the same machine, questions to the network do not reach the other server.
config '[[dhcp]]
interface = "lan0"
range = ["10.77.0.200", "10.77.0.210"]'
cat > /tmp/other.py <<'P'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", 67)); print("ready", flush=True); time.sleep(60)
P
python3 -I /tmp/other.py > /tmp/other.out &
other=$!
until_ok "the other server" grep -q ready /tmp/other.out
sed 's/^while.*/{/; s/^done/}/' /root/dhcp > /root/once
timeout 10 sh /root/once > /tmp/dhcp.log 2>&1 && fail "it does not see the other server on this machine"
grep 'another program on this machine is a DHCP server' /tmp/dhcp.log || fail "the reason"
kill "$other"
config ""

mkdir -p /etc/pihole /var/log/pihole /run/pihole
cp "$database" /etc/pihole/gravity.db
cat > /etc/pihole/pihole.toml <<'C'
[dns]
  interface = "eth0"
  listeningMode = "ALL"
[dns.domain]
  name = "lan"
[dhcp]
  active = true
  start = "10.77.0.100"
  end = "10.77.0.120"
  router = "10.77.0.2"
  netmask = "255.255.255.0"
  leaseTime = "120"
  hosts = ["02:00:00:00:01:03,10.77.0.50,printer"]
[ntp.ipv4]
  active = false
[ntp.ipv6]
  active = false
[ntp.sync]
  active = false
[webserver]
  port = ""
C
device pihole 02:00:00:00:00:02
ip -n pihole addr add 10.77.0.2/24 dev eth0
ip netns exec pihole "$ftl" -f > /tmp/ftl.out 2>&1 &
pihole=$!

printf '#!/bin/sh\necho "$1 $ip" >> "/tmp/got-$DEVICE"\ncase $1 in bound|renew) ip addr replace "$ip/$mask" dev "$interface";; esac\n' > /tmp/udhcpc
chmod +x /tmp/udhcpc
# Name, last part of the MAC address, further options. The device never gives its address back.
join() {
	name=$1; shift
	ip netns exec "$name" env DEVICE="$name" busybox udhcpc -i eth0 -s /tmp/udhcpc -f -t 5 -T 2 -A 3 "$@" >> "/tmp/$name.out" 2>&1 &
	eval "pid_$name=$!"
}
address() { ip -n "$1" -4 -o addr show dev eth0 | awk '{print $4; exit}' | cut -d/ -f1; }
has() { [ -n "$(address "$1")" ]; }
for entry in "phone 01" "camera 02 -C" "printer 03" "laptop 04" "tablet 05"; do
	set -- $entry
	device "$1" "02:00:00:00:01:$2"
	name=$1; shift 2
	join "$name" -x "hostname:$name" "$@"
	until_ok "$name has an address of Pi-hole" has "$name"
done
[ "$(address printer)" = 10.77.0.50 ] || fail "the fixed address of Pi-hole"

echo "== the export, and a device that comes after it"
mkdir -p /tmp/export
until_ok "Pi-hole has written the leases" sh -c '[ "$(grep -c . /etc/pihole/dhcp.leases)" -ge 5 ]'
cp /etc/pihole/pihole.toml /etc/pihole/gravity.db /etc/pihole/dhcp.leases /tmp/export/
device late 02:00:00:00:01:06
# It writes to /proc/sys, which containers can only read. The mount is only for this namespace.
late() { ip netns exec late sh -c 'mount -t proc proc /proc && exec dhcpcd -4 -B -C resolv.conf -h late eth0' >> /tmp/late.out 2>&1 & pid_late=$!; }
late
until_ok "the late device has an address of Pi-hole" has late
all="phone camera printer laptop tablet late"
for name in $all; do echo "$name $(address "$name")"; done | tee /tmp/before
# Switched off without a word.
kill -9 "$pid_tablet"; ip -n tablet addr flush dev eth0

echo "== import"
pacod-gate import pihole /tmp/export > /tmp/new.toml 2> /tmp/report || { cat /tmp/report; fail import; }
grep -E 'DHCP|dhcp' /tmp/report
sed -i 's/^interface = "eth0"/interface = "lan0"/' /tmp/new.toml
sed -n '/\[\[dhcp\]\]/,$p' /tmp/new.toml
# The lists of the export are nowhere in this network.
sed -i 's/^lists = .*/lists = []/; /^\[\[list\]\]/,/^$/d' /tmp/new.toml
pacod-gate leases import /tmp/export/dhcp.leases | tee /tmp/last
grep -q 'taken over: 5 current leases' /tmp/last || fail "the leases"

echo "== while Pi-hole runs, nobody gets an address here"
sh /root/dhcp > /tmp/dhcp.log 2>&1 &
pacod-gate apply /tmp/new.toml || fail apply
until_ok "Pi-hole is found" sh -c 'pacod-gate status | grep "no addresses on lan0: another DHCP server answers (10.77.0.2)"'
sleep 10
if grep 'lan0: addresses' /tmp/dhcp.log; then fail "it did not wait"; fi

echo "== Pi-hole goes"
kill "$pihole"; wait "$pihole" || true
until_ok "the search ends" grep -q 'lan0: addresses' /tmp/dhcp.log
# Comes back, and has forgotten its address.
join tablet -x hostname:tablet
# Starts again, and asks for the address that it had.
kill -9 "$pid_late"; ip -n late addr flush dev eth0
late
until_ok "the tablet has an address" has tablet
until_ok "the late device has an address" has late
echo "== every lease comes from here now"
renewed() { [ "$(pacod-gate leases | grep -c '02:00:00:00:01:0[1-6]')" = 6 ] && grep -c '^[0-9a-f]' $root/dhcp/leases > /tmp/lines; }
# A new device proves that addresses in use are not given twice.
device guest 02:00:00:00:01:07
join guest -x hostname:guest
until_ok "the guest has an address" has guest
if grep -q " $(address guest)\$" /tmp/before; then fail "the guest has the address of another device"; fi
# Longer than any lease of Pi-hole: whoever has an address now has asked here.
sleep 125
for name in $all; do echo "$name $(address "$name")"; done > /tmp/after
diff /tmp/before /tmp/after || fail "a device has another address"
for name in phone camera printer laptop tablet; do
	if grep -v "^deconfig" "/tmp/got-$name" | cut -d' ' -f2 | sort -u | grep -v "^$(address "$name")\$"; then fail "$name had another address"; fi
done
renewed || fail "not all devices are known here"
pacod-gate leases
pacod-gate status | grep -E 'lan0|DHCP'
if pacod-gate status | grep 'another DHCP server'; then fail "Pi-hole still counts"; fi

echo "== it comes back: an alert, but every device still gets its address"
ip netns exec pihole "$ftl" -f > /tmp/ftl.out 2>&1 &
pihole=$!
sleep 3
device visitor 02:00:00:00:01:08
join visitor -x hostname:visitor
until_ok "Pi-hole is reported" sh -c 'pacod-gate status | grep "another DHCP server answers on lan0: 10.77.0.2"'
pacod-gate status | grep -q 'addresses in use' || fail "addresses are not given any more"
# After a new start too: a search never stops a server that was already in use.
: > /tmp/dhcp.log
pkill -x -f 'pacod-gate dhcp'
sleep 3
grep 'lan0: addresses' /tmp/dhcp.log || fail "it waits after a new start"
kill "$pihole"

echo "handover: everything as expected"
