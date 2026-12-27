#!/bin/sh
# Tests the overview of devices with a second device: a network namespace with one interface, which has
# an IPv4 address and two IPv6 addresses. Runs as root in a container that is thrown away, which needs
# the right to change its network (NET_ADMIN, SYS_ADMIN), iproute2 and python3.
#
# Usage: devices.sh <program>
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
cp "$1" /usr/bin/pacod-gate
if ! command -v ip > /dev/null || ! command -v python3 > /dev/null; then
	apt-get update -qq && apt-get install -qqy --no-install-recommends iproute2 python3-minimal > /dev/null
fi
fail() { echo "FAILED: $1"; pacod-gate devices || true; ip neigh || true; exit 1; }
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 2> /dev/null || true
ip netns add device
ip link add gate0 type veth peer name eth0 netns device
ip link set gate0 up
ip addr add 10.77.0.1/24 dev gate0
ip -6 addr add fd77::1/64 dev gate0 nodad
ip -n device link set eth0 address 28:6f:b9:00:00:01
ip -n device link set eth0 up
ip -n device addr add 10.77.0.2/24 dev eth0
ip -n device -6 addr add fd77::2/64 dev eth0 nodad
sleep 3
mkdir -p /var/lib/pacod-gate/manufacturers
echo 'MA-L,286FB9,"Test ""Maker"", Inc.",Street' > /var/lib/pacod-gate/manufacturers/oui.csv
cat > /root/config.toml <<'C'
[server]
listen = ["0.0.0.0:53", "[::]:53"]
[[upstream]]
url = "udp://192.0.2.53"
[[record]]
name = "tv.home.arpa"
type = "A"
data = "10.77.0.2"
C
pacod-gate apply /root/config.toml
pacod-gate control & pacod-gate dns &
sleep 8
link_local=$(ip -6 addr show dev gate0 scope link | sed -n 's/.*inet6 \([^/]*\).*/\1/p')
cat > /root/ask.py <<'P'
import socket, sys
query = bytes.fromhex('000101000001000000000000') + b'\x02tv\x04home\x04arpa\x00\x00\x01\x00\x01'
for server in sys.argv[1:]:
    family, _, _, _, target = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(query, target)
    assert s.recv(512)[-4:] == bytes([10, 77, 0, 2]), server
P
# Again after more than a minute: the kernel may learn the address only with the first answer.
for _ in $(seq 30); do
	ip netns exec device python3 -I /root/ask.py 10.77.0.1 fd77::1 "$link_local%eth0" || fail "no answer"
	sleep 3
	pacod-gate devices > /tmp/devices
	[ "$(grep -c first /tmp/devices)" = 1 ] && [ "$(grep -cE '^  (10\.77|fd77|fe80)' /tmp/devices)" = 3 ] && break
done
cat /tmp/devices
[ "$(grep -c first /tmp/devices)" = 1 ] || fail "the device does not appear once"
[ "$(grep -cE '^  (10\.77\.0\.2|fd77::2|fe80::)' /tmp/devices)" = 3 ] || fail "an address is missing"
grep -q '^28:6f:b9:00:00:01 (Test "Maker", Inc.), tv.home.arpa$' /tmp/devices || fail "MAC address, manufacturer or name"
if pacod-gate status | grep 'without protection'; then fail "a protection is missing"; fi
echo "devices: everything as expected"
