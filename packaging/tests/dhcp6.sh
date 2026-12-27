#!/bin/sh
# Tests the settings over IPv6 with real devices: the kernel, systemd-networkd and dhclient. As dhcp.sh, only
# in a container WITHOUT network that is thrown away; IPv6 must be on in it:
# --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0
#
# Usage: dhcp6.sh <program>
set -eu
DNS='"0.0.0.0:53", "[::]:53"'
. "$(dirname "$0")/dhcp-common.sh"
here=$(dirname "$0")
range='[[record]]
name = "gate.home.arpa"
type = "A"
data = "10.77.0.1"
[[dhcp]]
interface = "lan0"
range = ["10.77.0.100", "10.77.0.150"]
domain = "home.arpa"'
server() { pgrep -x -f 'pacod-gate dhcp'; }
ip -6 addr add 2001:db8:1::1/64 dev lan0 nodad
config "$range"
sh /root/dhcp > /tmp/dhcp.log 2>&1 &
until_ok "ready" grep -q 'lan0: addresses 10.77.0.100 to 10.77.0.150' /tmp/dhcp.log
setpriv --reuid pacod-gate-dns --regid pacod-gate --clear-groups --no-new-privs \
	--inh-caps -all,+net_bind_service --ambient-caps -all,+net_bind_service --bounding-set -all,+net_bind_service \
	pacod-gate dns > /tmp/dns.log 2>&1 &
until_ok "the DNS server" sh -c "pacod-gate status | grep -q '^dns: running'"

# Without `ipv6`, nobody hears anything.
device plain 02:00:00:00:01:01
global() { ip -n "$1" -6 addr show dev eth0 scope global; }
sleep 3
[ -z "$(global plain)" ] || { global plain; fail "advertisements although nobody wants them"; }

config "$range
ipv6 = true"
has() { global "$1" | grep "inet6 $2:" | grep -qv deprecated; }
is_old() { global "$1" | grep "inet6 $2:" | grep -q deprecated; }
until_ok "an address from the prefix" has plain 2001:db8:1:
if grep -q 'this system lacks' /tmp/dhcp.log; then fail "a protection is missing"; fi
link=$(ip -6 addr show dev lan0 scope link | sed -n 's/.*inet6 \([^/]*\).*/\1/p')
pacod-gate status | tee /tmp/status
grep -qF "    IPv6: DNS server $link; networks 2001:db8:1::/64" /tmp/status || fail "the status"
[ -z "$(ip -n plain -6 route show default)" ] || fail "devices use this machine as a router"

# The announced server answers, and from this address.
cat > /tmp/ask.py <<'P'
import socket, sys
server = (sys.argv[1], 53, 0, socket.if_nametoindex("eth0"))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(3)
name = b"".join(bytes([len(l)]) + l for l in b"gate.home.arpa".split(b".")) + b"\0"
s.sendto(b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + name + b"\0\1\0\1", server)
reply, by = s.recvfrom(1500)
assert by[0].split("%")[0] == sys.argv[1] and reply[:2] == b"\x12\x34" and reply.endswith(bytes([10, 77, 0, 1])), (reply, by)
P
ip netns exec plain python3 -I /tmp/ask.py "$link" || fail "the announced DNS server does not answer"

device networkd 02:00:00:00:04:01
mkdir -p /run/systemd/network /run/systemd/netif
printf '[Match]\nName=eth0\n[Network]\nDHCP=no\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n[IPv6AcceptRA]\nUseDomains=yes\nUseDNS=yes\n' > /run/systemd/network/eth0.network
useradd -r systemd-network 2> /dev/null || true
chown -R systemd-network /run/systemd/netif
ip netns exec networkd sh -c 'mount -t sysfs -o ro sysfs /sys && exec /usr/lib/systemd/systemd-networkd' > /tmp/networkd.out 2>&1 &
knows() { cat /run/systemd/netif/links/*; grep -hE '^DNS=' /run/systemd/netif/links/* | grep -qF "$link" && grep -qE '^DOMAINS=.*home.arpa' /run/systemd/netif/links/*; }
until_ok "systemd-networkd gets an address" has networkd 2001:db8:1:
until_ok "systemd-networkd knows server and domain" knows

device dhclient 02:00:00:00:03:01
printf '#!/bin/sh\necho "$reason $new_dhcp6_name_servers $new_dhcp6_domain_search" >> /tmp/dhclient6\n' > /tmp/dhclient
chmod +x /tmp/dhclient
until_ok "a link-local address" sh -c "ip -n dhclient -6 addr show dev eth0 scope link | grep inet6 | grep -qv tentative"
ip netns exec dhclient timeout 20 dhclient -6 -S -1 -v -sf /tmp/dhclient -lf /tmp/dhclient.leases -pf /tmp/dhclient.pid eth0 > /tmp/dhclient.out 2>&1 ||
	fail "dhclient -6 -S"
grep -q "$link home.arpa" /tmp/dhclient6 || { cat /tmp/dhclient6; fail "the settings of dhclient"; }
echo "kernel, systemd-networkd and dhclient have address, server and domain"

# The provider gives another prefix. First the old address is gone at once, as after a new start of a router;
# then it is still there but no longer wanted, as if a router had said so. No device and no process starts again.
before=$(server)
ip -6 addr add 2001:db8:2::1/64 dev lan0 nodad; ip -6 addr del 2001:db8:1::1/64 dev lan0
for name in plain networkd dhclient; do
	until_ok "$name follows" has $name 2001:db8:2:
	until_ok "$name leaves the old prefix" is_old $name 2001:db8:1:
done
ip -6 addr add 2001:db8:3::1/64 dev lan0 nodad
ip -6 addr change 2001:db8:2::1/64 dev lan0 preferred_lft 0 valid_lft 7200
for name in plain networkd dhclient; do
	until_ok "$name follows again" has $name 2001:db8:3:
	until_ok "$name leaves the second prefix" is_old $name 2001:db8:2:
done
knows > /tmp/last || { cat /tmp/last; fail "the DNS server has changed"; }
ip netns exec plain python3 -I /tmp/ask.py "$link" || fail "the DNS server does not answer after the change"
[ "$(server)" = "$before" ] || fail "the server had to start again"
echo "two changed prefixes: all devices follow, with the same DNS server"

# However many devices ask, there is one answer for all in 3 seconds.
cat > /tmp/flood.py <<'P'
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.settimeout(0.002)
routers, seen, end = ("ff02::2", 0, 0, socket.if_nametoindex("eth0")), 0, time.monotonic() + 7
while time.monotonic() < end:
    s.sendto(b"\x85\0\0\0\0\0\0\0", routers)
    try: seen += s.recv(1500)[0] == 134
    except TimeoutError: pass
print(seen, "advertisements in 7 seconds")
assert 2 <= seen <= 3
P
ip netns exec plain python3 -I /tmp/flood.py || fail "the number of answers"

# Off again: devices forget at once what the advertisements said. This is visible only for the domain, because
# systemd-networkd also has the server from DHCPv6, which nobody can take back. It asks again after 30 minutes.
config "$range"
forgets() { ! grep -hE '^DOMAINS=.*home.arpa' /run/systemd/netif/links/*; }
until_ok "devices forget the domain" forgets
[ "$(server)" = "$before" ] || fail "the server had to start again"
# An interface without IPv6 gets addresses for IPv4, and somebody hears about the rest.
config "$range
ipv6 = true"
ip -6 addr flush dev lan0
until_ok "a word about the missing address" sh -c "pacod-gate status | grep -q 'attention: no settings over IPv6 on lan0: the interface has no IPv6 address'"
pacod-gate status | grep -q 'lan0: 0 of 51 addresses in use' || fail "IPv4 must go on"
if grep -v 'pacod-gate dhcp: \(uses version\|waiting\|lan0: found no other DHCP server\|lan0: addresses\|starts again, for IPv6 on lan0\)' /tmp/dhcp.log; then fail "unexpected words"; fi
echo "dhcp over IPv6: everything as expected"
