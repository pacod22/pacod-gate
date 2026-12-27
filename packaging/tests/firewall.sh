#!/bin/sh
# The rules against other DNS servers, with a client, a router and servers in networks of their own.
# Runs as root in a container of Alpine that is thrown away; needs NET_ADMIN and
# SYS_ADMIN, and forwarding switched on.
#
# Usage: firewall.sh <program>
set -eu
cp "$1" /usr/bin/pacod-gate
fail() { echo "FAILED: $1"; nft list ruleset; exit 1; }
apk add --quiet nftables iptables iproute2 socat bind-tools
root=/var/lib/pacod-gate
addgroup -S pacod-gate; adduser -S -D -H -G pacod-gate pacod-gate
install -d -m 750 -o pacod-gate -g pacod-gate $root

# client (10.1.0.2, fd01::2) -- lan0, this machine, wan0 -- servers
for name in client servers; do ip netns add $name; ip -n $name link set lo up; done
ip link add lan0 type veth peer name eth0 netns client
ip link add wan0 type veth peer name eth0 netns servers
ip addr add 10.1.0.1/24 dev lan0; ip -6 addr add fd01::1/64 dev lan0 nodad; ip link set lan0 up
ip addr add 10.2.0.1/24 dev wan0; ip -6 addr add fd02::1/64 dev wan0 nodad; ip link set wan0 up; ip link set lo up
ip -n client addr add 10.1.0.2/24 dev eth0; ip -n client -6 addr add fd01::2/64 dev eth0 nodad
ip -n client addr add 10.1.0.3/24 dev eth0; ip -n client -6 addr add fd01::3/64 dev eth0 nodad preferred_lft 0
# Without a choice of its own, the client must not use the addresses with the exception.
ip -n client link set eth0 up
ip -n client route add default via 10.1.0.1; ip -n client -6 route add default via fd01::1
ip -n servers link set eth0 up
ip -n servers addr add 10.2.0.2/24 dev eth0; ip -n servers -6 addr add fd02::2/64 dev eth0 nodad
ip -n servers route add default via 10.2.0.1; ip -n servers -6 route add default via fd02::1
# A public DNS server, one of the known ones for HTTPS, and any other web server.
for address in 192.0.2.53 9.9.9.9 192.0.2.80; do
	ip -n servers addr add $address/32 dev lo; ip route add $address/32 via 10.2.0.2
done
for address in 2001:db8::53 2620:fe::fe 2001:db8::80; do
	ip -n servers -6 addr add $address/128 dev lo nodad; ip -6 route add $address/128 via fd02::2
done
for what in ipv4/ip_forward ipv6/conf/all/forwarding; do
	[ "$(cat /proc/sys/net/$what)" = 1 ] || fail "start the container with forwarding, as in ci.yml"
done
for port in 53 443 853; do
	ip netns exec servers socat TCP6-LISTEN:$port,fork,reuseaddr,ipv6only=0 SYSTEM:'echo open' &
	# One for each address, because an answer must come from the address that was asked.
	for address in 192.0.2.53 9.9.9.9 192.0.2.80; do
		ip netns exec servers socat UDP4-LISTEN:$port,bind=$address,fork,reuseaddr SYSTEM:'echo open' &
	done
	for address in 2001:db8::53 2620:fe::fe 2001:db8::80; do
		ip netns exec servers socat "UDP6-LISTEN:$port,bind=[$address],fork,reuseaddr" SYSTEM:'echo open' &
	done
done

cat > /root/config.toml <<'C'
[server]
listen = ["0.0.0.0:53", "[::]:53"]
dnssec = false
[[upstream]]
url = "udp://192.0.2.99"
[[record]]
name = "here.example"
type = "A"
data = "192.0.2.7"
[bypass]
interfaces = ["lan0"]
except = ["10.1.0.3", "fd01::3"]
C
chmod 755 /var/lib; pacod-gate apply /root/config.toml
su -s /bin/sh pacod-gate -c 'pacod-gate dns' > /tmp/dns 2>&1 &
sleep 2

in_client() { ip netns exec client "$@"; }
tcp() { in_client socat -T2 -u TCP:"$1",connect-timeout=2${2:+,bind=$2} - 2>/dev/null | grep -q open; }
udp() { echo x | in_client socat -t1 -T1 - UDP:"$1"${2:+,bind=$2} 2>/dev/null | grep -q open; }
ours() { in_client dig +short +time=1 +tries=1 "@$1" ${2:+-b "$2"} ${3:-} here.example A 2>/dev/null | grep -qx 192.0.2.7; }
everything_open() {
	for server in 192.0.2.53 '[2001:db8::53]'; do
		for port in 53 853; do
			tcp "$server:$port" || fail "$1: TCP $server $port is closed"
			udp "$server:$port" || fail "$1: UDP $server $port is closed"
		done
	done
	for server in 9.9.9.9 '[2620:fe::fe]'; do
		tcp "$server:443" || fail "$1: TCP $server 443 is closed"; udp "$server:443" || fail "$1: UDP $server 443 is closed"
	done
}
# The same for rules on this machine and for those for a router.
encrypted_closed() {
	for server in 192.0.2.53 '[2001:db8::53]'; do
		! tcp "$server:853" || fail "$1: DNS over TLS to $server"; ! udp "$server:853" || fail "$1: DNS over QUIC to $server"
	done
	for server in 9.9.9.9 '[2620:fe::fe]'; do
		! tcp "$server:443" || fail "$1: DNS over HTTPS to $server"; ! udp "$server:443" || fail "$1: HTTP/3 to $server"
	done
	for server in 192.0.2.80 '[2001:db8::80]'; do
		tcp "$server:443" || fail "$1: the web is closed for $server"; udp "$server:443" || fail "$1: HTTP/3 is closed for $server"
	done
	tcp 9.9.9.9:443 10.1.0.3 || fail "$1: the exception does not work"
	tcp '[2620:fe::fe]:443' '[fd01::3]' || fail "$1: the exception does not work for IPv6"
}

# Rules of somebody else, which must stay as they are.
nft 'table inet other { chain c { type filter hook forward priority 0; policy accept; tcp dport 9999 drop; }; }'
nft list ruleset > /tmp/before
everything_open "without rules"

ip -n client route get 192.0.2.53 | grep -q 'src 10.1.0.2 ' || fail "the client uses another address"
ip -n client route get 2001:db8::53 | grep -q 'src fd01::2 ' || fail "the client uses another IPv6 address"

echo "== nothing without consent"
echo no | pacod-gate firewall activate > /tmp/shown 2>&1 && fail "activated without consent"
grep -q 'redirect to :53' /tmp/shown || fail "the rules are not shown"
nft list ruleset | cmp - /tmp/before || fail "something was changed without consent"
[ ! -e /etc/pacod-gate/firewall.json ] || fail "rules were stored without consent"
su -s /bin/sh pacod-gate -c 'echo yes | pacod-gate firewall activate' > /tmp/user 2>&1 && fail "another user can change the firewall"

echo "== active"
echo yes | pacod-gate firewall activate > /tmp/shown || fail "activate"
for server in 192.0.2.53 2001:db8::53; do
	ours $server || fail "UDP to $server is not redirected"
	ours $server "" +tcp || fail "TCP to $server is not redirected"
done
ours 10.1.0.1 || fail "the own address"
ours fd01::1 || fail "the own IPv6 address"
udp 192.0.2.53:53 10.1.0.3 || fail "the exception for port 53"
encrypted_closed "own rules"
# Again: replaces itself.
echo yes | pacod-gate firewall activate > /dev/null || fail "activate again"
[ "$(nft list tables | grep -c pacod_gate)" = 1 ] || fail "the table is there twice"

[ "$(stat -c '%U %a' /etc/pacod-gate /etc/pacod-gate/firewall.json | tr '\n' ' ')" = "root 755 root 644 " ] || fail "rights"

echo "== start of the system"
nft delete table inet pacod_gate
pacod-gate firewall load && encrypted_closed "after a start"
pacod-gate firewall unload && nft list ruleset | cmp - /tmp/before || fail "unload leaves something"
pacod-gate firewall load

echo "== other rules than the configuration"
sed 's/encrypted = true//; s/^except.*/except = []/' /root/config.toml > /root/other.toml
pacod-gate apply /root/other.toml 2> /dev/null || fail "apply"
pacod-gate status | grep -q 'the firewall has other rules' || fail "status does not show it"
pacod-gate apply /root/config.toml 2> /dev/null || fail "apply"
pacod-gate status | grep -q firewall && fail "status shows a difference that is not there"

echo "== removed"
pacod-gate firewall remove
nft list ruleset | cmp - /tmp/before || fail "something is left"
[ ! -e /etc/pacod-gate/firewall.json ] || fail "the file is left"
everything_open "after removal"

echo "== a router with nftables"
pacod-gate firewall show --format nftables > /tmp/router.nft && nft -f /tmp/router.nft || fail "nftables"
! udp 192.0.2.53:53 && ! tcp '[2001:db8::53]:53' || fail "port 53 is open"
encrypted_closed "nftables"
nft delete table inet pacod_gate

echo "== a router with iptables"
pacod-gate firewall show --format iptables > /tmp/router.sh
sh /tmp/router.sh && sh /tmp/router.sh || fail "iptables"
! udp 192.0.2.53:53 && ! tcp '[2001:db8::53]:53' || fail "port 53 is open"
encrypted_closed "iptables"
sh /tmp/router.sh remove
iptables-save | grep -q PACOD && fail "iptables: something is left"
ip6tables-save | grep -q PACOD && fail "ip6tables: something is left"
everything_open "after iptables"
echo "firewall: everything as expected"
