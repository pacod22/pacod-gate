#!/bin/sh
# Tests the DHCP server with real DHCP clients. Each device is a network namespace on a common bridge.
# Runs as root in a container WITHOUT network that is thrown away: this server must never answer devices of
# a real network. dhcp.Dockerfile makes an image with the clients. The container needs NET_ADMIN, SYS_ADMIN
# and NET_RAW for the networks, and NET_BROADCAST and BPF for systemd-networkd.
#
# Usage: dhcp.sh <program>, with the least number of clients in CLIENTS
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ -z "$(ls /sys/class/net | grep -vE '^(lo|bonding_masters|tunl0|gre0|gretap0|erspan0|ip_vti0|ip6_vti0|sit0|ip6tnl0|ip6gre0)$')" ] ||
	{ echo "FAILED: this container has a network"; exit 1; }
cp "$1" /usr/bin/pacod-gate
root=/var/lib/pacod-gate
fail() { echo "FAILED: $1"; pacod-gate status || true; tail -n 20 /tmp/dhcp.log /tmp/*.out; exit 1; }
until_ok() { what=$1; shift; for _ in $(seq 40); do "$@" > /tmp/last 2>&1 && return 0; sleep 0.5; done; cat /tmp/last; fail "$what"; }

groupadd pacod-gate
for user in pacod-gate pacod-gate-dns pacod-gate-dhcp; do useradd -g pacod-gate -d $root -s /usr/sbin/nologin $user; done
grep '^d ' "$(dirname "$0")/../systemd/pacod-gate.tmpfiles" | while read -r _ path mode user group _; do
	install -d -m "$mode" -o "$user" -g "$group" "$path"
done
ip link set lo up
ip link add lan0 type bridge
ip link set lan0 address 02:00:00:00:00:01 up
ip addr add 10.77.0.1/24 dev lan0
device() {
	ip netns add "$1"
	ip link add "p-$1" type veth peer name eth0 netns "$1"
	ip link set "p-$1" master lan0 up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 address "$2" up
}
config() {
	printf '[server]\nlisten = ["10.77.0.1:53"]\n[[upstream]]\nurl = "udp://192.0.2.53"\n%s\n' "$1" > /root/config.toml
	pacod-gate apply /root/config.toml || fail apply
}
# As the service manager does it.
cat > /root/dhcp <<'S'
while sleep 0.2; do
	setpriv --reuid pacod-gate-dhcp --regid pacod-gate --clear-groups --no-new-privs \
		--inh-caps -all,+net_bind_service,+net_raw --ambient-caps -all,+net_bind_service,+net_raw \
		--bounding-set -all,+net_bind_service,+net_raw pacod-gate dhcp
done
S
config ''
sh /root/dhcp > /tmp/dhcp.log 2>&1 &
until_ok "waiting without configuration" grep -q 'waiting for \[\[dhcp\]\]' /tmp/dhcp.log
config '[[dhcp]]
interface = "lan0"
range = ["10.77.0.100", "10.77.0.150"]
router = "10.77.0.254"
lease = "2m"'
until_ok "ready" grep -q 'lan0: addresses 10.77.0.100 to 10.77.0.150' /tmp/dhcp.log
if grep -q 'this system lacks' /tmp/dhcp.log; then fail "a protection is missing"; fi

# What every client must have in the end.
has_all() {
	ip -n "$1" -4 addr show dev eth0 | grep -oE 'inet 10\.77\.0\.1[0-9][0-9]/24 .*brd 10\.77\.0\.255' &&
		ip -n "$1" route | grep -q 'default via 10.77.0.254'
}
address() { ip -n "$1" -4 addr show dev eth0 | sed -n 's/.*inet \([0-9.]*\).*/\1/p'; }
tested=0
if command -v busybox > /dev/null && busybox --list | grep -qx udhcpc; then
	cat > /tmp/udhcpc <<'S'
#!/bin/sh
case $1 in bound|renew)
	ip addr replace "$ip/$mask" brd "$broadcast" dev "$interface"
	ip route replace default via "$router"
	echo "$1 $ip dns=$dns lease=$lease server=$serverid" >> /tmp/udhcpc.log ;;
esac
S
	chmod +x /tmp/udhcpc
	device udhcpc 02:00:00:00:01:01
	ip netns exec udhcpc busybox udhcpc -i eth0 -s /tmp/udhcpc -f -R -x hostname:udhcpc > /tmp/udhcpc.out 2>&1 &
	udhcpc=$!
	until_ok "udhcpc" has_all udhcpc
	grep -q "bound $(address udhcpc) dns=10.77.0.1 lease=120 server=10.77.0.1" /tmp/udhcpc.log || fail "settings of udhcpc"
	# With an address, the answer goes to this address like any other packet.
	kill -USR1 $udhcpc
	until_ok "renewal of udhcpc" grep -q "renew $(address udhcpc) " /tmp/udhcpc.log
	# The flag for answers to everybody.
	device loud 02:00:00:00:01:02
	ip netns exec loud busybox udhcpc -i eth0 -s /tmp/udhcpc -f -B -q > /tmp/loud.out 2>&1 || fail "udhcpc -B"
	has_all loud > /dev/null || fail "udhcpc -B"
	tested=$((tested + 1)); echo "udhcpc: $(address udhcpc), with renewal and with broadcast"
fi
if command -v dhcpcd > /dev/null; then
	device dhcpcd 02:00:00:00:02:01
	# It writes to /proc/sys, which containers can only read. The mount is only for this namespace.
	ip netns exec dhcpcd sh -c 'mount -t proc proc /proc && exec dhcpcd -4 -B -C resolv.conf eth0' > /tmp/dhcpcd.out 2>&1 &
	until_ok "dhcpcd" has_all dhcpcd
	tested=$((tested + 1)); echo "dhcpcd: $(address dhcpcd)"
fi
if command -v dhclient > /dev/null; then
	device dhclient 02:00:00:00:03:01
	printf '#!/bin/sh\ncase $reason in BOUND|RENEW|REBOOT) ip addr replace "$new_ip_address/$new_subnet_mask" brd "$new_broadcast_address" dev "$interface"; ip route replace default via "$new_routers";; esac\n' > /tmp/dhclient
	chmod +x /tmp/dhclient
	client() { ip netns exec dhclient dhclient -4 -1 -v -sf /tmp/dhclient -lf /tmp/dhclient.leases -pf /tmp/dhclient.pid eth0 > /tmp/dhclient.out 2>&1; }
	client || { cat /tmp/dhclient.out; fail "dhclient"; }
	has_all dhclient > /dev/null || fail "dhclient"
	first=$(address dhclient)
	# Starts again and still knows its address.
	kill "$(cat /tmp/dhclient.pid)"; ip -n dhclient addr flush dev eth0
	client || { cat /tmp/dhclient.out; fail "dhclient again"; }
	if grep -q DHCPDISCOVER /tmp/dhclient.out; then fail "dhclient began from the start"; fi
	[ "$(address dhclient)" = "$first" ] || fail "dhclient has another address now"
	tested=$((tested + 1)); echo "dhclient: $first, also after a new start"
fi
if [ -x /usr/lib/systemd/systemd-networkd ]; then
	device networkd 02:00:00:00:04:01
	mkdir -p /run/systemd/network /run/systemd/netif
	printf '[Match]\nName=eth0\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' > /run/systemd/network/eth0.network
	useradd -r systemd-network 2> /dev/null || true
	chown -R systemd-network /run/systemd/netif
	# With the interfaces of its own namespace. If /sys can be written, it waits for udev.
	ip netns exec networkd sh -c 'mount -t sysfs -o ro sysfs /sys && exec /usr/lib/systemd/systemd-networkd' > /tmp/networkd.out 2>&1 &
	until_ok "systemd-networkd" has_all networkd
	tested=$((tested + 1)); echo "systemd-networkd: $(address networkd)"
fi
[ $tested -ge "${CLIENTS:-1}" ] || fail "only $tested clients were tested"

all=$(for name in $(ip netns list | cut -d' ' -f1); do address "$name"; done)
[ "$(echo "$all" | sort -u | wc -l)" = "$(echo "$all" | wc -l)" ] || fail "an address was given twice"
pacod-gate status | tee /tmp/status
grep -q 'dhcp: running' /tmp/status || fail "the status does not show it"
grep -q "  lan0: $(echo "$all" | wc -l | tr -d ' ') of 51 addresses in use" /tmp/status || fail "the number of leases"

# Another version without a restart: the range is smaller, and who has an address outside must move.
config '[[dhcp]]
interface = "lan0"
range = ["10.77.0.200", "10.77.0.210"]'
until_ok "new range" grep -q 'lan0: addresses 10.77.0.200 to' /tmp/dhcp.log
# A new interface needs new sockets.
ip link add lan1 type bridge
ip link set lan1 address 02:00:00:00:00:02 up
ip addr add 10.78.0.1/24 dev lan1
config '[[dhcp]]
interface = "lan1"
range = ["10.78.0.100", "10.78.0.110"]
[[dhcp]]
interface = "lan0"
range = ["10.79.0.200", "10.79.0.210"]'
until_ok "new interface" grep -q 'lan1: addresses 10.78.0.100' /tmp/dhcp.log
until_ok "wrong range" sh -c "pacod-gate status | grep -q 'attention: no addresses on lan0: the range is not in the network'"
config ''
until_ok "no DHCP any more" sh -c "! pacod-gate status | grep -q ' addresses in use'"
memory=$(awk '/^(RssAnon|VmRSS)/ {printf "%s %s kB  ", $1, $2}' "/proc/$(pgrep -f 'pacod-gate dhcp' | head -1)/status")
echo "memory: $memory"
echo "dhcp: everything as expected"
