# The common part of dhcp.sh and dhcp6.sh, which read it: users, one network with this server, and devices.
# DNS: where the server listens.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ -z "$(ls /sys/class/net | grep -vE '^(lo|bonding_masters|tunl0|gre0|gretap0|erspan0|ip_vti0|ip6_vti0|sit0|ip6tnl0|ip6gre0)$')" ] ||
	{ echo "FAILED: this container has a network"; exit 1; }
cp "$1" /usr/bin/pacod-gate
root=/var/lib/pacod-gate
fail() { echo "FAILED: $1"; pacod-gate status || true; tail -n 20 /tmp/dhcp.log /tmp/*.out; exit 1; }
until_ok() { what=$1; shift; for _ in $(seq 40); do "$@" > /tmp/last 2>&1 && return 0; sleep 0.5; done; cat /tmp/last; fail "$what"; }

groupadd pacod-gate
for user in pacod-gate pacod-gate-dns pacod-gate-dhcp pacod-gate-gateway; do useradd -g pacod-gate -d $root -s /usr/sbin/nologin $user; done
grep '^d ' "$(dirname "$0")/../systemd/pacod-gate.tmpfiles" | while read -r _ path mode user group _; do
	install -d -m "$mode" -o "$user" -g "$group" "$path"
done
ip link set lo up
ip link add lan0 type bridge
ip link set lan0 address 02:00:00:00:00:01 up
ip addr add 10.77.0.1/24 dev lan0
# Without any device, a bridge has no connection, and then the server cannot search for others.
ip link add p-switch type veth peer name switch
ip link set p-switch master lan0 up; ip link set switch up
device() {
	ip netns add "$1"
	ip link add "p-$1" type veth peer name eth0 netns "$1"
	ip link set "p-$1" master lan0 up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 address "$2" up
}
config() {
	printf '[server]\nlisten = [%s]\n[[upstream]]\nurl = "udp://192.0.2.53"\n%s\n' "$DNS" "$1" > /root/config.toml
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
