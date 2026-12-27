#!/bin/sh
# Tests the DHCP server with real DHCP clients. Each device is a network namespace on a common bridge.
# Runs as root in a container WITHOUT network that is thrown away: this server must never answer devices of
# a real network. dhcp.Dockerfile makes an image with the clients. The container needs NET_ADMIN, SYS_ADMIN
# and NET_RAW for the networks, and NET_BROADCAST and BPF for systemd-networkd.
# dhcp-load.py needs python3.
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

pacod-gate leases > /tmp/leases
[ "$(grep -c '^10.77.0.1.. 02:00:00:00:0' /tmp/leases)" = "$(echo "$all" | wc -l | tr -d ' ')" ] || { cat /tmp/leases; fail "the list of leases"; }

# Another version without a restart. The first address belongs to a device that nobody has told the server
# about, and the last one is for one device.
device printer 02:00:00:00:09:01
ip -n printer addr add 10.77.0.200/24 dev eth0
config '[[dhcp]]
interface = "lan0"
range = ["10.77.0.200", "10.77.0.202"]
domain = "home.arpa"
ntp = ["10.77.0.9"]
option = [{ number = 66, text = "boot.example" }]
[[dhcp.fixed]]
mac = "02:00:00:00:09:02"
address = "10.77.0.250"
name = "camera"'
until_ok "new range" grep -q 'lan0: addresses 10.77.0.200 to' /tmp/dhcp.log
if command -v busybox > /dev/null && busybox --list | grep -qx udhcpc; then
	printf '#!/bin/sh\n[ $1 != bound ] || echo "$ip $domain $ntpsrv $tftp" > "/tmp/got-$interface"\n' > /tmp/udhcpc
	get() {
		rm -f /tmp/got-eth0
		ip netns exec "$1" busybox udhcpc -i eth0 -s /tmp/udhcpc -f -q -n -t 3 -O ntpsrv -O tftp > "/tmp/$1.out" 2>&1 && cat /tmp/got-eth0
	}
	device next 02:00:00:00:09:03
	[ "$(get next)" = '10.77.0.201 home.arpa 10.77.0.9 boot.example' ] || { cat /tmp/got-eth0; fail "an address in use, or the settings"; }
	grep -q 'lan0: 10.77.0.200 is in use by 02:00:00:00:09:01' /tmp/dhcp.log || fail "nobody says who uses the address"
	device camera 02:00:00:00:09:02
	get camera | grep -q '^10.77.0.250 ' || fail "the fixed address"
	pacod-gate leases | grep -A1 '10.77.0.250 02:00:00:00:09:02, camera' | grep -q ', fixed$' || fail "the fixed address in the list"
	device last 02:00:00:00:09:04
	get last | grep -q '^10.77.0.202 ' || fail "the last address"
	pacod-gate status | grep -q 'attention: almost no addresses left on lan0: 3 of 3 are in use' || fail "no word about a full range"
	echo "address in use, fixed address, settings: right"
fi

# Many devices at once.
if command -v python3 > /dev/null; then
	ip link add big0 type bridge
	ip link set big0 address 02:00:00:00:00:03 up
	ip addr add 10.80.0.1/22 dev big0
	ip link add load0 type veth peer name load1
	ip link set load0 master big0 up
	ip link set load1 up
	config '[[dhcp]]
interface = "big0"
range = ["10.80.0.10", "10.80.3.250"]'
	until_ok "the network for many devices" grep -q 'big0: addresses' /tmp/dhcp.log
	python3 "$(dirname "$0")/dhcp-load.py" load1 250 5 || fail "250 new devices"
	pacod-gate status | grep -q 'big0: 250 of ' || fail "the number of devices"
	# The same devices again: they get the same addresses, so nobody else can have them.
	python3 "$(dirname "$0")/dhcp-load.py" load1 250 5 || fail "250 known devices"
	pacod-gate status | grep -q 'big0: 250 of ' || fail "the number of devices the second time"
	awk '/^(RssAnon|VmRSS)/ {printf "%s %s kB  ", $1, $2} END {print "with 250 devices"}' "/proc/$(pgrep -x -f 'pacod-gate dhcp')/status"
	# The leases are in the file, also after an end without warning. Another user can only read them.
	server() { pgrep -x -f 'pacod-gate dhcp'; }
	before=$(pacod-gate leases); old=$(server)
	kill -9 "$old"
	until_ok "a new start" sh -c "pgrep -x -f 'pacod-gate dhcp' | grep -qv '^$old$' && pacod-gate leases > /tmp/after"
	[ "$(cat /tmp/after)" = "$before" ] || { diff /tmp/after /tmp/last; fail "leases were lost"; }
	[ "$(stat -c '%a %U:%G' $root/dhcp/leases)" = '640 pacod-gate-dhcp:pacod-gate' ] || fail "the rights of the file"
	# From a backup, on a machine that knows nothing. It also has those of the networks before.
	echo 'a passphrase of this test' | pacod-gate backup /root/backup | grep -qE ' 2[5-9][0-9] leases' || fail "the backup lacks the leases"
	rm $root/dhcp/leases; kill -9 "$(server)"
	until_ok "a start without leases" sh -c "pacod-gate status | grep -q 'big0: 0 of '"
	echo 'a passphrase of this test' | pacod-gate restore /root/backup > /tmp/last || fail "restore"
	until_ok "the leases of the backup" sh -c "pacod-gate status | grep -q 'big0: 250 of '"
	[ "$(pacod-gate leases)" = "$before" ] || fail "other leases than in the backup"
	# If nothing can be written, no device gets an address, and somebody hears about it.
	mkdir $root/dhcp/leases.new
	old=$(server); kill -9 "$old"
	until_ok "a start without a place for leases" sh -c "pacod-gate status | grep -q 'attention: devices get no addresses, because the leases cannot be written'"
	if python3 "$(dirname "$0")/dhcp-load.py" load1 3 3 5000 > /tmp/last; then fail "an address without a lease in the file"; fi
	grep -q '^0 of 3' /tmp/last || { cat /tmp/last; fail "some got an address without a lease in the file"; }
	rmdir $root/dhcp/leases.new
	python3 "$(dirname "$0")/dhcp-load.py" load1 3 10 5000 || fail "no addresses after the problem is over"
	if pacod-gate status | grep 'cannot be written'; then fail "the problem stays"; fi
	# On a full disk, the reserve is enough for many leases.
	mount -t tmpfs -o "size=1200k,mode=750,uid=$(id -u pacod-gate-dhcp),gid=$(getent group pacod-gate | cut -d: -f3)" tmpfs $root/dhcp
	kill -9 "$(server)"
	until_ok "a start on a small disk" test -s $root/dhcp/reserve
	dd if=/dev/zero of=$root/dhcp/rest bs=1k 2> /dev/null || true
	python3 "$(dirname "$0")/dhcp-load.py" load1 100 10 6000 || fail "no addresses on a full disk"
	[ ! -e $root/dhcp/reserve ] || fail "the disk was not full"
	rm $root/dhcp/rest
	# More than that is suspicious: some have to wait, and somebody hears about it.
	if python3 "$(dirname "$0")/dhcp-load.py" load1 600 3 1000 > /tmp/last; then cat /tmp/last; fail "no limit for new devices"; fi
	pacod-gate status | grep -q 'attention: too many new devices at once on big0' || fail "no word about too many devices"
fi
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
echo "dhcp: everything as expected"
