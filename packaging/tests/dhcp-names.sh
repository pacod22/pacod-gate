#!/bin/sh
# Tests the names of devices with the DNS server and the DHCP server as they run in production. As dhcp.sh,
# only in a container WITHOUT network that is thrown away.
#
# Usage: dhcp-names.sh <program>
set -eu
DNS='"10.77.0.1:53"'
. "$(dirname "$0")/dhcp-common.sh"
cat > /tmp/base <<'C'
[[group]]
name = "default"
[[group]]
name = "strict"
default = "block"
block_answer = "nxdomain"
[[zone]]
name = "home.arpa"
reverse = ["10.77.0.0/24"]
dhcp = true
groups = ["default"]
[[record]]
name = "nas.home.arpa"
type = "A"
data = "10.77.0.9"
[[dhcp]]
interface = "lan0"
range = ["10.77.0.100", "10.77.0.150"]
lease = "2m"
[[dhcp.fixed]]
mac = "02:00:00:00:01:09"
address = "10.77.0.20"
name = "camera"
group = "strict"
C
config "$(cat /tmp/base)"
sh /root/dhcp > /tmp/dhcp.log 2>&1 &
keeper=$!
start_dns() {
	setpriv --reuid pacod-gate-dns --regid pacod-gate --clear-groups --no-new-privs \
		--inh-caps -all,+net_bind_service --ambient-caps -all,+net_bind_service --bounding-set -all,+net_bind_service \
		pacod-gate dns >> /tmp/dns.log 2>&1 &
	dns=$!
	until_ok "the DNS server" sh -c "pacod-gate status | grep -q '^dns: running'"
}
start_dns
until_ok "the DHCP server" grep -q 'lan0: addresses' /tmp/dhcp.log
cat > /tmp/ask.py <<'P'
import socket, struct, sys
kind = {"A": 1, "PTR": 12, "AAAA": 28}[sys.argv[2]]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
name = b"".join(bytes([len(l)]) + l for l in sys.argv[1].encode().split(b".")) + b"\0"
s.sendto(b"\x12\x34\1\0\0\1\0\0\0\0\0\0" + name + struct.pack(">HH", kind, 1), ("10.77.0.1", 53))
reply = s.recv(1500)
code, count, at = reply[3] & 15, struct.unpack(">H", reply[6:8])[0], 12 + len(name) + 4
if code or not count: print({0: "nodata", 3: "missing"}.get(code, code)); sys.exit()
data = reply[at + 12:]
def text(at):
    out = []
    while reply[at]:
        if reply[at] >= 192: at = (reply[at] & 63) << 8 | reply[at + 1]; continue
        out.append(reply[at + 1:at + 1 + reply[at]].decode()); at += 1 + reply[at]
    return ".".join(out)
print(".".join(map(str, data[:4])) if kind == 1 else text(at + 12))
P
ask() { python3 -I /tmp/ask.py "$1" "${2:-A}"; }
is() { [ "$(ask "$1" "$2")" = "$3" ] || { echo "$1 $2: $(ask "$1" "$2"), not $3"; return 1; }; }
printf '#!/bin/sh\n[ $1 != bound ] || { ip addr replace "$ip/$mask" dev "$interface"; echo "$ip $domain" > "/tmp/got-$HOSTNAME_WANTED"; }\n' > /tmp/udhcpc
chmod +x /tmp/udhcpc
# Name of the device, last part of its MAC address, name that it wants. Stays there and renews.
want() {
	device "$1" "02:00:00:00:01:$2"
	ip netns exec "$1" env HOSTNAME_WANTED="$1" busybox udhcpc -i eth0 -s /tmp/udhcpc -f -R -x "hostname:$3" > "/tmp/$1.out" 2>&1 &
	eval "pid_$1=$!"
	until_ok "$1 has an address" test -s "/tmp/got-$1"
}
got() { cut -d' ' -f1 "/tmp/got-$1"; }

want first 01 tv
until_ok "a name" is tv.home.arpa A "$(got first)"
grep -q ' home.arpa$' /tmp/got-first || fail "the domain is that of the zone"
last=$(got first | cut -d. -f4)
is "$last.0.77.10.in-addr.arpa" PTR tv.home.arpa || fail "the reverse name"
is tv.home.arpa AAAA nodata || fail "another type"

# Nobody takes a name away: of a device, of an own record, of a fixed address. Nor one with a meaning.
want second 02 tv
want third 03 nas
want fourth 04 camera
want fifth 05 wpad
want sixth 06 _ldap
want seventh 07 radio
until_ok "the last name" is radio.home.arpa A "$(got seventh)"
is tv.home.arpa A "$(got first)" || fail "the second device has taken the name"
is nas.home.arpa A 10.77.0.9 || fail "a device has taken the name of an own record"
is camera.home.arpa A 10.77.0.20 || fail "a device has taken the name of a fixed address"
for name in wpad ldap _ldap; do is $name.home.arpa A missing || fail "$name"; done
echo "names: right, and nobody has taken one"

# The first one renews, so its line in the file is newer now. All of it holds without the DHCP server, and
# after a new start of the DNS server.
kill -USR1 "$pid_first"; sleep 1
kill $keeper; pkill -x -f 'pacod-gate dhcp'
kill "$dns"; wait "$dns" || true
start_dns
is tv.home.arpa A "$(got first)" || fail "the name after a new start of the DNS server"
is radio.home.arpa A "$(got seventh)" || fail "the name without the DHCP server"
sh /root/dhcp >> /tmp/dhcp.log 2>&1 &
until_ok "the DHCP server again" sh -c "pacod-gate status | grep -q '7 of 51 addresses in use'"
is tv.home.arpa A "$(got first)" || fail "the name after a new start of both"

# The camera is in another group by its entry: it does not see the zone, and everything is blocked for it.
want camera 09 anything
[ "$(got camera)" = 10.77.0.20 ] || fail "the fixed address"
until_ok "the group of the camera" sh -c "[ \"\$(ip netns exec camera python3 -I /tmp/ask.py tv.home.arpa A)\" = missing ]"
[ "$(ip netns exec camera python3 -I /tmp/ask.py "$last.0.77.10.in-addr.arpa" PTR)" = missing ] || fail "the camera sees a reverse name"
[ "$(ip netns exec seventh python3 -I /tmp/ask.py tv.home.arpa A)" = "$(got first)" ] || fail "other devices see the names"
pacod-gate explain tv.home.arpa --client "$(got seventh)" | tee /tmp/last
grep -q "home.arpa" /tmp/last || fail "explain"

# Gives its address back: the name is free, and the next renewal of the second one gets it.
kill -USR2 "$pid_first"
until_ok "the name is free" is tv.home.arpa A missing
# A lease is not written again if it is only a few seconds old, so the device asks more than once.
renews() { kill -USR1 "$pid_second"; sleep 2; is tv.home.arpa A "$(got second)"; }
until_ok "the second device has the name now" renews
if grep -E 'attention|error' /tmp/dns.log; then fail "unexpected words"; fi
echo "names of devices: everything as expected"
