#!/bin/sh
# The installed DHCP service with all limits of systemd: does it get its sockets, for IPv4 and IPv6?
# On an interface behind which there is nothing, so no device can hear it. Replaces the configuration.
set -eu
fail() { echo "FAILED: $1"; pacod-gate status || true; journalctl -n 30 --no-pager -u pacod-gate-dhcp; exit 1; }
[ -d /run/systemd/system ] || fail "systemd is not running"
ip link add nobody0 type dummy
ip link set nobody0 up
ip addr add 10.99.0.1/24 dev nobody0
ip -6 addr add 2001:db8:99::1/64 dev nobody0 nodad
cat > /tmp/dhcp-service.toml <<'C'
[server]
listen = ["127.0.0.1:53", "[::]:53"]
[[upstream]]
url = "udp://192.0.2.53"
[[dhcp]]
interface = "nobody0"
range = ["10.99.0.100", "10.99.0.110"]
ipv6 = true
C
pacod-gate apply /tmp/dhcp-service.toml > /dev/null
systemctl restart pacod-gate-dhcp
works() { pacod-gate status | grep -A1 'nobody0: 0 of 11 addresses in use' | grep 'IPv6: DNS server fe80::.*networks 2001:db8:99::/64'; }
for _ in $(seq 40); do if works; then break; fi; sleep 0.5; done
works > /dev/null || fail "the service has no sockets"
if pacod-gate status | grep -E 'on nobody0|dhcp runs without'; then fail "the service has a problem"; fi
systemctl stop pacod-gate-dhcp
ip link del nobody0
echo "dhcp service: everything as expected"
