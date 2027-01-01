#!/bin/sh
# Installation, update and removal of the container image, with the settings of compose.yaml except
# the network: the test uses one of its own, so that port 53 of the machine is not needed.
#
# Usage: image.sh <image> <image of the next version>
set -eu
fail() { echo "FAILED: $1"; docker logs "$name-control"; docker logs "$name-dns"; docker logs "$name-dhcp"; docker logs "$name-gateway"; clean; exit 1; }
name=pacod-gate-test-$$
clean() {
	docker rm -f "$name-control" "$name-dns" "$name-dhcp" "$name-gateway" "$name-net" > /dev/null 2>&1 || true
	docker volume rm "$name" > /dev/null 2>&1 || true
}
start() {
	docker run -d --name "$name-control" --network "container:$name-net" --user 5300:5300 --read-only \
		--tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true -v "$name:/var/lib/pacod-gate" \
		"$1" control > /dev/null
	docker run -d --name "$name-dns" --network "container:$name-net" --user 5301:5300 --read-only \
		--cap-drop ALL --cap-add NET_BIND_SERVICE -v "$name:/var/lib/pacod-gate" \
		--entrypoint /usr/bin/pacod-gate-dns "$1" dns > /dev/null
	# Without [[dhcp]] it opens nothing: it must never answer in a network of Docker.
	docker run -d --name "$name-dhcp" --network "container:$name-net" --user 5302:5300 --read-only \
		--cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add NET_RAW -v "$name:/var/lib/pacod-gate" \
		--entrypoint /usr/bin/pacod-gate-dhcp "$1" dhcp > /dev/null
	docker run -d --name "$name-gateway" --network "container:$name-net" --user 5303:5300 --read-only \
		--cap-drop ALL --cap-add NET_BIND_SERVICE -v "$name:/var/lib/pacod-gate" \
		--entrypoint /usr/bin/pacod-gate-dns "$1" gateway > /dev/null
}
answers() {
	for _ in $(seq 40); do
		docker exec "$name-net" nslookup -type=a "$1" 127.0.0.1 2>&1 | grep -q "$2" && return 0
		sleep 0.5
	done
	return 1
}
# As on a host: ports below 1024 need the right to open them.
docker run -d --name "$name-net" --sysctl net.ipv4.ip_unprivileged_port_start=1024 alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f sleep 600 > /dev/null
docker run -i --rm --network "container:$name-net" -v "$name:/var/lib/pacod-gate" "$1" apply - <<'C' || fail "apply"
[server]
listen = ["127.0.0.1:53"]
api = ["127.0.0.1:8443"]
[[upstream]]
url = "udp://192.0.2.53"
[[rule]]
match = "blocked.example"
action = "block"
[[record]]
name = "own.example"
type = "A"
data = "192.0.2.7"
C
for image in "$1" "$2"; do
	start "$image"
	answers own.example 192.0.2.7 || fail "own record"
	answers blocked.example 0.0.0.0 || fail "blocked name"
	status=$(docker exec "$name-control" /usr/bin/pacod-gate status)
	echo "$status" | grep -q 'dns: running' || fail "dns and control do not find each other: $status"
	if echo "$status" | grep protect; then fail "a protection is missing"; fi
	if echo "$status" | grep server.api; then fail "the API is not open"; fi
	docker logs "$name-dhcp" 2>&1 | grep -q 'waiting for \[\[dhcp\]\]' || fail "the DHCP server does not wait"
	docker logs "$name-gateway" 2>&1 | grep -q 'waiting for \[gateway\]' || fail "the URL gateway does not wait"
	docker exec "$name-control" /usr/bin/pacod-gate user code admin --role administrator > /dev/null || fail "no code"
	docker rm -f "$name-control" "$name-dns" "$name-dhcp" "$name-gateway" > /dev/null
done
clean
echo "image: everything as expected"
