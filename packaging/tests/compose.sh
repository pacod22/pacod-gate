#!/bin/sh
# The Compose files of the repository: everything built from source, in a project and with ports of its
# own, which are removed at the end. Usage: compose.sh   (JOBS=<n> limits the build)
set -eu
cd "$(dirname "$0")/../.."
export TRY_DNS="${TRY_DNS:-25353}" TRY_WEB="${TRY_WEB:-18443}"
project="pacod-gate-test-$$"
compose() {
	${COMPOSE:-docker compose} -p "$project" -f packaging/container/compose.yaml \
		-f packaging/container/source.yaml -f packaging/container/try.yaml "$@"
}
gate() { compose exec -T control /usr/bin/pacod-gate "$@"; }
clean() { compose down --volumes --timeout 5 > /dev/null 2>&1 || true; }
fail() { echo "FAILED: $1"; compose ps; compose logs --tail 50; exit 1; }
trap clean EXIT
trap 'exit 1' INT TERM

# The address in the answer to a query from outside, through the published port.
answer() {
	python3 -I - "$TRY_DNS" "$1" <<'P'
import socket, sys
name = b"".join(bytes([len(part)]) + part.encode() for part in sys.argv[2].split(".")) + b"\0"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.connect(("127.0.0.1", int(sys.argv[1])))
s.send(b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0" + name + b"\0\x01\0\x01")
reply = s.recv(4096)
at = 12 + len(name) + 4
print(socket.inet_ntoa(reply[at + 12:at + 16]) if reply[7] else "code %d" % (reply[3] & 15))
P
}
answers() {
	for _ in $(seq 40); do
		got=$(answer "$1" 2> /dev/null) || got="nothing"
		[ "$got" = "$2" ] && return 0
		sleep 0.5
	done
	return 1
}

# As it is meant for a server: valid, and every process with the network of the host.
hosts=$(${COMPOSE:-docker compose} --profile dhcp --profile gateway config | grep -c 'network_mode: host')
[ "$hosts" = 4 ] || fail "compose.yaml: $hosts services with the network of the host"

compose build control
sed "s/:8443/:$TRY_WEB/" packaging/container/try.toml | compose run --rm -T --no-deps control apply - || fail "apply"
compose up -d --no-build control dns
answers gate.home.arpa 192.0.2.7 || fail "own record: $got"
answers blocked.example 0.0.0.0 || fail "blocked name: $got"
status=$(gate status) || fail "status: $status"
echo "$status" | grep -q 'dns: running' || fail "dns and control do not find each other: $status"
if echo "$status" | grep protect; then fail "a protection is missing"; fi
page=""
for _ in $(seq 20); do
	page=$(curl -ksf --compressed "https://localhost:$TRY_WEB/") && break
	sleep 0.5
done
echo "$page" | grep -qi '<title>' || fail "web UI"
code=$(curl -ks -o /dev/null -w '%{http_code}' "https://localhost:$TRY_WEB/v1/status")
[ "$code" = 401 ] || fail "the API without a login: $code"
gate user code admin --role administrator | grep -qi fingerprint || fail "code for the first login"

# Files from outside, as the manual says it.
files=$(mktemp -d)
printf 'a passphrase of this test\n' > "$files/pass"
: > "$files/empty"
chmod 755 "$files"
compose run --rm -T --no-deps control check - < packaging/container/try.toml || fail "check"
gate backup - < "$files/pass" > "$files/backup" || fail "backup"
cat "$files/pass" "$files/backup" | gate restore - || fail "restore"
said=$(PACOD_GATE_ETC="$files" compose run --rm -T --no-deps control leases import /etc/pacod-gate/empty 2>&1) || true
echo "$said" | grep -q 'there is no lease in this file' || fail "the directory for secrets: $said"
said=$(compose run --rm -T --no-deps -v "$files:/in:ro" control leases import /in/empty 2>&1) || true
echo "$said" | grep -q 'there is no lease in this file' || fail "a directory from outside: $said"

# The configuration survives new containers.
compose down --timeout 10
compose up -d --no-build control dns
answers gate.home.arpa 192.0.2.7 || fail "after new containers: $got"
echo "compose: everything as expected"
