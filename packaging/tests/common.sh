# Shared by the tests of the packages. Needs openssl and, as "ask <name>", a way to ask 127.0.0.1.
fail() {
	echo "FAILED: $1"
	# What a failure that does not happen again leaves behind.
	date; ps -e -o pid,user,etime,args | grep '[p]acod-gate' || true
	pacod-gate status || true
	ls -ln /var/lib/pacod-gate /var/lib/pacod-gate/dns || true
	exit 1
}
# Waits up to 20 seconds.
until_ok() {
	what=$1; shift
	for _ in $(seq 40); do "$@" > /tmp/last 2>&1 && return 0; sleep 0.5; done
	cat /tmp/last; fail "$what"
}
answers() { ask "$1" | grep -q "$2"; }

# A provider of lists on 127.0.0.1:8443, and a configuration that uses it.
start_provider() {
	web=$(mktemp -d)
	chmod 755 "$web"
	new="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
	openssl req -x509 $new -days 2 -subj /CN=authority -keyout "$web/ca.key" -out /etc/pacod-gate-test.pem 2>/dev/null
	openssl req $new -subj /CN=test -keyout "$web/key.pem" -out "$web/request" 2>/dev/null
	printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$web/more"
	openssl x509 -req -in "$web/request" -CA /etc/pacod-gate-test.pem -CAkey "$web/ca.key" -set_serial 2 \
		-days 2 -extfile "$web/more" -out "$web/cert.pem" 2>/dev/null
	chmod 644 /etc/pacod-gate-test.pem
	echo '||first.example^' > "$web/list.txt"
	(cd "$web" && exec openssl s_server -quiet -accept 127.0.0.1:8443 -key key.pem \
		-cert cert.pem -WWW > /dev/null 2>&1) &
	provider=$!
	until_ok "provider of lists" sh -c 'openssl s_client -connect 127.0.0.1:8443 < /dev/null'
	umask 077
	cat > /root/pacod-gate-test.toml <<'C'
[server]
listen = ["127.0.0.1:53"]
[updates]
ca_file = "/etc/pacod-gate-test.pem"
[[upstream]]
url = "udp://192.0.2.53"
[bypass]
interfaces = ["test0"]
[[list]]
name = "test"
url = "https://127.0.0.1:8443/list.txt"
action = "block"
private = true
[[group]]
name = "default"
lists = ["test"]
[[record]]
name = "own.example"
type = "A"
data = "192.0.2.7"
C
	umask 022
}

# After the first start of the services.
check_installed() {
	cmp "$program" /usr/bin/pacod-gate || fail "the program was changed by the package"
	[ -z "$(find /var/lib/pacod-gate -user root)" ] || fail "files of root in /var/lib/pacod-gate"
	pacod-gate apply /root/pacod-gate-test.toml || fail "apply"
	until_ok "own record" answers own.example 192.0.2.7
	until_ok "blocked name" answers first.example 0.0.0.0
	[ -z "$(find /var/lib/pacod-gate -user root)" ] || fail "files of root in /var/lib/pacod-gate"
	until_ok "dns is running" sh -c "pacod-gate status | grep -q 'dns: running'"
	if pacod-gate status | grep 'protect'; then fail "a protection is missing"; fi
}

# The API on a port that only the administrator could use otherwise. "$@" restarts control.
check_api() {
	sed 's/^\[server\]$/&\napi = ["127.0.0.1:443"]/' /root/pacod-gate-test.toml > /root/pacod-gate-api.toml
	pacod-gate apply /root/pacod-gate-api.toml || fail "apply with server.api"
	# Once without a restart, under all protections, and once after it.
	for _ in 1 2; do
		until_ok "a code for the first user" pacod-gate user code admin --role administrator
		until_ok "the API refuses strangers" refuses_strangers
		"$@" || fail "restart of control"
	done
	[ -z "$(find /var/lib/pacod-gate -user root)" ] || fail "files of root in /var/lib/pacod-gate"
}
refuses_strangers() {
	printf 'GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' |
		openssl s_client -quiet -connect 127.0.0.1:443 2> /dev/null | grep -q '^HTTP/1.1 401'
}

# The rules for the firewall, for an interface that does not exist. "$@" starts or stops their service.
has_rules() { nft list table inet pacod_gate > /dev/null 2>&1; }
check_firewall() {
	if has_rules; then fail "there are rules that nobody has approved"; fi
	echo yes | pacod-gate firewall activate > /tmp/last || { cat /tmp/last; fail "firewall activate"; }
	nft delete table inet pacod_gate
	"$@" start || fail "the service for the firewall does not start"
	has_rules || fail "the service has loaded no rules"
	"$@" stop
	if has_rules; then fail "the service has left rules"; fi
	"$@" start
}

# After an update: the services are new, the configuration is the old one, and lists can be loaded.
check_updated() {
	[ "$1" != "$2" ] || fail "the services were not started again"
	has_rules || fail "the update has removed the rules of the firewall"
	until_ok "own record after the update" answers own.example 192.0.2.7
	until_ok "blocked name after the update" answers first.example 0.0.0.0
	echo '||second.example^' >> "$web/list.txt"
	until_ok "list update after the update" pacod-gate update --confirm
	until_ok "name from the new list" answers second.example 0.0.0.0
}

# The URL gateway on the real ports, under all protections. "$@" starts or stops its service. Afterwards it
# runs without anything to do.
check_gateway() {
	echo 'a passphrase of this test' > /root/passphrase
	pacod-gate ca new /root/stick --passphrase-file /root/passphrase > /tmp/last || { cat /tmp/last; fail "ca new"; }
	cat /root/pacod-gate-test.toml - > /root/pacod-gate-url.toml <<'C'
[[group]]
name = "managed"
clients = ["127.0.0.0/8"]
url_inspection = true
[gateway]
listen = ["127.0.0.3:443"]
[[url_rule]]
host = "www.example.test"
path = "/bad/**"
action = "block"
C
	pacod-gate apply /root/pacod-gate-url.toml || fail "apply with a gateway"
	until_ok "without the gateway, the host is blocked" answers www.example.test 0.0.0.0
	pacod-gate ca sign /root/stick --passphrase-file /root/passphrase > /tmp/last || { cat /tmp/last; fail "ca sign"; }
	key=/var/lib/pacod-gate/gateway/authority
	[ "$(stat -c '%a %U' $key)" = '600 pacod-gate-gateway' ] || { ls -l $key; fail "others can read the key of the gateway"; }
	"$@" start || fail "the gateway does not start"
	until_ok "DNS leads to the gateway" answers www.example.test 127.0.0.3
	until_ok "the gateway blocks an address" blocks_address
	until_ok "without encryption, the gateway sends clients to encryption" leads_to_encryption
	gateway=$(pgrep -x -f '/usr/bin/pacod-gate gateway')
	[ "$(stat -c %U "/proc/$gateway")" = pacod-gate-gateway ] || fail "the gateway has another user"
	grep -qi '^CapEff:.*0000000000000400$' "/proc/$gateway/status" || { grep Cap "/proc/$gateway/status"; fail "the rights of the gateway"; }
	pacod-gate status > /tmp/last
	grep -q 'gateway: running' /tmp/last || fail "the status does not know the gateway"
	if grep 'runs without' /tmp/last; then fail "a protection is missing"; fi
	until_ok "the log says which rule has decided" sh -c "pacod-gate url-log | grep -q 'GET https://www.example.test/x/../bad/a block'"
	[ "$(stat -c '%a %U' /var/lib/pacod-gate/gateway/log)" = '750 pacod-gate-gateway' ] || fail "others can change the log of the gateway"
	"$@" stop
	until_ok "after the end of the gateway, the host is blocked" answers www.example.test 0.0.0.0
	pacod-gate apply /root/pacod-gate-test.toml || fail "apply"
	"$@" start
	rm -r /root/stick
}
blocks_address() {
	printf 'GET /x/../bad/a HTTP/1.1\r\nHost: www.example.test\r\nConnection: close\r\n\r\n' |
		openssl s_client -quiet -CAfile /root/stick/root.pem -verify_return_error -verify_hostname www.example.test \
			-servername www.example.test -connect 127.0.0.3:443 2> /dev/null | grep -q '^HTTP/1.1 403'
}
leads_to_encryption() {
	pacod-gate explain www.example.test --client 127.0.0.1 | grep -q 'the URL gateway decides about each address' || return 1
	(printf 'GET /a HTTP/1.1\r\nHost: www.example.test\r\n\r\n'; sleep 1) | nc 127.0.0.3 80 | grep -qi '^location: https://www.example.test/a'
}
