"""Chromium and Firefox with the real URL gateway: what they accept, and what they refuse.
Usage, as root in a container of browsers.Dockerfile without a network:  browsers.py <program>

10.9.0.53 is pacod-gate dns and 10.9.0.1 pacod-gate gateway. 10.9.0.2 is the real web server, with a certificate
of a "public" authority. On 10.9.0.1:8443 and :8444, somebody has stolen the key of the gateway and signs what
they like with it. Prints one line for each browser and way of asking, and fails if one result is wrong."""
import http.server, json, os, re, socket, ssl, struct, subprocess, sys, tempfile, threading, time

PROGRAM = sys.argv[1]
BIG = 50_000_000
os.makedirs("/w", exist_ok=True); os.chdir("/w")
results, asked, errors = [], [], []


def run(*args):
    done = subprocess.run(args, capture_output=True, text=True)
    if done.returncode: sys.exit(f"{' '.join(args)}: {done.stdout}{done.stderr}")
    return done.stdout


# What must happen. Everything on www goes through the gateway: /bad is blocked there, /old is redirected.
EXPECTED = {
    "allowed": "200 real", "protocol": "h2", "blocked": "403", "redirected": "200 real /new/x", "large": f"200 {BIG}",
    "host without a rule": "200 real", "stolen key, host with a rule": "200 stolen",
    "right certificate, another host": "200 real", "right certificate, IP address": "200 real",
    "stolen key, another host": "refused", "stolen key, IP address": "refused", "stolen key, expired certificate": "refused",
}
PAGE = """<!doctype html><script>
const get = async (url, use = (text) => ' ' + text) => { try { const a = await fetch(url, {cache: 'no-store'});
  return a.status + (a.status === 200 ? use(await a.text()) : ''); } catch { return 'refused'; } };
(async () => {
  const out = {};
  out.allowed = await get('/a');
  out.protocol = performance.getEntriesByType('resource').find((e) => e.name.endsWith('/a'))?.nextHopProtocol;
  out.blocked = await get('/bad/x');
  out.redirected = await get('/old/x');
  out.large = await get('/big', (text) => ' ' + text.length);
  out['host without a rule'] = await get('https://other.case.test/a');
  out['stolen key, host with a rule'] = await get('https://control.case.test:8443/a');
  // The same two addresses with a certificate of the public authority: only the certificate makes the difference.
  out['right certificate, another host'] = await get('https://outside.example:8445/a');
  out['right certificate, IP address'] = await get('https://10.9.0.1:8445/a');
  out['stolen key, another host'] = await get('https://outside.example:8443/a');
  out['stolen key, IP address'] = await get('https://10.9.0.1:8443/a');
  out['stolen key, expired certificate'] = await get('https://control.case.test:8444/a');
  await fetch('/result', {method: 'POST', body: JSON.stringify(out)});
})();
</script>""".encode()


def dns():
    """Knows every address, and gives real HTTPS records: the browsers must not see those of hosts with a rule."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); server.bind(("10.9.0.54", 53))
    while True:
        query, client = server.recvfrom(4096)
        labels, at = [], 12
        while query[at]: labels.append(query[at + 1:at + 1 + query[at]].decode("latin1").lower()); at += 1 + query[at]
        name, kind = ".".join(labels), struct.unpack(">H", query[at + 1:at + 3])[0]
        data = []
        if name.endswith(".case.test") or name == "outside.example":
            address = socket.inet_aton("10.9.0.1" if name == "outside.example" else "10.9.0.2")
            if kind == 1: data = [address]
            if kind == 65 and name != "outside.example":
                data = [b"\0\1\0" + struct.pack(">HH", 1, 3) + b"\x02h2" + struct.pack(">HH", 4, 4) + address]
        reply = query[:2] + bytes([0x81, 0x80 if data or name.endswith("test") else 0x83])
        reply += struct.pack(">HHHH", 1, len(data), 0, 0) + query[12:at + 5]
        for one in data: reply += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(one)) + one
        server.sendto(reply, client)


class Page(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def answer(self, body, kind="text/plain"):
        self.send_response(200)
        for name, value in (("content-type", kind), ("access-control-allow-origin", "*"), ("content-length", len(body))):
            self.send_header(name, str(value))
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        asked.append((self.server.name, self.headers["host"], self.path))
        if self.path == "/start": self.answer(PAGE, "text/html")
        elif self.path == "/big": self.answer(b"x" * BIG)
        else: self.answer((self.server.name + (f" {self.path}" if self.path.startswith("/new") else "")).encode())

    def do_POST(self):
        results.append(json.loads(self.rfile.read(int(self.headers["content-length"])))); self.answer(b"thanks")


def web(address, port, name, files):
    """`files` has a certificate for each name of the server; None is for connections without a name."""
    contexts = {}
    for host, file in files.items():
        contexts[host] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); contexts[host].load_cert_chain(file)
    first = contexts[None]
    first.sni_callback = lambda stream, host, _: setattr(stream, "context", contexts.get(host, first))

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def finish_request(self, stream, client):
            stream.settimeout(30)
            try: stream = first.wrap_socket(stream, server_side=True)
            except OSError: return
            self.RequestHandlerClass(stream, client, self)

        def handle_error(self, *args): pass

    server = Server((address, port), Page); server.name = name
    threading.Thread(target=server.serve_forever, daemon=True).start()


KEY = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")


def leaf(file, names, issuer, dates=("-days", "7")):
    """A certificate for these names, with its chain and key in one file."""
    run("openssl", "req", *KEY, "-subj", "/", "-keyout", f"{file}.key", "-out", f"{file}.csr")
    open(f"{file}.ext", "w").write(f"subjectAltName=critical,{names}\nkeyUsage=critical,digitalSignature\n"
                                   "extendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n"
                                   "authorityKeyIdentifier=keyid\n")
    run("openssl", "x509", "-req", "-in", f"{file}.csr", "-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key", *dates,
        "-extfile", f"{file}.ext", "-out", f"{file}.leaf")
    open(f"{file}.pem", "w").write("".join(open(part).read() for part in (f"{file}.leaf", f"{issuer}.pem", f"{file}.key")))
    return f"{file}.pem"


run("ip", "link", "set", "lo", "up")
run("ip", "link", "add", "d0", "type", "dummy"); run("ip", "link", "set", "d0", "up")
for number in (1, 2, 53, 54): run("ip", "addr", "add", f"10.9.0.{number}/24", "dev", "d0")
run("ip", "route", "add", "default", "dev", "d0")
open("/etc/resolv.conf", "w").write("nameserver 10.9.0.53\n")
run("openssl", "req", "-x509", *KEY, "-days", "30", "-subj", "/CN=public", "-keyout", "public.key", "-out", "public.pem",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
real = leaf("real", "DNS:*.case.test", "public")
web("10.9.0.2", 443, "real", {None: real})
threading.Thread(target=dns, daemon=True).start()

rule = '[[url_rule]]\nhost = "{}"\n{}'
open("config.toml", "w").write('''protection.rebinding = false
[server]
listen = ["10.9.0.53:53"]
dnssec = false
rate = 0
[encrypted]
name = "dns.case.test"
https = ["10.9.0.53:443"]
[updates]
lists = "off"
[[upstream]]
url = "udp://10.9.0.54"
[gateway]
listen = ["10.9.0.1:443"]
ca_file = "/w/public.pem"
[[group]]
name = "managed"
clients = ["10.9.0.0/24"]
url_inspection = true
[[record]]
name = "dns.case.test"
type = "A"
data = "10.9.0.53"
''' + rule.format("www.case.test", 'path = "/bad/**"\naction = "block"\n')
    + rule.format("www.case.test", 'path = "/old/**"\naction = "redirect"\nto = "https://www.case.test/new/x"\n')
    + rule.format("www.case.test", 'action = "allow"\nprivate = true\n') + rule.format("control.case.test", 'action = "allow"\nprivate = true\n'))
os.makedirs("state/tls", exist_ok=True)
certificate = leaf("dns", "DNS:dns.case.test", "public")
open("state/tls/certificate.pem", "w").write(open("dns.leaf").read()); os.rename("dns.key", "state/tls/key.pem")
open("passphrase", "w").write("a passphrase of this test\n")


def gate(*args): return run(PROGRAM, *args, "--state", "state")


gate("apply", "config.toml")
gate("ca", "new", "/w/stick", "--passphrase-file", "passphrase")
gate("ca", "sign", "/w/stick", "--passphrase-file", "passphrase")
# What a thief of the gateway has: the certificate that may sign, and its key.
stolen = json.load(open("state/gateway/authority"))
open("stolen.pem", "w").write(stolen["certificate"]); open("stolen.key", "w").write(stolen["key"])
web("10.9.0.1", 8443, "stolen", {None: leaf("ip", "IP:10.9.0.1", "stolen"),
                                "control.case.test": leaf("control", "DNS:control.case.test", "stolen"),
                                "outside.example": leaf("outside", "DNS:outside.example", "stolen")})
late = leaf("late", "DNS:control.case.test", "stolen", ("-not_before", "20260101000000Z", "-not_after", "20260108000000Z"))
web("10.9.0.1", 8444, "stolen", {None: late})
web("10.9.0.1", 8445, "real", {None: leaf("right", "DNS:outside.example,IP:10.9.0.1", "public")})
roles = [subprocess.Popen([PROGRAM, role, "--state", "state"], stderr=open(f"{role}.log", "w")) for role in ("dns", "gateway")]
time.sleep(3)

# Both authorities are installed as an administrator would do it.
os.environ["HOME"] = "/root"
os.makedirs("/root/.pki/nssdb", exist_ok=True)
run("certutil", "-d", "sql:/root/.pki/nssdb", "-N", "--empty-password")
for name, file in (("public", "/w/public.pem"), ("gate", "/w/stick/root.pem")):
    run("certutil", "-d", "sql:/root/.pki/nssdb", "-A", "-t", "C,,", "-n", name, "-i", file)
os.makedirs("/etc/chromium/policies/managed", exist_ok=True); os.makedirs("/etc/firefox/policies", exist_ok=True)
json.dump({"policies": {"Certificates": {"Install": ["/w/public.pem", "/w/stick/root.pem"]}, "DisableAppUpdate": True}},
          open("/etc/firefox/policies/policies.json", "w"))
START, DOH = "https://www.case.test/start", "https://dns.case.test/dns-query"


def browse(browser, encrypted):
    profile = tempfile.mkdtemp()
    if browser == "chromium":
        policy = {"BuiltInDnsClientEnabled": True, "DnsOverHttpsMode": "secure" if encrypted else "off"}
        if encrypted: policy["DnsOverHttpsTemplates"] = DOH
        json.dump(policy, open("/etc/chromium/policies/managed/test.json", "w"))
        return ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
                "--remote-debugging-port=0", START]
    settings = {"network.trr.mode": 3 if encrypted else 5, "network.dns.native_https_query": True,
                "network.trr.allow-rfc1918": True, "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False}
    if encrypted:
        settings |= {"network.trr.uri": DOH, "network.trr.custom_uri": DOH, "network.trr.bootstrapAddr": "10.9.0.53"}
    open(f"{profile}/user.js", "w").writelines(f'user_pref("{k}", {json.dumps(v)});\n' for k, v in settings.items())
    return ["firefox-esr", "--headless", "--profile", profile, START]


for browser in ("chromium", "firefox"):
    for encrypted in (False, True):
        case = f"{browser}, {'DNS over HTTPS' if encrypted else 'plain DNS'}"
        results.clear(); asked.clear()
        said = open("browser.log", "w")
        process = subprocess.Popen(browse(browser, encrypted), stdout=said, stderr=said)
        end = time.monotonic() + 90
        while not results and time.monotonic() < end: time.sleep(0.5)
        process.terminate()
        try: process.wait(10)
        except subprocess.TimeoutExpired: process.kill()
        if not results:
            errors.append(f"{case}: no result; asked: {asked[-5:]}; {open('browser.log').read()[-600:]}"); continue
        for name, right in EXPECTED.items():
            got = results[0].get(name)
            print(f"{case}: {name}: {got}", flush=True)
            if got != right: errors.append(f"{case}: {name} is {got!r}, not {right!r}")
        if any(path.startswith(("/bad", "/old")) for _, _, path in asked): errors.append(f"{case}: the server got a blocked request")

for role in roles:
    if role.poll() is not None: errors.append("a process of pacod-gate has ended")
# The gateway collects entries for its log and writes the last ones when it ends. None may be missing.
for role in reversed(roles): role.terminate(); role.wait(20)
log = gate("url-log", "--limit", "100")
if len(re.findall(r"/bad/x", log)) != 4: errors.append(f"the log of the gateway: {log}")
print(run("chromium", "--version").strip(), "|", run("firefox-esr", "--version").strip())
for name in ("dns", "gateway"):
    if errors: print(open(f"{name}.log").read()[-1500:])
print(*errors, sep="\n")
if errors: sys.exit("browsers: FAILED")
print("browsers: everything as expected", flush=True)
os._exit(0)
