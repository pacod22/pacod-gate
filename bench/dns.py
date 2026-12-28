"""Speed and memory of the DNS process, against the targets in PLAN.md. Runs in a container without a network.
Usage: dns.py <program>

The list has as many names as the real one of the plan, but they are made up here, so that everybody
measures the same. Unbound is the upstream server and answers every name itself."""
import hashlib, http.server, os, re, resource, socket, ssl, statistics, subprocess, sys, threading, time
PROGRAM, NAMES, UPSTREAM, PORT = sys.argv[1], 867_805, "127.0.0.9", 5353
os.makedirs("/w", exist_ok=True); os.chdir("/w")


def result(name, value, unit, kind="-", limit="-"):
    """One line for xtask: kind is "max", "min" or "-"."""
    print("RESULT", name, f"{value:.6g}", unit, kind, limit, sep="\t", flush=True)


def run(*args): return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def listed(number): return f"{hashlib.md5(b'%d' % number).hexdigest()[:12]}.{('com', 'net', 'org', 'info')[number % 4]}"


def memory(process):
    text = open(f"/proc/{process.pid}/status").read()
    return [int(re.search(rf"{key}:\s+(\d+)", text)[1]) for key in ("VmRSS", "RssAnon")]


def perf(file, *more):
    said = run("dnsperf", "-s", "127.0.0.1", "-p", str(PORT), "-d", file, "-c", "8", "-q", "200", *more)
    lost = float(re.search(r"Queries lost:\s+\d+ \(([\d.]+)%", said)[1])
    return float(re.search(r"Queries per second:\s+([\d.]+)", said)[1]), lost


# The provider of the list and the upstream server.
new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
run("openssl", "req", "-x509", *new, "-days", "9", "-subj", "/CN=ca", "-addext", "keyUsage=critical,keyCertSign",
    "-keyout", "ca.key", "-out", "ca.pem")
run("openssl", "req", *new, "-subj", "/CN=server", "-keyout", "key.pem", "-out", "request")
open("more", "w").write(f"subjectAltName=IP:{UPSTREAM}\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n")
run("openssl", "x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "9", "-extfile", "more",
    "-out", "cert.pem")
os.makedirs("www", exist_ok=True)
with open("www/list", "w") as out: out.writelines(listed(n) + "\n" for n in range(NAMES))


class Quiet(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args): super().__init__(*args, directory="www")
    def log_message(self, *args): pass


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain("cert.pem", "key.pem")
web = http.server.ThreadingHTTPServer((UPSTREAM, 443), Quiet)
web.socket = tls.wrap_socket(web.socket, server_side=True)
threading.Thread(target=web.serve_forever, daemon=True).start()
open("unbound.conf", "w").write(f'''server:
  interface: {UPSTREAM}
  access-control: 127.0.0.0/8 allow
  do-daemonize: no
  chroot: ""
  username: ""
  pidfile: ""
  use-syslog: no
  local-zone: "." redirect
  local-data: ". 3600 IN A 9.9.9.9"
''')
unbound = subprocess.Popen(["/usr/sbin/unbound", "-c", "unbound.conf"], stderr=subprocess.DEVNULL)
open("config.toml", "w").write(f'''[server]
listen = ["127.0.0.1:{PORT}"]
rate = 0
dnssec = false
[[upstream]]
url = "udp://{UPSTREAM}"
[updates]
ca_file = "/w/ca.pem"
lists = "off"
[[list]]
name = "large"
url = "https://{UPSTREAM}/list"
action = "block"
private = true
[[group]]
name = "default"
lists = ["large"]
''')

# Loading and compiling, with the peak of the memory. The program that does it is a child.
start = time.perf_counter()
run(PROGRAM, "apply", "config.toml", "--state", "state")
if not os.path.getsize("state/current/policy") > NAMES: run(PROGRAM, "update", "--state", "state")
result("load and compile the list", time.perf_counter() - start, "s", "max", 3)
result("peak while compiling", resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, "kB", "max", 64 * 1024)
result("policy on disk", os.path.getsize("state/current/policy"), "bytes", "max", 10_000_000)
result("program", os.path.getsize(PROGRAM), "bytes", "max", 10_000_000)

dns = subprocess.Popen([PROGRAM, "dns", "--state", "state"], stderr=subprocess.DEVNULL)
time.sleep(5)
idle = memory(dns)
result("memory when idle", idle[0], "kB RSS", "max", 12 * 1024)
result("private memory when idle", idle[1], "kB", "max", 5 * 1024)


def write(name, names):
    with open(name, "w") as out: out.writelines(f"{n} A\n" for n in names)
    return name


write("blocked", (listed(n * 800) for n in range(1000)))
write("stored", (f"s{n}.example" for n in range(1000)))
perf("stored", "-n", "1"); perf("blocked", "-n", "1")
speed = {"stored": [], "blocked": [], "new": []}
losses = []
for number in range(5):
    write("new", (f"r{number}n{n}.example" for n in range(100_000)))
    for kind, more in (("stored", ("-l", "3")), ("blocked", ("-l", "3")), ("new", ("-n", "1"))):
        rate, lost = perf(kind, *more); speed[kind].append(rate); losses.append(lost)
for kind, limit in (("stored", 120_000), ("blocked", 120_000), ("new", 25_000)):
    result(f"{kind} names, median of 5", statistics.median(speed[kind]), "queries/s", "min", limit)
result("largest loss in one run", max(losses), "%")

# One at a time: each name is new, so the time of the upstream server is in it.
one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); one.connect(("127.0.0.1", PORT)); one.settimeout(5)
times = []
for number in range(5000):
    label = b"one%d" % number
    query = number.to_bytes(2, "big") + b"\1\0\0\1\0\0\0\0\0\0" + bytes([len(label)]) + label + b"\7example\0\0\1\0\1"
    start = time.perf_counter(); one.send(query); one.recv(1500); times.append((time.perf_counter() - start) * 1e6)
result("one new name at a time, mean", statistics.mean(times), "µs", "max", 150)

sent = 0
while sent < 1_500_000:
    write("many", (f"m{sent + n}.example" for n in range(500_000)))
    perf("many", "-n", "1"); sent += 500_000
result("memory after 1.5 million new names", memory(dns)[0], "kB RSS", "max", 20 * 1024)
assert dns.poll() is None, "the DNS process has ended"
dns.terminate(); dns.wait(); unbound.terminate(); web.shutdown()
