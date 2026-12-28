"""Delay and memory of the URL gateway. Runs in a container without a network.
Usage: gateway.py <program>"""
import http.client, os, resource, socket, ssl, statistics, subprocess, sys, threading, time
PROGRAM, HOST = sys.argv[1], "www.example.test"
SERVER, GATEWAY = "127.0.0.5", "127.0.0.3"
os.makedirs("/w", exist_ok=True); os.chdir("/w")
resource.setrlimit(resource.RLIMIT_NOFILE, (8192, 8192))
def run(*a, **k): return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout
new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
run("openssl", "req", "-x509", *new, "-days", "9", "-subj", "/CN=ca", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
run("openssl", "req", *new, "-subj", "/CN=server", "-keyout", "key.pem", "-out", "request")
open("more", "w").write(f"subjectAltName=DNS:{HOST}\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n")
run("openssl", "x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "9", "-extfile", "more", "-out", "cert.pem")
open("pass", "w").write("a passphrase of this test\n")
open("config.toml", "w").write(f'''[server]
listen = ["127.0.0.1:53"]
[[upstream]]
url = "udp://127.0.0.9:53"
[[group]]
name = "managed"
clients = ["127.0.0.0/8"]
url_inspection = true
[gateway]
listen = ["{GATEWAY}:443"]
ca_file = "/w/ca.pem"
[[record]]
name = "{HOST}"
type = "A"
data = "{SERVER}"
[[url_rule]]
host = "{HOST}"
path = "/bad/**"
action = "block"
[[url_rule]]
host = "{HOST}"
action = "allow"
private = true
''')
BODY = b"x" * 2000
BIG = 1 << 30
def serve(stream):
    try:
        stream = tls.wrap_socket(stream, server_side=True)
        while True:
            data = b""
            while b"\r\n\r\n" not in data:
                part = stream.recv(4096)
                if not part: return
                data += part
            if data.startswith(b"GET /big"):
                stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % BIG)
                block = b"y" * (256 << 10)
                for _ in range(BIG // len(block)): stream.sendall(block)
            else:
                stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n" + BODY)
    except OSError: pass
    finally: stream.close()
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); tls.load_cert_chain("cert.pem", "key.pem")
if os.fork() == 0:
    listener = socket.create_server((SERVER, 443), backlog=1024)
    while True: threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
def pg(*a): return run(PROGRAM, *a)
pg("ca", "new", "/w/stick", "--passphrase-file", "pass"); pg("apply", "config.toml"); pg("ca", "sign", "/w/stick", "--passphrase-file", "pass")
dns = subprocess.Popen([PROGRAM, "dns"], stderr=subprocess.DEVNULL)
gateway = subprocess.Popen([PROGRAM, "gateway", "--allow-missing-protection"], stderr=subprocess.DEVNULL)
time.sleep(4)
def memory():
    lines = dict(l.split(":", 1) for l in open(f"/proc/{gateway.pid}/status") if ":" in l)
    return {k: int(lines[k].split()[0]) for k in ("VmRSS", "RssAnon", "VmHWM")}
def connect(address, ca):
    context = ssl.create_default_context(cafile=ca)
    return context.wrap_socket(socket.create_connection((address, 443)), server_hostname=HOST)
def ask(stream, path="/a"):
    stream.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data: data += stream.recv(16384)
    head, rest = data.split(b"\r\n\r\n", 1)
    length = int([l for l in head.lower().split(b"\r\n") if l.startswith(b"content-length")][0].split(b":")[1])
    got = len(rest)
    while got < length: got += len(stream.recv(1 << 16))
    return head
def result(name, value, unit, kind="-", limit="-"):
    """One line for xtask: kind is "max", "min" or "-"."""
    print("RESULT", name, f"{value:.6g}", unit, kind, limit, sep="\t", flush=True)
print("idle", memory())
direct, through = connect(SERVER, "ca.pem"), connect(GATEWAY, "/w/stick/root.pem")
assert b" 200 " in ask(direct) and b" 200 " in ask(through) and b" 403 " in ask(connect(GATEWAY, "/w/stick/root.pem"), "/bad/a")
times = {"direct": [], "through": []}
for _ in range(20000):
    for name, stream in (("direct", direct), ("through", through)):
        start = time.perf_counter(); ask(stream); times[name].append((time.perf_counter() - start) * 1000)
p95 = {n: statistics.quantiles(t, n=100)[94] for n, t in times.items()}
med = {n: statistics.median(t) for n, t in times.items()}
p99 = {n: statistics.quantiles(t, n=100)[98] for n, t in times.items()}
for n, v in (("median", med), ("p95", p95), ("p99", p99)):
    print(f"{n}: direct {v['direct']:.3f} ms, through {v['through']:.3f} ms, extra {v['through'] - v['direct']:.3f} ms")
result("extra delay, 95th percentile", p95["through"] - p95["direct"], "ms", "max", 5)
def fresh(address, ca):
    start = time.perf_counter(); ask(connect(address, ca)); return (time.perf_counter() - start) * 1000
print("new connection, median of 200: direct %.2f ms, through %.2f ms" % tuple(statistics.median(fresh(*a) for _ in range(200)) for a in ((SERVER, "ca.pem"), (GATEWAY, "/w/stick/root.pem"))))
# A client may have 128 connections, so two clients.
streams = []
for number in range(200):
    context = ssl.create_default_context(cafile="/w/stick/root.pem")
    plain = socket.create_connection((GATEWAY, 443), source_address=(f"127.0.1.{number % 2 + 1}", 0))
    streams.append(context.wrap_socket(plain, server_hostname=HOST))
for stream in streams: assert b" 200 " in ask(stream)
print("200 connections, all used once", memory())
def many(part):
    for _ in range(50):
        for stream in part: ask(stream)
workers = [threading.Thread(target=many, args=(streams[i::8],)) for i in range(8)]
[w.start() for w in workers]; [w.join() for w in workers]
print("200 connections, 10,000 more requests", memory())
result("memory with 200 connections", memory()["VmRSS"], "kB RSS", "max", 40 * 1024)
start = time.perf_counter(); ask(streams[0], "/big"); took = time.perf_counter() - start
print(f"1 GB in {took:.1f} s", memory())
result("memory after a download of 1 GB", memory()["VmRSS"], "kB RSS", "max", 40 * 1024)
def part(stream):
    try: ask(stream, "/big")
    except (OSError, ValueError): pass  # it is closed below, in the middle of the download
readers = [threading.Thread(target=part, args=(s,)) for s in streams[1:9]]
[r.start() for r in readers]; time.sleep(5); print("8 downloads at once", memory()); 
for s in streams: s.close()
time.sleep(3); print("afterwards", memory())
os._exit(0)
