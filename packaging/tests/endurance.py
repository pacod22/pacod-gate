"""Endurance and failures (work package 9.2): the processes run under load while things go wrong.
Usage, in a container without a network:  endurance.py <program> <minutes> <directory on a small file system>

Every half minute, one failure: the upstream server is away, a process is killed, the disk is full, the
policy changes. Blocked names must be blocked and own records must be answered all the time, except for the
seconds in which the DNS process itself starts again. In the end, memory may not have grown.
A wrong clock is not part of it, because all containers of a machine share one clock; the tests of
crates/resolver cover it."""
import os, random, signal, socket, struct, subprocess, sys, threading, time

PROGRAM, MINUTES, SMALL = sys.argv[1], float(sys.argv[2]), sys.argv[3]
STATE, ADDRESS, UPSTREAM = f"{SMALL}/state", ("127.0.0.1", 5353), ("127.0.0.9", 53)
upstream_works = threading.Event(); upstream_works.set()
dns_works = threading.Event()
stop = threading.Event()
counts = {"asked": 0, "wrong": 0, "silent": 0, "refused while the upstream was away": 0}
problems = []


def upstream():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); server.bind(UPSTREAM)
    while True:
        query, client = server.recvfrom(1500)
        if not upstream_works.is_set(): continue
        end = 12
        while query[end]: end += query[end] + 1
        end += 5
        is_a = query[end - 4:end - 2] == b"\0\1"
        answer = b"\xc0\x0c\0\1\0\1\0\0\x0e\x10\0\4\x09\x09\x09\x09" if is_a else b""
        server.sendto(query[:2] + b"\x81\x80\0\1" + struct.pack(">H", is_a) + b"\0\0\0\0" + query[12:end] + answer, client)


def config(number):
    return f'''[server]
listen = ["127.0.0.1:5353"]
rate = 0
dnssec = false
[[upstream]]
url = "udp://127.0.0.9"
[log]
max_mb = 16
[[rule]]
match = "||blocked.example^"
action = "block"
[[rule]]
match = "n{number}.example"
action = "block"
[[record]]
name = "own.example"
type = "A"
data = "192.0.2.7"
'''


def apply(number):
    with open("/tmp/config.toml", "w") as file: file.write(config(number))
    return subprocess.run([PROGRAM, "apply", "/tmp/config.toml", "--state", STATE], capture_output=True, text=True)


def start(role):
    log = open(f"/tmp/{role}.log", "a")
    return subprocess.Popen([PROGRAM, role, "--state", STATE], stdout=log, stderr=log)


def ask(client, name, longest):
    """The address in the answer, "" for an answer without one, None for no answer."""
    number = random.randrange(1 << 16).to_bytes(2, "big")
    labels = b"".join(bytes([len(part)]) + part for part in name.encode().split(b".")) + b"\0"
    client.settimeout(longest)
    try:
        client.send(number + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0\1\0\1")
        while True:
            reply = client.recv(1500)
            if reply[:2] == number: break
    except OSError: return None
    at = 12 + len(labels) + 4
    return socket.inet_ntoa(reply[at + 12:at + 16]) if reply[7] else ""


def connect():
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); client.connect(ADDRESS); return client


def load(worker):
    client, number = connect(), 0
    while not stop.is_set():
        number += 1
        kind = number % 4
        name, right = [("own.example", "192.0.2.7"), (f"x{number}.blocked.example", "0.0.0.0"),
                       (f"w{worker}n{number}.example", "9.9.9.9"), ("known.example", "9.9.9.9")][kind]
        works = dns_works.is_set() and upstream_works.is_set()
        ours = dns_works.is_set()
        answer = ask(client, name, 3)
        counts["asked"] += 1
        # Only judged if nothing changed in between.
        if kind < 2 and ours and dns_works.is_set() or works and dns_works.is_set() and upstream_works.is_set():
            if answer is None:
                counts["silent"] += 1; problems.append(f"{time.strftime('%X')} no answer for {name}")
            elif answer != right:
                counts["wrong"] += 1; problems.append(f"{time.strftime('%X')} {name}: {answer!r}")
        elif kind >= 2 and answer == "": counts["refused while the upstream was away"] += 1
        time.sleep(0.002)


def wait_for(what, name, right, longest=15):
    client, end = connect(), time.monotonic() + longest
    while time.monotonic() < end:
        if ask(client, name, 1) == right: return
        time.sleep(0.1)
    problems.append(f"{time.strftime('%X')} {what}: {name} is not {right} after {longest} s")


def memory(process):
    for line in open(f"/proc/{process.pid}/status"):
        if line.startswith("RssAnon"): return int(line.split()[1])


def away():
    upstream_works.clear(); time.sleep(8)
    if ask(connect(), "known.example", 5) != "9.9.9.9": problems.append("a stored name is lost with the upstream")
    upstream_works.set(); wait_for("upstream is back", f"back{time.time_ns()}.example", "9.9.9.9", 30)


def kill_control():
    roles["control"].send_signal(signal.SIGKILL); roles["control"].wait(); time.sleep(3); roles["control"] = start("control")


def kill_dns():
    dns_works.clear(); time.sleep(3.1)
    roles["dns"].send_signal(signal.SIGKILL); roles["dns"].wait(); roles["dns"] = start("dns")
    wait_for("dns starts again", "own.example", "192.0.2.7"); dns_works.set()


def full_disk():
    filler = f"{SMALL}/filler"
    with open(filler, "wb", buffering=0) as file:
        try:
            while True: file.write(bytes(1 << 16))
        except OSError: pass
    time.sleep(8); os.remove(filler); time.sleep(1)
    done = apply(0)
    if done.returncode: problems.append(f"no change after the disk has room again: {done.stderr}")


def change():
    number = random.randrange(1 << 30)
    done = apply(number)
    if done.returncode: problems.append(f"a change is refused: {done.stderr}")
    wait_for("a change", f"n{number}.example", "0.0.0.0")


FAILURES = [away, kill_control, kill_dns, full_disk, change]
threading.Thread(target=upstream, daemon=True).start()
assert apply(0).returncode == 0
roles = {role: start(role) for role in ("control", "dns")}
wait_for("start", "own.example", "192.0.2.7"); dns_works.set()
workers = [threading.Thread(target=load, args=(n,)) for n in range(4)]
for worker in workers: worker.start()
time.sleep(20)
began, history, turn = time.monotonic(), [], 0
while time.monotonic() - began < MINUTES * 60 and len(problems) < 50:
    failure = FAILURES[turn % len(FAILURES)]; turn += 1
    failure(); time.sleep(20)
    for role, process in roles.items():
        if process.poll() is not None:
            problems.append(f"{role} has ended by itself after {failure.__name__}"); roles[role] = start(role)
    used = {role: memory(process) for role, process in roles.items()}
    history.append(used)
    print(time.strftime("%X"), failure.__name__, "private kB:", used, counts, f"problems: {len(problems)}", flush=True)
stop.set()
for worker in workers: worker.join()
status = subprocess.run([PROGRAM, "audit", "--state", STATE], capture_output=True, text=True)
if status.returncode: problems.append(f"the audit log: {status.stderr}")
# The processes were started again in between, so only an upper limit makes sense.
for role, limit in (("dns", 20 * 1024), ("control", 8 * 1024)):
    most = max(used[role] for used in history)
    if most > limit: problems.append(f"{role} uses {most} kB, more than {limit}")
for process in roles.values(): process.terminate(); process.wait(20)
print(*problems[:50], sep="\n")
if problems: sys.exit(f"endurance: {len(problems)} problems")
print(f"endurance: everything as expected after {turn} failures and {counts['asked']} queries")
os._exit(0)
