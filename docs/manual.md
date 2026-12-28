# Manual

For whoever runs pacod-gate in a network of their own. You need a Linux machine that is always on, a fixed address for it, and the right to change the settings of your router.

1. [Installation](#installation)
2. [First configuration](#first-configuration)
3. [Web UI](#access-from-the-network)
4. [Everyday use](#everyday-use)
5. [Updates, backup and removal](#updates-backup-and-removal)
6. [When something does not work](#when-something-does-not-work)
7. Optional: [DHCP server](#dhcp-server), [URL gateway](#url-gateway), [several instances](#several-instances)

With Docker Compose, the commands look a little different: see [Commands in containers](#commands-in-containers).

## Installation

Choose one of the two ways. Port 53 must be free on this machine; on Ubuntu, see [below](#port-53-on-ubuntu).

### Docker Compose

Works now, and builds the program from source. The first time takes some minutes and about 2 GB of memory.

```sh
git clone https://github.com/pacod22/pacod-gate.git && cd pacod-gate
make apply       # creates config.toml and stops, so that you can change it
make apply       # checks and activates it
make up
make status
```

`make` alone shows all commands. Without `make`, look into the `Makefile`: each command is one line. `JOBS=2 make up` builds with less load on the machine.

Four services belong to it. `control` and `dns` always run; `dhcp` and `gateway` only after `make dhcp` and `make gateway`. All use the network of the machine, because otherwise pacod-gate would not see which device asks. For the same reason, Docker Desktop on Mac and Windows is good only for a trial: `make try`.

### Commands in containers

A command `pacod-gate status` of this manual becomes `docker compose exec control /usr/bin/pacod-gate status`. A container does not see the files of the machine, so there are three ways for commands with a file:

```sh
# Through the standard input or output: check, apply, backup, restore, leases import
docker compose run --rm -T control check - < config.toml

# With a directory from outside: import
docker compose run --rm -T -v "$PWD/export:/in:ro" control import pihole /in > new.toml

# The USB stick for "ca new" and "ca sign". The directory must belong to the user 5300.
sudo install -d -o 5300 -m 700 /media/stick/pacod-gate
docker compose run --rm -v /media/stick/pacod-gate:/stick control ca new /stick/ca
```

Files that the configuration names, such as `token_file`, `secret_file` or `ca_file`, are in `/etc/pacod-gate` in this manual. Connect this directory with the containers, and give the files to the user 5300:

```sh
sudo install -d /etc/pacod-gate
echo PACOD_GATE_ETC=/etc/pacod-gate >> .env
make up
sudo chown 5300 /etc/pacod-gate/leader-token && sudo chmod 400 /etc/pacod-gate/leader-token
```

An own certificate for the web UI goes into the volume:

```sh
docker run --rm -v pacod-gate_state:/state -v "$PWD:/in:ro" alpine sh -c \
  'install -o 5300 -g 5300 -m 600 /in/certificate.pem /in/key.pem /state/control/tls/'
```

### Packages

Available after the first release. Both sources also install updates in the usual way.

Debian and Ubuntu:

```sh
curl -fsS https://pacod22.github.io/pacod-gate/apt/pacod-gate.gpg | sudo tee /usr/share/keyrings/pacod-gate.gpg > /dev/null
echo 'deb [signed-by=/usr/share/keyrings/pacod-gate.gpg] https://pacod22.github.io/pacod-gate/apt stable main' | sudo tee /etc/apt/sources.list.d/pacod-gate.list
sudo apt update && sudo apt install pacod-gate
```

Alpine, as root:

```sh
wget -O /etc/apk/keys/pacod-gate.rsa.pub https://pacod22.github.io/pacod-gate/alpine/pacod-gate-$(apk --print-arch).rsa.pub
echo https://pacod22.github.io/pacod-gate/alpine >> /etc/apk/repositories
apk update && apk add pacod-gate
rc-update add pacod-gate-control; rc-update add pacod-gate-dns
rc-service pacod-gate-control start; rc-service pacod-gate-dns start
```

On Alpine, rules for the firewall (`[bypass]`) also need `rc-update add pacod-gate-firewall`, or they are missing after a restart. On Debian and Ubuntu, the package does this.

## First configuration

The example forwards everything, encrypted, to Quad9, and blocks nothing yet. It is at `packaging/config.example.toml`, and after the installation of a package at `/usr/share/doc/pacod-gate/examples/` or `/usr/share/pacod-gate/`. Add lists and connect them with the group `default`, to which every device belongs that no other group names:

```toml
[server]
listen = ["0.0.0.0:53", "[::]:53"]

[[upstream]]
url  = "tls://9.9.9.9"
name = "dns.quad9.net"

[[upstream]]
url  = "tls://149.112.112.112"
name = "dns.quad9.net"

[updates]
lists = "Sun 03:00"            # plus a random delay of up to 60 minutes

[[list]]
name   = "ads"
url    = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt"
action = "block"

[[group]]
name  = "default"
lists = ["ads"]

[[rule]]                       # your own rules come before the lists
match  = "||example.com^"      # the name and everything below it
action = "allow"
```

1. `pacod-gate check <file>` finds mistakes, `pacod-gate apply <file>` activates it. A faulty file never becomes active, and `pacod-gate rollback` returns to the version before.
2. Ask it from another device: `nslookup example.com <address of this machine>`
3. Only then enter the address of this machine in your router as the DNS server that it gives to devices. Do not add a second, other one: devices would use both, and the second one filters nothing.

If this machine stops, names no longer work in your network. So note the old setting of the router, or use [several instances](#several-instances).

From Pi-hole 6 or AdGuard Home, `pacod-gate import` writes a configuration and a report of everything that it could not take over.

## Access from the network

Without `server.api`, only the command line on the machine itself can change anything. To log in from elsewhere:

1. Add the address, and the names that people use, under `[server]`. In containers, use a port from 1024 on, for example 8443, because `control` has no right there to open lower ones:

   ```toml
   api = ["192.168.1.2:443"]
   api_names = ["gate.home.arpa"]
   ```

2. `pacod-gate apply <file>`. If the API cannot be opened, `pacod-gate status` says why.
3. `pacod-gate user code <name> --role administrator` shows a code that counts once, for 15 minutes, and the fingerprint of the certificate. With the code, the user sets a password and the second factor.

A lost password or phone is replaced the same way, with a new code. An own certificate goes into `/var/lib/pacod-gate/control/tls` as `certificate.pem` and `key.pem`, readable for the user `pacod-gate`. A renewed one is used within seconds.

### Single sign-on

```toml
[oidc]
issuer = "https://login.example.com"         # exactly as the provider writes it
client_id = "pacod-gate"
secret_file = "/etc/pacod-gate/oidc-secret"  # readable for the user pacod-gate
second_factor = "mfa"                        # the value in amr or acr that confirms it
```

Enter `https://<name>/v1/oidc/callback` as redirect address at the provider. If the provider asks for a second factor but does not say so in its tokens, use `second_factor = "trust-provider"`: then nobody here checks it.

The provider never creates users. `pacod-gate user code <name> --role <role>` makes a code; whoever enters it and then logs in at the provider links that account to the user. Keep at least one administrator with a password: it works also when the provider does not. Changes of users and of `[oidc]` need a login that is not older than five minutes. If the provider does not send `auth_time`, use the login with password for them. Files with secrets must not be in `/var/lib/pacod-gate`. Whoever is disabled at the provider stays logged in here for up to 12 hours; `pacod-gate user remove <name>` ends that at once.

In a container with the network of the host, use a port from 1024 on, for example 8443: the container of `control` has no right to open lower ones.

## Everyday use

| Question | Command, also in the web UI |
| --- | --- |
| Is everything in order? | `pacod-gate status` |
| Why does a page not work? | `pacod-gate log --client <address> --status blocked` |
| Why was this name blocked? | `pacod-gate explain <name> --client <address>` |
| Does it help to switch blocking off? | `pacod-gate pause 10`, and `pacod-gate pause 0` ends it |
| Which devices are there? | `pacod-gate devices` |
| Does something look like malware? | `pacod-gate findings` |
| Who has changed what? | `pacod-gate audit` |

A list that changes by more than half waits until you accept it with `pacod-gate update --confirm`. `pacod-gate status` names it.

The query log shows who visited what. `log.level` says how much of it is kept (`full`, `no-domains`, `no-clients`, `anonymous`, `counters`, `off`), and `log.days` how long. Tell the people in your network about it.

## Updates, backup and removal

Before each update: `pacod-gate backup <file>`. The file is encrypted with a passphrase and contains configuration, lists and users. It is of no use without the passphrase, so keep both, in different places. `pacod-gate restore <file>` brings everything back, also on a new machine.

| | Update | Removal |
| --- | --- | --- |
| Compose | `git pull && make up` | `make down`; the data stays in the volume `pacod-gate_state` |
| Debian, Ubuntu | `sudo apt update && sudo apt upgrade` | `sudo apt remove pacod-gate`; `purge` also removes the data |
| Alpine | `apk update && apk upgrade` | `apk del pacod-gate` |

In containers, a backup goes through the standard output, so that it ends up outside. The passphrase is the first line of the standard input:

```sh
docker compose exec -T control /usr/bin/pacod-gate backup - < passphrase.txt > pacod-gate.backup
```

Before you remove it, give the router its old DNS server back. If an update makes trouble, go back to the version before (`git checkout <commit>`, then `make up`) and restore the backup.

## When something does not work

| What you see | Cause and help |
| --- | --- |
| `dns` does not start: address in use | Another program has port 53. `sudo ss -lunp 'sport = :53'` shows it |
| Devices get no answer | By default, only private networks may ask. Others belong into `server.clients`. Look also at the firewall of the machine |
| `status` says that a protection is missing | The kernel is older than 5.19 or was built without Landlock. `control` and `gateway` then start only with `--allow-missing-protection` |
| All names fail after a power cut, for a moment | The clock is wrong, so signatures and certificates cannot be checked yet. It ends as soon as the time servers have answered |
| One device is not filtered | It has another DNS server, or DNS over HTTPS in the browser. `[bypass]` and `pacod-gate firewall show` help against that |
| The browser warns about the web UI | The certificate is self-signed. Compare its fingerprint with the one that `pacod-gate user code` shows, or use an own certificate |

`pacod-gate debug-report` writes a report for somebody who helps. It contains no passwords, keys, names or addresses, and is never sent anywhere by itself.

## Port 53 on Ubuntu

`systemd-resolved` uses port 53 on 127.0.0.53. An address such as `0.0.0.0:53` in `server.listen` is then refused. Enter the address of the machine instead, for example `192.168.1.2:53`.

## DHCP server

It is off after the installation: two DHCP servers in one network disturb each other. Switch off the other one, for example in the router. Until then, this one gives no addresses: it searches for others first, which takes about ten seconds. The machine needs a fixed address of its own.

1. Add the interface and the addresses for devices, then `pacod-gate apply <file>`:

   ```toml
   [[dhcp]]
   interface = "eth0"
   range = ["192.168.1.100", "192.168.1.200"]
   router = "192.168.1.1"
   lease = "24h"
   ```

2. Start it:
   - Debian and Ubuntu: `sudo systemctl enable --now pacod-gate-dhcp`
   - Alpine: `rc-update add pacod-gate-dhcp; rc-service pacod-gate-dhcp start`
   - Containers: `docker compose --profile dhcp up -d`
3. `pacod-gate status` shows how many addresses are in use, or why there are none.

Devices get the address of this machine as DNS server. More is possible:

```toml
[[dhcp]]
interface = "eth0"
range = ["192.168.1.100", "192.168.1.200"]
router = "192.168.1.1"
known_only = false             # true: only devices with a fixed address get one
domain = "home.arpa"           # where devices search for short names
ntp = ["192.168.1.1"]          # time servers
ipv6 = true                    # the DNS server over IPv6 too; see below
option = [{ number = 66, text = "boot.home.arpa" }]   # others by number: text, addresses or hex

[[dhcp.fixed]]                 # always the same address, also outside of the range
mac = "02:00:00:00:00:02"      # or id = "ff00...", the identifier that the device sends
address = "192.168.1.20"
name = "printer"
group = "iot"                  # optional: its group for filtering
```

With `dhcp = true`, a zone contains the names of the devices, and is their search domain:

```toml
[[zone]]
name = "home.arpa"
reverse = ["192.168.1.0/24"]   # also from the address to the name
dhcp = true
```

Own records and fixed addresses come first. Otherwise the first device with a name keeps it as long as its lease lasts.

`pacod-gate leases` shows which device has which address.

If another DHCP server appears later, `pacod-gate status` and the alerts say so, and devices still get their addresses. If you want two servers in one network, set `with_others = true` for the interface; then their ranges must not overlap.

### From Pi-hole

So that every device keeps its address:

1. In Pi-hole: Settings, Teleporter, Export. Unpack the file into a new directory.
2. `pacod-gate import pihole <directory> > new.toml`, and read the report. In `new.toml`, check `interface` and `router` of `[[dhcp]]`.
3. `pacod-gate apply new.toml`, and start the service as above. `pacod-gate status` now says that Pi-hole still answers.
4. Copy the present file `/etc/pihole/dhcp.leases` from the machine with Pi-hole, because its leases often last only an hour: `pacod-gate leases import dhcp.leases`
5. Right after that, switch off the DHCP server of Pi-hole. Within half a minute, this one begins by itself.

If this machine gets the address that Pi-hole had, devices need no new DNS server either. Otherwise they learn it when they renew their lease, at the latest after the lease time of Pi-hole.

With `ipv6 = true`, devices hear the DNS server and the domain over IPv6 too, by router advertisements and DHCPv6. They form their own addresses from the networks (/64) that the interface itself has, and follow within seconds if the provider changes them. This needs `[::]:53` in `server.listen`, and `fe80::/10` in `server.clients` if that list is not empty. Three things to know:

- **Switch off the DNS server in the IPv6 settings of the router.** Otherwise devices use both, and this machine cannot prevent it.
- This machine never offers itself as a router. The router still has to announce itself.
- After switching it off, some devices keep the DNS server for up to 30 minutes.

If `dns` is set, it needs IPv4 and IPv6 addresses.

## URL gateway

DNS knows only the name of a host. For the few hosts where you need rules for whole addresses, DNS leads the devices to the URL gateway, which ends the encryption, decides, and passes everything else on. It stores no content. Four things to know first:

- **It reads the traffic of these hosts, passwords included.** Use it only for devices that you manage and whose users know about it. Everywhere else, the `fallback` of each rule counts for the whole host.
- The devices must trust a certificate authority of your own. Many apps accept only the certificate of their maker, and do not work with such a host.
- It needs an IP address of its own if something else on this machine uses port 443, such as `server.api` or DNS over HTTPS.
- Rules do not see the content of forms, only host, path, query and method.

1. Create the certificate authority on a USB stick. Whoever has the stick and the passphrase can pretend to be any host for these devices:

   `sudo pacod-gate ca new /media/stick/pacod-gate`

2. Install `root.pem` from the stick on the managed devices, and only there.
3. Add the gateway, a group, and the rules, then `pacod-gate apply <file>`:

   ```toml
   [gateway]
   listen = ["192.168.1.3:443"]

   [[group]]
   name = "managed"
   clients = ["192.168.1.64/27"]
   url_inspection = true

   [[url_rule]]
   host = "www.example.com"
   path = "/downloads/*.exe"
   action = "block"             # allow, block, redirect or reroute; the last two need "to"
   fallback = "allow"           # where the gateway cannot look: allow or block, the default
   ```

4. Let the gateway make certificates for these hosts: `sudo pacod-gate ca sign /media/stick/pacod-gate`. Then remove the stick. This is needed again for every new host, and at the latest after 180 days; `pacod-gate status` says so 30 days before.
5. Start it:
   - Debian and Ubuntu: `sudo systemctl enable --now pacod-gate-gateway`
   - Alpine: `rc-update add pacod-gate-gateway; rc-service pacod-gate-gateway start`
   - Containers: `docker compose --profile gateway up -d`

### Install the certificate on a device

An inspected device finds the certificate at `http://<address of the gateway>/`. This page is not encrypted. So compare the fingerprint there with the one in `pacod-gate status` or on the page "Web addresses" before you trust it. How to add a certificate authority depends on the system; phones often want a second confirmation in their settings. Many apps on Android do not accept authorities that a user has added.

### Apps that stop working

If devices break off connections because of the certificate, `pacod-gate status` and the page "Web addresses" name the host. If the certificate is installed there and only one app fails, it accepts only that of its maker. Then the gateway must leave the host alone:

```toml
[gateway]
listen = ["192.168.1.3:443"]
no_inspection = ["app.example.com", "||bank.example^"]
```

The `fallback` of each rule then counts for the whole host. Some apps say no reason when they stop. If an app fails only on inspected devices, try the same.

### What is stored

`pacod-gate url-log` shows for which requests a rule has decided: time, device, method, host, path and rule, without what follows the `?`. `log.level` and `log.days` count for it too. With `no-clients` the device is missing; with every stricter level nothing is written. Tell the people who use these devices that you inspect them, for which hosts, and how long you keep this log. At work, the law often demands more, such as an agreement.

Changes of `[gateway]`, of a group with URL inspection and of `reroute` need a login that is not older than five minutes.

### Check

`pacod-gate explain www.example.com --client 192.168.1.70` shows whether a device is led to the gateway. If the gateway stops, `fallback` counts; devices may need up to a minute, because they remember the address for so long.

## Several instances

One instance, the leader, has the policy: groups, lists, rules, zones, records, redirections, rules for web addresses and protection. Others follow it, for example so that DNS goes on during a restart. Everything else, such as addresses and upstream servers, belongs to each instance.

1. The followers need to reach the API of the leader (see "Access from the network"). At the leader, add this, apply it, and then make a key and an app password for each follower:

   ```toml
   [bundle]
   serve = true
   ```

   `pacod-gate bundle key`

   `pacod-gate app add second --role instance --days 366`

2. At the follower, write the app password into a file that only the user `pacod-gate` can read, for example `/etc/pacod-gate/leader-token`. Then add:

   ```toml
   [follow]
   url = "https://gate.home.arpa"
   leader = "…"                                  # what "bundle key" has shown
   token_file = "/etc/pacod-gate/leader-token"
   private = true                                # the leader is in the own network
   ca = """
   …the content of /var/lib/pacod-gate/control/tls/certificate.pem of the leader…
   """
   ```

   Its upstream servers must know the name of the leader. If they do not, use its address in `url`, which must be in the certificate.

3. `pacod-gate update` asks at once, later it happens every five minutes. `pacod-gate status` shows the last contact.

- Changes of the policy are possible only at the leader. If the leader is away, followers go on with the last policy.
- Only one instance gives addresses with DHCP. A follower refuses `[[dhcp]]`.
- **If the leader is lost:** remove `[follow]` at one follower, and add `[[dhcp]]` and `[bundle]` there. Its key is a new one, so enter it at the others.
- Update the program at the followers first, and at the leader last.
