# User manual

pacod-gate is the DNS server for your own network. Every device asks it for the addresses of websites and services. It blocks advertising, trackers and malicious domains, answers names of your own, and shows which device asked for what.

This manual is for whoever installs and looks after it at home or in a small organisation. You should be able to use a command line on Linux. The people whose devices use the network do not have to install or change anything.

> **State:** version 0.1, before the first release. There has been no independent security review yet, and it has not run for months in real networks. What is still open is in [status.md](status.md).

**Part 1: Install**
[What you need](#what-you-need) · [Try it first](#try-it-first) · [Install with Docker Compose](#install-with-docker-compose) · [Install as a package](#install-as-a-package) · [First configuration](#first-configuration) · [Open the web UI](#open-the-web-ui) · [Switch your network over](#switch-your-network-over)

**Part 2: Configure**
[How configuration works](#how-configuration-works) · [Lists](#lists) · [Groups](#groups) · [Rules](#rules) · [Names of your own](#names-of-your-own) · [Upstream servers](#upstream-servers) · [Privacy and the log](#privacy-and-the-log) · [Alerts](#alerts) · [Devices that go around the filter](#devices-that-go-around-the-filter) · [Encrypted DNS for devices](#encrypted-dns-for-devices) · [Single sign-on](#single-sign-on) · [DHCP server](#dhcp-server) · [URL gateway](#url-gateway) · [Several instances](#several-instances)

**Part 3: Use**
[The web UI](#the-web-ui) · [Common tasks](#common-tasks) · [Users and roles](#users-and-roles) · [Programs that use the API](#programs-that-use-the-api) · [Backup and restore](#backup-and-restore) · [Update](#update) · [Remove](#remove) · [When something does not work](#when-something-does-not-work)

All settings with their defaults are in the [reference](configuration.md). `pacod-gate --help` lists all commands.

# Part 1: Install

## What you need

- A Linux machine that is always on, with a 64-bit processor (x86_64 or aarch64) and kernel 5.19 or newer. With an older one, a part of the protection is missing, and some processes start only if you accept that.
- A fixed address for this machine. Set it on the machine, or reserve it in your router. The examples use `192.168.1.2`.
- Access to the settings of your router, to enter the new DNS server there.
- Port 53 must be free. On Ubuntu, see [Port 53 on Ubuntu](#port-53-on-ubuntu).

## Try it first

This runs on any computer with Docker and `make`, also on a Mac, and changes nothing in your network:

```sh
git clone https://github.com/pacod22/pacod-gate.git && cd pacod-gate
make try
dig @127.0.0.1 -p 15353 blocked.example    # answers 0.0.0.0, so it is blocked
make try-admin                             # code for the first login
```

Open <https://localhost:8443>, choose "I have a code from the administrator" and go on as in [Open the web UI](#open-the-web-ui). `make try-down` removes the trial with its data.

## Install with Docker Compose

This is the way that works today. It builds the program from source, which takes some minutes and about 2 GB of memory the first time. Use a Linux machine: with Docker Desktop on Mac and Windows, pacod-gate cannot see which device asks.

1. Get the files:

   ```sh
   git clone https://github.com/pacod22/pacod-gate.git && cd pacod-gate
   ```

2. Create the configuration. The first call only writes the file `config.toml` and stops, so that you can change it:

   ```sh
   make apply
   ```

3. Change `config.toml` as in [First configuration](#first-configuration). Then check and activate it:

   ```sh
   make apply
   ```

4. Start pacod-gate and look at its state:

   ```sh
   make up
   make status
   ```

It starts again by itself after a restart of the machine. `make` alone shows all commands. On a small machine, `JOBS=2 make up` builds with less load.

### Commands in containers

This manual writes commands as `pacod-gate status`. With Compose, the program is inside a container. This short name makes most commands work as written, in the directory of pacod-gate:

```sh
alias pacod-gate='docker compose exec control /usr/bin/pacod-gate'
```

A container does not see the files of the machine. So commands with a file are different:

| Command in this manual | With Docker Compose |
| --- | --- |
| `pacod-gate check config.toml` | `docker compose run --rm -T control check - < config.toml` |
| `pacod-gate apply config.toml` | `make apply` |
| `pacod-gate import pihole <directory>` | `docker compose run --rm -T -v "$PWD/export:/in:ro" control import pihole /in > new.toml` |
| `pacod-gate leases import dhcp.leases` | `docker compose run --rm -T control leases import - < dhcp.leases` |
| `pacod-gate backup`, `restore` | See [Backup and restore](#backup-and-restore) |
| `pacod-gate ca new`, `ca sign` | See [URL gateway](#url-gateway) |

Some settings name a file with a secret, such as `token_file`. In this manual, these files are in `/etc/pacod-gate`. Connect this directory with the containers once, and give each file to the user 5300:

```sh
sudo install -d /etc/pacod-gate
echo PACOD_GATE_ETC=/etc/pacod-gate >> .env
make up
sudo chown 5300 /etc/pacod-gate/<file> && sudo chmod 400 /etc/pacod-gate/<file>
```

## Install as a package

**These sources work only after the first release.** Until then, use Docker Compose.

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

An example of the configuration is then in `/usr/share/doc/pacod-gate/examples/` or `/usr/share/pacod-gate/`.

## First configuration

The configuration is one text file. This one sends all questions encrypted to Quad9, blocks advertising and trackers, and opens the web UI for your network. Replace `192.168.1.2` with the address of your machine:

```toml
[server]
listen    = ["0.0.0.0:53", "[::]:53"]
api       = ["192.168.1.2:8443"]        # the web UI
api_names = ["gate.home.arpa"]          # a name for it, see the record below

[[upstream]]
url  = "tls://9.9.9.9"
name = "dns.quad9.net"

[[upstream]]
url  = "tls://149.112.112.112"
name = "dns.quad9.net"

[[list]]
name   = "ads"
url    = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt"
action = "block"

[[group]]
name  = "default"                       # every device that no other group names
lists = ["ads"]

[[zone]]
name = "home.arpa"

[[record]]
name = "gate.home.arpa"
type = "A"
data = "192.168.1.2"
```

Activate it with `make apply`, or with a package:

```sh
sudo pacod-gate check config.toml       # finds mistakes, changes nothing
sudo pacod-gate apply config.toml       # loads the lists and activates it
```

The program names each mistake with its place. A faulty configuration never becomes active.

**If you come from Pi-hole 6 or AdGuard Home,** pacod-gate can write this file for you, together with a report of everything that it could not take over:

```sh
pacod-gate import pihole <directory of the unpacked export> > new.toml
pacod-gate import adguard AdGuardHome.yaml > new.toml
```

## Open the web UI

1. Create a code for yourself on the machine. With Compose, `make admin ADMIN=anna` does the same:

   ```sh
   sudo pacod-gate user code anna --role administrator
   ```

   ```
   code for anna: eead1134b8bb00eca686f1272697dca8
   It counts once, for 15 minutes, at https://192.168.1.2:8443 or https://gate.home.arpa:8443
   The certificate must have this SHA-256 fingerprint:
   66:CE:87:70:…
   ```

2. Open the address in a browser. The browser warns, because the certificate is self-signed. Compare the fingerprint in the details of the certificate with the one from the command. If they are the same, go on.
3. Choose "I have a code from the administrator" and enter the code.
4. Choose a password with at least 12 characters. Enter the key that the page shows in an app for one-time codes on your phone, such as the one you use for other logins. Then enter the code that the app shows.

From now on you log in with name, password and a code of the app. The app cannot be left out. If you lose the password or the phone, create a new code as in step 1.

To avoid the warning of the browser, use a certificate that your devices trust. Put it into `/var/lib/pacod-gate/control/tls` as `certificate.pem` and `key.pem`, readable for the user `pacod-gate`. With Compose:

```sh
docker run --rm -v pacod-gate_state:/state -v "$PWD:/in:ro" alpine sh -c \
  'install -o 5300 -g 5300 -m 600 /in/certificate.pem /in/key.pem /state/control/tls/'
```

## Switch your network over

1. Ask pacod-gate from **another** device: `nslookup example.com 192.168.1.2` must show an address.
2. Note the present DNS server of your router, so that you can go back.
3. Enter the address of the machine in the router as the DNS server that it gives to devices. The setting is often under "DHCP" or "LAN".
4. **Do not enter a second, other DNS server.** Devices would use both, and the second one filters nothing.
5. Disconnect a device from the network and connect it again. It must now appear in the web UI on the page "Groups and devices".

If this machine stops, names no longer work in your network. Then enter the old DNS server in the router again. If that must not happen, use [several instances](#several-instances).

# Part 2: Configure

## How configuration works

There is one configuration, and two ways to change it:

- **In the web UI.** Lists, groups, rules, local names and DHCP have pages with forms. Everything else is on the page "Configuration", as text.
- **As a file,** with `pacod-gate apply <file>`, or `make apply` with Compose.

Each change makes a new version, which is active at once. The last five are kept: `pacod-gate rollback`, or "Undo" and "Back to the version before" in the web UI, return to the earlier one. The page "History" shows who changed what.

> **Do not mix both ways without care.** `apply` replaces everything, also what was changed in the web UI since. So get the present configuration first, and change that:
>
> - Package: `sudo cat /var/lib/pacod-gate/current/config.toml > config.toml`
> - Compose: `docker compose cp -L control:/var/lib/pacod-gate/current/config.toml config.toml`

Only new addresses to listen on need a restart (`make restart`, or `sudo systemctl restart pacod-gate-dns`). `apply` and `status` say so.

Passwords and keys never belong into the configuration. Settings such as `token_file` name a file that contains them.

## Lists

A list contains names to block, and is loaded from the internet. pacod-gate understands three kinds of lines: `ads.example.com`, `0.0.0.0 ads.example.com`, and `||ads.example.com^`, which also means all names below it. It counts and shows all other lines, but does not use them.

```toml
[updates]
lists = "Sun 03:00"            # or "daily 03:00", or "off"

[[list]]
name   = "ads"
url    = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt"
action = "block"
```

**A list has an effect only if a group uses it,** so add its name to `lists` of a group. In the web UI: page "Lists", "Add list"; then page "Groups and devices", "Edit" at the group.

- A list with `action = "allow"` contains names that no block list can block.
- If a list changes by more than half, the old copy stays in use until somebody accepts the change: "Accept the large change" on the page "Lists", or `pacod-gate update --confirm`. `pacod-gate status` names it. No alert is sent for it yet.
- If a list cannot be loaded, the last good copy stays in use.
- `pacod-gate update` loads all lists now.

## Groups

With groups, different devices get different rules. Each device belongs to exactly one group. Whoever is in no other group is in `default`.

```toml
[[group]]
name        = "children"
clients     = ["mac:02:00:00:00:00:01", "192.168.1.40"]
lists       = ["ads"]
safe_search = true             # filtered search at Google, Bing and DuckDuckGo
youtube     = "strict"         # or "moderate"

[[group]]
name    = "iot"
clients = ["192.168.1.64/27"]
default = "block"              # a strict group: only what is allowed works
```

| In `clients` | Means | Good to know |
| --- | --- | --- |
| `192.168.1.40` | One address | The device needs a fixed address |
| `192.168.1.64/27` | A network | The safest way for strict groups |
| `mac:02:00:00:00:00:01` | A network card | Many phones change this address; switch that off for your network on the phone |
| `host:printer` | The name of a device | Every device can choose its name |
| `if:eth1` | Everything behind an interface | Good for a guest network |

If several apply, networks and interfaces of strict groups come first. Then the order is: address or smallest network, network card, name, interface.

A group gets only the lists that it names, not those of `default`. In the web UI, the page "Groups and devices" shows all devices, and you choose the group beside each address.

## Rules

A rule of your own is for single names. Rules come before lists, and **a rule that allows wins over one that blocks.**

```toml
[[rule]]
match  = "||games.example^"    # the name and everything below it
action = "block"
groups = ["children"]          # leave this out for all groups

[[rule]]
match  = "login.games.example" # only this name
action = "allow"

[[rule]]
match  = '/^ads[0-9]+\./'      # a regular expression
action = "block"
```

Two rules that say the opposite about the same name and group are refused.

A blocked name normally leads to `0.0.0.0`, so the device gives up at once. If an app behaves badly with that, try another answer: `block_answer` for the server or a group, `answer` for a rule.

### Order of decisions

For each question, the first of these that applies decides:

1. Special names, with which Firefox and Apple devices ask whether they may go around this server
2. Names of your own network (`[[zone]]`, `[[record]]`)
3. Redirections (`[[redirect]]`, filtered search)
4. Your own rules that allow, then those that block
5. Lists that allow, then those that block
6. The default of the group

`pacod-gate explain` and the page "Explain" show these steps for any name and device.

## Names of your own

A zone is a part of the names that belongs to your network. Its names are never sent to the internet. Use `home.arpa`, `internal`, or a part of a domain that you own. Names below `local` are refused, because devices use them among themselves.

```toml
[[zone]]
name    = "home.arpa"
reverse = ["192.168.1.0/24"]   # also finds the name for an address

[[record]]
name = "nas.home.arpa"
type = "A"                     # A, AAAA, CNAME, PTR, SRV, MX, TXT, CAA or NAPTR
data = "192.168.1.20"
```

- **Only for some groups:** `groups = ["default"]` in a zone hides its names from all others, for example guests. That does not block the devices themselves.
- **Another server knows the names,** for example that of a company: `forward = "192.168.1.1"` in the zone.
- **Lead a name somewhere else:**

  ```toml
  [[redirect]]
  match = "start.example.com"
  to    = "nas.home.arpa"      # a name or an address
  ```

In the web UI, all of this is on the page "Local names".

## Upstream servers

These servers answer what pacod-gate does not know itself. Encrypted ones are better, because nobody on the way can read or change the questions.

```toml
[[upstream]]
url  = "tls://9.9.9.9"                  # DNS over TLS
name = "dns.quad9.net"                  # the name in its certificate

[[upstream]]
url  = "https://9.9.9.9/dns-query"      # DNS over HTTPS; quic://9.9.9.9 also works
name = "dns.quad9.net"
```

`udp://192.168.1.1` asks without encryption. Encrypted servers are never replaced by unencrypted ones on their own. Enter two or more, so that one can fail.

By default, pacod-gate also checks signatures (DNSSEC), and refuses private addresses in answers from the internet, because web pages could use them to attack devices in your network. If a service of your own needs that, name it:

```toml
[protection]
private_names = ["vpn.example.com"]
```

## Privacy and the log

The query log shows which device asked for which name and when. This says a lot about people, so **tell them about it,** and keep only what you need:

```toml
[log]
level = "full"
days  = 7
```

| `level` | Names | Devices | What is missing then |
| --- | --- | --- | --- |
| `full` | yes | yes | Nothing |
| `no-domains` | no | yes | Search for names, suspicious devices |
| `no-clients` | yes | no | Search for devices, overview of devices |
| `anonymous` | no | no | Both |
| `counters` | no | no | The log; only numbers remain |
| `off` | no | no | Everything |

What the level hides is never written to the disk.

## Alerts

pacod-gate can tell you when something is wrong: an upstream server fails, the disk is full, a device looks infected, or somebody changed the audit log.

```toml
[[receiver]]
name     = "chat"
url_file = "/etc/pacod-gate/webhook"    # a file with the address of the webhook
level    = "warning"                    # notice, warning or error

[[receiver]]
name    = "syslog"
url     = "tls://logs.example.com:6514" # or tcp:// or udp://, only with private = true
audit   = true                          # also each change of the configuration
queries = false                         # true: also the query log
```

`pacod-gate test-alert` sends a message to all of them. To hear about a device that asks for a name on a certain list, for example one with malware, add `alert = "warning"` to that `[[list]]`.

pacod-gate also looks for devices that send data through DNS, or that ask for many invented domains, as malware does. It never blocks because of that. `pacod-gate findings` shows them. This needs `level = "full"`.

## Devices that go around the filter

Some devices and apps use a DNS server of their own. If their traffic goes **through this machine,** for example because it is also your router, it can stop that:

```toml
[bypass]
interfaces = ["eth1"]          # where the devices are
except     = ["192.168.1.30"]  # for this one, nothing applies
```

1. `pacod-gate apply <file>`. Nothing changes in the firewall yet.
2. `sudo pacod-gate firewall show` shows the rules.
3. `sudo pacod-gate firewall activate` shows them again, asks, and uses them. `firewall remove` takes them back.

This needs the package `nftables`, and does not work from the containers. On Alpine, also enter `rc-update add pacod-gate-firewall`, or the rules are missing after a restart.

**If another machine is your router,** let pacod-gate write rules for it: `pacod-gate firewall show --format nftables`, `iptables`, or `addresses`. In that case, `except` must contain the address of pacod-gate.

A VPN, or a server that nobody knows, still gets through. Only a strict group helps against that.

## Encrypted DNS for devices

Devices can also ask pacod-gate with encryption, for example Android with "Private DNS". This needs a certificate that the devices trust.

```toml
[encrypted]
tls   = ["0.0.0.0:853"]
https = ["192.168.1.2:443"]    # the address for browsers is https://dns.example.com/dns-query
quic  = ["0.0.0.0:853"]
name  = "dns.example.com"      # the name in the certificate

[[record]]
name = "dns.example.com"
type = "A"
data = "192.168.1.2"
```

Put the certificate in its place. After each renewal, copy it again; links do not work. The new one is used within seconds.

```sh
# Package
sudo install -o pacod-gate-dns -g pacod-gate -m 0400 key.pem certificate.pem /var/lib/pacod-gate/tls/

# Compose
docker run --rm -v pacod-gate_state:/state -v "$PWD:/in:ro" alpine sh -c \
  'install -o 5301 -g 5300 -m 400 /in/certificate.pem /in/key.pem /state/tls/'
```

Then restart `dns`. pacod-gate does not warn before this certificate ends, so note the date.

## Single sign-on

Users can log in to the web UI at a provider that you already have (OpenID Connect).

```toml
[oidc]
issuer = "https://login.example.com"         # exactly as the provider writes it
client_id = "pacod-gate"
secret_file = "/etc/pacod-gate/oidc-secret"  # readable for the user pacod-gate
second_factor = "mfa"                        # the value in amr or acr that confirms it
```

Enter `https://<address of the web UI>/v1/oidc/callback` as redirect address at the provider. If the provider asks for a second factor but does not say so in its tokens, use `second_factor = "trust-provider"`: then nobody here checks it.

The provider never creates users. Make a code for each one (see [Users and roles](#users-and-roles)). Whoever enters it and chooses "Use single sign-on" links the account at the provider to this user. Keep at least one administrator with a password: it works also when the provider does not. Changes of users and of `[oidc]` need a login that is not older than five minutes. If the provider does not send `auth_time`, use the login with password for them. Files with secrets must not be in `/var/lib/pacod-gate`. Whoever is disabled at the provider stays logged in here for up to 12 hours; `pacod-gate user remove <name>` ends that at once.

## DHCP server

pacod-gate can also give devices their addresses, instead of your router. The advantage: it knows the names of the devices, and they get the right DNS server without any setting.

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
   - Docker Compose: `make dhcp`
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

`pacod-gate leases` and the page "Addresses" show which device has which address. On the page, "Always this address" makes it a fixed one.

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

Most people do not need this. DNS knows only the name of a host. For the few hosts where you need rules for whole addresses, DNS leads the devices to the URL gateway, which ends the encryption, decides, and passes everything else on. It stores no content. Four things to know first:

- **It reads the traffic of these hosts, passwords included.** Use it only for devices that you manage and whose users know about it. Everywhere else, the `fallback` of each rule counts for the whole host.
- The devices must trust a certificate authority of your own. Many apps accept only the certificate of their maker, and do not work with such a host.
- It needs an IP address of its own if something else on this machine uses port 443, such as `server.api` or DNS over HTTPS.
- Rules do not see the content of forms, only host, path, query and method.

1. Create the certificate authority on a USB stick. Whoever has the stick and the passphrase can pretend to be any host for these devices:

   `sudo pacod-gate ca new /media/stick/pacod-gate`

   With Docker Compose, the directory on the stick must belong to the user 5300:

   ```sh
   sudo install -d -o 5300 -m 700 /media/stick/pacod-gate
   docker compose run --rm -v /media/stick/pacod-gate:/stick control ca new /stick/ca
   ```

2. Install the certificate `root.pem` from the stick on the managed devices, and only there.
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

4. Let the gateway make certificates for these hosts: `sudo pacod-gate ca sign /media/stick/pacod-gate` (with Compose: the command from step 1 with `ca sign` instead of `ca new`). Then remove the stick. This is needed again for every new host, and at the latest after 180 days; `pacod-gate status` says so 30 days before.
5. Start it:
   - Debian and Ubuntu: `sudo systemctl enable --now pacod-gate-gateway`
   - Alpine: `rc-update add pacod-gate-gateway; rc-service pacod-gate-gateway start`
   - Docker Compose: `make gateway`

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

1. The followers need to reach the API of the leader (`server.api`). At the leader, add this, apply it, and then make a key and an app password for each follower:

   ```toml
   [bundle]
   serve = true
   ```

   `pacod-gate bundle key`

   `pacod-gate app add second --role instance --days 366`

2. At the follower, write the app password into a file that only the user `pacod-gate` can read, for example `/etc/pacod-gate/leader-token` (with Compose, see [Commands in containers](#commands-in-containers)). Then add:

   ```toml
   [follow]
   url = "https://gate.home.arpa:8443"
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

# Part 3: Use

## The web UI

| Page | What you find there | Who sees it |
| --- | --- | --- |
| Overview | Problems that need attention, numbers, most frequent and most often blocked names, state of the machine and of the upstream servers. Operators can pause blocking here | All |
| Query log | Each question with its result and the reason. "Live" shows new ones as they come. Administrators can press "Allow" or "Block" beside a name | All |
| Explain | What would happen if a certain device asked for a certain name, step by step | All |
| Lists | The lists with their number of names, and when they are loaded | All; changes: administrators |
| Groups and devices | Groups, all devices with first and last contact, and the group of each address | Administrators |
| Rules | Your own rules | Administrators |
| Web addresses | Rules for the [URL gateway](#url-gateway) | All; changes: administrators |
| Local names | Zones, records and redirections | Administrators |
| Addresses | The [DHCP server](#dhcp-server) and its leases | All; changes: administrators |
| Configuration | The whole configuration as text, and backup and restore | Administrators |
| Users | Users, roles and app passwords | Administrators |
| History | Who changed what and when | Administrators |

You are logged out after 30 minutes without use, and after 12 hours in any case. Changes of users, backups and some settings need a login that is not older than five minutes; the page then asks for it.

## Common tasks

### A website or app does not work

1. Open "Query log". Enter the address of the device under "Device", choose "blocked" under "Result", and press "Search". Then use the website or app again and look for new entries.
2. Press "Allow" beside the name that probably belongs to it. This makes a rule.
3. Try again. Devices may remember the old answer for a short time; it helps to close the app or browser.

If you are not sure whether blocking is the reason, pause it for some minutes on the page "Overview". If it still does not work, the reason is something else.

On the command line:

```sh
pacod-gate log --client 192.168.1.40 --status blocked
pacod-gate pause 10            # nothing is blocked for 10 minutes; "pause 0" ends it
```

A pause does not count for strict groups, unless you name the group.

### Find out why a name is blocked

```
$ pacod-gate explain www.games.example --client 192.168.1.40
client 192.168.1.40: group children, by its network
1. www.games.example: blocked by rule 3 (||games.example^)
result for type A: blocked; answer: A 0.0.0.0
```

The page "Explain" shows the same. "Explain" in the query log fills it in for you.

### Block a website for some devices

1. Page "Groups and devices", "Add group": give it a name, for example `children`, and choose its lists.
2. Below, under "Devices", choose this group beside the addresses of the devices.
3. Page "Rules", "Add rule": enter `||example.com^`, choose "block", and tick the group.

### Give a device a name

Page "Local names", "Add record": for example `nas.home.arpa`, type `A`, and the address. The device needs a fixed address. With the DHCP server of pacod-gate, devices can have their names without this.

### See what a device does

Page "Groups and devices", "Queries" beside its address. Think of the [privacy](#privacy-and-the-log) of the person who uses it.

### Look after it

Once a month, or when an alert comes:

- `pacod-gate status`: every line that begins with "attention" needs a look.
- Page "Lists": are the lists up to date, and does one wait for you to accept it?
- [Update](#update) the program, and make a new [backup](#backup-and-restore) after larger changes.

## Users and roles

| Role | May |
| --- | --- |
| `viewer` | See state, statistics, query log, devices and leases, and use "Explain" |
| `operator` | Also pause blocking, load lists and test alerts |
| `administrator` | Everything, also configuration, users and backups |

**Add somebody:** page "Users", "Create a code", or `pacod-gate user code <name> --role <role>`. Give the code to the person. It counts once, for 15 minutes, and they choose their own password with it.

**Somebody has lost the password or the phone:** make a new code for the same name.

**Remove somebody:** "Remove" on the page, or `pacod-gate user remove <name>`. This also logs the person out and ends the app passwords that they have made.

Give each person a user of their own. Only then does the history say who changed something.

## Programs that use the API

For monitoring or home automation, make an app password on the page "Users", or on the command line:

```sh
pacod-gate app add monitoring --role viewer --days 90
```

It is shown only once. The program sends it with each request:

```sh
curl --cacert certificate.pem -H "Authorization: Bearer pgapp_…" https://gate.home.arpa:8443/v1/status
```

`/metrics` has the numbers in the format of Prometheus. The certificate is `/var/lib/pacod-gate/control/tls/certificate.pem` on the machine. `pacod-gate app remove <name>` ends an app password at once.

## Backup and restore

A backup is one encrypted file with configuration, lists and users. Nobody can open it without the passphrase, not even you. So keep both, in different places, and not only on this machine.

It does not contain private keys, certificates, files with secrets, app passwords, logs, or the certificate authority of the URL gateway.

- **Web UI:** page "Configuration", "Make a backup" or "Restore".
- **Package:** `sudo pacod-gate backup <file>` and `sudo pacod-gate restore <file>`. Both ask for the passphrase.
- **Docker Compose:** the passphrase, with at least 12 characters, is the first line of the input:

  ```sh
  docker compose exec -T control /usr/bin/pacod-gate backup - < passphrase.txt > pacod-gate.backup
  cat passphrase.txt pacod-gate.backup | docker compose exec -T control /usr/bin/pacod-gate restore -
  ```

A restore replaces configuration, lists and all users, and logs everybody out. It also works on a new machine. If that has another address, change `server.api` and the DNS server in the router.

## Update

Make a backup first.

- **Docker Compose:** `git pull && make up`
- **Debian, Ubuntu:** `sudo apt update && sudo apt upgrade`
- **Alpine:** `apk update && apk upgrade`

DNS is away for a moment while it restarts. If the new version makes trouble with Compose, go back with `git checkout <commit>` and `make up`, then restore the backup.

## Remove

**First give the router its old DNS server back.** Otherwise names no longer work in your network.

- **Docker Compose:** `make down`. The data stays in the volume `pacod-gate_state`; `docker volume rm pacod-gate_state` deletes it for good.
- **Debian, Ubuntu:** `sudo apt remove pacod-gate`. With `purge` instead of `remove`, the data goes too.
- **Alpine:** `apk del pacod-gate`. The data stays in `/var/lib/pacod-gate`.

## When something does not work

Begin with `pacod-gate status` and, with Compose, `make logs`.

| What you see | Cause and help |
| --- | --- |
| `dns` does not start: address in use | Another program has port 53. `sudo ss -lunp 'sport = :53'` shows which one |
| Devices get no answer | By default, only private networks may ask. Others belong into `server.clients`. Look also at the firewall of the machine |
| The web UI does not open | Is `server.api` set? `pacod-gate status` says why it cannot be opened. In containers, use a port from 1024 on, such as 8443 |
| The browser reaches the web UI, but gets an error | The name in the address bar must be in `server.api_names` |
| The browser warns about the web UI | The certificate is self-signed: see [Open the web UI](#open-the-web-ui) |
| A list has no effect | Its name must be in `lists` of the group. `pacod-gate explain` shows the group of the device |
| One device is not filtered | It has another DNS server, or encrypted DNS in the browser: see [Devices that go around the filter](#devices-that-go-around-the-filter). Look also for a second DNS server in the router, and for one over IPv6 |
| "Nothing was saved: somebody else has changed the configuration meanwhile" | Somebody else was faster. The page now shows the present state; make your change again |
| All names fail for a moment after a power cut | The clock is wrong, so signatures cannot be checked yet. It ends as soon as the time servers have answered |
| `status` says that a protection is missing | The kernel is older than 5.19 or was built without Landlock. `control` and `gateway` then start only with `--allow-missing-protection` |
| No Internet names work at all | `pacod-gate status` shows whether the upstream servers work. A firewall may stop port 853; then try `https://` in `url` |

If you ask somebody for help, `pacod-gate debug-report` or "Make a report" on the page "Overview" writes a text about the state. It contains no passwords, keys, names or addresses, and is never sent anywhere by itself. Report mistakes at <https://github.com/pacod22/pacod-gate/issues>.

### Port 53 on Ubuntu

On Ubuntu, `systemd-resolved` uses port 53 on 127.0.0.53. An address such as `0.0.0.0:53` in `server.listen` is then refused. Enter the address of the machine instead:

```toml
[server]
listen = ["192.168.1.2:53"]
```
