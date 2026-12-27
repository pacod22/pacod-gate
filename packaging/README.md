# packaging

| Path | Content |
| --- | --- |
| `build.sh` | Packs a finished program for Debian and Ubuntu, or for Alpine |
| `repository.sh` | Makes a signed package source |
| `debian/`, `alpine/`, `container/` | Definitions of the packages and the image |
| `systemd/`, `openrc/` | Service files, users and directories |
| `check-release.sh`, `release-apk.sh` | Steps of `.github/workflows/release.yml` |
| `tests/` | Installation, update and removal; separation of the users; firewall rules with real networks |

## Installation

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

Containers: `container/compose.yaml`.

Then copy the example (`/usr/share/doc/pacod-gate/examples/` or `/usr/share/pacod-gate/`), change it, and activate it with `pacod-gate apply <file>`.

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

## Access from the network

Without `server.api`, only the command line on the machine itself can change anything. To log in from elsewhere:

1. Add the address, and the names that people use, under `[server]`:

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

## Port 53 on Ubuntu

`systemd-resolved` uses port 53 on 127.0.0.53. An address such as `0.0.0.0:53` in `server.listen` is then refused. Enter the address of the machine instead, for example `192.168.1.2:53`.
