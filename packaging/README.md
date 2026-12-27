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
