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

## Port 53 on Ubuntu

`systemd-resolved` uses port 53 on 127.0.0.53. An address such as `0.0.0.0:53` in `server.listen` is then refused. Enter the address of the machine instead, for example `192.168.1.2:53`.
