# packaging

| Path | Content |
| --- | --- |
| `build.sh` | Packs a finished program for Debian and Ubuntu, or for Alpine |
| `repository.sh` | Makes a signed package source |
| `debian/`, `alpine/`, `container/` | Definitions of the packages, the image and the Compose files |
| `systemd/`, `openrc/` | Service files, users and directories |
| `check-release.sh`, `release-apk.sh` | Steps of `.github/workflows/release.yml` |
| `tests/` | Installation, update and removal; separation of the users; firewall rules with real networks |

How to install and use the result: [docs/manual.md](../docs/manual.md).
