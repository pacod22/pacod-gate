# 0023: Packages and their signatures

27 December 2026. Accepted. Changes 0008. **Needs a human review**: the handling of the keys in `.github/workflows/release.yml`.

## Decision

1. The packages contain exactly the program that CI has built, tested and signed. They are only packed: nothing is compiled or stripped. The release builds the program again and goes on only if its bytes have a signature from `main`.
2. One package for Debian and Ubuntu (debhelper), one for Alpine (abuild), one container image for both processes.
3. The package source consists of static files on GitHub Pages. The index for apt is valid for 30 days and is renewed every week, so nobody can hide a new version for long. apk knows no such limit.
4. After an update, running services start again. `control` has to: it may start only the program it knows, and the update replaces that file.
5. Removal keeps `/var/lib/pacod-gate`. On Debian and Ubuntu, "purge" deletes it. On Alpine the administrator deletes it.
6. No package changes `/etc/resolv.conf` or other DNS servers on the machine.
7. In the container image, `dns` uses a second copy of the program with the right to open port 53. Otherwise the container of `control` would need this right too.

## Signing keys

0008 says that there is no key to protect. This is no longer true: apt and apk accept only keys of their own.

| Key | Signs | Place |
| --- | --- | --- |
| `APT_SIGNING_KEY`, OpenPGP | Index for apt | Secret of the GitHub environment `release` |
| `APK_SIGNING_KEY`, RSA 4096 | Package and index for apk | The same |

A person creates both, keeps a copy offline, and sets the environment so that only tags `v*` and `main` can use it. The program and the image are still signed without a key.

## Tested

`packaging/tests/deb.sh`, `apk.sh` and `image.sh`: installation, update and removal with the real service manager. After an update both processes are new, the configuration is the old one, and a list can be loaded. A wrong key, a changed package and a changed index are refused. Two builds of a package have the same bytes. The tests create their own keys.

Run so far, all on aarch64 in containers: Debian 13 and Ubuntu 24.04 with systemd, Alpine 3.22 with OpenRC, and the image. x86_64 follows in CI.

## Open

- CI and the release have not run, because the repository on GitHub does not exist yet.
- The update test installs the same program with a higher package number. That a later version reads the data of an older one has to be tested from the second release on.
- `packages@pacod-gate.invalid` in the package for Debian is a placeholder for a contact address.
