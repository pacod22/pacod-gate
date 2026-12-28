# pacod-gate

A DNS security gateway for the own network, in one static program for Linux (x86_64 and aarch64), written in Rust.

It answers the DNS queries of all devices, blocks advertising, trackers and malicious domains by lists and rules, and shows what happens in a web UI. DHCP and rules for single web addresses are included, and off until you want them.

> **State:** version 0.1, before the first release. It has many tests, but no independent security review yet, and it has not run for months in real networks. The list of what is still open is in [docs/status.md](docs/status.md).

## What it does

- **DNS:** forwarding with a cache, encrypted servers (DoT, DoH, DoQ), DNSSEC, own zones and records, encrypted DNS for the devices too
- **Blocking:** lists (hosts, domains, ABP), own rules and regular expressions, groups by address, network, MAC address or name, SafeSearch, protection against rebinding, tunnels and generated domains
- **Administration:** web UI and command line, roles, second factor, app passwords, single sign-on, audit log, backup, alerts and syslog
- **DHCP:** IPv4 and IPv6, fixed leases, names of devices in DNS, import of settings and leases from Pi-hole
- **Rules for web addresses:** `allow`, `block`, `redirect` or `reroute` for a path instead of a whole domain, for one managed group with an own certificate authority
- **Security:** each process has its own user and a sandbox (Landlock, seccomp); only the crate `sys` contains `unsafe` code

## Try it

On a computer with Docker, without any change to its own network settings:

```sh
make try
dig @127.0.0.1 -p 15353 blocked.example    # 0.0.0.0
make try-admin                              # code for the first login
```

The web UI is at <https://localhost:8443>. The browser warns, because the certificate is self-signed; `make try-admin` shows its fingerprint. `make try-down` removes everything again.

## Run it with Docker Compose

On a Linux machine with a fixed address, where port 53 is free:

```sh
make apply      # the first time, this only creates config.toml: change it, then again
make up
make status
```

Then enter the address of this machine as DNS server in your router. `make` alone shows all commands. Without `make`:

```sh
docker compose build control
docker compose run --rm -T control apply - < config.toml
docker compose up -d
```

The first build takes some minutes. Configuration, log and keys are in the volume `pacod-gate_state`, which `make down` keeps. The web UI for the network, lists, groups, DHCP, updates and everything else are in the [user manual](docs/manual.md).

## Develop

Rust comes from `rust-toolchain.toml` through rustup; `cargo deny` is needed for the complete check. On Linux, also install `musl-tools`: the tests need the static program of a release, because the sandbox starts no program that needs a loader. So use `make test` there instead of `cargo test`.

```sh
make check          # format, clippy, tests, licences and advisories of the dependencies
make compose-test   # builds and tests the containers
make ui-test        # every page of the web UI in a browser
```

| Path | Content |
| --- | --- |
| [docs/manual.md](docs/manual.md) | User manual: install, configure and use it |
| [docs/configuration.md](docs/configuration.md) | Reference of all settings |
| [docs/adr](docs/adr) | Decisions, and every deviation from the plan (PLAN.md, which is not public) |
| [docs/threat-model.md](docs/threat-model.md) | Attackers, measures and the tests for them |
| [crates](crates) | The program |
| [ui](ui) | The web UI (Svelte) |
| [packaging](packaging) | Packages, image, service files and their tests |
| [bench](bench) | Measurements |

## Licence

[Apache-2.0](LICENSE)
