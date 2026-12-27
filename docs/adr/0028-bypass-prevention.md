# 0028: Devices that use other DNS servers

27 December 2026. Accepted. **Needs a human review**: `crates/pacod-gate/src/firewall.rs`, `crates/config/src/bypass.rs`.

## Decision

1. `[bypass]` describes rules for a firewall. They apply to interfaces, not to networks, so IPv4 and IPv6 are always covered together. They redirect or refuse port 53, refuse port 853 (TCP and UDP), and refuse port 443 (TCP and UDP) to known servers for DNS over HTTPS. `except` leaves out single devices and servers.
2. No permanent process changes the firewall. `pacod-gate firewall activate` runs as the administrator, shows the rules, and asks. What was shown is what is activated: both happen in one process, with the same text.
3. The configuration belongs to the user `pacod-gate`. A process of that user reads it and hands over one fixed form: interfaces, addresses, networks and three choices. The process of the administrator checks every value again and writes the rules itself. An intruder in `control` can therefore choose addresses, but cannot write rules, and nothing happens without the confirmation.
4. Approved rules are stored in `/etc/pacod-gate/firewall.json`, which only the administrator can write. A service loads them at the start of the system. `status` says if they differ from the configuration.
5. Everything is in one table, `inet pacod_gate`. `nft` replaces it in one step. `firewall remove` deletes the table and the file and touches nothing else. Removing the package does the same.
6. `firewall show --format nftables | iptables | addresses` writes rules for a router. There, port 53 is refused instead of redirected, because a router that redirects to another machine would have to hide who asks. `except` must contain the addresses of pacod-gate.
7. The program calls `nft` and does not speak to the kernel itself. The package `nftables` is needed only for this function.

## Deviations from PLAN.md

1. The helper is started by the administrator, and by the service manager only at the start of the system. The web UI (phase 6) needs its own way to ask for the confirmation.
2. The list of servers for DNS over HTTPS is a fixed table of the largest providers, looked up on 27 December 2026, plus `bypass.servers`. Names of further servers belong on a normal block list; several providers offer one. A list of addresses that is loaded and updated is **open**.

## Limits

- Other addresses, a VPN and servers on shared addresses are not covered. Only a strict group helps against them.
- The rules see only what this machine forwards. Devices that reach another router directly are not covered.
- Redirected queries are answered only if `server.listen` contains an IPv4 and an IPv6 address of these interfaces with port 53, or `0.0.0.0:53` and `[::]:53`. Devices with public IPv6 addresses get an answer only if `server.clients` contains their network. `check` warns about both.
