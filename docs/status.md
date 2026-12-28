# What is still open

The functions of all phases of the plan (PLAN.md, which is not part of this repository) exist and have tests. A release needs more. No gate counts as passed before its row here is gone.

## Needs the target device

The smallest supported device is not chosen yet. All values so far come from containers on a development machine (see [bench/README.md](../bench/README.md)), so they show only what to expect.

| Phase | Open |
| --- | --- |
| 0 | Values of Pi-hole on that device, and from them the final limits |
| 4 | All targets for DNS; seven days of use without a restart |
| 5 | At most 10 % less throughput with all functions of this phase. In a container it was borderline: medians up to −9.3 %, and more in one disturbed run |
| 1, 4 | Memory of `dns`: when idle with the large list 12.6 to 14.6 MB, above the target of 12 MB. After 1.5 million queries 19.4 MB in one run and 21.3 MB in another, with a target of 20 MB |
| 8, 9 | Delay and memory of the URL gateway, and all targets again |

## Needs people and devices

| Phase | Open |
| --- | --- |
| 5 | One week of recorded normal traffic without a false alarm for tunnels and generated domains |
| 6 | Single sign-on with a real provider; web UI in Safari and with a screen reader |
| 7 | Addresses for Windows, macOS, iOS, Android and a printer; seven days in a real network |
| 8 | The URL gateway with Safari, iOS and Android, as in the table of [ADR 0046](adr/0046-gateway-proof.md) |
| 9 | 30 days with `packaging/tests/endurance.py`; somebody who installs pacod-gate with the manual alone |
| 7, 8, 9 | Independent reviews of security: login, API and DHCP; gateway and certificate authority; the whole product |

These parts deserve the closest look: `crates/sys`, `crates/gateway`, `crates/control` (login, API, backup, bundles, certificate authority) and `.github/workflows/release.yml`.

## Known limits

- No alert says that a list waits for confirmation; `pacod-gate status` and the web UI show it.
- The list of known DNS servers over HTTPS is part of the program and as old as it is.
- The import reads Pi-hole 6 and AdGuard Home, but there is no page for it in the web UI.
- HTTP/2 of the URL gateway is tested, but its speed is not measured.
- TLS uses `ring`, so there is no key exchange that resists quantum computers yet.
