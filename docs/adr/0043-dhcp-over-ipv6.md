# 0043: Settings for devices over IPv6

27 December 2026. Accepted. **Needs a human review**: `crates/sys/src/ipv6.rs`, `addresses` in `crates/sys/src/neighbour.rs`, and the address families in `packaging/systemd/pacod-gate-dhcp.service`.

## Decision

1. `ipv6 = true` in `[[dhcp]]` sends router advertisements (RFC 4861, 8106) and answers DHCPv6 questions for settings (Information-request, RFC 8415). It is off by default. Nobody gets an address over DHCPv6.
2. **Never a router.** The lifetime as a router is always 0. Otherwise devices would send their traffic to a machine that is usually not the router.
3. **DNS server: the link-local address of the interface.** It stays the same if the provider changes the prefix. Devices then ask from a link-local address too, so the configuration is refused if `server.listen` lacks `[::]:53` or if `server.clients` is set without `fe80::/10`. With `dns` set, its IPv6 addresses are announced instead; a list without any is refused, because this machine would be announced against the will of the administrator.
4. **Prefixes: the /64 networks of the interface itself**, read from the kernel every 2 seconds, without temporary, link-local and unchecked addresses. The lifetimes are what is left in the kernel, at most 45 minutes (preferred) and 90 minutes (valid), as RFC 9096 recommends. So this machine does not keep a prefix alive that the router has given up.
5. **A prefix that is gone is announced with preferred lifetime 0** for as long as devices could still use it. What counts is the longest promise: devices do not follow a shorter lifetime below two hours (RFC 4862, 5.5.3).
6. Advertisements are sent at the start and after a change (three times, 16 seconds apart), later every 200 to 600 seconds, and to devices that ask. However many ask, there is one for all in 3 seconds.
7. Errors of IPv6 never concern IPv4. `status` and the receivers of alerts hear of them (`dhcp-ipv6`).
8. All sockets are opened before the process gives up its rights. The raw socket receives only router solicitations, and only those that no router has passed on count.

## Tested

`packaging/tests/dhcp6.sh`, with the Linux kernel, systemd-networkd and `dhclient -6 -S`: two changes of the prefix, one with the old address gone and one with it deprecated. All devices follow, with the same DNS server and without a new start of any process. `packaging/tests/dhcp-service.sh` tests the service with the limits of systemd.

## Limits

- **Prefixes that are gone are not remembered over a new start of this process.** RFC 9096 recommends to store them. Without that, a device prefers an old prefix for at most 45 minutes more, if the provider changes it while this process does not run. The router normally withdraws it too.
- If the router announces a DNS server of its own, devices use both. This machine cannot prevent that; packaging/README.md says it.
- What a device has learned over DHCPv6 cannot be taken back. It asks again after 30 minutes.
- Time servers are sent only over IPv4.
- Not tested with Windows, macOS, iOS and Android, which needs real devices.
