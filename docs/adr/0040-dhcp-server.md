# 0040: DHCP server for IPv4

27 December 2026. Accepted. **Needs a human review**: `crates/sys/src/packet.rs`, `Calls::Dhcp` in `crates/sys/src/sandbox.rs`, and the user `pacod-gate-dhcp` with its rights.

## Decision

1. The DHCP server is a process of its own, `pacod-gate dhcp`, with a user of its own. It has `CAP_NET_BIND_SERVICE` for port 67 and `CAP_NET_RAW` for packets to devices that have no address yet. It opens its sockets, then Landlock and seccomp take away the right to open others. So a new interface in the configuration ends the process, and the service manager starts it again.
2. It is off after the installation. Without `[[dhcp]]`, it opens no socket and waits. Two DHCP servers in one network disturb each other, so an administrator has to start it.
3. `[[dhcp]]` names an interface, the first and the last address, the router and the lease time. Mask, broadcast address and DNS server come from the address of the interface, so they cannot contradict it. If the range is not in the network of the interface, nothing is given there and `status` says why.
4. Parser and server are own code in `crates/dhcp`, without input and output: a message and the time go in, and what is to be stored and sent comes out. So fuzzing covers whole conversations of several devices, with the check that no address belongs to two of them.
5. A device is known by its client identifier or, without a usable one, its hardware address.
6. An offer writes nothing to the disk and is kept for 60 seconds. So a stranger who only asks cannot fill the disk. An address that a device refuses because somebody else has it is not used for 10 minutes.
7. Requests through relays are refused: this server is for devices in the same network.
8. `packaging/tests/dhcp.sh` tests with udhcpc, dhcpcd, dhclient and systemd-networkd, in a container without a network.

## Deviations from PLAN.md

- Windows, macOS, iOS, Android and a printer are not tested. This needs real devices in a separate network. **Work package 7.1 stays open until then.**

## Limits

- Leases are only in memory until work package 7.3. After a restart, a device that asks for its old address keeps it if it is free.
- Before work package 7.2, nothing checks whether a device with a fixed address already uses an address of the range.
- Volumes of containers from before this version lack the directory `dhcp`. There was no release, so nothing converts them.
