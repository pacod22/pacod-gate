# 0041: Which device gets which address

27 December 2026. Accepted. **Needs a human review**: `arp` in `crates/sys/src/packet.rs`.

## Decision

1. Before an address is offered, the network is asked by ARP who has it: twice, for 250 ms each. Only a device whose lease or offer is still valid gets its address without this. Meanwhile, other devices are served. An address in use is left alone for 10 minutes, and the log names the device that has it.
2. `[[dhcp.fixed]]` gives a device, known by `mac` or `id`, always the same address, inside or outside of the range. Nobody else gets this address. A MAC address counts whatever identifier the device sends, so another operating system on the same machine gets the same address.
3. If somebody else still has a lease for a new fixed address, this lease is not renewed. Until it ends, the device with the entry gets an address from the range.
4. A device that is offered another address keeps its old lease until it accepts. Fuzzing has found that the old address could go to somebody else otherwise.
5. With `known_only = true`, only devices with a fixed entry get addresses.
6. `dns`, `domain`, `ntp` and `[[dhcp.option]]` (a number with `text`, `addresses` or `hex`) are sent to devices. Further options go only to devices that ask for them, and only as far as the device has room for them. Options that the server sets itself are refused.
7. `rapid_commit = true` gives an address with one question instead of two, to devices that ask for it.
8. 500 new devices can come at once, and one more each second. Devices with a lease or a fixed address do not count.
9. A device that renews its lease again within a minute gets the time that is left. So one device cannot make the disk busy.
10. `status` and the receivers of alerts hear of a range that is 90 % full (`dhcp-range`; full: an error), and of too many new devices (`dhcp-flood`).
11. `pacod-gate leases` and `GET /v1/dhcp/leases` show current and fixed addresses, at most 4096. The role viewer is enough, as for the overview of devices.

## Deviations from PLAN.md

- PLAN.md says "ARP probe before an address is offered for the first time". Here it is asked each time that nobody has a valid claim to the address, which finds more.
- PLAN.md gives a fixed entry a client group. This belongs to work package 7.5.
- PLAN.md names `perfdhcp` for the load test. For DHCPv4 it can act as a relay, which this server refuses. `packaging/tests/dhcp-load.py` is an own client.

## Measured

In a container on the development machine, not on the target device: 250 new devices have an address after 0.57 s, none of them twice (gate of phase 7: 5 s). The process then uses 196 kB of private memory.

## Limits

- Somebody in the network who answers every ARP question can keep others from getting an address. Whoever can do this can also disturb the network in other ways.
- A device that sleeps does not answer. If it has a fixed address in the range that nobody has told this server about, the address can be given away.
