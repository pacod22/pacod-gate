# 0037: Overview of devices

27 December 2026. Accepted.

## Decision

1. `control` makes the overview from the query log, with one question to the kernel about each address. The DNS process does nothing for it. So the overview contains nothing that `log.level` hides, has real times, and goes on after a restart. `pacod-gate devices`, `GET /v1/devices` (role viewer, like the query log) and the page "Groups and devices" show it.
2. A device is its MAC address. An address without one, for example behind another router, stands for itself until its MAC address is known; then both become one device with the earliest first contact. If an address moves to another MAC address, the old device loses it.
3. The kernel is asked again after 10 minutes, or after one minute if it did not know the address. For queries older than 2 minutes, as after a time without `control`, it is not asked: another device may have the address by now.
4. A link-local IPv6 address counts only on one interface, which the query log does not contain. It gets a MAC address only if all interfaces that know the address name the same one.
5. New setting `devices.days`: devices, and each address for itself, go this long after their last query. 30 is the default, 0 keeps no overview. With the log levels `no-clients`, `anonymous`, `counters` and `off` there is none either, and what was written down is deleted.
6. At most 2,000 devices, 4,096 addresses, and 16 addresses for each device. If it is full, devices without a MAC address go first, because anybody in the network can invent them.
7. `control/devices.json` is written at most every 30 seconds after a new device, and every 5 minutes otherwise. When `control` stops or the power fails, contacts of this time can be missing: the place in the query log is written down more often. A device that asks again appears again.
8. Manufacturers come from the CSV files of the IEEE (`oui.csv`, `mam.csv`, `oui36.csv`) in `manufacturers` below the state directory, or in `/usr/share/ieee-data`, where Debian's package `ieee-data` puts them. There is no setting for the path, so nobody can use one to read other files. They are read only when a new device is looked at, and do not stay in memory.
9. MAC addresses that no manufacturer has given are shown as private. Phones do this, but also virtual machines and containers.

## Deviations from PLAN.md

- The neighbour table is asked about single addresses and not read as a whole. A device that never asks this server is therefore missing. The whole table would need new code in `crates/sys`, and its old entries would keep devices in the overview that are gone.
- Names come only from the own records. Those from leases follow with phase 7.
- The files with manufacturers do not come with the program: whether they may be distributed is not clear yet. Without them, no manufacturer is shown.

## Limits

- Devices behind a router that answers for them (proxy ARP) or changes their addresses (NAT) look like one device.
- An address that has just moved to another device counts for the old one for up to 10 minutes.
- A MAC address can be forged. The overview is no protection.

## Measured

Linux arm64 in a container, one thread for DNS, answers from the cache, about 180,000 queries per second: with the overview, `control` needs 0.55 µs per query, a tenth of a core, and at most 6.8 MB (3.7 MB without). Throughput and work of the DNS process are the same within the spread of the measurement. On a device with one core, both share it.
