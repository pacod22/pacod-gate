# 0044: Names of devices

27 December 2026. Accepted.

## Decision

1. A zone with `dhcp = true` contains the names of devices with a lease: an A record, and a reverse name for the networks in `reverse`. Only one zone can have it, and not one that another server knows. Without `domain`, devices also get this zone as their search domain.
2. **The DNS process reads the file with leases** (`dhcp/leases`) every 2 seconds, if it has changed. It may only read it. All names are replaced at once, together with the policy if that changes.
3. The order is: own records, names of `[[dhcp.fixed]]`, names that devices have chosen. If a name has an own record of any type, the device does not appear.
4. **The first device keeps a name** until its lease ends or it gives its address back. The DHCP process decides this when it writes the lease, and the line in the file says whether the name counts (a `-` before the name: it does not). The order of the lines could not say it, because each renewal adds a new line. When a name becomes free, the next device that asks or renews gets it.
5. These get an address, but no name: `wpad`, `isatap`, `autoconf`, `autodiscover`, `localhost`, names that start with an underscore, and the names of this server (`server.api_names`, `encrypted.name`, and the name of the machine). They are compared after wrong characters are removed, so `w_pad` is no way around it. An entry in the configuration can still use them.
6. Names are as visible as their zone. A group that does not see it gets the same bytes as for a name that does not exist, also for the reverse name and through a CNAME. A public name cannot lead to a device.
7. An answer may be kept for 60 seconds, half of the shortest lease.
8. `group` in `[[dhcp.fixed]]` puts the device into a group by its MAC address, so also when it asks over IPv6. With `id`, only its fixed IPv4 address counts.
9. `host:` in the clients of a group also finds devices by these names, as announced in ADR 0013.
10. MAC addresses in the policy file are now in order and are found by halving. Before, every query compared all of them, and fixed addresses can add thousands. The format of the file has the number 6.

## Deviation from PLAN.md

PLAN.md has a Unix socket from `dhcp` to `dns`. The file is better in three ways: the DHCP process needs no right to open sockets after its start, neither process can send the other one anything, and names are there again at once when either of them starts, also while the other one does not run.

## Limits

- A device that gives itself the MAC address or the identifier of another one gets its lease, and so its name. This is the case in every network without further protection.
- Before a device has its name for the first time, another one can take it. Names that matter belong into `[[dhcp.fixed]]` or `[[record]]`.
- Only IPv4 addresses: which addresses a device forms itself over IPv6, the DHCP server does not know.
- A new name is there after up to 2 seconds.

## Measured

As in ADR 0032, against the program before (7.3), two runs, queries per second. The same program entered twice differed by at most 1 %.

| | Stored | Blocked | New |
| --- | --- | --- | --- |
| Before | 483,650 / 484,967 | 664,873 / 664,272 | 85,378 / 85,255 |
| With 7.4 and 7.5 | 480,075 / 480,418 | 661,013 / 658,856 | 85,058 / 85,584 |

So stored and blocked names are 0.4 to 0.9 % slower. This is small, but it is in all runs. The first version was 2.9 % slower for blocked names. Now names of devices are looked up only if the policy finds nothing in a local zone, and a query counts references to one shared object instead of three.
