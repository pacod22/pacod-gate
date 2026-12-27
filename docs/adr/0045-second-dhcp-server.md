# 0045: A second DHCP server, and the handover from Pi-hole

27 December 2026. Accepted.

## Decision

1. **Before a range is used for the first time, the network is asked.** The process sends three DHCP questions within 4 seconds, with the MAC address of the interface, and listens for 10 seconds in total, because some servers first look for 3 seconds whether an address is free. If nobody answers, it begins. A network without a connection says nothing, and many switches pass nothing on for 30 seconds after they start. So after a connection was made, and in the first two minutes of the machine, the search begins 35 seconds later. If a server answers, no device gets an address, `status` names the server as an error, and the search goes on until that server is gone. Then this one begins by itself.
2. `with_others = true` in `[[dhcp]]` is the explicit confirmation of PLAN.md. As a part of the configuration it needs no further command, and it is in the audit log, the history and the backup.
3. The result counts for one interface in one network and is kept in `dhcp/searched`. So after a restart, devices get their addresses at once, also if a second server has appeared. Whoever removes a range and adds it again later searches again.
4. **Later finds only raise an alert** (`dhcp-others`). There is a search every hour, and in between two other signs count: any answer of another server that this machine hears, and a device that names another server in its choice. A find counts until it was not confirmed for at least an hour.
5. Answers of servers are read from a packet socket for one interface with a filter in the kernel (UDP from port 67 to port 68). The DHCP client of the machine itself goes on working. The socket is opened before the process gives up its rights.
6. Questions to the network do not reach another DHCP server on the same machine. So before the first use, the process looks into `/proc/net/udp` for another program on port 67, and ends with a message if there is one. The service manager starts it again every 5 seconds, so here too it begins by itself when the other program is gone.
7. **Whoever comes back keeps the address.** A device that starts again with an address from the server before gets it confirmed, if it is free: the network is asked first. RFC 2131 (4.3.2) wants silence here, because another server may know the device. So this counts only without `with_others`.

## Import from Pi-hole

8. `import pihole` takes over the range, router, lease time, fixed addresses and the two switches for known devices and rapid commit, if the server there is switched on. Its domain gets `dhcp = true`, so names stay. What Pi-hole leaves open and what differs is in the report, for example the interface, which only the new machine knows.
9. `pacod-gate leases import <file>`, or the page "Addresses", takes over the current leases from `dhcp.leases`. `control` puts them where it also puts those of a backup. What this server has written itself always counts more. The command is for administrators and leaves an entry in the audit log.
10. The change interface knows `[[dhcp]]`, and entries inside an entry (`[[dhcp.fixed]]`). Entries that stay as they are keep their comments.

## Tested

`packaging/tests/handover.sh` uses the real program of Pi-hole (FTL 6.9.1) as another machine in a closed network. Seven devices: with and without identifier, with a fixed address, one with a lease from after the export, one that is off during the switch and has forgotten its address, and a new one. All six old ones keep their address for longer than any lease of Pi-hole lasts. While Pi-hole runs, nobody gets an address here. When it comes back later, there is an alert and service goes on, also after a restart.

**Still open:** the same with real devices (Windows, macOS, iOS, Android, printer), which PLAN.md wants in a separate network with a person.

## Limits

- A server that answers only devices it knows is not found by the search, for example Pi-hole with `ignoreUnknownClients`. It is found as soon as a device chooses it.
- Any device can pretend to be a server, and so delay the first use of a range. `with_others` helps.
- Without the leases, devices that were off during the switch and have forgotten their address get another one. That is what the import of leases is for.
- Leases without an end last a year here.
- Not taken over: tags, options in own lines of dnsmasq, refused devices, several devices in one entry, entries without an address, IPv6 leases, and the DHCP settings of AdGuard Home.
