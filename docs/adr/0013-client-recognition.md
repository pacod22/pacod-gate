# 0013: Client recognition

27 December 2026. Accepted.

## Decision

1. The MAC address of a known client is looked up again after ten minutes. PLAN.md says that only a new address causes a kernel request. Then a device would keep the group of the one that had its address before, for as long as the program runs.
2. If a new client has no MAC address yet, the lookup is repeated after 1, 2, 4 ... seconds, at most every ten minutes. The kernel often learns the address only with the first answer.
3. For TCP, the interface of a client is that of the route back to it, because the system does not report the one it came from.
4. If the interface is unknown and a strict group is entered by interface, the client counts as a member of that group.
5. Limits count per MAC address if it is known, otherwise per IPv4 address or IPv6 /64.

## Consequence

The first queries of a device that is recognised only by its MAC address can still be answered with the policy of its address or of the group `default`. Strict groups use networks or interfaces, which are known at once. Host names have no source before local records (2.10) and leases (7.5).
