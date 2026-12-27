# 0015: Local zones

27 December 2026. Accepted.

## Decision

1. A public name whose CNAME leads into a local zone ends with "name does not exist", even if the client may see the zone. This is how a web page would reach devices in the own network. Phase 5 (rebinding protection) can allow it for listed domains.
2. A reverse lookup shows a name only if the client may see the zone of that name. One address can have a visible and a hidden name.
3. A name without records exists only for those who see a name below it.
4. Negative answers for local names contain no SOA record, because its owner would tell which zone exists.
5. An own CNAME record in a visible zone may name a target in a hidden one. The client then sees the name of the target, but nothing else about it, as with a target that does not exist.
6. These never leave the network, also without a policy: `home.arpa`, `internal`, `local`, `localhost`, `invalid`, `onion`, reverse names of private networks, and names without a dot. For names without a dot, NS, SOA, DS and DNSKEY queries are forwarded, because validating clients need them for top-level domains.
7. Each server of a forwarded zone has its own number in the cache for as long as the process runs. So answers never mix, also after a change of the policy. If the server is silent, no other one is asked.

## Consequence

The test compares hidden and missing zones byte by byte for 14 query types, with an empty and a filled cache.
