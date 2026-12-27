# 0024: Private addresses and blocked networks in answers

27 December 2026. Accepted.

## Decision

`[protection]` has three settings.

| Setting | Default | Meaning |
| --- | --- | --- |
| `rebinding` | `true` | Refuses private addresses in answers of public servers |
| `private_names` | none | Names, with everything below, that may lead to private addresses |
| `block_networks` | none | Networks whose addresses are refused in answers of public servers |

1. All sections of an answer are checked, also stored ones: A, AAAA, and the address hints in HTTPS and SVCB records. IPv4 addresses inside IPv6 count too (mapped, compatible, NAT64, 6to4, ISATAP). Hints that cannot be read are refused, because a client might read them.
2. One refused address refuses the whole answer.
3. A private address leads to "no data", whatever `block_answer` says. 0.0.0.0 leads to the own computer on many systems, so it would be the attack itself.
4. Neither an allow rule nor a pause switches the protection against rebinding off. Both are about filtering, but this protects the devices in the own network. Only `private_names` and forwarded local zones are exceptions. For a chain of names, the first name of the chain counts.
5. Blocked networks work like a block list: allow rules, allow lists and pauses overrule them, and the answer is that of the group.
6. Addresses without a public service, such as those for documentation, are not refused. They lead nowhere.
7. At most 256 names and 256 networks, because they are compared one by one.

## Limits

- Public IPv6 addresses of the own network look like any other. Whoever wants to protect them enters the prefix in `block_networks`.
- The address in a NAT64 prefix of the own provider is found only for `64:ff9b::/96` and `64:ff9b:1::/48` with the address at the end.

## Order of work

Work package 5.2 was done before 5.1, because it does not need it.
