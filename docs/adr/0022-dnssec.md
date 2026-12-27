# 0022: DNSSEC and a wrong clock

27 December 2026. Accepted. **Needs a human review**: `crates/resolver/src/tls.rs` (`Undated`), because it accepts certificates in a case in which others refuse them.

## Decision

1. The validator of `domain` 0.13.1 checks the answers of the upstream servers. Only `crates/resolver/src/dnssec.rs` knows it. Local zones, forwarded zones and own records are not checked.
2. Upstream servers are asked for signatures and told not to check them (flags DO and CD), so they cannot hide what they find. Their flag "authentic data" is never believed.
3. A wrong answer becomes SERVFAIL with Extended DNS Error 6 and is remembered for 5 seconds. `explain` shows the reason. Clients get signatures and the flag AD only if they ask for them. A client that sets CD gets the answer without a check.
4. If keys cannot be asked for, nothing is proven. The query fails, or an older answer is used, but the zone does not count as broken.
5. Trust anchors are the keys 20326 and 38696 of the root zone, as published by IANA. `server.trust_anchors` replaces them, also when a new key comes before a new version of this program.
6. `server.dnssec = false` switches the checks off, for upstream servers that do not deliver signatures. Without that setting, such a server leads to a message in `status`.

## Wrong clock

Many small devices have no clock that runs without power. Then no certificate and no signature is valid, and without DNS the time servers cannot be found either.

Names in `server.time_servers` (`pool.ntp.org` and `ntp.ubuntu.com`, with everything below) are therefore looked up again if the normal way fails, but only until the first signature has been verified since the start. This first success proves that the clock is right, and the exception ends. The second attempt

- does not check DNSSEC,
- uses encryption as before, but checks each certificate against the first moment since the release of this program at which it was valid. Name, issuer and signature must be right, and a certificate that ended before the release is refused,
- gives an answer that is kept for at most 60 seconds and is not marked as authentic.

**Deviation from PLAN.md:** "without a date check" means here that signatures of time servers are not checked at all in this state. The validator reads the clock of the system itself and offers no way to leave out only the date. Whoever can forge the answer in this state could also forge the time itself, because NTP has no protection.

The date in `RELEASED` (`tls.rs`) has to move forward with each release.

## Comparison with Unbound 1.26.3

909 queries on the real Internet, both through the same servers: 121 names of real zones with up to six types each, and the public test zones with deliberate errors, among them 53 of `extended-dns-errors.com`. Compared were the response code, the flag AD and whether there is an answer.

| Result | Meaning |
| --- | --- |
| Same | All valid, unsigned and broken zones except the following |
| Zones with Ed25519, Ed448 or ECDSA P-384 | Unbound checks them; here they count as unsigned |
| `www.paypal.com` | Changes from query to query in both directions, because its chain leads to different networks |

The validator of `domain` knows only RSA and ECDSA P-256. For other algorithms the standard demands exactly this: the zone counts as unsigned. So no name is refused by mistake, but forged answers for these zones are not noticed. **The condition "same result as Unbound" is not met for these algorithms.** A test notices when a new version of the crate changes this.

## Dependencies and size

`domain` with its validator is named in PLAN.md. It brings, among others, `moka` (a cache), `crossbeam`, `parking_lot`, `event-listener`, `async-lock`, `futures-util`, `jiff`, `rand`, `uuid`, `tracing` and `log`. All licences are allowed by `deny.toml`. The program for aarch64 grows by 1,049,264 bytes to 4,854,880. The limit is 6 MB, and phases 5 to 9 have to fit into the rest.

## Memory and speed

In a container on a Mac, not on the target device; details in `bench/README.md`. The upstream server was local, and every answer was signed and had to be verified.

- With 1,037,372 names, DNSSEC adds 0.4 MB idle and 0.7 MB after 1.1 million queries. New names fall from 90,000 to 36,000 queries per second. That is far above what a home network needs.
- With 818,309 names, `dns` needs 12,204 kB idle and 19,584 kB after 1.5 million queries.
- **The idle target of 12 MB is probably missed** with the 867,805 names that PLAN.md assumes: each 100,000 names add about 0.8 MB. The program itself has also become larger. The gate of phase 4 stays open until this is measured on the target device.
