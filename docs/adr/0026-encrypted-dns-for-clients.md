# 0026: Encrypted DNS for clients

27 December 2026. Accepted. **Needs a human review**: `crates/dns/src/certificate.rs`, because it reads a private key.

## Decision

1. `[encrypted]` has the lists `tls`, `https` and `quic` with addresses. All are empty by default. Usual ports are 853, 443 and 853.
2. Certificate and key are `certificate.pem` and `key.pem` in `/var/lib/pacod-gate/tls`. Only the user of `dns` can read this directory. The key is never copied into a version of the configuration.
3. `dns` looks at both files every 5 seconds and with each new configuration. If they cannot be used or do not belong together, the certificate from before stays, and `status` and the journal say why. Open connections go on. DNS without encryption never depends on the certificate.
4. The client of a connection is recognised for each query. So a new group, or the loss of the right to ask, also counts for connections that are open already.
5. Queries of one connection are answered side by side, now also over TCP. A query without an answer (rule with `drop`, too many queries) does not end the connection.
6. Answers are filled up to 468 bytes if the query was filled up too (RFC 8467).
7. DNS over HTTPS uses HTTP/2 only, the path `/dns-query`, GET and POST.
8. A QUIC connection belongs to one thread and cannot move to another address, because the address says who asks.
9. `_dns.resolver.arpa` leads to these servers as long as a certificate is loaded and `announce` is on.

| Limit | Value |
| --- | --- |
| Connections per thread, and for each client | 256, 16, together with TCP |
| Queries of one connection at the same time | 32 |
| Time for the handshake | 5 s |
| Quiet connection | 30 s, without encryption 10 s |
| Query over HTTPS or QUIC | 4,096 bytes |

## How to install a certificate

```sh
install -o pacod-gate-dns -g pacod-gate -m 0400 key.pem certificate.pem /var/lib/pacod-gate/tls/
```

Links to files elsewhere do not work: the sandbox of `dns` does not allow it. A program that renews the certificate has to copy the files.

## Limits

- `status` does not warn before a certificate ends. The program has no reader for the dates in certificates yet.
- Devices use the announced servers without asking the person only if the certificate also contains the address of this server, or if the address is private and the device accepts that (RFC 9462).
- New listeners need a restart of `dns`, like those without encryption.

## Dependencies

None new for the program. `bytes`, `h2`, `http`, `quinn`, `rustls` and `tokio-rustls` were already in use for the upstream servers.
