# 0047: Design of the URL gateway

27 December 2026. Accepted for work packages 8.1 to 8.6. The certificate authority and the gateway need a human review before release 0.3.

## Meaning of an address (8.1)

Web servers do not agree on what an address means. `/x/..;/admin` is `/admin` for some and a strange name for others. A single "right" form would therefore be wrong for some server, and that would be the way around a rule.

`urlmatch` instead collects **every meaning** that a server could see. It applies nine steps in every order until nothing new appears: decoding, decoding without slashes, old notations (`%u002e`, `%c0%ae`, wide letters), `\` as `/`, parameters after `;`, repeated slashes, `.` and `..`, endings that Windows ignores, and an encoded `?`. A path without special characters has exactly one meaning.

A rule matches *surely* (in all meanings), *possibly* (in some, or only if the case of letters is ignored) or not. The rules are read in their order up to the first one that matches surely. Of all that matched until then, the strictest decides: block, then redirect, then reroute, then allow. If no rule matched surely, the policy of the domain is one of the candidates.

From this follows: another spelling only adds meanings, and more meanings never remove a candidate. So **no other spelling of an address is treated better**. A test with random rules and disguises checks this.

- More than 64 meanings, more than 64 kB of them together, more than 8 kB of address, or control characters in the path: the request is refused.
- The same for parameters: `;` as a separator, repeated names, `a[]`, `+`, decoding twice.
- Exactly the bytes that were checked are sent on.
- A method in a header such as `X-HTTP-Method-Override` counts as a second method.
- Rules do not see the content of a form (`POST`). The manual must say so.
- Letters outside ASCII are compared byte by byte; `É` and `é` are different.

## Certificates (8.2)

- `pacod-gate ca new <directory>` creates the root key, encrypted with a passphrase, and its certificate. The directory should be on a medium that is then removed.
- `pacod-gate ca sign <directory>` creates a new key and an intermediate certificate for the gateway: only for the hosts that have URL rules now, no IP address, no further authority below it, at most 180 days. Only the gateway can read the key; `control` cannot.
- Certificates for hosts are created in the memory of the gateway and last at most 7 days.
- `ca sign` tests its result like a device would, before it replaces the old file. The file is `gateway/authority`; the text of errors never contains its content.
- Both commands work without `control`, and there is no call for them in the API. So they leave no entry in the audit log; `status` shows until when the certificate is valid (8.3).
- By the standard, a limit to `www.example.com` also permits the names below it. This cannot be avoided.

**A new host is not covered until `ca sign` runs again.** Until then it is not steered, its `fallback` applies, and `status` shows the reason. The same after the lifetime has ended; a warning comes 30 days before.

## Between `gateway` and `dns` (8.4)

The gateway opens a connection to a Unix socket of `dns` (`dns/gateway`) and tells it which hosts it can serve. **`dns` steers only these hosts and only while the connection is open.** So one mechanism covers three cases: the gateway has stopped, it has no valid certificate, or a host is not in it. In all of them the `fallback` of the rule applies.

Over the same connection the gateway asks for a client and a host, and gets the group, the decision of the domain policy, and the real addresses. They come from the usual cache and with all checks, but without steering. So the gateway cannot be led to itself; in addition it never connects to one of its own addresses, and to private ones only if a rule names them.

The gateway has this socket for itself. All processes belong to one group, so by its file mode it could also use the general socket of `dns`, which can pause blocking and change versions. Therefore it connects **before** it enters its sandbox, and afterwards it cannot open any Unix socket. The price: if `dns` ends, the gateway ends too, and the service manager starts it again.

Hosts and addresses for steering come from the configuration, never from the gateway. So a gateway that somebody has taken over can lead clients only to itself, and only for hosts with rules.

- For every request the gateway says whether a rule allows it. Only then `dns` ignores its block rules. Otherwise a host that leads (CNAME) to a blocked name would be open through the gateway although DNS blocks it.
- During a pause `dns` does not steer, and requests that still arrive pass without rules.
- Steering looks at the name in the question, never at the target of a CNAME.
- If several rules cover a host with different `fallback`, blocking wins.
- A host whose last rule was removed can still reach the gateway for 60 seconds. Then no rule matches, the domain policy applies, and the request passes through.

## Requests (8.3, 8.5)

- `hyper` for HTTP/1.1 and HTTP/2. For this its feature `http2` is switched on; `h2` is already in the program. No new crate.
- The name in TLS and the host of the request must be equal. A repeated or wrong length is refused. If a request has a length and `Transfer-Encoding`, `hyper` uses the latter, removes the length and the connection ends after the answer, as RFC 9112 (6.1) says. PLAN.md wants a refusal; the request that is sent on has only one meaning in both cases.
- Headers that some servers take for the address (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Uri`) are removed.
- The only change of protocol that passes is WebSocket.
- Everything runs in one thread, and connections to servers belong to one connection of a client. So nothing of one client can reach another one.
- Port 80 answers only with a redirection to HTTPS. Otherwise the rules would not count there. A site without HTTPS cannot have URL rules.
- The gateway has its own user and sandbox, and it needs its own IP address if port 443 is already in use.

## Log, exceptions, installation (8.5, 8.6)

- **Log.** For each request for which a rule has decided, also an `allow`: time, client, method, host, path, action, rule. Never what follows the `?`. A path can be private too, so `log.level` counts: `full` writes everything, `no-clients` writes no client, and all other levels write nothing, because an entry without its host says nothing. `log.days` counts here too; all files together take at most 32 MB. The gateway writes to `gateway/log`; this is the only place that its sandbox lets it change.
- **Exceptions.** `gateway.no_inspection` names hosts at which the gateway never looks. `dns` does not steer them, `ca sign` leaves them out, and the gateway ends a connection for them before it shows a certificate. The `fallback` of each rule then counts for the whole host.
- **Suggestions.** If a device breaks TLS off because of the certificate, the gateway counts it for this host, in memory only. From 3 connections on, `status` and the page suggest an exception. Nothing is changed by itself: the same error appears where only the certificate is missing on the device, and an exception made by itself would be a way around every rule. Some apps close the connection without a reason; those cannot be seen. An app that identifies itself with its own certificate also needs an exception by hand.
- **Installation.** `http://<address of the gateway>/` shows the fingerprint and offers the certificate, only to devices of a group with URL inspection. This page is not encrypted, because the device does not trust the gateway yet; therefore the fingerprint must be compared with the one that `status` or the administration page shows.
- **Fresh login.** The API demands a login of the last five minutes, and refuses app passwords, for a changed `[gateway]`, for any change of groups or their devices while a group has URL inspection, and for a new or changed `reroute` rule.

## Revoked certificates

The certificate of a server names its revocation list. The gateway loads it: from private addresses only if a rule for this host permits them, at most 4 MB, one list at a time. It checks the signature and then keeps only the result for this certificate, for 6 hours, so the memory stays small. If the list says nothing useful, it is tried again after an hour. A request waits at most 5 seconds for a list.

- Revoked: error page.
- No list named, or it cannot be loaded: the request passes, and `status` counts it. Browsers do the same. Otherwise a failure at a certificate authority would close all these hosts.

## Size

Built for x86_64 on the Mac (releases are built on Linux and can differ by a few bytes); the limit is 10,000,000 bytes.

| State | Bytes |
| --- | --- |
| before the gateway (7.6, built on Linux) | 9,885,424 |
| with the gateway | 10,349,328 |
| without a second copy of the DNSSEC validator | 9,658,192 |

- The parts that do not answer DNS queries are built with `opt-level = "z"`.
- The main program waited for async functions of the DNS crate. For this the compiler had put the whole validator, with its caches, into the program a second time. Now these functions return a finished future in a box. Only `explain` and the questions of the gateway use them, not the way of a DNS query.
- Not done: ending the program at every internal error (`panic = "abort"`). It would save about 1.5 MB, but one faulty request would then end all of DNS.
