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

The gateway opens a connection to a Unix socket of `dns` and tells it which hosts it can serve. **`dns` steers only these hosts and only while the connection is open.** So one mechanism covers three cases: the gateway has stopped, it has no valid certificate, or a host is not in it. In all of them the `fallback` of the rule applies.

Over the same connection the gateway asks for a client and a host, and gets the group, the decision of the domain policy, and the real addresses. They come from the usual cache and with all checks, but without steering. So the gateway cannot be led to itself; in addition it never connects to one of its own addresses, and to private ones only if a rule names them.

- Steering looks at the name in the question, never at the target of a CNAME.
- If several rules cover a host with different `fallback`, blocking wins.
- A host whose last rule was removed can still reach the gateway for 60 seconds. Then no rule matches, the domain policy applies, and the request passes through.

## Requests (8.3, 8.5)

- `hyper` for HTTP/1.1 and HTTP/2. For this its feature `http2` is switched on; `h2` is already in the program. No new crate.
- The name in TLS and the host of the request must be equal. A request with both or repeated lengths is refused.
- Port 80 answers only with a redirection to HTTPS. Otherwise the rules would not count there. A site without HTTPS cannot have URL rules.
- The gateway has its own user and sandbox, and it needs its own IP address if port 443 is already in use.

## Revoked certificates

The certificate of a server names its revocation list. The gateway loads it: only from public addresses, at most 4 MB, 10 seconds. It checks the signature and then keeps only the result for this certificate, until the list says that a new one is due. So the memory stays small.

- Revoked: error page.
- No list named, or it cannot be loaded: the request passes, and `status` shows it. Browsers do the same. Otherwise a failure at a certificate authority would close all these hosts.

## Size

Measured with a skeleton that contains everything except the rules (arm64, built on the Mac): 8,627,472 bytes without, 8,987,024 with it. If the parts that do not answer DNS queries are built with `opt-level = "z"`, it is 8,565,624. The limit of 10,000,000 bytes also counts for x86_64, where the program is larger (9,885,424 without the gateway). The setting comes with 8.3 and is measured there.
