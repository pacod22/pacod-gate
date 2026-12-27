# 0046: Proof for the URL gateway

27 December 2026. Accepted as a preliminary yes. Safari, iOS and Android are open.

## Question

Does it work that DNS leads a browser to the gateway, that the gateway has a certificate from a local authority, and which answer to the query for the HTTPS record (type 65) is right? PLAN.md wants a clear yes or no before phase 8.

## Test

A closed container with Chromium 156 and Firefox 153 ESR (Debian 13, arm64), the DNS server of this project, a web server as gateway (10.9.0.1) and one as the real server (10.9.0.2). The root certificate is installed as an administrator would do it. An intermediate certificate may sign only for `case.test` and for no IP address. Each case has three names; a page asks for them and measures the time. The program of the test was thrown away.

## Result

The same for plain DNS and for DNS over HTTPS without a way back to plain DNS:

| Answer to type 65 | Chromium | Firefox |
| --- | --- | --- |
| No data | Gateway, 43–85 ms | Gateway, 59–255 ms |
| SERVFAIL | Gateway, 43–44 ms | Gateway, 45–59 ms |
| REFUSED, NXDOMAIN | Gateway | Gateway |
| Real record with the address of the real server | Gateway | Gateway |
| Real record with keys for Encrypted Client Hello | Gateway, but it sees only the public name first | The same |

| Certificate | Chromium | Firefox |
| --- | --- | --- |
| Host in the limits of the intermediate certificate | Accepted | Accepted |
| Another host | Refused | Refused |
| IP address | Refused | Refused |
| After its lifetime | Refused | Refused |

The first number of each browser contains its start. About 40 ms of every request come from the simple web server of the test.

## Decision

1. **Yes for browsers on computers.** Phase 8 begins, as ADR 0010 says for gates that need devices.
2. The answer is **no data**, as planned. SERVFAIL works too in these versions, but RFC 9460 lets clients give up after it, and the answer would be untrue.
3. The real record must not be passed on. With keys for Encrypted Client Hello, the gateway first sees a public name. It worked here only because the test had a certificate for that name.
4. The limits in the intermediate certificate are effective in both browsers, so they are a real protection if the key of the gateway is stolen.

## Open

- Safari, iOS and Android: they need devices and a person who installs the certificate. **Without them, there is no release 0.3.**
- Chromium stands here for Chrome and Edge, and Firefox ESR for the usual version.
