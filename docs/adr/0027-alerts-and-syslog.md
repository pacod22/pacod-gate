# 0027: Alerts and syslog

27 December 2026. Accepted.

## Decision

1. `[[receiver]]` names a syslog server (`udp://`, `tcp://`, `tls://`) or a webhook (`https://`). At most 8. Changes need no restart.
2. Everything happens in `control`. `dns` knows no receivers, so none of them can hold it up. Each receiver has a thread and a queue of its own; 200 alerts can wait, then the oldest are dropped and counted. Attempts are repeated after 5 seconds, then after twice as long each time, at most 5 minutes.
3. Each delivery runs in a short-lived process with the same rights as the one that downloads lists. It alone reads the files with secrets.
4. `status` and alerts have the same source. An alert is sent when a problem has lasted 10 seconds, and again when it has been over for 30 seconds. What receivers know is kept across a restart.
5. A failure of an upstream server counts for one minute, also if it is over at once. This is the alert that work package 4.1 asks for.
6. `alert = "notice" | "warning" | "error"` in a `[[list]]` tells receivers when a client asks for a name on it: once an hour for each client and list. This is the alert level of PLAN.md for threat lists.
7. `queries = true` also sends the query log to a syslog server. The log files are the buffer, so nothing is held in memory for a receiver that cannot be reached, and nothing arrives that the log level hides. The log goes over `udp://` and `tcp://` only with `private = true`, because everybody on the way could read it.
   `audit = true` sends the audit log in the same way; see 0033.
8. The addresses of receivers are looked up and checked as for lists (0017). A redirect of a webhook is an error.
9. The address of a webhook often is a secret. `url_file` and `token_file` name files that the user `pacod-gate` can read. `check` warns if an address in the configuration looks like a secret. Errors, `status` and the log never contain address or token.
10. `pacod-gate test-alert` sends a message to every receiver and shows the results.

## Form of the messages

- Syslog follows RFC 5424, with the length before each message on TCP and TLS (RFC 6587, RFC 5425). Only printable ASCII; everything else is written as `\u{…}`. At most 1,500 characters of text.
- There is no structured data: the name of an own field needs a number that IANA assigns to an organisation. The kind of a message is in MSGID. Lines of the query log have the form `client=… name=… type=…`.
- A webhook gets JSON with `text` for chat programs, `host`, and `messages` with all fields.

## Limits

- Syslog has no confirmation. With UDP a message can be lost unnoticed; with TCP and TLS, one that arrives while the server stops.
- After a power failure, up to a minute of the query log can arrive twice.
- Alerts of lists and the forwarded log need a log level that keeps single queries. Otherwise the configuration is refused.
- `status` names wrong DNSSEC signatures only if none could ever be verified. Single domains with wrong signatures are normal and no alert.

## Open

- No alert before the certificate for encrypted DNS ends, and none for a list that waits for `update --confirm`.
- The audit log (6) can use the same way to syslog.
