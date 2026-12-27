# 0016: Configuration and versions

27 December 2026. Accepted.

## Decision

1. Unknown entries are errors. Entries of later work packages (`api`, `[log]`, `[updates]`, `[[dhcp]]`, `[[url_rule]]`) are added with those packages; until then they are refused, not ignored.
2. Upstream servers are written as `udp://address`. `tls://`, `https://` and `quic://` are refused until phase 4 instead of falling back to unencrypted DNS.
3. A file with something that looks like a password or private key is refused. Error messages name the line but never quote it.
4. Zone names below `local` are refused, as PLAN.md says.
5. Networks such as `192.168.1.1/24`, with bits after the prefix, are refused, because it is unclear what is meant.
6. Added to the schema of PLAN.md: `server.clients`, `server.block_address`, `server.cache_mb`, `server.rate`, `server.workers`, `group.safe_search`, `group.youtube`, `record.ttl`, and `host:` for clients.
7. A list that is not loaded yet is a warning for `check` and an error for `apply`: otherwise a new installation would run without protection and not say so.
8. Each version is a directory with configuration and policy. It is written completely, then renamed; the link `current` is replaced in one step. Five versions are kept.

## Not yet done

Until the socket between `control` and `dns` exists (3.4), `dns` reads a new version only when it starts.
