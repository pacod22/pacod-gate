# 0048: Several instances with one policy

27 December 2026. Accepted for work package 9.1. Needs a human review (CLAUDE.md: login), above all the new kind of app password and the signature.

## Decision

One instance, the leader, has the policy. Others, the followers, fetch it and check its signature. Nobody pushes, so a leader that somebody has taken over cannot reach into a follower except through the policy itself.

### What is shared

Only what a list in the program names, so a new section stays local until somebody decides otherwise.

| Shared | Local |
| --- | --- |
| `group`, `list` with the copies, `rule`, `zone`, `record`, `redirect`, `url_rule`, `protection`, `updates.protected` | everything else: `server`, `encrypted`, `upstream`, `gateway`, `dhcp`, `oidc`, `receiver`, `log`, `devices`, `detection`, `bypass`, the rest of `updates`, `bundle`, `follow` |

- `upstream` is local, because another place can have another provider. `detection` is local, because it belongs to the own log and the own receivers.
- `server.block_answer` is local, because it can contain an address of this machine.
- The copies of the lists are part of it. Otherwise every instance would decide differently, depending on when it loaded them. A follower loads no list itself.
- Users, passwords, keys, logs and leases are never part of it.

### The bundle

1. A small document (JSON): format, serial, version of the program, the shared configuration, and for each list its name, address, size and SHA-256. The follower fetches each list by its hash, and compiles the policy itself.
2. Ed25519 from `ring`, so no new crate. The signature is over the text `pacod-gate bundle 1`, a line feed, and exactly the bytes of the document. A follower checks size, then signature, and only then reads the document.
3. The key is made when it is needed first. `pacod-gate bundle key` shows the public part. The secret one lies in `control/bundle`, readable only for `control`. It is never in a backup. After a restore on a new machine there is a new key, which must be entered at every follower.
4. **The serial is not the version number**, because a rollback would lower that, and a restore begins again with 1. It is the larger one of "last serial + 1" and the time in seconds, and it changes when the shared content changes. So a rollback of the leader is something new for a follower.
5. With `bundle.serve`, each version keeps its own copies of the lists as further names of the same files (hard links; copies where the kernel or file system refuses that). For this the sandbox of `control` permits one more call, `linkat`; Landlock limits it to the own directory. So after a rollback the bundle contains the lists of that version, and not newer ones.

### The follower

1. `[follow]` names the address, the public key of the leader, a file with the app password, and if needed its certificate.
2. It asks every five minutes, and 15 minutes after a failure; `pacod-gate update` asks at once. It remembers the highest serial and its hash for this key, outside of the versions, so neither a rollback nor a restore of the follower lowers it. An older serial is refused, and so is the same serial with other content. The same serial with the same content is applied again only if an attempt has failed. So after a rollback at a follower, its older policy stays until the leader has something new.
3. The new text is the local part of its own configuration with the shared part of the leader. It goes the usual way: complete check, new version, DNS must accept it, entry in the audit log.
4. While `[follow]` is there, a change of the shared part is refused, on the command line too. Otherwise the next bundle would silently take it back.
5. If the leader does not answer, everything goes on with the last policy. `status` shows the last contact; after a day there is an alert, because a blocked connection looks like "nothing new".
6. An older program refuses a configuration that it does not know, and says that it needs an update. So update the followers first.

### Access

The bundle contains internal names and devices, so it is not public. A new kind of app password, `instance`, permits this one call and nothing else. A user can never have this role.

### DHCP

DHCP runs on exactly one instance. `[[dhcp]]` together with `[follow]` is refused, and a bundle that contains `dhcp` too. If the leader is lost: remove `[follow]` at one follower and add `[[dhcp]]` there. The search for other DHCP servers (ADR 0045) protects against two of them.

## Limits

- `if:` names an interface and `host:` a name from the leases of the leader. At a follower they can match nothing. `status` warns as usual.
- A zone with `dhcp = true` has no names of devices at a follower, because leases are not shared.
- Whoever has the key of the leader decides the policy of all instances.
- Comments inside the shared part are sent too, and those above its first entry.
- An app password lasts at most 366 days. When it ends, followers go on with the last policy and give an alert after a day.
- The API demands a login of the last five minutes for changes of `[bundle]` and `[follow]`, and refuses app passwords for them.
