# 0033: Audit log

27 December 2026. Accepted. Needs a human review: it touches the login (CLAUDE.md).

## Decision

1. Every change has an entry with number, time, who, what, and the difference: new configurations, new content of lists, `rollback`, pauses, users and their codes, links to single sign-on, and the firewall of this machine.
2. The entry is on the disk before the change happens. If it cannot be written, nothing is changed. If the change then fails, a second entry says so. A configuration that is refused by the check has no entry.
3. "Who" is a user with name, the command line with the number of the user in the system (the kernel says it for the socket), the schedule, or the gateway itself.
4. Entries are JSON lines in `control/audit`, which only the user `pacod-gate` can read. Each one contains the SHA-256 hash of the line before it. The file `head` names the last one. So a changed, missing or moved entry shows, also at the end.
5. `status` and alerts name a damaged log. Nothing repairs it silently: damage at the end gets an entry of its own, new entries go on behind it, and the alarm stays until `pacod-gate audit accept`, which is an entry too. The gateway stays usable meanwhile.
6. What a power failure can leave is no alarm: an entry that `head` does not know yet, and an unfinished line. The second one is removed, with an entry.
7. There are at most 16 files of 1 MB. After that, the oldest goes, and an entry says up to which number. 2 MB are reserved on the disk and given up when it is full, so that an administrator can still act.
8. Only administrators can read the log, because a configuration can contain addresses of webhooks. Entries never contain passwords, codes, secrets of the second factor or hashes of them.
9. `audit = true` in a `[[receiver]]` copies each entry to syslog or a webhook, without the lines of the difference, but with their number and the hash of the entry. The place is kept on the disk, so nothing is lost while a receiver cannot be reached. A receiver that is removed or changed still gets the entry about that. Over `udp://` and `tcp://` this needs `private = true`.
10. `pacod-gate audit --known <number>:<hash>` compares the log with an entry noted elsewhere.

## Limits

- Somebody with the rights of `control` or root can calculate the whole log anew. Only a copy on another machine, or a noted hash, shows that. This is what `audit = true` is for.
- After such a change with a copy, somebody has to compare: the receiver has the right hashes, but this gateway does not ask it.
- Whoever can make many changes can push out old entries, also an operator with many pauses. They remain at the receiver.
- Damage in the middle is found each time the log is read. It has no entry of its own, so it is forgotten when its file is removed because of its age.
- A receiver can get an entry twice, if `control` is killed between the delivery and the note about it. The number of the entry shows it. The other order could lose entries.
- A difference has at most 128 KB. After that, it says how many changed lines are missing.
- A receiver that is removed while `control` is not running does not get the entry about it.
- A receiver that is removed gets the rest of the log for at most 2 minutes, and nothing more after the first error.
- If the machine stops between an entry and its change, the entry is there without the change. The number of the active version shows it.
- Logins and failed logins are not in this log: they change nothing, and strangers could push out real entries.
- `firewall remove` works also if the entry cannot be written, with a warning, because wrong rules can lock people out.
