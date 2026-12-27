# 0036: App passwords

27 December 2026. Accepted. Needs a human review (CLAUDE.md: login).

## Decision

1. An app password has 256 random bits and begins with `pgapp_`, so that people and programs that search for secrets recognise it. It is shown once. `control/apps.json` contains only its SHA-256 hash, which is enough for a random value of this length. No other user of the system can read the file.
2. Programs send it as `Authorization: Bearer <app password>`. Other forms, two headers, or a session cookie beside it are refused, and a session never takes its place. It cannot be used for the addresses that belong to logins.
3. Role and end are part of it: 1 to 366 days, 90 unless somebody chooses. If the clock is before its beginning, it does not count, because then nobody knows whether it has ended.
4. It never does more than the user who has made it: if that user gets a lower role, so does the app password at once. If the user is removed, it is removed too, before the user, so that a later user with the same name does not get it. App passwords from the command line belong to nobody.
5. It never manages users, app passwords or the problems of the audit log, whatever its role is. It cannot change `[oidc]` or receivers with a secret file either, also not by going back to an earlier version: whoever chooses the provider of logins can become a user.
6. Making and removing one needs an administrator with a login not older than 5 minutes, or the command line.
7. It is checked for each request, and every second for a live view. So it stops at once when it is removed, has ended, or its owner has gone.
8. Changes need no `Origin` header if there is an app password and no origin. Browsers always send the header for such requests, and no page can add an app password to one without asking this server first, which refuses. A wrong origin is refused as before.
9. Wrong app passwords are not counted and not slowed down. Nobody can guess one, and a forgotten program with an old one would lock out the people at the same address.
10. The audit log names the app password that has changed something.

## Limits

- A new password for a user does not end the app passwords of this user. Whoever suspects that somebody else has used the account must look at the list of app passwords too.
- There is no "last used": it would mean a write for each request.
- An older version cannot read the audit log once an app password has changed something.
