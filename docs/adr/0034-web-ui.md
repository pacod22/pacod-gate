# 0034: Web UI

27 December 2026. Accepted. Needs a human review: it touches the login (CLAUDE.md).

## Decision

1. Svelte 5 as in PLAN.md, built with Vite 8 and its Svelte plugin. They run only while building. The four built files are in the repository as `ui/dist/*.gz` and become part of the program, so building the program needs neither Node nor npm. CI builds them again and compares the content.
2. The page is 38 KB compressed (goal: 150 KB).
3. Two kinds of protection against names that contain code. All text goes into the page as text, never as elements. And if a mistake is made there, the browser refuses: the content security policy allows only own files, no inline scripts or styles, no forms and no frames, and Trusted Types refuse text where elements are expected. The one policy that is allowed, `svelte-trusted-html`, is used by Svelte for its own templates.
4. Control characters, invisible characters and those that change the direction of text are replaced by U+FFFD, in the page as on the command line. These are two functions, in Rust and in JavaScript, tested with the same file.
5. Everybody can load the four files without a login. They contain nothing about this gateway.
6. The page changes single settings with `POST /v1/config/edit`, which keeps comments and order in the file of the administrator. This needs `toml_edit` 0.25 (MIT or Apache-2.0). The edit changes nothing by itself: the resulting text goes through the same check as every other configuration.
7. Whoever changes the configuration names the hash of the one that the change was made from. If somebody else was faster, nothing is changed (status 409). "Undo" names the version that it takes back, for the same reason.
8. "Allow" and "Block" in the query log make a rule for exactly this name. The server refuses everything there that could be a pattern. If there is a rule for this name already, its action is changed: an allow rule always counts more, so a second one would do nothing. Then the page asks `explain`, and says so if another rule still decides.
9. Requests that the page makes by itself carry the header `x-automatic` and do not count as use of the session. Otherwise an open page would keep a session alive for 12 hours. The live view ends when nobody can see the page.
10. If a call needs a login from the last five minutes, the page asks for it and then goes on. Single sign-on leaves the page, so there the change must be entered again; the page says so before.
11. Pages with the configuration are only for administrators, because it can contain addresses of webhooks. Viewers and operators have the overview, the query log, `explain` and the lists.

## More than in the plan

Users, the audit log and an editor for the whole configuration have pages too. PLAN.md names full administration as the goal for 0.2.

## Limits

- Devices are shown by address, as in the statistics. One entry for each device comes with 6.7.
- Encrypted DNS, protection, detection, the log, receivers and single sign-on have no form. They are changed in the text of the configuration.
- The key for the app with the one-time codes is shown as text and as a link, not as a picture to scan. This would need another package or own code.
- The page is in English only.

## Open

- Tested in Chromium and Firefox 162, not in Safari. CI uses Chrome only. Older versions of Firefox and Safari do not know Trusted Types; there, only the rest of the policy protects.
- Not tested with a screen reader.
- The CI job has not run yet, because there is no repository at GitHub yet.
