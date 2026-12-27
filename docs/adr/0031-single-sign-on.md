# 0031: Single sign-on

27 December 2026. Accepted. Needs a human review (CLAUDE.md: login).

## Decision

1. One provider with OpenID Connect, and only the authorization code flow with PKCE (S256), `state` and `nonce`. No new dependency.
2. The provider says who somebody is, never what they may do. Users and roles stay in `users.json`. An account at the provider is found by issuer and subject, never by name or mail address. No user is created without an administrator: a code from `user code` links the account.
3. Local logins do not depend on the provider. Questions to the provider have places of their own (4 at a time, 15 seconds), so a provider that hangs cannot keep people with a password out. This is the emergency login of PLAN.md.
4. A process of its own talks to the provider, with the rights of the one that downloads lists. Only it reads the secret. It follows no redirects. Endpoints need `https://`; private addresses need `private = true`.
5. The signature of the ID token is not checked. The token comes directly from the provider over a connection whose certificate was checked; OpenID Connect Core 1.0, section 3.1.3.7, number 6, allows this instead of the signature. The gateway therefore accepts no token on any other way. Checked are issuer, audience, authorized party, nonce, times (120 seconds of tolerance) and subject. A token without signature is refused all the same. The connection always checks the certificate with its dates against the clock; the exception for devices with a wrong clock (0022) exists only for encrypted DNS.
6. The second factor is the task of the provider. `second_factor` has no default: it names the value in `acr` or `amr` that must be there, or says `trust-provider`. This is the one exception from 0030, number 3.
7. The browser is tied to its login by a cookie with `SameSite=Lax`, for 10 minutes and one use. The callback is the only call to which other pages may lead. It answers with a page and no redirect, because the browser would hold back the `Strict` cookie of the session after a redirect.
8. A login at the provider counts as recent (0030, number 9) only with `auth_time`. Otherwise an old session there would be enough to change users.
9. A change of `[oidc]` through the API needs a recent login: whoever chooses the provider decides who gets in. So does a new or changed `[[receiver]]` with `token_file` or `url_file`, because it decides where the content of that file goes. It ends all sessions that the provider has vouched for. This also counts for `rollback`, if any kept version has other settings.
10. A new password from `user code` removes the link.

11. Files with secrets for others (`secret_file`, `token_file`, `url_file`) must not be in the directory of the gateway, also not through a link, and must contain one line. Before, an administrator could have had the file with the users sent to a webhook, with password hashes and the secrets of the second factors. This existed since 5.5 on the command line, and since 6.1 also through the network. It was never released.
12. When the settings change, calls that already run have 5 seconds to finish.

## Limits

- Some providers send no `auth_time`. Their administrators cannot change users, `[oidc]` or receivers with secret files through single sign-on, however new the login is. They need the login with password or the command line on the machine.

- Disabling somebody at the provider does not end a session here. It ends after 30 minutes without use and after 12 hours; `user remove` ends it at once.
- Logging out here does not log out at the provider.

## Open

- The cookies of number 7 work in Chromium and Firefox: `ui/test/pages.test.mjs` goes the whole way with a simulated provider on another site (6.4). Safari is not tested.
- No test with a real provider, such as Keycloak or Entra ID.
