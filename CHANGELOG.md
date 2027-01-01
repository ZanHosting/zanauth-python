# Changelog

Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month.

## 2027.1.0

- The library itself is unchanged since 2026.12.2.
- The web sign-in example passes the user's IP address when it finishes the sign-in and at every refresh, as ZanAuth's IP address check needs.
- The README says that adding a secret or a key to a machine takes the Credentials manager role.
- The sign-up fields and an app's profile fields take only -1 (off), 1 (optional) or 100 (required), as their descriptions say.

## 2026.12.2

- `api_url` must be https, except on localhost: an app that gives a plain http address of another machine stops with `invalid_config` until it's https.
- The customer area takes back a role invite to a team: `team.delete_role_invite`, for a galaxy and for a solar system.
- Signing keys and the discovery document that can't be read again are used for at most 24 hours: an app that hasn't been able to read ZanAuth's keys for 24 hours refuses tokens until it can.
- A token or key that can't go into a header raises `ConfigError`, which doesn't repeat it.
- The web examples' request log leaves out the query, and the machine token example follows no redirect.
- A printed started sign-in leaves out `state`, `nonce` and the login hint.
- The web sign-in example signs out only on a POST from its own page.
- `sign_in.finish`, `session.refresh`, `tokens.introspect` and `request.authenticate` take an optional `client_ip`, the visitor's address: with ZanAuth's IP address check on, a server-side app that passes it keeps its users signed in at a refresh.
- The sign-in options take `invite_key`, the `za_invite_key` of an invite link, so that an invited user can sign up.

## 2026.12.1

- A token whose header has `crit` is refused, as RFC 7515 requires.
- The web sign-in example keeps the session when a refresh fails for a passing reason, and ends it only when ZanAuth answers `invalid_grant`.

## 2026.12.0

Initial release.

- OAuth 2.0 sign-in that always uses PKCE (`S256`), `state`, and `nonce`, with RFC 9207 `iss` callback validation and ZanAuth-initiated sign-in (`initiate_login_uri`).
- Stores sessions in AES-256-GCM sealed cookies compatible with ZanAuth's other SDKs, with key rotation, session refresh, and sign-out.
- Verifies access tokens (RFC 9068) and ID tokens locally using EdDSA, ES256, ES384, RS256, and (with `cryptography` 47 or newer) ML-DSA-44, ML-DSA-65, and ML-DSA-87, along with token introspection and machine tokens using a client secret or `private_key_jwt`.
- Provides `client.api` for the management API and `client.account` for a program's own account.
- Supports Python 3.11 or newer, with `cryptography` as the only dependency.
- Public app sessions now retain the latest ID token so the sign-out URL can send `id_token_hint` automatically, letting mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies still omit the ID token so cookie sizes do not grow.
