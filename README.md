# ZanAuth SDK for Python

This package is the official Python SDK for [ZanAuth](https://zanauth.com). Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that helps you sign users in, store sessions in sealed cookies, verify access tokens on your API, and call the ZanAuth management API. It supports **Python 3.11 and newer**, and its only dependency is [`cryptography`](https://pypi.org/project/cryptography/) for signatures and AES-256-GCM encryption.

```sh
pip install zanauth
```

## Before you start

Before you run the examples or integrate the SDK, register an app in your ZanAuth account (see [the documentation](https://zanauth.com/docs)) and collect four values:

- Your **issuer**: the base URL for your ZanAuth organization, such as `https://auth.example.com`. The SDK discovers the remaining endpoints automatically from `<issuer>/.well-known/openid-configuration`.
- Your **client ID**, plus a **client secret** if your app runs on a server. Public apps (such as command-line tools) don't use a secret and rely on PKCE alone.
- Your app's **redirect URI**, registered with ZanAuth as the URL users return to after signing in. The web example uses `http://localhost:8000/callback`.
- Your app's **sign-out redirect URI**, registered the same way as the URL users return to after signing out. The examples use `http://localhost:8000/`. ZanAuth requires an exact match, including the trailing slash.

The runnable examples read these settings from the `ZANAUTH_ISSUER`, `ZANAUTH_CLIENT_ID`, and `ZANAUTH_CLIENT_SECRET` environment variables, along with `ZANAUTH_SESSION_KEY` for the web example.

The public-app example needs a second app, a public one without a secret, with `http://127.0.0.1:8765/callback` as its redirect URI. Its client ID goes in `ZANAUTH_PUBLIC_CLIENT_ID`.

## Quickstart

[QUICKSTART.md](QUICKSTART.md) walks through the sign-in calls in order. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-python`. To try a complete working example right away, [examples/1_web_sign_in.py](examples/1_web_sign_in.py) runs a local web sign-in server using only Python's standard library. From this folder, install the package in a virtual environment first (`python3 -m venv .venv && . .venv/bin/activate && pip install .`), then run:

```sh
export ZANAUTH_ISSUER=https://auth.example.com
export ZANAUTH_CLIENT_ID=...
export ZANAUTH_CLIENT_SECRET=...
export ZANAUTH_SESSION_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
python3 examples/1_web_sign_in.py   # then open http://localhost:8000
```

On your first visit, choose **Create an account** on the sign-in page, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8000 is already in use, update the port in `examples/1_web_sign_in.py` and update the redirect URI registered for your app in ZanAuth.

## API overview

- `client.sign_in.start` / `finish`: Runs an OAuth 2.0 authorization code flow that always uses PKCE (`S256`), `state`, and `nonce`, with RFC 9207 `iss` callback validation.
- `client.session.seal` / `open` / `open_pending` / `refresh`: Manages the shared sealed session cookie format used across all ZanAuth SDKs. `seal` returns the cookies to set along with any leftover cookie names to delete; sessions larger than 3,800 bytes are split across `za_session` and `za_session.1`, and a session too large for two cookies raises `invalid_config`. Stored sessions keep `subject` and `issuer` rather than the raw ID token. The ID token's claims are available on `session.claims` after `finish` and `refresh`, and a refresh that returns a different subject or issuer is rejected. An expired session cookie is refused with `token_expired`, and `open_pending` refuses an expired pending sign-in with `pending_expired`, the same code `sign_in.finish` gives. Use `generate_session_key()` to create a session key, and pass a list of keys to rotate keys without signing users out.
- `client.sign_out.url`: Builds the hosted sign-out URL.
- `client.tokens.verify_access_token` / `verify_id_token`: Verifies tokens locally with no network calls once discovery metadata and signing keys are cached. The keys are read again after 10 minutes; if that fails, the copy from the last good read serves for at most 24 hours after it. Use `introspect` for static API keys, which makes a network call.
- `client.request.authenticate(request, audience)`: Authenticates an incoming request and returns `SignedIn` or `SignedOut` without raising. Pass `session_keys=` to also check the session cookie.
- `client.machine.token(scopes, resource)`: Requests and caches `client_credentials` access tokens.
- `client.account.url`: Returns the hosted account page URL.

Pass either a client secret, a `PrivateKey(pem, alg, kid)` for signed client assertions (`private_key_jwt`), or no credential at all for a public app.

`client.sign_in.finish`, `client.session.refresh`, `client.tokens.introspect` and `client.request.authenticate` take an optional `client_ip`, which goes to ZanAuth as `za_client_ip`. You need it when the organization or the app has the IP address check on, or a static key is limited to address ranges: without it ZanAuth sees your server's address, not the visitor's. ZanAuth uses it only when your app has a client secret. Pass it when you finish the sign-in and at every refresh: an app that passes it only at the refresh can still sign out a user who has both an IPv4 and an IPv6 address. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.

Anything marked as internal may change at any time.

The management API client (`client.api`) is generated from ZanAuth's OpenAPI document and is described below.

## Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `sign_out.url(session, return_to)` passes it as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `session.seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

## ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```python
clients = {client.issuer: client for client in (first, second)}  # one client per issuer
started = start_from_initiate_login(query.get("iss"), query.get("login_hint"), clients.get, redirect_uri,
                                    SignInOptions(invite_key=query.get("za_invite_key")))
# Seal started.pending and redirect to started.url, just like after client.sign_in.start.
```

If no client matches the issuer, the function raises a `CallbackError` with `code` set to `unknown_issuer` without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

## Signature algorithms

This SDK supports `EdDSA`, `ES256`, `ES384`, `RS256` (2048 bits or more), and `ML-DSA-44/65/87`. **ML-DSA requires `cryptography` 47 or newer.** With version 46 (the oldest version this package accepts), every other algorithm works, and verifying an ML-DSA token fails with the `unsupported_algorithm` error code. The `none` algorithm is always rejected.

Token expiration (`exp`) is enforced strictly, while `iat` and `nbf` allow a 30-second clock leeway.

## Running tests

Run the offline test suite with:

```sh
python3 -m unittest discover -s tests
```

The tests don't require network access or a ZanAuth account.

## Examples

1. `examples/1_web_sign_in.py`: Runs a web app with sign-in, callback handling, session refresh, and sign-out.
2. `examples/2_protect_api.py`: Protects an API endpoint.
3. `examples/3_machine_token.py`: Requests a machine-to-machine access token.
4. `examples/4_manage_api.py`: Lists an organization's apps and reads one of them.
5. `examples/5_public_pkce.py`: Demonstrates sign-in for a public app or command-line tool.
6. `examples/6_account.py`: Uses an account token so a service can read its own account and list its client secrets. Run it with a service's client ID and secret, not a web app's.

## Protecting APIs and machine-to-machine tokens

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

To see an API accept a machine's token, start example 2 and run the machine token example with `EXAMPLE_API_URL=http://127.0.0.1:8001/`; it sends the token there and prints the answer.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: an unencrypted PEM private key (Ed25519 by default). This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
openssl genpkey -algorithm ed25519 -out machine-key.pem && openssl pkey -in machine-key.pem -pubout
```

## Management API (`client.api`)

The `client.api` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become attribute names, and path IDs become function arguments. For searchable collections, `list` iterates through all pages automatically, `list_page` fetches a single page, and `overview` returns the summary data shown alongside the list. Create methods return the new resource's `id` and `location`.

Requests go to `https://zanauth.com` by default. Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass an `api_token` callback that returns a static key from your ZanAuth account.

```python
client = Client("https://auth.zanauth.com", "manage", api_token=lambda: os.environ["ZANAUTH_KEY"])
for planet in client.api.galaxies.solar_systems.planets.list(galaxy_id, solar_system_id):
    ...
client.api.galaxies.solar_systems.planets.update(galaxy_id, solar_system_id, planet_id, {"display_name": "Shop"})
```

To run the example, create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `python3 examples/4_manage_api.py` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `problem["errors"]`:

```python
try:
    client.api.galaxies.update(galaxy_id, {"display_name": ""})
except HttpError as error:
    if error.status != 422:
        raise
    print(error.problem["errors"]["body"]["children"]["display_name"]["messages"])
```

## Account API (`client.account`)

With `client.account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```python
account_token = client.machine.token((), client.account.url()).token
```

| Call | Description |
|---|---|
| `get(token)` | Read the program's account details. |
| `credentials.create(token, body)` | Create a new credential. |
| `credentials.list(token, body)` | Search credentials, one kind at a time. |
| `credentials.delete(token, id)` | Revoke a credential. |
| `role_invites.accept(token, id)` | Accept a pending role invite. |
| `role_invites.decline(token, id)` | Decline a pending role invite. |
| `delete_satellite(token, id)` | Revoke an authorized app and end all of its active sessions. |
| `end_sign_in(token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.account.userinfo(access_token)` returns the claims for the user associated with an app's access token. See `examples/6_account.py` for a full example.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) for test instructions and how to submit changes. To report a security vulnerability, follow the process in [SECURITY.md](SECURITY.md) instead of opening a public issue. For release notes, see [CHANGELOG.md](CHANGELOG.md). This SDK is licensed under the [Apache License 2.0](LICENSE).
