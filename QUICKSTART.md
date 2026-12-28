# Quickstart (Python 3.11+)

```sh
pip install zanauth
```

You'll need the issuer URL, client ID, and client secret from your ZanAuth app, along with your redirect URI registered in ZanAuth (see [README, "Before you start"](README.md#before-you-start)).

```python
import os

from zanauth import Client, SignInOptions, generate_session_key

client = Client(
    issuer=os.environ["ZANAUTH_ISSUER"],
    client_id=os.environ["ZANAUTH_CLIENT_ID"],
    credential=os.environ["ZANAUTH_CLIENT_SECRET"],  # omit for public apps
)

# 1. Start sign-in: redirect to start.url and store start.pending in a cookie:
#    sealed = client.session.seal(start.pending, key)   # key = generate_session_key(), kept with your secrets
#    Set every cookie in sealed.cookies and clear every name in sealed.clear.
start = client.sign_in.start(
    redirect_uri="http://localhost:8000/callback",
    options=SignInOptions(scopes=("openid", "profile", "email")),  # the default
)

# 2. Handle the callback: read the pending cookie with client.session.open_pending(request_cookies, key),
#    finish sign-in, then set the cookies returned by client.session.seal(session, key).
#    session.claims contains the ID token's claims.
session = client.sign_in.finish(callback_url, start.pending)

# 3. Who is signed in, on later requests (request_cookies is the request's cookies by name)
signed_in = client.session.open(request_cookies, key)
print("Signed in as:", signed_in.subject)

# In an API of your own: check the caller's access token. To get a signed-in user a token for it,
# start the sign-in with SignInOptions(resource="https://api.example.com"), your API's audience.
auth = client.request.authenticate(incoming_headers, audience="https://api.example.com")
if auth.is_signed_in:
    print("Signed in as:", auth.claims.subject)
else:
    print("Refused:", auth.code, auth.reason)

# 4. Machine token (client secret or PrivateKey)
machine_tok = client.machine.token(scopes=("items:read",), resource="https://api.example.com")

# 5. Sign out URL
logout_url = client.sign_out.url(session, return_to="http://localhost:8000/")
```
