"""Example 5: Public app / CLI sign-in with PKCE S256 and no client secret."""

from __future__ import annotations

import os

from zanauth import Client

client = Client(
    issuer=os.environ["ZANAUTH_ISSUER"],
    client_id=os.environ["ZANAUTH_PUBLIC_CLIENT_ID"],
    credential=None,  # public app: no secret
)

start = client.sign_in.start(
    redirect_uri=os.environ.get("ZANAUTH_REDIRECT_URI", "http://127.0.0.1:8765/callback"),
)
print("Open this URL in your browser:\n", start.url)
callback_url = input("Paste the full callback URL: ").strip()
session = client.sign_in.finish(callback_url, start.pending)
print(f"Signed in. Access token expires at {session.access_token_expires_at}.")
