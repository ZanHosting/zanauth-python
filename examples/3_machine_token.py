"""Example 3: Machine-to-machine client_credentials access token."""

from __future__ import annotations

import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from zanauth import Client, PrivateKey

# A client secret, or better a key: ZANAUTH_KEY_FILE names the private key (PEM), and ZanAuth holds the public one.
key_file = os.environ.get("ZANAUTH_KEY_FILE")
client = Client(
    issuer=os.environ["ZANAUTH_ISSUER"],
    client_id=os.environ["ZANAUTH_CLIENT_ID"],
    credential=PrivateKey(Path(key_file).read_text()) if key_file else os.environ["ZANAUTH_CLIENT_SECRET"],
)

tok = client.machine.token(
    scopes=os.environ.get("ZANAUTH_SCOPES", "").split(),
    resource=os.environ.get("ZANAUTH_AUDIENCE"),
)
ends = datetime.fromtimestamp(tok.expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
print(f"Token type: {tok.token_type}, ends: {ends}, scope: {tok.scope or '(none: a token with roles has an empty scope)'}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would send the Authorization header on to wherever a redirect points."""

    def redirect_request(self, *args: object) -> None:
        return None


# Set EXAMPLE_API_URL to the address of an API, such as example 2's http://127.0.0.1:8001/, to send it the token.
# Never log or print the token.
api = os.environ.get("EXAMPLE_API_URL")
if api:
    request = urllib.request.Request(api, headers={"Authorization": f"Bearer {tok.token}"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=10) as answer:
            print(f"{api} answered {answer.status}: {answer.read().decode()}")
    except urllib.error.HTTPError as refused:
        print(f"{api} answered {refused.code}: {refused.read().decode()}")
