"""Example 6: Read a service's own account and list its client secrets using an account token.

ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.
"""

from __future__ import annotations

import os

from zanauth import Client

client = Client(os.environ["ZANAUTH_ISSUER"], os.environ["ZANAUTH_CLIENT_ID"], os.environ["ZANAUTH_CLIENT_SECRET"])

# Obtain an account token (a machine token targeting the account page audience). Never pass the organization's API key here.
account_token = client.machine.token((), client.account.url()).token

account = client.account.get(account_token)
print("Account", account["username"], "in", account["solar_system_name"])
for credential in client.account.credentials.list(account_token, {"kind": "client_secret"}):
    print(credential["credential_id"], credential["name"])
