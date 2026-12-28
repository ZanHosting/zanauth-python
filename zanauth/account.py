"""``client.account``: hosted account page, userinfo endpoint, and account API calls.

Account API calls require an account token: a machine token obtained with this
app's own credential for the account endpoint audience. Do not pass an
organization's API key or a user's sign-in token::

    account_token = client.machine.token((), client.account.url()).token
    client.account.get(account_token)
"""

from __future__ import annotations

from typing import Any

from ._api_generated import _Account
from ._api_transport import ApiRequest, Request
from ._discovery import DiscoveryCache
from ._http import request_json
from .errors import ConfigError, TokenError


class AccountClient(_Account):
    """Account API calls, plus ``url()`` and ``userinfo()`` helpers."""

    def __init__(self, *, discovery: DiscoveryCache, timeout: float = 15.0) -> None:
        self._discovery = discovery
        self._timeout = timeout
        super().__init__(self._request_for)

    def url(self) -> str:
        """Return the URL of ZanAuth's hosted account page (``za_account_endpoint``)."""
        doc = self._discovery.get_document()
        endpoint = doc.get("za_account_endpoint")
        if not isinstance(endpoint, str):
            raise TokenError("discovery_failed", "Discovery document is missing za_account_endpoint.")
        return endpoint

    def userinfo(self, access_token: str) -> dict[str, Any]:
        """Fetch userinfo claims for the user represented by an access token."""
        headers = {"Authorization": f"Bearer {_given(access_token)}"}
        claims, _ = request_json(
            self._discovery.endpoint("userinfo_endpoint"), headers=headers, timeout=self._timeout
        )
        return claims

    def _request_for(self, account_token: str) -> Request:
        token = _given(account_token)

        def request(method: str, path: str, **options: Any) -> Any:
            return ApiRequest(self.url(), lambda: token, self._timeout)(method, path, **options)

        return request


def _given(token: str) -> str:
    if not isinstance(token, str) or not token:
        raise ConfigError("missing_credential", "This call needs a token.")
    return token
