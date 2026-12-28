"""Helper for sending requests to the token endpoint."""

from __future__ import annotations

from typing import Any

from ._auth import ClientAuth
from ._discovery import DiscoveryCache
from ._http import request_json
from .errors import TokenError


def request_tokens(discovery: DiscoveryCache, auth: ClientAuth, form: dict[str, str], timeout: float) -> dict[str, Any]:
    endpoint = discovery.endpoint("token_endpoint")
    headers = auth.apply(endpoint, form)
    data, _ = request_json(endpoint, method="POST", headers=headers, form=form, timeout=timeout)
    access_token = data.get("access_token")
    expires_in = data.get("expires_in")
    if not isinstance(access_token, str) or not access_token or not isinstance(expires_in, int) or expires_in <= 0:
        raise TokenError("invalid_token", "The token answer is missing access_token or expires_in.")
    return data
