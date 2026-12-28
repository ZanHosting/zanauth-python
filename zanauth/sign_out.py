"""End-session (sign-out) URL builder."""

from __future__ import annotations

import urllib.parse

from ._discovery import DiscoveryCache
from .errors import TokenError
from .models import Session


class SignOutClient:
    """Builds ZanAuth's ``end_session_endpoint`` redirect URL."""

    def __init__(self, *, issuer: str, client_id: str, discovery: DiscoveryCache) -> None:
        self._issuer = issuer
        self._client_id = client_id
        self._discovery = discovery

    def url(self, session: Session | None = None, return_to: str | None = None) -> str:
        """Build ZanAuth's end-session URL with ``client_id``, plus ``id_token_hint`` when the session includes an ID token (public apps) to skip the confirmation prompt."""
        doc = self._discovery.get_document()
        endpoint = doc.get("end_session_endpoint")
        if not isinstance(endpoint, str):
            raise TokenError("discovery_failed", "Discovery document is missing end_session_endpoint.")
        params: dict[str, str] = {"client_id": self._client_id}
        if return_to:
            params["post_logout_redirect_uri"] = return_to
        if session is not None and session.id_token and session.issuer == self._issuer:
            params["id_token_hint"] = session.id_token
        sep = "&" if "?" in endpoint else "?"
        return endpoint + sep + urllib.parse.urlencode(params)
