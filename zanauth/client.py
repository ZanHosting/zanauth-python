"""Main ZanAuth client combining all hand-written SDK parts."""

from __future__ import annotations

import time
import urllib.parse
from typing import Callable

from ._api_generated import Api
from ._api_transport import ApiRequest
from ._auth import ClientAuth, PrivateKey
from ._discovery import LOCAL_HOSTS, DiscoveryCache
from .account import AccountClient
from .errors import ConfigError
from .machine import MachineClient
from .request import RequestClient
from .session import SessionClient
from .sign_in import SignInClient
from .sign_out import SignOutClient
from .tokens import TokensClient


class Client:
    """Client for a single ZanAuth issuer.

    ``credential`` is a client secret string, a ``PrivateKey`` for
    ``private_key_jwt`` assertions, or ``None`` for public apps using PKCE
    without a client secret.
    """

    def __init__(
        self,
        issuer: str,
        client_id: str,
        credential: str | PrivateKey | None = None,
        *,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.time,
        api_url: str = "https://zanauth.com",
        api_token: Callable[[], str] | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(issuer or "")
        local = parsed.hostname in LOCAL_HOSTS
        if not parsed.hostname or not (parsed.scheme == "https" or (parsed.scheme == "http" and local)):
            raise ConfigError("invalid_config", "The issuer is an https URL (http only on this machine).")
        if not client_id:
            raise ConfigError("invalid_config", "client_id is empty.")

        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        auth = ClientAuth(client_id, credential, clock)
        self._discovery = DiscoveryCache(self.issuer, timeout=timeout)
        common = {"discovery": self._discovery, "timeout": timeout, "clock": clock}

        self.tokens = TokensClient(issuer=self.issuer, auth=auth, **common)
        self.sign_in = SignInClient(issuer=self.issuer, auth=auth, tokens=self.tokens, **common)
        self.session = SessionClient(auth=auth, tokens=self.tokens, **common)
        self.sign_out = SignOutClient(
            issuer=self.issuer,
            client_id=self.client_id,
            discovery=self._discovery,
        )
        self.request = RequestClient(tokens=self.tokens, session=self.session, confidential=auth.confidential)
        self.machine = MachineClient(auth=auth, **common)
        self.account = AccountClient(discovery=self._discovery, timeout=timeout)
        # Customer-area management API. Uses api_token (a static API key or access token for
        # api_url), defaulting to this client's own machine token when omitted.
        token = api_token or (lambda: self.machine.token((), api_url).token)
        self.api = Api(ApiRequest(api_url, token, timeout))
