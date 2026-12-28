"""Machine-to-machine ``client_credentials`` tokens, cached until shortly before expiry."""

from __future__ import annotations

import threading
import time
from typing import Callable, Iterable

from ._auth import ClientAuth
from ._discovery import DiscoveryCache
from ._grant import request_tokens
from .errors import ConfigError
from .models import AccessToken

REFRESH_BUFFER_SECONDS = 30


class MachineClient:
    """Acquires and caches ``client_credentials`` access tokens."""

    def __init__(
        self,
        *,
        auth: ClientAuth,
        discovery: DiscoveryCache,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._auth = auth
        self._discovery = discovery
        self._timeout = timeout
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[tuple[tuple[str, ...], str | None], AccessToken] = {}

    def token(self, scopes: Iterable[str] = (), resource: str | None = None) -> AccessToken:
        """Request a token for ``resource`` (RFC 8707: the API's audience URN or resource URL)."""
        if not self._auth.confidential:
            raise ConfigError("missing_credential", "A machine token needs a client secret or a private key.")
        wanted = tuple(sorted(set(s for s in scopes if s)))
        cache_key = (wanted, resource)
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached is not None and cached.expires_at - REFRESH_BUFFER_SECONDS > self._clock():
                return cached

        form = {"grant_type": "client_credentials"}
        if wanted:
            form["scope"] = " ".join(wanted)
        if resource:
            form["resource"] = resource
        data = request_tokens(self._discovery, self._auth, form, self._timeout)
        token = AccessToken(
            token=data["access_token"],
            expires_at=int(self._clock()) + data["expires_in"],
            token_type=data.get("token_type") or "Bearer",
            scope=data.get("scope"),
        )
        with self._lock:
            self._cache[cache_key] = token
        return token
