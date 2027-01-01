"""Cached OpenID Connect discovery and JWKS.

Both are cached for up to 10 minutes so removed keys stop being trusted promptly.
On a failed refresh, the cached copy is kept and retries wait 1 minute, until 24 hours
after the last successful read: from then on there is no copy and the read's error is raised.
An unknown ``kid`` triggers an early JWKS refresh, also rate-limited to once per minute.
"""

from __future__ import annotations

import threading
import time
import urllib.parse
from typing import Any, Callable, Mapping

from ._http import request_json
from .errors import TokenError, ZanAuthError

MAX_AGE_SECONDS = 600.0
RETRY_SECONDS = 60.0
MAX_KEPT_SECONDS = 86400.0
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def https_or_local(url: str) -> bool:
    """Return True for an https URL, or a plain http URL on this machine."""
    parsed = urllib.parse.urlsplit(url or "")
    local = parsed.hostname in LOCAL_HOSTS
    return bool(parsed.hostname) and (parsed.scheme == "https" or (parsed.scheme == "http" and local))


class _Cached:
    """Cached document tracking its value, last fetch time, and last attempt time.

    Only one thread fetches at a time. Other threads use the cached copy and
    only wait when nothing is cached yet or when ``early`` is requested.
    """

    def __init__(self, read: Callable[[], Any], now: Callable[[], float]) -> None:
        self._read = read
        self._now = now
        self._reading = threading.Lock()
        self._error: ZanAuthError | None = None
        self.value: Any = None
        self.read_at = float("-inf")
        self.tried_at = float("-inf")

    def get(self, *, early: bool = False) -> Any:
        """Return the cached value, refreshing when stale or when ``early`` is True (at most once per minute)."""
        value = self.value if self._now() - self.read_at < MAX_KEPT_SECONDS else None
        if value is not None and not early:
            if self._now() - self.read_at < MAX_AGE_SECONDS:
                return value
        if not self._reading.acquire(blocking=value is None or early):
            return value
        try:
            now = self._now()
            wanted = early or self.value is None or now - self.read_at >= MAX_AGE_SECONDS
            if wanted and now - self.tried_at >= RETRY_SECONDS:
                self.tried_at = now
                try:
                    self.value = self._read()
                    self.read_at = now
                    self._error = None
                except ZanAuthError as error:
                    self._error = error
            if self.value is None or now - self.read_at >= MAX_KEPT_SECONDS:
                raise self._error
            return self.value
        finally:
            self._reading.release()


class DiscoveryCache:
    """Caches the discovery document and signing keys (JWKS) for a single issuer."""

    def __init__(self, issuer: str, *, timeout: float = 15.0, now: Callable[[], float] = time.monotonic) -> None:
        self.issuer = issuer
        self.timeout = timeout
        self.document = _Cached(self._read_document, now)
        self.keys = _Cached(self._read_keys, now)

    def _read_document(self) -> Mapping[str, Any]:
        doc, _ = request_json(f"{self.issuer}/.well-known/openid-configuration", timeout=self.timeout)
        if doc.get("issuer") != self.issuer:
            raise TokenError("discovery_failed", "The discovery document names another issuer.")
        # Allow plain http only when the issuer itself is a local http URL.
        allowed = ("https", "http") if self.issuer.startswith("http://") else ("https",)
        for name, value in doc.items():
            if name.endswith("_endpoint") or name == "jwks_uri":
                parsed = urllib.parse.urlsplit(value) if isinstance(value, str) else None
                if parsed is None or parsed.scheme not in allowed or not parsed.hostname:
                    raise TokenError("discovery_failed", f"The discovery document's {name} is not an https address.")
                if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
                    raise TokenError("discovery_failed", f"The discovery document's {name} is plain http.")
        return doc

    def _read_keys(self) -> dict[str, dict[str, Any]]:
        data, _ = request_json(self.endpoint("jwks_uri"), timeout=self.timeout)
        keys = data.get("keys")
        if not isinstance(keys, list):
            raise TokenError("jwks_failed", "The JWKS has no list of keys.")
        return {k["kid"]: k for k in keys if isinstance(k, dict) and isinstance(k.get("kid"), str)}

    def get_document(self) -> Mapping[str, Any]:
        return self.document.get()

    def endpoint(self, name: str) -> str:
        value = self.get_document().get(name)
        if not isinstance(value, str):
            raise TokenError("discovery_failed", f"The discovery document is missing {name}.")
        return value

    def get_key(self, kid: str) -> dict[str, Any]:
        key = self.keys.get().get(kid) or self.keys.get(early=True).get(kid)
        if key is None:
            raise TokenError("unknown_key_id", "No signing key has this kid.")
        return key
