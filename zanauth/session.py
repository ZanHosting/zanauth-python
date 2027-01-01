"""Sealed session cookies (format shared across all ZanAuth SDKs) and token refresh.

Each cookie value is unpadded base64url containing: version byte 0x01, a 12-byte
random nonce, and the AES-256-GCM ciphertext with its 16-byte authentication tag.
The cookie name is used as additional authenticated data (AAD) so a value cannot
be swapped into another cookie. Values longer than 3,800 bytes are split across
``name`` and ``name.1``.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Callable, Mapping, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._auth import ClientAuth
from ._b64 import b64url_decode, b64url_encode
from ._discovery import DiscoveryCache
from ._grant import request_tokens
from ._http import client_ip_fields
from .errors import SessionError
from .models import Claims, PendingSignIn, SealedCookies, Session
from .tokens import TokensClient

COOKIE_VERSION = 0x01
SESSION_COOKIE = "za_session"
PENDING_COOKIE = "za_pending"
MAX_COOKIE_BYTES = 3800
_NONCE = 12
_TAG = 16

Keys = bytes | Sequence[bytes]


def _keys(keys: Keys) -> list[bytes]:
    found = [keys] if isinstance(keys, (bytes, bytearray)) else list(keys)
    if not found or any(not isinstance(k, (bytes, bytearray)) or len(k) != 32 for k in found):
        raise SessionError("invalid_config", "A session key is 32 random bytes; give one or a list of them.")
    return found


def generate_session_key() -> bytes:
    """Generate a new 32-byte random session encryption key."""
    return secrets.token_bytes(32)


def _session_from_answer(
    data: dict[str, Any],
    now: float,
    claims: Claims | None,
    previous: Session | None = None,
    keep_id_token: bool = False,
) -> Session:
    ends = data.get("za_session_exp")
    if ends is None and previous is not None:
        ends = previous.expires_at  # keep previous expiry when refresh omits za_session_exp
    if not isinstance(ends, int) or ends <= 0:
        raise SessionError("invalid_token", "The token answer is missing za_session_exp.")

    def text(name: str) -> str | None:
        value = data.get(name)
        if isinstance(value, str) and value:
            return value
        return getattr(previous, name) if previous is not None else None

    return Session(
        access_token=data["access_token"],
        access_token_expires_at=int(now) + data["expires_in"],
        refresh_token=text("refresh_token"),
        subject=claims.subject if claims else (previous.subject if previous else ""),
        issuer=claims.issuer if claims else (previous.issuer if previous else ""),
        expires_at=ends,
        claims=claims,
        id_token=text("id_token") if keep_id_token else None,
    )


class SessionClient:
    """Seals and opens session cookies, and refreshes sessions."""

    def __init__(
        self,
        *,
        auth: ClientAuth,
        discovery: DiscoveryCache,
        tokens: TokensClient,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._auth = auth
        self._discovery = discovery
        self._tokens = tokens
        self._timeout = timeout
        self._clock = clock

    def seal(self, value: Session | PendingSignIn, keys: Keys, *, cookie_name: str | None = None) -> SealedCookies:
        """Seal a session or pending sign-in into cookies. Uses the first key to encrypt.

        Raises ``invalid_config`` if the session does not fit in two cookies;
        store it server-side instead.
        """
        if isinstance(value, PendingSignIn):
            name = cookie_name or PENDING_COOKIE
            body = {
                "state": value.state,
                "nonce": value.nonce,
                "code_verifier": value.code_verifier,
                "redirect_uri": value.redirect_uri,
                "ends": value.expires_at,
            }
        else:
            name = cookie_name or SESSION_COOKIE
            body = {
                "access_token": value.access_token,
                "access_token_ends": value.access_token_expires_at,
                "refresh_token": value.refresh_token or "",
                # Omit when sign-in returned no ID token.
                **({"sub": value.subject} if value.subject else {}),
                **({"iss": value.issuer} if value.issuer else {}),
                "ends": value.expires_at,
            }
        nonce = secrets.token_bytes(_NONCE)
        sealed = AESGCM(_keys(keys)[0]).encrypt(nonce, json.dumps(body, separators=(",", ":")).encode(), name.encode())
        text = b64url_encode(bytes([COOKIE_VERSION]) + nonce + sealed)
        second = f"{name}.1"
        if len(text) <= MAX_COOKIE_BYTES:
            return SealedCookies(cookies={name: text}, clear=(second,))
        if len(text) > 2 * MAX_COOKIE_BYTES:
            raise SessionError(
                "invalid_config",
                "The organization's signing algorithm makes the session too large for cookies; "
                "keep it in your own store.",
            )
        return SealedCookies(cookies={name: text[:MAX_COOKIE_BYTES], second: text[MAX_COOKIE_BYTES:]}, clear=())

    def open(self, cookies: str | Mapping[str, str], keys: Keys, *, cookie_name: str = SESSION_COOKIE) -> Session:
        """Decrypt and verify a session cookie from a cookie mapping or a single raw value.

        Tries every supplied key in order to support key rotation.
        """
        body = self._unseal(cookies, keys, cookie_name)
        if not isinstance(body.get("access_token"), str) or not isinstance(body.get("access_token_ends"), int):
            raise SessionError("invalid_session", "This cookie does not hold a session.")
        return Session(
            access_token=body["access_token"],
            access_token_expires_at=body["access_token_ends"],
            refresh_token=body.get("refresh_token") or None,
            subject=body.get("sub") or "",
            issuer=body.get("iss") or "",
            expires_at=body["ends"],
        )

    def open_pending(
        self, cookies: str | Mapping[str, str], keys: Keys, *, cookie_name: str = PENDING_COOKIE
    ) -> PendingSignIn:
        """Decrypt and verify a pending sign-in cookie from a cookie mapping or a single raw value."""
        body = self._unseal(cookies, keys, cookie_name, expired="pending_expired")
        fields = ("state", "nonce", "code_verifier", "redirect_uri")
        if any(not isinstance(body.get(f), str) for f in fields):
            raise SessionError("invalid_session", "This cookie does not hold a pending sign-in.")
        return PendingSignIn(**{f: body[f] for f in fields}, expires_at=body["ends"])

    def _unseal(
        self, cookies: str | Mapping[str, str], keys: Keys, cookie_name: str, *, expired: str = "token_expired"
    ) -> dict[str, Any]:
        candidates = _keys(keys)
        if isinstance(cookies, str):
            cookie_value = cookies
        elif cookie_name in cookies:
            cookie_value = cookies[cookie_name] + cookies.get(f"{cookie_name}.1", "")
        else:
            raise SessionError("invalid_session", "The request has no such cookie.")
        if len(cookie_value) > 2 * MAX_COOKIE_BYTES:
            raise SessionError("invalid_session", "The cookie is too large.")
        try:
            raw = b64url_decode(cookie_value)
        except ValueError as exc:
            raise SessionError("invalid_session", "The cookie is not base64url.") from exc
        if len(raw) < 1 + _NONCE + _TAG or raw[0] != COOKIE_VERSION:
            raise SessionError("invalid_session", "The cookie is too short or of an unknown version.")
        for candidate in candidates:
            try:
                plain = AESGCM(candidate).decrypt(raw[1 : 1 + _NONCE], raw[1 + _NONCE :], cookie_name.encode())
                break
            except InvalidTag:
                continue
        else:
            raise SessionError("invalid_session", "The cookie could not be opened.")
        try:
            body = json.loads(plain)
        except ValueError as exc:
            raise SessionError("invalid_session", "The cookie does not hold JSON.") from exc
        if not isinstance(body, dict) or not isinstance(body.get("ends"), int):
            raise SessionError("invalid_session", "The cookie does not say when it ends.")
        if self._clock() >= body["ends"]:
            raise SessionError(expired, "The cookie has ended.")
        return body

    def refresh(self, session: Session, *, client_ip: str | None = None) -> Session:
        """Exchange the session's refresh token for new tokens (refresh tokens rotate on use).

        ``client_ip`` is the visitor's IP address, needed when ZanAuth's IP address check is on.
        """
        address = client_ip_fields(client_ip)
        if not session.refresh_token:
            raise SessionError("invalid_session", "The session has no refresh token.")
        data = request_tokens(
            self._discovery,
            self._auth,
            {"grant_type": "refresh_token", "refresh_token": session.refresh_token, **address},
            self._timeout,
        )
        claims = None
        if isinstance(data.get("id_token"), str):
            claims = self._tokens._verify_refreshed_id_token(data["id_token"])
            # OpenID Connect Core §12.2: require the same subject and issuer on refresh.
            # Reject sessions with no stored subject since identity continuity cannot be verified.
            if not session.subject or (claims.subject, claims.issuer) != (session.subject, session.issuer):
                raise SessionError("subject_mismatch", "The refreshed ID token names another subject or issuer.")
        return _session_from_answer(
            data, self._clock(), claims, previous=session, keep_id_token=not self._auth.confidential
        )
