"""Helper that inspects an incoming request and determines who is signed in."""

from __future__ import annotations

from typing import Any, Mapping

from ._http import client_ip_fields
from .errors import TokenError, ZanAuthError
from .models import AuthResult, IncomingRequest, SignedIn, SignedOut
from .session import SESSION_COOKIE, Keys, SessionClient
from .tokens import TokensClient, _audience_matches, _build_claims


def _cookies(header: str | None) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in (header or "").split(";"):
        key, found, value = part.strip().partition("=")
        if found:
            cookies.setdefault(key, value)
    return cookies


class RequestClient:
    """Authenticate an incoming HTTP request and return ``SignedIn | SignedOut``."""

    def __init__(self, *, tokens: TokensClient, session: SessionClient, confidential: bool) -> None:
        self._tokens = tokens
        self._session = session
        self._confidential = confidential

    def authenticate(
        self,
        request: IncomingRequest | Mapping[str, str] | Any,
        audience: str,
        *,
        session_keys: Keys | None = None,
        cookie_name: str = SESSION_COOKIE,
        client_ip: str | None = None,
    ) -> AuthResult:
        """Authenticate a Bearer token, or fall back to the session cookie when ``session_keys`` is provided.

        JWTs are verified locally. Any other Bearer value is treated as a static API key
        and sent to ZanAuth's introspection endpoint when this client has a credential, with
        ``client_ip`` (the caller's IP address) when you give it.
        """
        if not audience:
            return SignedOut(reason="The expected audience is empty.", code="invalid_config")
        if isinstance(request, Mapping):
            headers = request
        elif hasattr(request, "headers"):
            headers = request.headers
        else:
            return SignedOut(reason="Unsupported request object.", code="invalid_config")
        incoming = IncomingRequest(headers=headers)

        try:
            client_ip_fields(client_ip)
            authorization = incoming.get_header("Authorization")
            if authorization:
                scheme, _, token = authorization.strip().partition(" ")
                token = token.strip()
                if scheme.lower() != "bearer" or not token:
                    return SignedOut(reason="The Authorization header holds no Bearer token.", code="invalid_token")
                if token.count(".") == 2 or not self._confidential:
                    return SignedIn(claims=self._tokens.verify_access_token(token, audience), token=token)
                found = self._tokens.introspect(token, client_ip=client_ip)
                if not found.active:
                    raise TokenError("invalid_token", "The key is not active.")
                if not _audience_matches(found.raw.get("aud"), audience):
                    raise TokenError("invalid_audience", "The key is not meant for this audience.")
                return SignedIn(claims=_build_claims(found.raw), token=token)
            if session_keys is not None:
                cookies = _cookies(incoming.get_header("Cookie"))
                if cookies.get(cookie_name):
                    session = self._session.open(cookies, session_keys, cookie_name=cookie_name)
                    claims = self._tokens.verify_access_token(session.access_token, audience)
                    return SignedIn(claims=claims, token=session.access_token)
        except ZanAuthError as exc:
            return SignedOut(reason=exc.message, code=exc.code, request_id=exc.request_id)
        return SignedOut(reason="The request carries no credential.", code="missing_credential")
