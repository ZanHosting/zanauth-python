"""Local JWT verification (at+jwt access tokens, ID tokens) and static key introspection."""

from __future__ import annotations

import hmac
import json
import time
from typing import Any, Callable, Mapping

from ._auth import ClientAuth
from ._b64 import b64url_decode
from ._discovery import DiscoveryCache
from ._http import client_ip_fields, request_json
from ._verify import verify
from .errors import ConfigError, TokenError
from .models import Claims, Introspection

CLOCK_LEEWAY_SECONDS = 30
ACCESS_TOKEN_TYPES = ("at+jwt", "application/at+jwt")


def _parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3 or not all(parts):
        raise TokenError("token_malformed", "A JWT has three dot-separated parts.")
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        signature = b64url_decode(parts[2])
        # json reads half a surrogate pair, "\ud800", which is no text: encoding it again refuses it.
        json.dumps([header, payload], ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError) as exc:
        raise TokenError("token_malformed", "The JWT could not be decoded.") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenError("token_malformed", "The JWT header and payload must be JSON objects.")
    return header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature


def _audience_matches(claim: Any, expected: str) -> bool:
    values = [claim] if isinstance(claim, str) else claim
    return isinstance(values, (list, tuple)) and expected in values


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _build_claims(payload: Mapping[str, Any]) -> Claims:
    def text(name: str) -> str | None:
        value = payload.get(name)
        return value if isinstance(value, str) else None

    aud = payload.get("aud")
    return Claims(
        subject=text("sub") or "",
        issuer=text("iss") or "",
        audience=tuple(aud) if isinstance(aud, list) else aud,
        issued_at=_int(payload.get("iat")) or 0,
        expires_at=_int(payload.get("exp")) or 0,
        not_before=_int(payload.get("nbf")),
        scope=text("scope"),
        client_id=text("client_id"),
        token_id=text("jti"),
        raw=dict(payload),
    )


class TokensClient:
    """Verify access tokens and ID tokens locally, or introspect a static key."""

    def __init__(
        self,
        *,
        issuer: str,
        auth: ClientAuth,
        discovery: DiscoveryCache,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._issuer = issuer
        self._auth = auth
        self._discovery = discovery
        self._verifier = verify
        self._timeout = timeout
        self._clock = clock

    def _verify(self, token: str, audience: str, *, types: tuple[str, ...] | None) -> dict[str, Any]:
        header, payload, signing_input, signature = _parse_jwt(token)

        alg = header.get("alg")
        if not isinstance(alg, str) or not alg:
            raise TokenError("token_malformed", "The JWT header is missing 'alg'.")
        listed = self._discovery.get_document().get("id_token_signing_alg_values_supported")
        if alg.lower() == "none" or not isinstance(listed, list) or alg not in listed:
            raise TokenError("algorithm_not_allowed", "The issuer does not sign with this algorithm.")
        if "crit" in header:
            raise TokenError("invalid_token", "JWT header has critical extensions (crit), and this SDK supports none.")

        typ = header.get("typ")
        if types is None:
            # For ID tokens, reject access tokens presented in their place.
            if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
                raise TokenError("invalid_token_type", "This is not an ID token.")
        elif not isinstance(typ, str) or typ.lower() not in types:
            raise TokenError("invalid_token_type", "This is not an access token.")

        # Check claims before verifying the signature so clearly invalid tokens do not trigger a JWKS fetch.
        iss = payload.get("iss")
        if not isinstance(iss, str) or iss != self._issuer:
            raise TokenError("invalid_issuer", "The token's issuer is not the configured issuer.")
        if not _audience_matches(payload.get("aud"), audience):
            raise TokenError("invalid_audience", "The token is not meant for this audience.")
        now = self._clock()
        exp = _int(payload.get("exp"))
        if exp is None:
            raise TokenError("invalid_token", "The token has no 'exp'.")
        if now >= exp:
            raise TokenError("token_expired", "The token has expired.")
        iat = _int(payload.get("iat"))
        if iat is None:
            raise TokenError("invalid_token", "The token has no 'iat'.")
        nbf = payload.get("nbf")
        if nbf is not None and _int(nbf) is None:
            raise TokenError("invalid_token", "The token's 'nbf' is not a number.")
        if iat > now + CLOCK_LEEWAY_SECONDS or (nbf is not None and nbf > now + CLOCK_LEEWAY_SECONDS):
            raise TokenError("token_not_yet_valid", "The token is not valid yet.")
        if not isinstance(payload.get("sub"), str) or not payload["sub"]:
            raise TokenError("invalid_token", "The token has no 'sub'.")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenError("token_malformed", "The JWT header is missing 'kid'.")
        jwk = self._discovery.get_key(kid)
        if jwk.get("alg", alg) != alg or jwk.get("use", "sig") != "sig":
            raise TokenError("invalid_key", "The signing key does not fit the token's algorithm.")
        if not self._verifier(alg, jwk, signing_input, signature):
            raise TokenError("invalid_signature", "The signature is not valid.")
        return payload

    def verify_access_token(self, token: str, audience: str) -> Claims:
        """Verify an RFC 9068 ``at+jwt`` access token locally once discovery and keys are cached."""
        if not audience:
            raise ConfigError("invalid_config", "The expected audience is empty.")
        return _build_claims(self._verify(token, audience, types=ACCESS_TOKEN_TYPES))

    def verify_id_token(self, token: str, nonce: str) -> Claims:
        """Verify an OpenID Connect ID token from an initial sign-in."""
        if not nonce:
            raise ConfigError("invalid_config", "The expected nonce is empty.")
        claims = self._verify_refreshed_id_token(token)
        got = claims.raw.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), nonce.encode()):
            raise TokenError("invalid_nonce", "The ID token's nonce does not match.")
        return claims

    def _verify_refreshed_id_token(self, token: str) -> Claims:
        """Verify an ID token returned by a token refresh, which omits ``nonce`` (OpenID Connect Core §12.2)."""
        client_id = self._auth.client_id
        payload = self._verify(token, client_id, types=None)
        aud = payload.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and payload.get("azp") != client_id:
            raise TokenError("invalid_audience", "An ID token for several audiences must name this client as 'azp'.")
        return _build_claims(payload)

    def introspect(self, static_key: str, *, client_ip: str | None = None) -> Introspection:
        """Introspect a static API key with ZanAuth (RFC 7662). Makes a network request.

        ``client_ip`` is the caller's IP address, needed when the key is limited to address ranges
        or ZanAuth's IP address check is on.
        """
        address = client_ip_fields(client_ip)
        if not self._auth.confidential:
            raise ConfigError("missing_credential", "Introspection needs the app's credential.")
        form = {"token": static_key, **address}
        # RFC 7523 client assertions always set `aud` to the token endpoint.
        headers = self._auth.apply(self._discovery.endpoint("token_endpoint"), form)
        data, _ = request_json(
            self._discovery.endpoint("introspection_endpoint"),
            method="POST",
            headers=headers,
            form=form,
            timeout=self._timeout,
        )
        return Introspection(active=data.get("active") is True, raw=data)
