"""OAuth 2.0 / OIDC Authorization Code flow with PKCE S256, state, nonce, and RFC 9207 iss."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import urllib.parse
from typing import Callable

from ._b64 import b64url_encode
from ._discovery import DiscoveryCache
from ._auth import ClientAuth
from ._grant import request_tokens
from ._http import client_ip_fields
from .errors import CallbackError, ConfigError, TokenError
from .models import PendingSignIn, Session, SignInOptions, SignInStart
from .session import _session_from_answer
from .tokens import TokensClient


def _pkce_challenge(verifier: str) -> str:
    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


# A sign-in at ZanAuth can take up to two hours, so the pending sign-in has to outlast that.
PENDING_LIFETIME_SECONDS = 7500

# What ``start`` itself puts on the authorize address; ``extra_parameters`` may name none of these.
_OWN_PARAMETERS = frozenset({
    "response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge",
    "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource",
})


class SignInClient:
    """Starts and finishes authorization code + PKCE sign-in."""

    def __init__(
        self,
        *,
        issuer: str,
        auth: ClientAuth,
        discovery: DiscoveryCache,
        tokens: TokensClient,
        timeout: float = 15.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._issuer = issuer.rstrip("/")
        self._auth = auth
        self._discovery = discovery
        self._tokens = tokens
        self._timeout = timeout
        self._clock = clock

    def start(
        self,
        redirect_uri: str,
        options: SignInOptions | None = None,
    ) -> SignInStart:
        """Build the hosted sign-in URL and return the ``PendingSignIn`` state."""
        opts = options or SignInOptions()
        for name in opts.extra_parameters:
            if name in _OWN_PARAMETERS:
                raise ConfigError("invalid_config", f"extra_parameters may not name '{name}': the SDK sets it itself.")
        doc = self._discovery.get_document()
        auth_endpoint = doc.get("authorization_endpoint")
        if not isinstance(auth_endpoint, str):
            raise TokenError("discovery_failed", "Discovery document is missing authorization_endpoint.")

        state = b64url_encode(secrets.token_bytes(32))
        nonce = b64url_encode(secrets.token_bytes(32))
        code_verifier = b64url_encode(secrets.token_bytes(48))
        challenge = _pkce_challenge(code_verifier)

        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self._auth.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(opts.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if opts.prompt is not None:
            params["prompt"] = opts.prompt
        if opts.login_hint is not None:
            params["login_hint"] = opts.login_hint
        if opts.ui_locales is not None:
            params["ui_locales"] = opts.ui_locales
        if opts.resource is not None:
            params["resource"] = opts.resource
        params.update(opts.extra_parameters)
        # After the extra parameters, so that the option counts when both name the key.
        if opts.invite_key:
            params["za_invite_key"] = opts.invite_key

        sep = "&" if "?" in auth_endpoint else "?"
        url = auth_endpoint + sep + urllib.parse.urlencode(params)
        pending = PendingSignIn(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            expires_at=int(self._clock()) + PENDING_LIFETIME_SECONDS,
        )
        return SignInStart(url=url, pending=pending)

    def finish(self, callback_url: str, pending: PendingSignIn, *, client_ip: str | None = None) -> Session:
        """Validate callback query parameters, exchange the code, and verify the ID token.

        ``client_ip`` is the visitor's IP address, needed when ZanAuth's IP address check is on.
        """
        address = client_ip_fields(client_ip)
        if self._clock() >= pending.expires_at:
            raise CallbackError("pending_expired", "The sign-in took too long. Start it again.")
        parsed = urllib.parse.urlparse(callback_url)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        def one(name: str) -> str | None:
            vals = query.get(name)
            return vals[0] if vals else None

        state = one("state")
        if not state or not hmac.compare_digest(state.encode(), pending.state.encode()):
            raise CallbackError("invalid_state", "Callback 'state' does not match the pending sign-in.")

        # RFC 9207: discovery advertises authorization_response_iss_parameter_supported=true
        doc = self._discovery.get_document()
        iss = one("iss")
        if doc.get("authorization_response_iss_parameter_supported"):
            if not iss or iss != self._issuer:
                raise CallbackError("invalid_issuer", "Callback 'iss' does not match the configured issuer.")
        elif iss is not None and iss != self._issuer:
            raise CallbackError("invalid_issuer", "Callback 'iss' does not match the configured issuer.")

        err = one("error")
        if err is not None:
            desc = one("error_description") or f"Authorization failed with '{err}'."
            raise CallbackError("invalid_callback", f"{err}: {desc}", oauth_error=err)

        code = one("code")
        if not code:
            raise CallbackError("invalid_callback", "Callback URL is missing 'code'.")

        data = request_tokens(
            self._discovery,
            self._auth,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": pending.redirect_uri,
                "code_verifier": pending.code_verifier,
                **address,
            },
            self._timeout,
        )
        id_token = data.get("id_token")
        claims = None
        if isinstance(id_token, str) and id_token:
            claims = self._tokens.verify_id_token(id_token, pending.nonce)
        elif "openid" in str(data.get("scope", "")).split():
            raise TokenError("invalid_token", "The token answer is missing id_token.")
        return _session_from_answer(data, self._clock(), claims, keep_id_token=not self._auth.confidential)
