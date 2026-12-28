"""Typed errors for the ZanAuth Python SDK.

Errors never include tokens, client secrets, authorization codes, or private keys.
"""

from __future__ import annotations


class ZanAuthError(Exception):
    """Base error carrying a stable code, a message, and optional HTTP metadata."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        request_id: str | None = None,
        oauth_error: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.request_id = request_id
        # ZanAuth's OAuth ``error`` value, such as ``invalid_grant``.
        self.oauth_error = oauth_error
        # Problem-details response from an ``api`` call, including any rejected fields.
        self.problem: object = None

    def __repr__(self) -> str:
        parts = [f"code={self.code!r}", f"message={self.message!r}"]
        if self.status is not None:
            parts.append(f"status={self.status!r}")
        if self.request_id is not None:
            parts.append(f"request_id={self.request_id!r}")
        if self.oauth_error is not None:
            parts.append(f"oauth_error={self.oauth_error!r}")
        return f"{type(self).__name__}({', '.join(parts)})"


class ConfigError(ZanAuthError):
    """Invalid client configuration or missing credential."""


class HttpError(ZanAuthError):
    """HTTP or OAuth error response from ZanAuth."""


class TokenError(ZanAuthError):
    """Token verification or decoding failure."""


class UnsupportedAlgorithmError(TokenError):
    """Raised when a token uses a signing algorithm this Python SDK cannot verify."""


class CallbackError(ZanAuthError):
    """OAuth callback validation failure (state, iss, error parameter, or missing code)."""


class SessionError(ZanAuthError):
    """Session cookie or refresh failure."""
