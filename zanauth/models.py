"""Data types shared across the ZanAuth Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInOptions:
    """Options passed to ``client.sign_in.start()``."""

    scopes: tuple[str, ...] = ("openid", "profile", "email")
    prompt: str | None = None
    login_hint: str | None = None
    ui_locales: str | None = None
    resource: str | None = None
    extra_parameters: Mapping[str, str] = field(default_factory=dict)
    # The key of an invite the person opened, sent as za_invite_key. It accepts the invite, so printing leaves it out.
    invite_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class PendingSignIn:
    """Values produced by ``sign_in.start`` and required by ``sign_in.finish``."""

    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str
    expires_at: int


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInStart:
    """Return value of ``client.sign_in.start()``."""

    url: str = field(repr=False)
    pending: PendingSignIn


@dataclass(frozen=True, slots=True, kw_only=True)
class Session:
    """Tokens for a signed-in user. Timestamps are Unix seconds; ``expires_at`` is ZanAuth's ``za_session_exp``.

    ``subject`` and ``issuer`` come from the verified ID token (empty strings if none was
    returned). ``claims`` holds the full ID token claims right after ``finish`` or
    a ``refresh`` that returned an ID token; it is not stored in the cookie.

    ``id_token`` is the latest ID token, retained only for public apps (clients with no client
    credential) so sign-out can pass ``id_token_hint`` and skip the confirmation prompt. Omitted from
    sealed session cookies.
    """

    access_token: str = field(repr=False)
    access_token_expires_at: int
    refresh_token: str | None = field(repr=False)
    subject: str
    issuer: str
    expires_at: int
    claims: Claims | None = field(default=None, repr=False, compare=False)
    id_token: str | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class SealedCookies:
    """Return value of ``session.seal``: set each cookie in ``cookies`` and clear each name in ``clear``."""

    cookies: Mapping[str, str] = field(repr=False)
    clear: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessToken:
    """Machine-to-machine access token and its expiry timestamp (Unix seconds)."""

    token: str = field(repr=False)
    expires_at: int
    token_type: str = "Bearer"
    scope: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Claims:
    """Verified JWT claims."""

    subject: str
    issuer: str
    audience: str | tuple[str, ...] | None
    issued_at: int
    expires_at: int
    raw: Mapping[str, Any]
    not_before: int | None = None
    scope: str | None = None
    client_id: str | None = None
    token_id: str | None = None

    def has_scope(self, name: str) -> bool:
        if not self.scope:
            return False
        return name in self.scope.split()


@dataclass(frozen=True, slots=True, kw_only=True)
class Introspection:
    """Result of RFC 7662 token introspection."""

    active: bool
    raw: Mapping[str, Any]

    @property
    def subject(self) -> str | None:
        val = self.raw.get("sub")
        return val if isinstance(val, str) else None

    @property
    def client_id(self) -> str | None:
        val = self.raw.get("client_id")
        return val if isinstance(val, str) else None

    @property
    def scope(self) -> str | None:
        val = self.raw.get("scope")
        return val if isinstance(val, str) else None

    @property
    def expires_at(self) -> int | None:
        val = self.raw.get("exp")
        return val if isinstance(val, int) and not isinstance(val, bool) else None


@dataclass(frozen=True, slots=True, kw_only=True)
class IncomingRequest:
    """Minimal HTTP request abstraction built from standard library types."""

    headers: Mapping[str, str]
    method: str = "GET"
    url: str = ""

    def get_header(self, name: str) -> str | None:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return None


@dataclass(frozen=True, slots=True, kw_only=True)
class SignedIn:
    """Returned by ``request.authenticate()`` when the request carries a valid token."""

    claims: Claims
    token: str = field(repr=False)
    is_signed_in: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class SignedOut:
    """Returned by ``request.authenticate()`` when the request is not signed in."""

    reason: str
    code: str
    request_id: str | None = None
    is_signed_in: bool = False


AuthResult = SignedIn | SignedOut
