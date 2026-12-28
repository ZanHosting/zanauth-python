"""ZanAuth SDK for Python: sign-in, sessions, token verification, and the management API."""

from ._auth import PrivateKey
from ._http import SDK_VERSION
from .client import Client
from .initiate_login import start_from_initiate_login
from .session import generate_session_key
from .errors import (
    CallbackError,
    ConfigError,
    HttpError,
    SessionError,
    TokenError,
    UnsupportedAlgorithmError,
    ZanAuthError,
)
from .models import (
    AccessToken,
    AuthResult,
    Claims,
    IncomingRequest,
    Introspection,
    PendingSignIn,
    SealedCookies,
    Session,
    SignedIn,
    SignedOut,
    SignInOptions,
    SignInStart,
)

__version__ = SDK_VERSION

__all__ = [
    "AccessToken",
    "AuthResult",
    "CallbackError",
    "Claims",
    "Client",
    "ConfigError",
    "HttpError",
    "IncomingRequest",
    "Introspection",
    "PendingSignIn",
    "SDK_VERSION",
    "PrivateKey",
    "SealedCookies",
    "Session",
    "SessionError",
    "SignedIn",
    "SignedOut",
    "SignInOptions",
    "SignInStart",
    "TokenError",
    "UnsupportedAlgorithmError",
    "ZanAuthError",
    "__version__",
    "generate_session_key",
    "start_from_initiate_login",
]
