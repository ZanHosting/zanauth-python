"""Third-party initiated login (OpenID Connect Core section 4)."""

from __future__ import annotations

import dataclasses
from typing import Callable

from .client import Client
from .errors import CallbackError
from .models import SignInOptions, SignInStart


def start_from_initiate_login(
    iss: str | None,
    login_hint: str | None,
    client_for: Callable[[str], Client | None],
    redirect_uri: str,
    options: SignInOptions | None = None,
) -> SignInStart:
    """Start a sign-in triggered by a request to the app's ``initiate_login_uri``.

    ``iss`` and ``login_hint`` are the raw request parameters. ``client_for`` returns
    the client for an issuer, or ``None`` (a dict's ``get`` method works). The returned
    client's issuer must match ``iss`` (ignoring a single trailing slash); otherwise
    ``CallbackError("unknown_issuer")`` is raised and nothing is started.
    """
    if isinstance(iss, str) and iss:
        slashed = iss.endswith("/")
        bare = iss[:-1] if slashed else iss
        for candidate in (iss, bare if slashed else iss + "/"):
            client = client_for(candidate)
            if client is not None and client.issuer == bare:
                opts = options or SignInOptions()
                if isinstance(login_hint, str) and login_hint:
                    opts = dataclasses.replace(opts, login_hint=login_hint)
                return client.sign_in.start(redirect_uri, opts)
    raise CallbackError("unknown_issuer", "No sign-in client is configured for this issuer.")
