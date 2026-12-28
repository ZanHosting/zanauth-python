"""Client authentication helpers for the token and introspection endpoints."""

from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from ._b64 import b64url_encode
from .errors import ConfigError, UnsupportedAlgorithmError

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_LIFETIME_SECONDS = 60


@dataclass(frozen=True)
class PrivateKey:
    """Private key for signed client assertions (``private_key_jwt``, RFC 7523).

    ``key`` is a PEM string or bytes, or a ``cryptography`` private key object.
    """

    key: Any = field(repr=False)
    alg: str = "EdDSA"
    kid: str | None = None


def _load(key: Any) -> Any:
    if isinstance(key, str):
        key = key.encode("ascii")
    if isinstance(key, bytes):
        try:
            return serialization.load_pem_private_key(key, password=None)
        except (ValueError, TypeError) as exc:
            raise ConfigError("invalid_key", "The private key is not an unencrypted PEM key.") from exc
    return key


def _sign(alg: str, key: Any, data: bytes) -> bytes:
    if alg == "EdDSA" and isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    if alg in ("ES256", "ES384") and isinstance(key, ec.EllipticCurvePrivateKey):
        size, digest, curve = (32, hashes.SHA256(), "secp256r1") if alg == "ES256" else (48, hashes.SHA384(), "secp384r1")
        if key.curve.name == curve:
            r, s = decode_dss_signature(key.sign(data, ec.ECDSA(digest)))
            return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    if alg == "RS256" and isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise UnsupportedAlgorithmError("unsupported_algorithm", f"This cryptography cannot sign '{alg}'.") from exc
        if isinstance(key, getattr(mldsa, alg.replace("-", "") + "PrivateKey")):
            return key.sign(data)
    raise ConfigError("invalid_key", f"The private key does not fit the signing algorithm '{alg}'.")


class ClientAuth:
    """Adds the client's credential to a form-encoded request."""

    def __init__(self, client_id: str, credential: str | PrivateKey | None, clock: Callable[[], float] = time.time) -> None:
        self.client_id = client_id
        self._credential = credential
        self._clock = clock
        self._key = _load(credential.key) if isinstance(credential, PrivateKey) else None

    @property
    def confidential(self) -> bool:
        return bool(self._credential)

    def apply(self, token_endpoint: str, form: dict[str, str]) -> dict[str, str]:
        """Populate ``form`` with client authentication fields and return any headers to send."""
        credential = self._credential
        if isinstance(credential, PrivateKey):
            now = int(self._clock())
            header = {"alg": credential.alg, "typ": "JWT"}
            if credential.kid:
                header["kid"] = credential.kid
            claims = {
                "iss": self.client_id,
                "sub": self.client_id,
                "aud": token_endpoint,
                "jti": secrets.token_urlsafe(24),
                "iat": now,
                "exp": now + ASSERTION_LIFETIME_SECONDS,
            }
            signing_input = ".".join(
                b64url_encode(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims)
            )
            signature = _sign(credential.alg, self._key, signing_input.encode("ascii"))
            form["client_id"] = self.client_id
            form["client_assertion_type"] = ASSERTION_TYPE
            form["client_assertion"] = f"{signing_input}.{b64url_encode(signature)}"
            return {}
        if credential:
            raw = f"{urllib.parse.quote_plus(self.client_id)}:{urllib.parse.quote_plus(credential)}"
            return {"Authorization": "Basic " + base64.b64encode(raw.encode()).decode("ascii")}
        form["client_id"] = self.client_id
        return {}
