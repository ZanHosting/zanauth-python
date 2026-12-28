"""Default signature verifier built on the ``cryptography`` package.

All signature checks go through a single interface so it can be swapped without
a rewrite: ``verify(alg, jwk, signing_input, signature) -> bool``.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ._b64 import b64url_decode
from .errors import TokenError, UnsupportedAlgorithmError

Verifier = Callable[[str, Mapping[str, Any], bytes, bytes], bool]

MIN_RSA_BITS = 2048
_EC = {"ES256": ("P-256", ec.SECP256R1, hashes.SHA256, 32), "ES384": ("P-384", ec.SECP384R1, hashes.SHA384, 48)}
_MLDSA = {"ML-DSA-44": "MLDSA44PublicKey", "ML-DSA-65": "MLDSA65PublicKey", "ML-DSA-87": "MLDSA87PublicKey"}


def _member(jwk: Mapping[str, Any], name: str) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise TokenError("invalid_key", f"The signing key is missing '{name}'.")
    try:
        return b64url_decode(value)
    except ValueError as exc:
        raise TokenError("invalid_key", f"The signing key's '{name}' is not base64url.") from exc


def _expect(jwk: Mapping[str, Any], kty: str, crv: str | None = None) -> None:
    if jwk.get("kty") != kty or (crv is not None and jwk.get("crv") != crv):
        raise TokenError("invalid_key", "The signing key does not fit the token's algorithm.")


def verify(alg: str, jwk: Mapping[str, Any], signing_input: bytes, signature: bytes) -> bool:
    """Return True if ``signature`` over ``signing_input`` is valid for ``jwk``."""
    try:
        if alg == "EdDSA":
            _expect(jwk, "OKP", "Ed25519")
            ed25519.Ed25519PublicKey.from_public_bytes(_member(jwk, "x")).verify(signature, signing_input)
        elif alg in _EC:
            crv, curve, digest, size = _EC[alg]
            _expect(jwk, "EC", crv)
            x, y = _member(jwk, "x"), _member(jwk, "y")
            if len(x) != size or len(y) != size:
                raise TokenError("invalid_key", "The signing key's coordinates have the wrong size.")
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve()
            ).public_key()
            if len(signature) != 2 * size:
                return False
            der = encode_dss_signature(
                int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
            )
            key.verify(der, signing_input, ec.ECDSA(digest()))
        elif alg == "RS256":
            _expect(jwk, "RSA")
            rsa_key = rsa.RSAPublicNumbers(
                int.from_bytes(_member(jwk, "e"), "big"), int.from_bytes(_member(jwk, "n"), "big")
            ).public_key()
            if rsa_key.key_size < MIN_RSA_BITS:
                return False
            rsa_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg in _MLDSA:
            _expect(jwk, "AKP")
            # Import lazily so builds without ML-DSA still support every other algorithm.
            from cryptography.hazmat.primitives.asymmetric import mldsa

            getattr(mldsa, _MLDSA[alg]).from_public_bytes(_member(jwk, "pub")).verify(signature, signing_input)
        else:
            raise UnsupportedAlgorithmError(
                "unsupported_algorithm",
                f"This SDK cannot verify '{alg}'. Choose EdDSA, ES384, RS256 or ML-DSA-44 in the organization's settings.",
            )
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, ImportError) as exc:
        raise UnsupportedAlgorithmError(
            "unsupported_algorithm",
            f"This system's cryptography build cannot verify '{alg}'. Choose EdDSA or ES384 in the organization's settings.",
        ) from exc
    except ValueError as exc:
        raise TokenError("invalid_key", "The signing key is not a valid public key.") from exc
    return True
