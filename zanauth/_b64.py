"""Strict base64url helpers without padding (RFC 4648 §5)."""

from __future__ import annotations

import base64
import binascii


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("base64url input must be a string")
    if "=" in value:
        raise ValueError("base64url value must not include padding")
    padded = value + ("=" * ((4 - len(value) % 4) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64url encoding") from exc
    if b64url_encode(decoded) != value:
        raise ValueError("non-canonical base64url encoding")
    return decoded
