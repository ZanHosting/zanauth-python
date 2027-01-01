"""Minimal HTTP client built on urllib.request.

Never logs tokens, secrets, authorization codes, or request bodies.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

from .errors import ConfigError, HttpError

SDK_VERSION = "2026.12.2"
USER_AGENT = f"zanauth-python/{SDK_VERSION}"


def _extract_request_id(headers: Any) -> str | None:
    if headers is None:
        return None
    for name in ("X-Request-Id", "X-Zan-Request-Id", "Request-Id"):
        val = headers.get(name)
        if val:
            return str(val)
    return None


MAX_RESPONSE_BYTES = 1 << 20


# What http.client carries in a header value: a tab, and any printable Latin-1 character.
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")


def check_header_values(headers: Mapping[str, str]) -> None:
    """Refuse a value no header can carry here: http.client's own error would repeat the token or key in it."""
    for name, value in headers.items():
        if not _HEADER_VALUE.fullmatch(value):
            raise ConfigError(
                "invalid_config",
                f"The {name} header holds a line break or another character a header can't carry. "
                "Look at the token or key you passed.",
            )


def client_ip_fields(client_ip: str | None) -> dict[str, str]:
    """The form field that tells ZanAuth the visitor's address for its IP address check, or none."""
    if client_ip is None:
        return {}
    try:
        # A zone ("%eth0") means something on one machine only.
        if not isinstance(client_ip, str) or "%" in client_ip:
            raise ValueError
        ipaddress.ip_address(client_ip)
    except ValueError:
        raise ConfigError("invalid_config", "client_ip is one IP address, such as 203.0.113.7 or 2001:db8::1.") from None
    return {"za_client_ip": client_ip}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevents urllib from forwarding the Authorization header to redirect targets."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _read_within(resp: Any, deadline: float) -> bytes:
    """Read the response body up to one byte past the size limit, raising TimeoutError past the deadline."""
    body = bytearray()
    while len(body) <= MAX_RESPONSE_BYTES:
        if time.monotonic() >= deadline:
            raise TimeoutError("ZanAuth's answer took too long.")
        chunk = resp.read1(65536)
        if not chunk:
            break
        body += chunk
    return bytes(body)


def request_json(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    form: Mapping[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[dict[str, Any], str | None]:
    req_headers: dict[str, str] = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    check_header_values(req_headers)

    data: bytes | None = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    # urllib's timeout applies per socket operation, so also enforce a deadline for the full response.
    deadline = time.monotonic() + timeout
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            request_id = _extract_request_id(resp.headers)
            body_bytes = _read_within(resp, deadline)
            if len(body_bytes) > MAX_RESPONSE_BYTES:
                raise HttpError("http_error", "ZanAuth's answer is too large.", status=resp.status)
            raw = body_bytes.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise HttpError(
                    "http_error",
                    "ZanAuth returned a non-JSON response.",
                    status=resp.status,
                    request_id=request_id,
                ) from exc
            if not isinstance(parsed, dict):
                raise HttpError(
                    "http_error",
                    "ZanAuth returned an unexpected JSON shape.",
                    status=resp.status,
                    request_id=request_id,
                )
            return parsed, request_id
    except urllib.error.HTTPError as exc:
        request_id = _extract_request_id(exc.headers)
        code = "http_error"
        oauth_error = None
        message = f"HTTP {exc.code} from ZanAuth."
        try:
            body = json.loads(exc.read(MAX_RESPONSE_BYTES).decode("utf-8"))
            if isinstance(body, dict):
                if isinstance(body.get("error"), str):
                    code, oauth_error = "oauth_error", body["error"]
                if isinstance(body.get("error_description"), str):
                    message = body["error_description"]
                elif isinstance(body.get("message"), str):
                    message = body["message"]
        except Exception:
            pass
        raise HttpError(code, message, status=exc.code, request_id=request_id, oauth_error=oauth_error) from exc
    except urllib.error.URLError as exc:
        raise HttpError("network_error", f"Could not reach ZanAuth: {exc.reason}") from exc
    except (OSError, http.client.HTTPException) as exc:
        # A connection reset or timeout while reading the response body is not wrapped by urllib.
        raise HttpError("network_error", f"Could not reach ZanAuth: {type(exc).__name__}") from exc
