"""Hand-written transport layer for ``client.api``, sending generated API calls to ZanAuth."""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Iterator, Mapping, Protocol

from ._discovery import https_or_local
from ._http import _OPENER, USER_AGENT, _extract_request_id, check_header_values
from .errors import ConfigError, HttpError

Body = Mapping[str, Any]
MAX_API_BYTES = 8 << 20


class Request(Protocol):
    def __call__(
        self,
        method: str,
        path: str,
        *,
        body: Body | None = None,
        query: Mapping[str, str | None] | None = None,
        idempotency_key: str | None = None,
        read: bool = False,
    ) -> Any: ...


def segment(value: str) -> str:
    """Encode a single path segment and reject values that could traverse to another route."""
    if not isinstance(value, str) or value in ("", ".", ".."):
        raise ConfigError("invalid_config", "An id in the path is empty or not an id.")
    return urllib.parse.quote(value, safe="")


def _read(resp: Any, deadline: float) -> bytes:
    body = bytearray()
    while len(body) <= MAX_API_BYTES:
        if time.monotonic() >= deadline:
            raise TimeoutError("ZanAuth's answer took too long.")
        chunk = resp.read1(65536)
        if not chunk:
            return bytes(body)
        body += chunk
    raise HttpError("http_error", "ZanAuth's answer is too large.", status=resp.status)


class ApiRequest:
    def __init__(self, api_url: str, token: Callable[[], str], timeout: float = 15.0) -> None:
        if not https_or_local(api_url):
            raise ConfigError("invalid_config", "The api URL is an https URL (http only on this machine).")
        self._base = api_url.rstrip("/")
        self._token = token
        self._timeout = timeout

    def __call__(
        self,
        method: str,
        path: str,
        *,
        body: Body | None = None,
        query: Mapping[str, str | None] | None = None,
        idempotency_key: str | None = None,
        read: bool = False,
    ) -> Any:
        url = self._base + path
        asked = {k: v for k, v in (query or {}).items() if v is not None}
        if asked:
            url += "?" + urllib.parse.urlencode(asked)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token()}",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if method != "GET" and not read:
            headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
        return self._send(method, url, headers, data, follow=True)

    def _send(self, method: str, url: str, headers: dict[str, str], data: bytes | None, *, follow: bool) -> Any:
        check_header_values(headers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        deadline = time.monotonic() + self._timeout
        try:
            with _OPENER.open(req, timeout=self._timeout) as resp:
                raw = _read(resp, deadline)
                if resp.status == 204:
                    return None
                if not raw:
                    # Create responses return no body, only the new resource's Location URL.
                    made = resp.headers.get("Location")
                    if not made:
                        return None
                    location = urllib.parse.urljoin(url, made)
                    return {"id": location.rsplit("/", 1)[-1], "location": location}
                try:
                    return json.loads(raw)
                except ValueError as exc:
                    raise HttpError(
                        "http_error",
                        "ZanAuth returned a non-JSON response.",
                        status=resp.status,
                        request_id=_extract_request_id(resp.headers),
                    ) from exc
        except urllib.error.HTTPError as exc:
            moved = exc.headers.get("Location")
            if exc.code == 303 and moved:
                return {"location": urllib.parse.urljoin(url, moved)}
            if exc.code == 307 and moved and follow:
                # Follow a 307 redirect only on the same origin so the Bearer token never leaves ZanAuth.
                target = urllib.parse.urljoin(url, moved)
                if urllib.parse.urlsplit(target)[:2] == urllib.parse.urlsplit(self._base)[:2]:
                    return self._send(method, target, headers, data, follow=False)
            problem = None
            try:
                problem = json.loads(exc.read(MAX_API_BYTES))
            except Exception:
                pass
            exc.close()
            message = f"HTTP {exc.code} from ZanAuth."
            if isinstance(problem, dict):
                message = str(problem.get("detail") or problem.get("error_description") or problem.get("title") or message)
                if exc.code == 422:
                    message = _with_fields(message, problem.get("errors"))
            failure = HttpError("http_error", message, status=exc.code, request_id=_extract_request_id(exc.headers))
            failure.problem = problem
            raise failure from exc
        except urllib.error.URLError as exc:
            raise HttpError("network_error", f"Could not reach ZanAuth: {exc.reason}") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise HttpError("network_error", f"Could not reach ZanAuth: {type(exc).__name__}") from exc


def _with_fields(message: str, errors: Any) -> str:
    """A refused input's message goes on to name each field and say what is wrong with it, the first ten of them."""
    fields: list[str] = []

    def add(name: str, messages: Any) -> None:
        if isinstance(messages, list) and messages:
            text = " ".join(str(one) for one in messages)
            fields.append(f"{name}: {text}" if name else text)

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            add(path, node.get("messages"))
            children = node.get("children")
            if isinstance(children, dict):
                for key, child in children.items():
                    walk(child, f"{path}.{key}" if path else key)

    for part, value in errors.items() if isinstance(errors, dict) else ():
        if part == "body":
            walk(value, "")
        elif part == "parameters" and isinstance(value, list):
            for one in value:
                if isinstance(one, dict):
                    add(str(one.get("name", "")), one.get("messages"))
    if not fields:
        return message
    more = f"; and {len(fields) - 10} more." if len(fields) > 10 else ""
    return f"{message} {'; '.join(fields[:10])}{more}"


def pages(request: Request, path: str, body: Body | None, query: dict[str, str | None] | None = None) -> Iterator[Any]:
    """Yield every row from a paginated search endpoint, fetching one page at a time."""
    wanted = dict(body or {})
    page = wanted.get("page", 1)
    while isinstance(page, int):
        answer = request("POST", path, body={**wanted, "page": page}, query=query, read=True)
        yield from answer["rows"]
        after = answer["pagination"]["next_page"]
        page = after if isinstance(after, int) and after > page else None
