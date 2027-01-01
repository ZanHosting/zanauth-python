"""Example 1: Server-side web sign-in using Python's built-in http.server."""

from __future__ import annotations

import base64
import html
import os
import re
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer

from zanauth import Client, SealedCookies, Session, ZanAuthError

ISSUER = os.environ["ZANAUTH_ISSUER"]
CLIENT_ID = os.environ["ZANAUTH_CLIENT_ID"]
CLIENT_SECRET = os.environ.get("ZANAUTH_CLIENT_SECRET")
REDIRECT_URI = os.environ.get("ZANAUTH_REDIRECT_URI", "http://localhost:8000/callback")

client = Client(ISSUER, CLIENT_ID, CLIENT_SECRET)

# 32 random bytes encoded as base64url: python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# Cookie encryption key loaded from the environment so restarts preserve active sessions. Keep it secret.
KEY = base64.urlsafe_b64decode(os.environ["ZANAUTH_SESSION_KEY"] + "=")
# Set Secure everywhere except plain http://localhost, where Safari drops Secure cookies.
# On any other plain HTTP address sign-in will fail, which is intentional: serve your app over HTTPS.
FLAGS = "HttpOnly; SameSite=Lax; Path=/" + ("" if REDIRECT_URI.startswith("http://localhost") else "; Secure")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        # A request's query can hold a sign-in code, so it stays out of the log.
        super().log_message("%s", re.sub(r"\?[^ '\"]*", "", format % args))

    def _cookies(self) -> dict[str, str]:
        jar = SimpleCookie()
        jar.load(self.headers.get("Cookie") or "")
        return {name: morsel.value for name, morsel in jar.items()}

    def _client_ip(self) -> str:
        # The user's IP address, as this server saw the request come from. Behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.
        return self.client_address[0]

    def _session(self) -> Session | None:
        try:
            return client.session.open(self._cookies(), KEY)
        except ZanAuthError:
            return None

    def do_GET(self) -> None:
        if self.path == "/login":
            res = client.sign_in.start(REDIRECT_URI)
            self._redirect(res.url, set_cookies(client.session.seal(res.pending, KEY), max_age=res.pending.expires_at - int(time.time())))
        elif self.path.startswith("/callback"):
            try:
                pending = client.session.open_pending(self._cookies(), KEY)
                session = client.sign_in.finish(f"http://localhost:8000{self.path}", pending, client_ip=self._client_ip())
                cookies = [*set_cookies(client.session.seal(session, KEY)), cleared("za_pending")]
            except ZanAuthError as error:
                self._text(400, f"Sign-in failed: {error.code}")
                return
            self._redirect("/", cookies)
        elif self.path == "/logout":
            self._redirect("/", [])
        else:
            session = self._session()
            if session is None:
                self._html('<a href="/login">Sign in</a>')
                return
            cookies: list[str] = []
            if session.refresh_token and time.time() >= session.access_token_expires_at - 30:
                try:
                    session = client.session.refresh(session, client_ip=self._client_ip())
                except ZanAuthError as error:
                    # Only invalid_grant ends the session. After anything else, such as an outage, it stays and the next request tries again.
                    if error.oauth_error != "invalid_grant":
                        print(f"Refresh failed: {error.code} {error.oauth_error or ''}: {error.message}", file=sys.stderr)
                        self._text(503, "We couldn't refresh your session right now. Reload the page to try again.")
                        return
                    self._html('<a href="/login">Sign in again</a>', [cleared("za_session"), cleared("za_session.1")])
                    return
                cookies = set_cookies(client.session.seal(session, KEY))
            # The browser sends this app's address along, so ZanAuth signs the user out without asking.
            self._html(
                f'Signed in as {html.escape(session.subject or "")}. <a href="{html.escape(client.account.url())}">Account</a> '
                '<form method="post" action="/logout"><button>Sign out</button></form>',
                cookies,
            )

    def do_POST(self) -> None:
        # Only this app's own form signs out: another site's link is a GET, and its POST brings no SameSite=Lax cookie.
        if self.path != "/logout" or "za_session" not in self._cookies():
            self._redirect("/", [])
            return
        url = client.sign_out.url(self._session(), return_to="http://localhost:8000/")
        self._redirect(url, [cleared("za_session"), cleared("za_session.1")])

    def _redirect(self, location: str, cookies: list[str]) -> None:
        self.send_response(302)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Location", location)
        self.end_headers()

    def _html(self, body: str, cookies: list[str] | None = None) -> None:
        self._text(200, body, cookies, "text/html")

    def _text(self, status: int, text: str, cookies: list[str] | None = None, kind: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(text.encode("utf-8"))


def cleared(name: str) -> str:
    return f"{name}=; Max-Age=0; {FLAGS}"


def set_cookies(sealed: SealedCookies, max_age: int | None = None) -> list[str]:
    age = f"Max-Age={max_age}; " if max_age else ""
    return [f"{name}={value}; {age}{FLAGS}" for name, value in sealed.cookies.items()] + [
        cleared(name) for name in sealed.clear
    ]


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
