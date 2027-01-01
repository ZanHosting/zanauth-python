"""Example 2: Protect an API endpoint with local at+jwt verification."""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from zanauth import Client, IncomingRequest, SignedIn

ISSUER = os.environ["ZANAUTH_ISSUER"]
CLIENT_ID = os.environ["ZANAUTH_CLIENT_ID"]
AUDIENCE = os.environ["ZANAUTH_AUDIENCE"]

client = Client(ISSUER, CLIENT_ID)


class ApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        # A request's query can hold a sign-in code, so it stays out of the log.
        super().log_message("%s", re.sub(r"\?[^ '\"]*", "", format % args))

    def do_GET(self) -> None:
        req = IncomingRequest(headers=dict(self.headers.items()), method="GET", url=self.path)
        result = client.request.authenticate(req, audience=AUDIENCE)
        if not isinstance(result, SignedIn):
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": result.code, "reason": result.reason}).encode("utf-8"))
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        body = {"subject": result.claims.subject, "scope": result.claims.scope}
        self.wfile.write(json.dumps(body).encode("utf-8"))


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8001), ApiHandler).serve_forever()
