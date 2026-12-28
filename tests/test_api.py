import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zanauth import Client, ZanAuthError  # noqa: E402

SEEN = []


with open(os.path.join(os.path.dirname(__file__), "refused-input.json"), encoding="utf-8") as file:
    REFUSED = json.load(file)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=None, headers=()):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        SEEN.append((self.command, self.path, dict(self.headers), body))
        if self.path.endswith("/roles/search"):
            page = body.get("page", 1)
            self.reply(200, {"rows": [page], "pagination": {"next_page": page + 1 if page < 3 else None}})
        elif self.path == "/galaxies/gone":
            self.reply(204)
        elif self.path == "/galaxies/moved":
            self.reply(307, None, [("Location", "http://elsewhere.invalid/x")])
        elif self.path == "/galaxies/refused":
            self.reply(422, REFUSED["answer"])
        elif self.path == "/galaxies" and body:
            self.reply(201, None, [("Location", "/galaxies/77")])
        elif self.path == "/galaxies":
            self.reply(422, {"title": "Unprocessable Entity", "detail": "Fix this."})
        else:
            self.reply(200, {})

    do_GET = do_POST = do_PATCH = do_DELETE = serve


class ApiTest(unittest.TestCase):
    def test_a_refused_input_names_each_field(self):
        with self.assertRaises(ZanAuthError) as caught:
            self.client.api.galaxies.update("refused", {"client_secret": "a-secret-nobody-repeats"})
        self.assertEqual(str(caught.exception), REFUSED["message"])
        self.assertNotIn("a-secret-nobody-repeats", str(caught.exception))
        self.assertEqual(caught.exception.problem, REFUSED["answer"])

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.client = Client("https://auth.test.zanauth.com", "app", api_url=url, api_token=lambda: "key")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        SEEN.clear()

    def test_path_token_and_idempotency_key(self):
        planets = self.client.api.galaxies.solar_systems.planets
        planets.update("g/1", "s", "p", {"display_name": "x"})
        planets.get("g", "s", "p")
        self.assertEqual(SEEN[0][:2], ("PATCH", "/galaxies/g%2F1/solar_systems/s/planets/p"))
        self.assertEqual(SEEN[0][2]["Authorization"], "Bearer key")
        self.assertIn("Idempotency-Key", SEEN[0][2])
        self.assertNotIn("Idempotency-Key", SEEN[1][2])
        with self.assertRaises(ZanAuthError) as caught:
            self.client.api.galaxies.get("..")
        self.assertEqual(caught.exception.code, "invalid_config")

    def test_list_pages_and_list_page(self):
        roles = self.client.api.galaxies.solar_systems.roles
        self.assertEqual(list(roles.list("g", "s")), [1, 2, 3])
        self.assertEqual(roles.list_page("g", "s", {"page": 2})["rows"], [2])
        self.assertNotIn("Idempotency-Key", SEEN[0][2])

    def test_204_problem_and_redirect(self):
        galaxies = self.client.api.galaxies
        self.assertIsNone(galaxies.delete("gone"))
        self.assertEqual(galaxies.create({"display_name": "x"})["id"], "77")
        with self.assertRaises(ZanAuthError) as caught:
            galaxies.create({})
        self.assertEqual((caught.exception.status, caught.exception.problem["detail"]), (422, "Fix this."))
        with self.assertRaises(ZanAuthError) as caught:
            galaxies.get("moved")
        self.assertEqual(caught.exception.status, 307)


class AccountHandler(Handler):
    def serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        url = f"http://127.0.0.1:{self.server.server_port}"
        if self.path == "/.well-known/openid-configuration":
            self.reply(200, {
                "issuer": url,
                "userinfo_endpoint": url + "/oauth2/userinfo",
                "za_account_endpoint": url + "/account",
            })
            return
        SEEN.append((self.command, self.path, self.headers["Authorization"], "Idempotency-Key" in self.headers))
        self.reply(200, {"rows": [], "pagination": {"next_page": None}, "sub": "7"})

    do_GET = do_POST = do_DELETE = serve


class AccountTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AccountHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.client = Client(f"http://127.0.0.1:{cls.server.server_port}", "app", api_token=lambda: "key")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        SEEN.clear()

    def test_each_call_goes_below_the_account_page_with_the_account_token(self):
        account = self.client.account
        account.get("person")
        account.credentials.create("person", {"kind": "client_secret", "name": "x"})
        account.credentials.list_page("person")
        self.assertEqual(list(account.credentials.list("person")), [])
        account.credentials.delete("person", "c/1")
        account.role_invites.accept("person", "r")
        account.role_invites.decline("person", "r")
        account.delete_satellite("person", "s")
        home = "/account"
        self.assertEqual(SEEN, [
            ("GET", home, "Bearer person", False),
            ("POST", home + "/credentials", "Bearer person", True),
            ("POST", home + "/credentials/search", "Bearer person", False),
            ("POST", home + "/credentials/search", "Bearer person", False),
            ("DELETE", home + "/credentials/c%2F1", "Bearer person", True),
            ("POST", home + "/role_invites/r/accept", "Bearer person", True),
            ("POST", home + "/role_invites/r/decline", "Bearer person", True),
            ("DELETE", home + "/satellites/s", "Bearer person", True),
        ])

    def test_userinfo_sends_the_access_token_and_no_token_sends_nothing(self):
        self.assertEqual(self.client.account.userinfo("access")["sub"], "7")
        self.assertEqual(SEEN, [("GET", "/oauth2/userinfo", "Bearer access", False)])
        for call in (self.client.account.get, self.client.account.userinfo):
            with self.assertRaises(ZanAuthError) as caught:
                call("")
            self.assertEqual(caught.exception.code, "missing_credential")
        self.assertEqual(len(SEEN), 1)


if __name__ == "__main__":
    unittest.main()
