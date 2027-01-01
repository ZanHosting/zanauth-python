"""Checks that need no network: signatures, cookies, refusals, signed statements.

    python3 -m unittest discover -s tests
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import urllib.parse
import os
import re
import string
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography older than 47
    mldsa = None
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import zanauth
from zanauth import (
    Client, ConfigError, HttpError, PendingSignIn, TokenError, PrivateKey, Session, SessionError, SignedIn, SignedOut,
    UnsupportedAlgorithmError, generate_session_key, CallbackError, SignInOptions, start_from_initiate_login,
)
from zanauth._auth import ClientAuth, _sign
from zanauth._b64 import b64url_decode, b64url_encode
from zanauth._discovery import DiscoveryCache
from zanauth._http import _read_within
from zanauth._verify import verify

ISSUER = "https://auth.example.test"
NOW = 1_000_000
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
ED_L = (1 << 252) + 27742317777372353535851937790883648493
BOTH = (("cryptography", verify),)


def raw_public(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk_of(private) -> dict:
    public = private.public_key()
    if isinstance(private, ed25519.Ed25519PrivateKey):
        return {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(raw_public(public))}
    if isinstance(private, ec.EllipticCurvePrivateKey):
        n = public.public_numbers()
        return {"kty": "EC", "crv": "P-384", "x": b64url_encode(n.x.to_bytes(48, "big")), "y": b64url_encode(n.y.to_bytes(48, "big"))}
    if isinstance(private, rsa.RSAPrivateKey):
        n = public.public_numbers()
        return {"kty": "RSA", "n": b64url_encode(n.n.to_bytes(256, "big")), "e": b64url_encode(n.e.to_bytes(3, "big"))}
    return {"kty": "AKP", "pub": b64url_encode(public.public_bytes_raw())}


class Signatures(unittest.TestCase):
    data = b"header.payload"

    def refused(self, fn, alg, jwk, data, signature):
        """A refusal is False or a typed error, never True."""
        try:
            self.assertFalse(fn(alg, jwk, data, signature))
        except Exception as exc:
            self.assertEqual(type(exc).__module__, "zanauth.errors", repr(exc))

    def test_rfc8032_vector(self):
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"))}
        sig = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        for name, fn in BOTH:
            with self.subTest(name):
                self.assertTrue(fn("EdDSA", jwk, b"\x72", sig))
                s = int.from_bytes(sig[32:], "little")
                self.refused(fn, "EdDSA", jwk, b"\x72", sig[:32] + (s + ED_L).to_bytes(32, "little"))  # high s
                self.refused(fn, "EdDSA", jwk, b"\x72", sig[:32] + bytes(32))
                self.refused(fn, "EdDSA", jwk, b"\x73", sig)
                self.refused(fn, "EdDSA", {**jwk, "x": b64url_encode(b"\x02" + bytes(31))}, b"\x72", sig)

    def test_es384_bad_cases(self):
        key = ec.generate_private_key(ec.SECP384R1())
        jwk = jwk_of(key)
        sig = _sign("ES384", key, self.data)
        r, s = sig[:48], sig[48:]
        off_curve = {**jwk, "y": b64url_encode((int.from_bytes(b64url_decode(jwk["y"]), "big") ^ 1).to_bytes(48, "big"))}
        for name, fn in BOTH:
            with self.subTest(name):
                self.assertTrue(fn("ES384", jwk, self.data, sig))
                # (r, n - s) is as valid as (r, s) in JWS, whose signers do not normalize s.
                self.assertTrue(fn("ES384", jwk, self.data, r + (P384_N - int.from_bytes(s, "big")).to_bytes(48, "big")))
                for bad in (bytes(48) + s, r + bytes(48), bytes(96), r + P384_N.to_bytes(48, "big"),
                            P384_N.to_bytes(48, "big") + s, b"\xff" * 96, sig + b"\x00", sig[:-1]):
                    self.refused(fn, "ES384", jwk, self.data, bad)
                self.refused(fn, "ES384", off_curve, self.data, sig)

    def test_rs256_bad_encodings(self):
        key = rsa.generate_private_key(65537, 2048)
        jwk = jwk_of(key)
        private = key.private_numbers()
        n = private.public_numbers.n
        info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(self.data).digest()
        good = b"\x00\x01" + b"\xff" * (256 - len(info) - 3) + b"\x00" + info

        def raw_sign(block: bytes) -> bytes:
            return pow(int.from_bytes(block, "big"), private.d, n).to_bytes(256, "big")

        bad = {
            "extra data after the digest": b"\x00\x01" + b"\xff" * (256 - len(info) - 7) + b"\x00" + info + b"junk",
            "short padding": b"\x00\x01" + b"\xff" * 8 + b"\x00" + info + bytes(256 - len(info) - 11),
            "padding byte not ff": good[:5] + b"\xfe" + good[6:],
            "block type 2": b"\x00\x02" + good[2:],
        }
        self.assertEqual(raw_sign(good), key.sign(self.data, padding.PKCS1v15(), hashes.SHA256()))
        for name, fn in BOTH:
            with self.subTest(name):
                self.assertTrue(fn("RS256", jwk, self.data, raw_sign(good)))
                for why, block in bad.items():
                    with self.subTest(why):
                        self.assertEqual(len(block), 256)
                        self.refused(fn, "RS256", jwk, self.data, raw_sign(block))
                for signature in (bytes(256), n.to_bytes(256, "big"), raw_sign(good) + b"\x00"):
                    self.refused(fn, "RS256", jwk, self.data, signature)

    @unittest.skipIf(mldsa is None, "cryptography 47 or newer has ML-DSA")
    def test_mldsa(self):
        key = mldsa.MLDSA44PrivateKey.generate()
        self.assertTrue(verify("ML-DSA-44", jwk_of(key), self.data, key.sign(self.data)))
        self.assertFalse(verify("ML-DSA-44", jwk_of(key), self.data + b"!", key.sign(self.data)))


def client_with(key, alg: str, **kwargs) -> Client:
    client = Client(ISSUER, "app-1", clock=lambda: NOW, **kwargs)
    cache = client._discovery
    cache.document.value = {"issuer": ISSUER, "id_token_signing_alg_values_supported": ["EdDSA", "ES384", "RS256", "ML-DSA-44"],
                  "jwks_uri": ISSUER + "/jwks", "token_endpoint": ISSUER + "/oauth2/token"}
    cache.keys.value = {"k1": {**jwk_of(key), "kid": "k1", "alg": alg}}
    never = float("inf")
    cache.document.read_at = cache.document.tried_at = cache.keys.read_at = cache.keys.tried_at = never
    return client


def make_jwt(key, alg: str, typ: str | None = "at+jwt", head: dict | None = None, **claims) -> str:
    header = {"alg": alg, "kid": "k1", **({"typ": typ} if typ else {}), **(head or {})}
    payload = {"iss": ISSUER, "aud": "api", "sub": "u1", "iat": NOW, "exp": NOW + 60, **claims}
    head_b64, body_b64 = (b64url_encode(json.dumps(p).encode()) for p in (header, payload))
    signature = _sign(alg, key, f"{head_b64}.{body_b64}".encode())
    return f"{head_b64}.{body_b64}.{b64url_encode(signature)}"


class Tokens(unittest.TestCase):
    def setUp(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.client = client_with(self.key, "EdDSA")

    def code(self, token: str) -> str:
        result = self.client.request.authenticate({"Authorization": f"Bearer {token}"}, "api")
        return "ok" if isinstance(result, SignedIn) else result.code

    def test_key_cache_ages(self):
        clock = [0.0]
        served = [{"k1": {"kid": "k1"}}]
        cache = DiscoveryCache(ISSUER, now=lambda: clock[0])

        def read():
            if served[0] is None:
                raise HttpError("network_error", "down")
            return served[0]

        cache.keys._read = read
        self.assertTrue(cache.get_key("k1"))
        served[0] = {}  # ZanAuth removes the key
        clock[0] = 599
        self.assertTrue(cache.get_key("k1"))
        clock[0] = 600
        with self.assertRaises(TokenError):
            cache.get_key("k1")
        served[0] = {"k2": {"kid": "k2"}}
        clock[0] = 659
        with self.assertRaises(TokenError):
            cache.get_key("k2")  # once a minute
        clock[0] = 660
        self.assertTrue(cache.get_key("k2"))
        served[0] = None  # a failed read keeps the cached copy, and waits a minute to try again
        clock[0] = 2000
        self.assertTrue(cache.get_key("k2"))
        served[0] = {}
        clock[0] = 2059
        self.assertTrue(cache.get_key("k2"))
        clock[0] = 2060
        with self.assertRaises(TokenError):
            cache.get_key("k2")

    def test_kept_keys_end_a_day_after_the_last_good_read(self):
        clock = [0.0]
        served = [{"k1": {"kid": "k1"}}]
        cache = DiscoveryCache(ISSUER, now=lambda: clock[0])

        def read():
            if served[0] is None:
                raise HttpError("network_error", "down")
            return served[0]

        cache.keys._read = read
        self.assertTrue(cache.get_key("k1"))
        served[0] = None
        clock[0] = 86399
        self.assertTrue(cache.get_key("k1"))
        for at in (86400, 86401, 200000):  # at the end, between two tries, and later
            clock[0] = at
            with self.assertRaises(HttpError):
                cache.get_key("k1")
        served[0] = {"k1": {"kid": "k1"}}
        clock[0] = 200060
        self.assertTrue(cache.get_key("k1"))

    def test_a_value_no_header_carries_is_not_repeated(self):
        for bad in ("zk_SECRET\n", "zk_SECRET\r\nX: 1", "zk_SECRET\x00", "zk_SECRET\u2019"):
            client = Client(ISSUER, "app-1", api_url="http://localhost:1", api_token=lambda: bad)
            client.account._discovery.endpoint = lambda name: "http://localhost:1/u"
            for call in (client.api.galaxies.list, lambda: client.account.userinfo(bad)):
                with self.assertRaises(ConfigError) as caught:
                    call()
                self.assertNotIn("SECRET", str(caught.exception) + repr(caught.exception.__context__))

    def test_the_api_url_is_https(self):
        for bad in ("http://api.example.test", "ftp://localhost", "api.example.test", ""):
            with self.assertRaises(ConfigError):
                Client(ISSUER, "app-1", api_url=bad)
        for good in ("https://api.example.test", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:1"):
            Client(ISSUER, "app-1", api_url=good)

    def test_one_reader_others_served(self):
        clock = [0.0]
        cache = DiscoveryCache(ISSUER, now=lambda: clock[0])
        reading, finish = threading.Event(), threading.Event()

        def read():
            if clock[0]:
                reading.set()
                finish.wait(5)
            return {"at": clock[0]}

        cache.document._read = read
        self.assertEqual(cache.get_document(), {"at": 0.0})
        clock[0] = 600
        reader = threading.Thread(target=cache.get_document)
        reader.start()
        self.assertTrue(reading.wait(5))
        self.assertEqual(cache.get_document(), {"at": 0.0})  # served, not waiting
        finish.set()
        reader.join(5)
        self.assertEqual(cache.get_document(), {"at": 600})

    def test_failed_first_read_waits_a_minute(self):
        clock, calls = [0.0], []
        cache = DiscoveryCache(ISSUER, now=lambda: clock[0])

        def read():
            calls.append(clock[0])
            raise HttpError("network_error", "down")

        cache.document._read = read
        for at in (0, 59, 60):
            clock[0] = at
            with self.assertRaises(HttpError):
                cache.get_document()
        self.assertEqual(calls, [0, 60])

    def test_discovery_endpoints_are_https(self):
        good = {"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks"}
        for bad in ({"token_endpoint": "http://auth.example.test/t"}, {"jwks_uri": "http://localhost/jwks"},
                    {"za_account_endpoint": "/account"}):
            with patch("zanauth._discovery.request_json", return_value=({**good, **bad}, None)):
                with self.assertRaises(TokenError) as caught:
                    DiscoveryCache(ISSUER).get_document()
                self.assertEqual(caught.exception.code, "discovery_failed")
        local = "http://localhost:1234"
        with patch("zanauth._discovery.request_json", return_value=({"issuer": local, "jwks_uri": local + "/jwks"}, None)):
            DiscoveryCache(local).get_document()

    def test_slow_answer_ends(self):
        class Trickle:
            def read1(self, size):
                return b"x"

        with patch("zanauth._http.time.monotonic", side_effect=[0.0, 16.0]):
            with self.assertRaises(TimeoutError):
                _read_within(Trickle(), 15.0)

    def test_without_mldsa(self):
        jwk = jwk_of(self.key)
        token = make_jwt(self.key, "EdDSA")
        head, body, sig = token.split(".")
        hidden = {"cryptography.hazmat.primitives.asymmetric.mldsa": None}
        import cryptography.hazmat.primitives.asymmetric as asymmetric
        with patch.dict(sys.modules, hidden), patch.dict(asymmetric.__dict__):
            asymmetric.__dict__.pop("mldsa", None)
            self.assertTrue(verify("EdDSA", jwk, f"{head}.{body}".encode(), b64url_decode(sig)))
            with self.assertRaises(UnsupportedAlgorithmError):
                verify("ML-DSA-44", {"kty": "AKP", "pub": "AA"}, b"x", b"y")

    def test_refusals(self):
        good = make_jwt(self.key, "EdDSA")
        self.assertEqual(self.code(good), "ok")
        head, body, sig = good.split(".")
        none = b64url_encode(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())
        cases = {
            "invalid_issuer": make_jwt(self.key, "EdDSA", iss=ISSUER + "/"),
            "invalid_audience": make_jwt(self.key, "EdDSA", aud=["other"]),
            "token_expired": make_jwt(self.key, "EdDSA", exp=NOW),
            "token_not_yet_valid": make_jwt(self.key, "EdDSA", nbf=NOW + 31),
            "invalid_token_type": make_jwt(self.key, "EdDSA", typ="JWT"),
            "unknown_key_id": make_jwt(self.key, "EdDSA", head={"kid": "nope"}),
            "algorithm_not_allowed": f"{none}.{body}.{sig}",
            "invalid_signature": f"{head}.{body}.{b64url_encode(bytes(64))}",
        }
        for code, token in cases.items():
            with self.subTest(code):
                self.assertEqual(self.code(token), code)
        self.assertEqual(self.code(make_jwt(self.key, "EdDSA", nbf=NOW + 30)), "ok")
        self.assertEqual(self.client.request.authenticate({}, "api").code, "missing_credential")

    def test_a_token_with_crit_is_refused(self):
        for crit in (["x-unknown"], []):
            with self.subTest(crit=crit):
                self.assertEqual(self.code(make_jwt(self.key, "EdDSA", head={"crit": crit})), "invalid_token")
                identity = make_jwt(self.key, "EdDSA", typ="JWT", head={"crit": crit}, aud="app-1", nonce="n")
                with self.assertRaises(TokenError) as raised:
                    self.client.tokens.verify_id_token(identity, "n")
                self.assertEqual(raised.exception.code, "invalid_token")

    def test_a_token_without_sub_or_iat_is_refused(self):
        def without(claim: str, **how) -> str:
            head, body, _ = make_jwt(self.key, "EdDSA", **how).split(".")
            payload = json.loads(b64url_decode(body))
            del payload[claim]
            body = b64url_encode(json.dumps(payload).encode())
            return f"{head}.{body}.{b64url_encode(_sign('EdDSA', self.key, f'{head}.{body}'.encode()))}"

        id_token = {"typ": "JWT", "aud": "app-1", "nonce": "n"}
        for why, access, identity in (
            ("no sub", without("sub"), without("sub", **id_token)),
            ("empty sub", make_jwt(self.key, "EdDSA", sub=""), make_jwt(self.key, "EdDSA", sub="", **id_token)),
            ("no iat", without("iat"), without("iat", **id_token)),
        ):
            with self.subTest(why):
                self.assertEqual(self.code(access), "invalid_token")
                with self.assertRaises(TokenError) as raised:
                    self.client.tokens.verify_id_token(identity, "n")
                self.assertEqual(raised.exception.code, "invalid_token")

    def test_id_token(self):
        token = make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", nonce="n1")
        self.assertEqual(self.client.tokens.verify_id_token(token, "n1").subject, "u1")
        for bad, code in ((make_jwt(self.key, "EdDSA", aud="app-1", nonce="n1"), "invalid_token_type"),
                          (make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", nonce="n2"), "invalid_nonce")):
            with self.assertRaises(Exception) as caught:
                self.client.tokens.verify_id_token(bad, "n1")
            self.assertEqual(caught.exception.code, code)

    def test_id_token_rules(self):
        both = ["app-1", "other"]
        self.client.tokens.verify_id_token(make_jwt(self.key, "EdDSA", typ=None, aud=both, azp="app-1", nonce="n"), "n")
        for token, nonce, code in (
            (make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", nonce="n"), "", "invalid_config"),
            (make_jwt(self.key, "EdDSA", typ="at+jwt", aud="app-1", nonce="n"), "n", "invalid_token_type"),
            (make_jwt(self.key, "EdDSA", typ="JWT", aud=both, nonce="n"), "n", "invalid_audience"),
            (make_jwt(self.key, "EdDSA", typ="JWT", aud=both, azp="other", nonce="n"), "n", "invalid_audience"),
        ):
            with self.subTest(code), self.assertRaises(Exception) as caught:
                self.client.tokens.verify_id_token(token, nonce)
            self.assertEqual(caught.exception.code, code)

    def test_refresh_keeps_the_subject(self):
        session = Session(access_token="a", access_token_expires_at=NOW, refresh_token="r1", subject="u1", issuer=ISSUER, expires_at=NOW + 600)
        answer = {"access_token": "b", "expires_in": 60, "za_session_exp": NOW + 700, "refresh_token": "r2"}
        for subject, ok in (("u1", True), ("u2", False)):
            answer["id_token"] = make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", sub=subject)
            with patch("zanauth.session.request_tokens", return_value=dict(answer)):
                if ok:
                    self.assertEqual(self.client.session.refresh(session).refresh_token, "r2")
                else:
                    with self.assertRaises(SessionError) as caught:
                        self.client.session.refresh(session)
                    self.assertEqual(caught.exception.code, "subject_mismatch")
        answer["id_token"] = make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1")
        unknown = Session(access_token="a", access_token_expires_at=NOW, refresh_token="r1", subject="", issuer="", expires_at=NOW + 600)
        with patch("zanauth.session.request_tokens", return_value=dict(answer)):
            with self.assertRaises(SessionError) as caught:
                self.client.session.refresh(unknown)
        self.assertEqual(caught.exception.code, "subject_mismatch")
        del answer["id_token"]
        with patch("zanauth.session.request_tokens", return_value=answer):
            fresh = self.client.session.refresh(session)
        self.assertEqual((fresh.subject, fresh.issuer, fresh.claims, fresh.expires_at), ("u1", ISSUER, None, NOW + 700))
        del answer["za_session_exp"]
        with patch("zanauth.session.request_tokens", return_value=answer):
            self.assertEqual(self.client.session.refresh(session).expires_at, NOW + 600)

    def test_a_public_apps_session_keeps_the_id_token_for_sign_out(self):
        first = make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", jti="first")
        second = make_jwt(self.key, "EdDSA", typ="JWT", aud="app-1", jti="second")
        session = Session(access_token="a", access_token_expires_at=NOW, refresh_token="r1", subject="u1", issuer=ISSUER, expires_at=NOW + 600, id_token=first)
        answer = {"access_token": "b", "expires_in": 60, "za_session_exp": NOW + 700, "refresh_token": "r2"}
        with patch("zanauth.session.request_tokens", return_value={**answer, "id_token": second}):
            self.assertEqual(self.client.session.refresh(session).id_token, second)
        with patch("zanauth.session.request_tokens", return_value=dict(answer)):
            self.assertEqual(self.client.session.refresh(session).id_token, first)
        confidential = client_with(self.key, "EdDSA", credential="secret")
        with patch("zanauth.session.request_tokens", return_value={**answer, "id_token": second}):
            self.assertIsNone(confidential.session.refresh(session).id_token)
        key = generate_session_key()
        opened = self.client.session.open(self.client.session.seal(session, key).cookies, key)
        self.assertIsNone(opened.id_token)
        self.client._discovery.document.value["end_session_endpoint"] = ISSUER + "/logout"
        url = self.client.sign_out.url(session, "https://app.test/")
        self.assertEqual(
            urllib.parse.parse_qs(urllib.parse.urlsplit(url).query),
            {"client_id": ["app-1"], "post_logout_redirect_uri": ["https://app.test/"], "id_token_hint": [first]},
        )
        self.assertNotIn("id_token_hint", self.client.sign_out.url(opened))
        elsewhere = Session(access_token="a", access_token_expires_at=NOW, refresh_token="r1", subject="u1", issuer="https://auth.other.test", expires_at=NOW + 600, id_token=first)
        self.assertNotIn("id_token_hint", self.client.sign_out.url(elsewhere))

    def test_session_in_two_cookies(self):
        key = generate_session_key()
        # An access token the size of an ML-DSA one.
        session = Session(access_token="a" * 4500, access_token_expires_at=NOW + 60, refresh_token="r1", subject="u1", issuer=ISSUER, expires_at=NOW + 600)
        sealed = self.client.session.seal(session, key)
        self.assertEqual((list(sealed.cookies), sealed.clear), (["za_session", "za_session.1"], ()))
        self.assertEqual(len(sealed.cookies["za_session"]), 3800)
        self.assertEqual(self.client.session.open(sealed.cookies, key), session)
        with self.assertRaises(SessionError):
            self.client.session.open({"za_session": sealed.cookies["za_session"]}, key)
        header = "; ".join(f"{n}={v}" for n, v in sealed.cookies.items())
        result = self.client.request.authenticate({"Cookie": header}, "api", session_keys=key)
        self.assertEqual(result.code, "token_malformed")  # joined and opened; "aaa" is no JWT

    def test_two_cookies_sealed_by_javascript(self):
        # Made by the JavaScript SDK with the key of 32 bytes of 7.
        with open(os.path.join(os.path.dirname(__file__), "js_two_cookies.json")) as file:
            sealed = json.load(file)
        session = self.client.session.open(sealed["cookies"], bytes([7]) * 32)
        self.assertEqual(list(sealed["cookies"]), ["za_session", "za_session.1"])
        self.assertEqual(session, Session(access_token="a" * 3000, access_token_expires_at=1, refresh_token="r", subject="u1", issuer="https://x.test", expires_at=4000000000))
        self.assertIsNone(session.claims)

    def test_session_without_id_token(self):
        key = generate_session_key()
        session = Session(access_token="a", access_token_expires_at=NOW, refresh_token="r1", subject="", issuer="", expires_at=NOW + 600)
        value = self.client.session.seal(session, key).cookies
        self.assertNotIn("sub", self.client.session._unseal(value, key, "za_session"))
        self.assertEqual(self.client.session.open(value, key), session)

    def test_session_too_large_is_refused(self):
        with self.assertRaises(SessionError) as caught:
            self.client.session.seal(Session(access_token="a" * 6000, access_token_expires_at=NOW, refresh_token=None, subject="u1", issuer=ISSUER, expires_at=NOW + 600), generate_session_key())
        self.assertEqual(caught.exception.code, "invalid_config")

    def test_sign_out_sends_client_id_only(self):
        self.client._discovery.document.value["end_session_endpoint"] = ISSUER + "/logout"
        session = Session(access_token="a", access_token_expires_at=NOW, refresh_token=None, subject="u1", issuer=ISSUER, expires_at=NOW + 600)
        self.assertEqual(self.client.sign_out.url(session), ISSUER + "/logout?client_id=app-1")

    def test_session_cookie(self):
        session = Session(access_token=make_jwt(self.key, "EdDSA"), access_token_expires_at=NOW + 60, refresh_token="r1", subject="u1", issuer=ISSUER, expires_at=NOW + 600)
        old, new = generate_session_key(), generate_session_key()
        sealed = self.client.session.seal(session, old)
        self.assertEqual(sealed.clear, ("za_session.1",))
        value = sealed.cookies["za_session"]
        self.assertEqual(self.client.session.open(value, [new, old]), session)
        # The stored names are shared by all the SDKs, whatever the public fields are called.
        self.assertEqual(sorted(self.client.session._unseal(value, old, "za_session")),
                         ["access_token", "access_token_ends", "ends", "iss", "refresh_token", "sub"])
        for args, name in (((value, new), "za_session"), ((value, old), "za_pending"), ((value[:-2] + "AA", old), "za_session")):
            with self.assertRaises(SessionError):
                self.client.session.open(*args, cookie_name=name)
        request = {"Cookie": f"a=b; za_session={value}"}
        self.assertIsInstance(self.client.request.authenticate(request, "api", session_keys=old), SignedIn)
        self.assertIsInstance(self.client.request.authenticate(request, "api"), SignedOut)
        ended = self.client.session.seal(Session(access_token="a", access_token_expires_at=1, refresh_token=None, subject="", issuer="", expires_at=NOW), old).cookies["za_session"]
        with self.assertRaises(SessionError) as caught:
            self.client.session.open(ended, old)
        self.assertEqual(caught.exception.code, "token_expired")
        late = PendingSignIn(state="s", nonce="n", code_verifier="v", redirect_uri="http://localhost/cb", expires_at=NOW)
        with self.assertRaises(SessionError) as caught:
            self.client.session.open_pending(self.client.session.seal(late, old).cookies, old)
        self.assertEqual(caught.exception.code, "pending_expired")
        pending = PendingSignIn(state="s", nonce="n", code_verifier="v", redirect_uri="http://localhost/cb", expires_at=NOW + 600)
        sealed_pending = self.client.session.seal(pending, old).cookies
        self.assertEqual(self.client.session.open_pending(sealed_pending, old), pending)
        self.assertEqual(sorted(self.client.session._unseal(sealed_pending, old, "za_pending")),
                         ["code_verifier", "ends", "nonce", "redirect_uri", "state"])

    def test_signed_statement(self):
        for alg, key in (("EdDSA", self.key), ("ES384", ec.generate_private_key(ec.SECP384R1())),
                         ("RS256", rsa.generate_private_key(65537, 2048)),
                         *((("ML-DSA-44", mldsa.MLDSA44PrivateKey.generate()),) if mldsa else ())):
            with self.subTest(alg):
                pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                form: dict[str, str] = {}
                headers = ClientAuth("app-1", PrivateKey(pem, alg, "k9"), lambda: NOW).apply(ISSUER + "/oauth2/token", form)
                self.assertEqual(headers, {})
                head, body, sig = form["client_assertion"].split(".")
                self.assertTrue(verify(alg, jwk_of(key), f"{head}.{body}".encode(), b64url_decode(sig)))
                self.assertEqual(json.loads(b64url_decode(body))["aud"], ISSUER + "/oauth2/token")
        with self.assertRaises(ConfigError):
            ClientAuth("a", PrivateKey(self.key, "ES384")).apply("x", {})

    def test_issuer_must_be_https(self):
        with self.assertRaises(ConfigError):
            Client("http://auth.example.test", "a")
        Client("http://localhost:1234", "a")


class DataTypes(unittest.TestCase):
    def test_public_data_is_made_by_field_names(self):
        # So that a type can take a new field, with a default, without breaking a caller.
        for name in ("AccessToken", "Claims", "IncomingRequest", "Introspection", "PendingSignIn", "SealedCookies",
                     "Session", "SignedIn", "SignedOut", "SignInOptions", "SignInStart"):
            with self.subTest(name):
                fields = dataclasses.fields(getattr(zanauth, name))
                self.assertTrue(all(field.kw_only for field in fields))


class InitiateLogin(unittest.TestCase):
    def setUp(self):
        self.client = Client(ISSUER, "app-1")
        self.clients = {ISSUER: self.client}
        document = {"authorization_endpoint": ISSUER + "/authorize"}
        self.read = patch.object(DiscoveryCache, "get_document", autospec=True, return_value=document)
        self.discovery = self.read.start()
        self.addCleanup(self.read.stop)

    def test_default_scopes_and_extra_parameters(self):
        started = self.client.sign_in.start("https://app.test/cb", SignInOptions(extra_parameters={"max_age": "0"}))
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(started.url).query)
        self.assertEqual((query["scope"], query["max_age"]), (["openid profile email"], ["0"]))

    def test_extra_parameters_may_not_name_what_the_sdk_sets(self):
        # Everything the SDK puts on the address, with every option given.
        options = SignInOptions(prompt="login", login_hint="a", ui_locales="sv", resource="urn:api")
        started = self.client.sign_in.start("https://app.test/cb", options)
        names = urllib.parse.parse_qs(urllib.parse.urlsplit(started.url).query)
        self.assertEqual(len(names), 12)
        for name in names:
            extra = SignInOptions(extra_parameters={name: "x"})
            for start in (
                lambda: self.client.sign_in.start("https://app.test/cb", extra),
                lambda: start_from_initiate_login(ISSUER, "a", self.clients.get, "https://app.test/cb", extra),
            ):
                with self.subTest(name), self.assertRaises(ConfigError) as raised:
                    start()
                self.assertEqual(raised.exception.code, "invalid_config")
                self.assertIn(f"'{name}'", raised.exception.message)

    def test_an_api_is_asked_for_as_its_resource(self):
        started = self.client.sign_in.start("https://app.test/cb", SignInOptions(resource="urn:api"))
        self.assertIn("resource=urn%3Aapi", started.url)
        self.assertNotIn("audience=", started.url)

    def test_known_issuer_starts_with_the_hint(self):
        options = SignInOptions(scopes=("openid",))
        for iss in (ISSUER, ISSUER + "/"):
            started = start_from_initiate_login(iss, "a@b.test", self.clients.get, "https://app.test/cb", options)
            self.assertTrue(started.url.startswith(ISSUER + "/authorize?"))
            self.assertIn("login_hint=a%40b.test", started.url)
            self.assertIn("state=" + started.pending.state, started.url)
            self.assertIn("code_challenge_method=S256", started.url)
        self.assertIsNone(options.login_hint)
        self.assertNotIn("login_hint", start_from_initiate_login(ISSUER, None, self.clients.get, "https://app.test/cb").url)
        # A map keyed with the slash is found too.
        start_from_initiate_login(ISSUER, "a", {ISSUER + "/": self.client}.get, "https://app.test/cb")

    def test_other_issuers_are_refused_without_a_request(self):
        sloppy = lambda _: self.client  # even a lookup that answers anything
        for iss in (None, "", "/", ISSUER + "//", ISSUER + "/x", ISSUER.upper(), ISSUER[:-1], "https://auth.example.test.evil.test",
                    "__class__", [ISSUER]):
            for lookup in (self.clients.get, sloppy):
                with self.subTest(iss=iss), self.assertRaises(CallbackError) as raised:
                    start_from_initiate_login(iss, "a", lookup, "https://app.test/cb")
                self.assertEqual(raised.exception.code, "unknown_issuer")
        self.discovery.assert_not_called()


def another_spelling(part: str) -> str:
    """The same bytes, with a bit set in the last character that no byte takes."""
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    return part[:-1] + alphabet[alphabet.index(part[-1]) ^ 1]


class BrokenTokens(unittest.TestCase):
    """broken-tokens.json, the list all seven SDKs refuse with the same codes."""

    def test_every_one_is_refused(self):
        key = ed25519.Ed25519PrivateKey.generate()
        client = client_with(key, "EdDSA")
        cookie_key = generate_session_key()
        access = make_jwt(key, "EdDSA")
        identity = make_jwt(key, "EdDSA", typ=None, aud="app-1", nonce="nonce")

        def filled(text: str, source: str) -> str:
            real = dict(zip("HPS", source.split(".")))

            def part(found: re.Match) -> str:
                if found[0] == "{A}":
                    return "a" * 20000
                value, cut = real[found[1]], found[2]
                if not cut:
                    return value
                if cut == "!":
                    return another_spelling(value)
                if cut[0] == "~":
                    return value[-int(cut[1:]) :]
                return value[:8] if cut == "8" else value[: int(cut)]

            return re.sub(r"\{A\}|\{([HPS])(-\d+|~\d+|8|!)?\}", part, text)

        with open(os.path.join(os.path.dirname(__file__), "broken-tokens.json"), encoding="utf-8") as list_file:
            entries = json.load(list_file)
        for entry in entries:
            with self.subTest(entry["name"]):
                header = b64url_encode(entry.get("header", "").replace("{alg}", "EdDSA").encode())
                template = entry["token"].replace("{header}", header)
                template = template.replace("{header!}", another_spelling(header) if header else "")
                token = filled(template, access)
                result = client.request.authenticate({"Authorization": f"Bearer {token}"}, "api")
                self.assertIsInstance(result, SignedOut)
                self.assertIn(result.code, entry["code"])
                with self.assertRaises(zanauth.ZanAuthError) as refused:
                    client.tokens.verify_id_token(filled(template, identity), "nonce")
                self.assertIn(refused.exception.code, entry.get("id_code", entry["code"]))
                half = len(token) // 2
                for name, opened in (("za_session", client.session.open), ("za_pending", client.session.open_pending)):
                    for cookies in ({name: token}, {name: token[:half], f"{name}.1": token[half:]}):
                        with self.assertRaises(SessionError) as refused:
                            opened(cookies, cookie_key)
                        self.assertEqual(refused.exception.code, "invalid_session")


if __name__ == "__main__":
    unittest.main()
