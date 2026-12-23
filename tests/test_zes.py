#!/usr/bin/env python3
"""
zes.sign() / zes.verify() - what gets hashed, the salt, and tokens signed before the salt existed.

Offline: no API key, no network, no tokens. A stub FIPSign on localhost signs nothing: it puts the claims
it receives in a token and gives them back on /verify. Runs the synchronous client and, when httpx is
installed, the asynchronous one.

Usage:  python tests/test_zes.py        (also runs under pytest)

zes_fixtures.json holds expected values computed independently of the SDK; the JavaScript SDK checks the same ones.
"""
import asyncio
import base64
import datetime
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import PQAuth, PQAuthError, PQToken

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

with open(os.path.join(HERE, "zes_fixtures.json"), encoding="utf-8") as handle:
    CASES = json.load(handle)["cases"]

RECORD = {"patient": "Jane Doe", "diagnosis": "confidential"}
KEY = "pqa_" + "a" * 64
REQUESTS = []


def encode(payload):
    return base64.b64encode(json.dumps(payload).encode()).decode()


def decode(text):
    return json.loads(base64.b64decode(text))


def token(payload):
    return PQToken(payload=encode(payload), signature="AAAA", algorithm="ML-DSA-65", issuedAt=1)


def jwt(payload):
    part = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return "eyJhbGciOiJNTC1EU0EtNjUifQ." + part + ".AAAA"


def claims_of(sent):
    """The claims of either form of token: the object of sign() or a JWT."""
    if isinstance(sent, str):
        part = sent.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    return decode(sent["payload"])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8")
        body = json.loads(raw)
        REQUESTS.append(raw)
        if self.path == "/sign":
            reply = {
                "success": True,
                "token": {"payload": encode(body), "signature": "AAAA", "algorithm": "ML-DSA-65", "issuedAt": 1},
                "meta": {"algorithm": "ML-DSA-65", "standard": "NIST FIPS 204", "quantumResistant": True, "expiresIn": 120,
                         "issuedFor": body["sub"], "projectId": "proj_1", "tokenCost": 2, "source": "free"},
                "usage": {"freeRemaining": 1, "packRemaining": 0, "totalRemaining": 1, "month": "2026-12"},
            }
        else:
            reply = {"success": True, "valid": True, "payload": claims_of(body["token"])}
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def expect(error_type, call, code=None):
    try:
        call()
    except error_type as error:
        assert code is None or error.code == code, error
        return
    raise AssertionError("expected %s" % (code or error_type.__name__))


def check(zes):
    """Everything, against one zes sub-client. ``zes`` has sign() and verify() that return their result."""
    # signs a salted hash, and the salt stays with the caller
    REQUESTS.clear()
    r = zes.sign(RECORD, expires_in_seconds=120)
    assert re.fullmatch("[0-9a-f]{64}", r.salt) and re.fullmatch("[0-9a-f]{64}", r.hash)
    assert decode(r.token.payload) == {"sub": "zes:" + r.hash, "zes": True, "zesAlg": "HMAC-SHA256", "expiresInSeconds": 120}
    assert zes.verify(r.token, RECORD, r.salt).dataMatches is True
    assert zes.verify(r.token, {"diagnosis": "confidential", "patient": "Jane Doe"}, r.salt).dataMatches is True
    assert zes.verify(r.token, dict(RECORD, diagnosis="other"), r.salt).dataMatches is False
    assert not any(r.salt in sent for sent in REQUESTS), "the salt was sent to the API"

    # the same data never gets the same hash twice
    again = zes.sign(RECORD)
    assert again.salt != r.salt and again.hash != r.hash

    # a salted token without its salt says so; a wrong salt is a mismatch
    for salt in (None, ""):
        expect(PQAuthError, lambda: zes.verify(r.token, RECORD, salt), "MISSING_SALT")
    for salt in ("0" * 64, "zz", r.salt.upper(), r.salt + "00", r.salt + "\n", 42):
        v = zes.verify(r.token, RECORD, salt)
        assert (v.valid, v.dataMatches) == (True, False), salt

    # an unsalted token (salted=False, or 0.16.0 and older) verifies without a salt
    u = zes.sign(RECORD, salted=False)
    assert u.salt is None and "zesAlg" not in decode(u.token.payload)
    assert zes.verify(u.token, RECORD).dataMatches is True
    assert zes.verify(u.token, RECORD, "0" * 64).dataMatches is True

    # gives the values of zes_fixtures.json
    for case in CASES:
        data = json.loads(case["json"])
        assert zes.sign(data, salted=False).hash == case["sha256"], case["name"]
        assert zes.verify(token({"sub": "zes:" + case["sha256"], "zes": True}), data).dataMatches, case["name"]
        salted = token({"sub": "zes:" + case["hmacSha256"], "zes": True, "zesAlg": "HMAC-SHA256"})
        assert zes.verify(salted, data, case["salt"]).dataMatches, case["name"]

    # an unknown algorithm matches nothing and says why
    v = zes.verify(token({"sub": "zes:" + "0" * 64, "zesAlg": "SHA-999"}), RECORD)
    assert (v.valid, v.dataMatches) == (True, False) and "SHA-999" in v.error

    # refuses data JSON cannot carry, before spending a call
    REQUESTS.clear()
    for value in (b"pay 10", {"r": {"admin"}}, datetime.date(2030, 1, 1), object(), {1: "a", "1": "b"}):
        expect(TypeError, lambda: zes.sign(value))
        expect(TypeError, lambda: zes.verify(token({"sub": "zes:x"}), value))
    assert REQUESTS == []


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def test_zes_sync():
    server, url = serve()
    try:
        check(PQAuth(KEY, base_url=url).zes)
        v = PQAuth(KEY, base_url="http://127.0.0.1:1").zes.verify(token({"sub": "zes:x", "zesAlg": "HMAC-SHA256"}), RECORD)
        assert (v.valid, v.dataMatches, v.failure) == (False, False, "unavailable")
    finally:
        server.shutdown()


def test_zes_async():
    if AsyncPQAuth is None:
        print("      (httpx not installed: asynchronous client skipped)")
        return
    server, url = serve()
    loop = asyncio.new_event_loop()
    try:
        client = AsyncPQAuth(KEY, base_url=url)

        class Blocking:
            def sign(self, *args, **kwargs):
                return loop.run_until_complete(client.zes.sign(*args, **kwargs))

            def verify(self, *args, **kwargs):
                return loop.run_until_complete(client.zes.verify(*args, **kwargs))

        check(Blocking())
    finally:
        loop.close()
        server.shutdown()


def check_middleware(name, log_in, zes):
    """``log_in(bearer)`` returns (status, body) of a route protected by the middleware."""
    def bearer(t):
        return t if isinstance(t, str) else encode(t.to_dict())

    refused = {
        "from zes.sign()": zes.sign(RECORD).token,
        "unsalted": zes.sign(RECORD, salted=False).token,
        "signed by hand, without zes": token({"sub": "zes:abc"}),
        "with zes: true and another sub": token({"sub": "user_123", "zes": True}),
        "as a JWT": jwt({"sub": "zes:abc", "zes": True}),
    }
    for case, t in refused.items():
        status, body = log_in(bearer(t))
        assert status == 401, "%s, %s: %s %s" % (name, case, status, body)
        assert "This is a zes token, not a login token. Check it with zes.verify()" in body.values(), (name, case, body)

    for payload in ({"sub": "user_123"}, {"sub": "amazes:7"}, {"sub": "user_123", "zes": False}, {"role": "admin"}, {"sub": 7}):
        for t in (token(payload), jwt(payload)):
            status, body = log_in(bearer(t))
            assert (status, body) == (200, payload), (name, payload, status, body)


def test_middleware_flask():
    try:
        from flask import Flask, g, jsonify
    except ImportError:
        print("      (flask not installed: its middleware was not run)")
        return
    from fipsign import flask_middleware

    server, url = serve()
    try:
        pq = PQAuth(KEY, base_url=url)
        app = Flask(__name__)

        @app.route("/")
        @flask_middleware(pq)
        def index():
            return jsonify(g.fipsign_user)

        client = app.test_client()

        def log_in(credential):
            response = client.get("/", headers={"Authorization": "Bearer " + credential})
            return response.status_code, response.get_json()

        check_middleware("flask", log_in, pq.zes)
    finally:
        server.shutdown()


def test_middleware_fastapi():
    try:
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient
    except ImportError:
        print("      (fastapi not installed: its middleware was not run)")
        return
    from fipsign import fastapi_middleware

    server, url = serve()
    try:
        pq = PQAuth(KEY, base_url=url)
        app = FastAPI()
        require_auth = fastapi_middleware(pq)

        @app.get("/")
        def index(user=Depends(require_auth)):
            return user

        client = TestClient(app)

        def log_in(credential):
            response = client.get("/", headers={"Authorization": "Bearer " + credential})
            return response.status_code, response.json()

        check_middleware("fastapi", log_in, pq.zes)
    finally:
        server.shutdown()


if __name__ == "__main__":
    failed = 0
    for test in (test_zes_sync, test_zes_async, test_middleware_flask, test_middleware_fastapi):
        try:
            test()
            print("PASS  " + test.__name__)
        except Exception:
            import traceback
            failed += 1
            print("FAIL  " + test.__name__)
            traceback.print_exc()
    sys.exit(1 if failed else 0)
