#!/usr/bin/env python3
"""
sign_jwt(), verify() and revoke() with a JWT string, and the Flask / FastAPI helpers.

Offline: no API key, no network, no tokens. A stub FIPSign on localhost records what it receives. Runs the synchronous
client, the asynchronous one when httpx is installed, and each middleware when its framework is installed.

Usage:  python tests/test_jwt.py        (also runs under pytest)
"""
import asyncio
import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import PQAuth, PQAuthError, PQToken, JwtSignResult

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

KEY = "pqa_" + "a" * 64
JWT = "aaa.bbb.ccc"
OBJECT = {"payload": "e30=", "signature": "AA==", "algorithm": "ML-DSA-65", "issuedAt": 1}
REQUESTS = []
META = {"algorithm": "ML-DSA-65", "standard": "NIST FIPS 204", "quantumResistant": True, "expiresIn": 600,
        "issuedFor": "user_1", "projectId": "proj_1", "tokenCost": 2, "source": "free",
        "format": "jwt", "issuer": "https://api.fipsign.dev/projects/proj_1"}
USAGE = {"freeRemaining": 1, "packRemaining": 0, "totalRemaining": 1, "month": "2026-12"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
        REQUESTS.append((self.path, body))
        if self.path == "/sign?format=jwt":
            answer = {"success": True, "token": JWT, "meta": META, "usage": USAGE}
        elif self.path == "/verify":
            answer = {"success": True, "valid": True, "payload": {"sub": "user_1"}}
        else:
            answer = {"success": True, "message": "Token revoked successfully"}
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def check(name, actual, expected):
    assert actual == expected, f"{name}: expected {expected!r}, got {actual!r}"
    print(f"PASS  {name}")


def sent():
    """What the stub received since the last call."""
    seen = list(REQUESTS)
    REQUESTS.clear()
    return seen


def check_sign(kind, result):
    check(f"{kind}: sign_jwt() returns the string", (type(result), result.token), (JwtSignResult, JWT))
    check(f"{kind}: with format and issuer", (result.meta.format, result.meta.issuer), ("jwt", META["issuer"]))
    check(f"{kind}: asked in the address, every field a claim", sent(),
          [("/sign?format=jwt", {"sub": "user_1", "aud": "x", "format": "mine", "expiresInSeconds": 600})])


def check_calls(kind):
    check(f"{kind}: verify() and revoke() send the string", sent(),
          [("/verify", {"token": JWT}), ("/revoke", {"token": JWT, "reason": "bye"})])


def run_sync(url):
    pq = PQAuth(KEY, base_url=url)
    sent()
    # "format" is a claim like any other: it must not change the call
    check_sign("sync", pq.sign_jwt("user_1", aud="x", format="mine", expires_in_seconds=600))
    check("sync: verify(str)", pq.verify(JWT).valid, True)
    pq.revoke(JWT, "bye")
    check_calls("sync")
    try:
        pq.sign_jwt("")
        check("sync: sign_jwt() without sub", "no error", "MISSING_SUB")
    except PQAuthError as exc:
        check("sync: sign_jwt() without sub", exc.code, "MISSING_SUB")
    pq.verify(PQToken(**OBJECT))
    check("sync: the other form is sent as before", sent(), [("/verify", {"token": OBJECT})])
    result = pq.verify(None)
    check("sync: not a token at all", (result.valid, result.failure, sent()), (False, "rejected", []))
    check("sync: and says what a token is", "PQToken returned by sign()" in result.error, True)
    check("sync: the dict of a token, as it arrives in JSON", pq.verify(dict(OBJECT)).valid, True)
    pq.revoke(dict(OBJECT), "bye")
    check("sync: the dict is sent as it is", sent(), [("/verify", {"token": OBJECT}), ("/revoke", {"token": OBJECT, "reason": "bye"})])
    try:
        pq.revoke(123)
        check("sync: revoke() of something else", "no error", "INVALID_ARGUMENT")
    except PQAuthError as exc:
        check("sync: revoke() of something else", (exc.code, sent()), ("INVALID_ARGUMENT", []))


def run_async(url):
    async def main():
        async with AsyncPQAuth(KEY, base_url=url) as pq:
            sent()
            check_sign("async", await pq.sign_jwt("user_1", aud="x", format="mine", expires_in_seconds=600))
            check("async: verify(str)", (await pq.verify(JWT)).valid, True)
            await pq.revoke(JWT, "bye")
            check_calls("async")
            check("async: the dict of a token", (await pq.verify(dict(OBJECT))).valid, True)
            await pq.revoke(dict(OBJECT))
            check("async: the dict is sent as it is", sent(), [("/verify", {"token": OBJECT}), ("/revoke", {"token": OBJECT})])
            result = await pq.verify(123)
            check("async: not a token at all", (result.valid, result.failure, sent()), (False, "rejected", []))
            try:
                await pq.revoke(None)
                check("async: revoke() of something else", "no error", "INVALID_ARGUMENT")
            except PQAuthError as exc:
                check("async: revoke() of something else", exc.code, "INVALID_ARGUMENT")

    asyncio.run(main())


HEADERS = [
    ("a JWT", f"Bearer {JWT}", 200, JWT),
    ("the object in base64, as before", "Bearer " + base64.b64encode(json.dumps(OBJECT).encode()).decode(), 200, OBJECT),
    ("not base64", "Bearer !!!", 401, None),
    ("base64 of a string", "Bearer " + base64.b64encode(b'"a.b.c"').decode(), 401, None),
]


def check_middleware(kind, url_of_app):
    for name, header, status, token in HEADERS:
        sent()
        answered = url_of_app(header)
        check(f"{kind}: Bearer {name}", (answered, sent()), (status, [("/verify", {"token": token})] if token else []))


def run_flask(url):
    try:
        from flask import Flask
    except ImportError:
        print("SKIP  flask is not installed")
        return
    from fipsign import flask_middleware

    app = Flask(__name__)

    @app.route("/")
    @flask_middleware(PQAuth(KEY, base_url=url))
    def index():
        return "ok"

    client = app.test_client()
    check_middleware("flask", lambda header: client.get("/", headers={"Authorization": header}).status_code)


def run_fastapi(url):
    try:
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient
    except ImportError:
        print("SKIP  fastapi is not installed")
        return
    from fipsign import fastapi_middleware

    app = FastAPI()
    require_auth = fastapi_middleware(PQAuth(KEY, base_url=url))

    @app.get("/")
    def index(user=Depends(require_auth)):
        return user

    client = TestClient(app)
    check_middleware("fastapi", lambda header: client.get("/", headers={"Authorization": header}).status_code)


def test_jwt():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        run_sync(url)
        if AsyncPQAuth:
            run_async(url)
        else:
            print("SKIP  httpx is not installed: the asynchronous client was not run")
        run_flask(url)
        run_fastapi(url)
    finally:
        server.shutdown()


if __name__ == "__main__":
    test_jwt()
