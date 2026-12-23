#!/usr/bin/env python3
"""
revoke_subject().

Offline: no API key, no network, no tokens. A stub FIPSign on localhost records what it receives. Runs the synchronous
client, and the asynchronous one when httpx is installed.

Usage:  python tests/test_revoke_subject.py        (also runs under pytest)
"""
import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import PQAuth, PQAuthError, RevokeSubjectResult

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

KEY = "pqa_" + "a" * 64
ANSWER = {"success": True, "message": "Every token of this subject issued until now is revoked",
          "sub": "user_123", "revokedAt": 1785690939, "note": "n"}
EXPECTED = RevokeSubjectResult(success=True, message=ANSWER["message"], sub="user_123", revokedAt=1785690939, note="n")
REFUSED = {"success": False, "error": "This API key (Verify only) is not allowed to call POST /revoke-subject.",
           "code": "key_scope"}
REQUESTS = []
STATUS = {"code": 200}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
        REQUESTS.append((self.path, self.headers["X-API-Key"], body))
        data = json.dumps(ANSWER if STATUS["code"] == 200 else REFUSED).encode()
        self.send_response(STATUS["code"])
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


def error_of(call):
    try:
        call()
    except PQAuthError as exc:
        return exc.code, exc.status
    return "no error"


def run(kind, revoke_subject):
    STATUS["code"] = 200
    check(f"{kind}: returns what the server answers", revoke_subject("user_123", "password changed"), EXPECTED)
    check(f"{kind}: POST /revoke-subject with sub and reason", sent(),
          [("/revoke-subject", KEY, {"sub": "user_123", "reason": "password changed"})])
    revoke_subject("user_123")
    check(f"{kind}: without a reason, none is sent", sent()[0][2], {"sub": "user_123"})
    check(f"{kind}: an empty sub is refused here", error_of(lambda: revoke_subject("")), ("MISSING_SUB", None))
    check(f"{kind}: and nothing is sent", sent(), [])
    STATUS["code"] = 403
    check(f"{kind}: a key without permission is an error with its status",
          error_of(lambda: revoke_subject("user_123"))[1], 403)
    check(f"{kind}: called once: it is not retried on its own", len(sent()), 1)


def test_revoke_subject():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        run("sync", PQAuth(KEY, base_url=url).revoke_subject)

        if AsyncPQAuth is None:
            print("SKIP  async client (httpx is not installed)")
            return

        def call(*args):
            async def go():
                async with AsyncPQAuth(KEY, base_url=url) as pq:
                    return await pq.revoke_subject(*args)
            return asyncio.run(go())

        run("async", call)
    finally:
        server.shutdown()


if __name__ == "__main__":
    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")
    try:
        test_revoke_subject()
    except AssertionError as exc:
        print(f"FAIL  {exc}")
        sys.exit(1)
