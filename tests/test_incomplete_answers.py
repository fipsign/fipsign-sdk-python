#!/usr/bin/env python3
"""
An answer that says success but does not carry what was asked for is never taken for a result.

Offline: no API key, no network, no tokens. A stub on localhost plays a wrong base_url or something in between that
answers {"success": true} on its own. Runs the synchronous client and, when httpx is installed, the asynchronous one.

Usage:  python tests/test_incomplete_answers.py        (also runs under pytest)
"""
import asyncio
import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fipsign import PQAuth, PQAuthError

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

STATE = {"answer": {}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = json.dumps(STATE["answer"]).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = reply


TOKEN = {"payload": base64.b64encode(b'{"x":1}').decode(), "signature": "AAAA", "algorithm": "ML-DSA-65", "issuedAt": 1}
PAYLOAD = {"sub": "user_123", "iat": 1, "exp": 2}

INCOMPLETE = {
    "only success": {"success": True},
    "no payload": {"success": True, "valid": True},
    "a null payload": {"success": True, "valid": True, "payload": None},
    "a payload that is text": {"success": True, "valid": True, "payload": "user_123"},
    "a payload that is a list": {"success": True, "valid": True, "payload": [PAYLOAD]},
    'no "valid"': {"success": True, "payload": PAYLOAD},
    '"valid": false': {"success": True, "valid": False, "payload": PAYLOAD},
    '"valid" as text': {"success": True, "valid": "true", "payload": PAYLOAD},
}

# name -> (call, the field the answer lacks)
CALLS = {
    "sign()": (lambda pq: pq.sign("u"), "token"),
    "sign_jwt()": (lambda pq: pq.sign_jwt("u"), "token"),
    "mandate.emit()": (lambda pq: pq.mandate.emit("a", "b", ["c"], 1, 60), "mandate"),
    "ca.issue()": (lambda pq: pq.ca.issue("s", "AAAA", 60), "certificate"),
    "revoke()": (lambda pq: pq.revoke(TOKEN), "message"),
    "revoke_subject()": (lambda pq: pq.revoke_subject("u"), "revokedAt"),
    "ca.revoke_cert()": (lambda pq: pq.ca.revoke_cert("cert_1"), "revokedAt"),
    "mandate.suspend()": (lambda pq: pq.mandate.suspend("m_1"), "status"),
    "mandate.resume()": (lambda pq: pq.mandate.resume("m_1"), "status"),
    "mandate.revoke()": (lambda pq: pq.mandate.revoke("m_1"), "status"),
    "mandate.narrow()": (lambda pq: pq.mandate.narrow("m_1", ["a"]), "status"),
    "mandate.void()": (lambda pq: pq.mandate.void("m_1", authorization_seq=2), "authorizationSeq"),
    "mandate.revoke_all()": (lambda pq: pq.mandate.revoke_all(agent_id="a"), "revokedAt"),
}

FAILED = []


def check(name, ok, got=None):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else f"\n        {got!r}"))
    if not ok:
        FAILED.append(name)


async def run(kind, pq, call):
    """verify() and the other calls, the same way for both clients."""
    print(f"\n{kind}: verify() without the token's data is \"not checked\"")
    for name, body in INCOMPLETE.items():
        STATE["answer"] = body
        r = await call(lambda: pq.verify(TOKEN))
        check(f"{kind}: {name}",
              r.valid is False and r.payload is None and r.failure == "unavailable" and "base_url" in r.error, r)

    STATE["answer"] = {"success": True, "valid": True, "payload": PAYLOAD}
    good = await call(lambda: pq.verify(TOKEN))
    check(f"{kind}: a complete answer is valid", good.valid is True and good.payload["sub"] == "user_123", good)

    STATE["answer"] = {"success": True}
    zes = await call(lambda: pq.zes.verify(TOKEN, {"a": 1}))
    check(f"{kind}: zes.verify() does not take it either", zes.valid is False and zes.dataMatches is False, zes)

    print(f"\n{kind}: an error, not an empty result and never \"done\"")
    for name, (make, field) in CALLS.items():
        STATE["answer"] = {"success": True}
        try:
            got = await call(lambda: make(pq))
            check(f'{kind}: {name} without "{field}"', False, got)
        except PQAuthError as err:
            check(f'{kind}: {name} without "{field}"',
                  err.code == "API_ERROR" and err.status == 200 and f'"{field}"' in err.message, err.message)

    # What the server answers when the token had already been revoked has no "revokedAt": still a success
    STATE["answer"] = {"success": True, "message": "Token was already revoked"}
    done = await call(lambda: pq.revoke(TOKEN))
    check(f"{kind}: revoke() of a token that was already revoked", done.message == "Token was already revoked", done)

    # JSON that is not an object used to escape as an AttributeError
    for body in ([], "ok", None):
        STATE["answer"] = body
        try:
            await call(lambda: pq.sign("u"))
            check(f"{kind}: a body that is {body!r}", False, "no error")
        except PQAuthError as err:
            check(f"{kind}: a body that is {body!r}", err.code == "API_ERROR", err.message)


def test_incomplete_answers():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    key = "pqa_" + "a" * 64
    FAILED.clear()

    async def both():
        async def plain(make):
            return make()

        await run("sync", PQAuth(key, base_url=base_url), plain)
        if AsyncPQAuth:
            async def awaited(make):
                return await make()

            async with AsyncPQAuth(key, base_url=base_url) as pq:
                await run("async", pq, awaited)
        else:
            print("\n(httpx is not installed: the asynchronous client was not tested)")

    asyncio.run(both())
    server.shutdown()
    assert not FAILED, FAILED


if __name__ == "__main__":
    try:
        test_incomplete_answers()
    except AssertionError:
        print(f"\n{len(FAILED)} failed")
        sys.exit(1)
    print("\nall passed")
