#!/usr/bin/env python3
"""
local_verify, check_revocations and require_agent_signature.

Offline: no API key, no network, no tokens. A stub FIPSign on localhost signs with real ML-DSA keys and answers
/public-key, /revocations, /revoke, /revoke-subject and /mandate/verify. Runs the synchronous client, the asynchronous
one when httpx is installed, and each middleware when its framework is installed.

Usage:  python tests/test_local_verify.py        (also runs under pytest)
"""
import asyncio
import base64
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey

from fipsign import PQAuth, PQAuthError, PQToken
from fipsign import local as local_module

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

KEY = "pqa_" + "a" * 64
PROJECT = "proj_1"
ALGORITHMS = {"ML-DSA-44": MLDSA44PrivateKey, "ML-DSA-65": MLDSA65PrivateKey, "ML-DSA-87": MLDSA87PrivateKey}


# ─── A clock that can be moved forward, for the SDK only ──────────────────────

class Clock:
    offset = 0.0
    _real = time.time

    def time(self):
        return Clock._real() + Clock.offset


local_module.time = Clock()


def now():
    return int(Clock().time())


def now_ms():
    return int(Clock().time() * 1000)


# ─── Tokens ───────────────────────────────────────────────────────────────────

class Signer:
    def __init__(self, algorithm="ML-DSA-65"):
        self.algorithm = algorithm
        self.private = ALGORITHMS[algorithm].generate()
        self.public = base64.b64encode(self.private.public_key().public_bytes_raw()).decode()


def b64(raw):
    return base64.b64encode(raw).decode()


def b64url(value):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def claims_of(extra):
    claims = {"sub": "user_1", "iat": now() - 1, "exp": now() + 3600, "_iss": PROJECT, "_iatms": now_ms() - 10}
    claims.update(extra)
    return {k: v for k, v in claims.items() if v is not None}


def token(signer, **extra):
    payload = b64(json.dumps(claims_of(extra)).encode())
    return PQToken(payload=payload, signature=b64(signer.private.sign(payload.encode())), algorithm=signer.algorithm,
                   issuedAt=now())


def jwt(signer, header=None, **extra):
    claims = claims_of(extra)
    claims.setdefault("iss", STUB.issuer)
    claims.pop("_iss", None)
    head = {"alg": signer.algorithm, "typ": "JWT"}
    head.update(header or {})
    text = "%s.%s" % (b64url(head), b64url(claims))
    return "%s.%s" % (text, b64url(signer.private.sign(text.encode())))


def forged(t):
    d = t.to_dict()
    raw = bytearray(base64.b64decode(d["signature"]))
    raw[0] ^= 1
    d["signature"] = b64(bytes(raw))
    return d


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


# ─── The stub FIPSign ─────────────────────────────────────────────────────────

class Stub:
    def reset(self, signer):
        self.signer = signer
        self.retired = []
        self.key_hits = 0
        self.asked = []                 # the queries of /revocations
        self.bodies = []                # the bodies of /mandate/verify
        self.tokens = {}                # tokenHash -> expiresAt
        self.subjects = {}              # subHash -> revokedBeforeMs
        self.page_size = 5000
        self.broken = None              # "/public-key" or "/revocations" answers with this (status, body, headers)
        self.broken_keys = None
        self.fail_second_page = False
        self.delay = 0.0
        self.granted_extra = {"agentSignatureVerified": True}

    def revoke(self, t):
        signature = t.split(".")[2] if isinstance(t, str) else (t.signature if isinstance(t, PQToken) else t["signature"])
        self.tokens[sha(signature)] = now() + 3600

    def revoke_subject(self, sub):
        self.subjects[sha(sub)] = now_ms()


STUB = Stub()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body, headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        time.sleep(STUB.delay)
        if url.path == "/public-key":
            STUB.key_hits += 1
            if STUB.broken_keys:
                return self.answer(*STUB.broken_keys)
            return self.answer(200, {
                "publicKey": STUB.signer.public, "retiredKeys": STUB.retired,
                "algorithm": STUB.signer.algorithm, "issuer": STUB.issuer,
            })
        if url.path != "/revocations":
            return self.answer(404, {"success": False, "error": "Not found"})
        STUB.asked.append("?" + url.query if url.query else "")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if STUB.broken:
            return self.answer(*STUB.broken)
        if STUB.fail_second_page and "cursor" in query:
            return self.answer(500, {"success": False, "error": "boom"})
        entries = [("t", h, e) for h, e in sorted(STUB.tokens.items())] + [("s", h, m) for h, m in sorted(STUB.subjects.items())]
        start = int(query.get("cursor", "0"))
        page = entries[start:start + STUB.page_size]
        more = start + STUB.page_size < len(entries)
        self.answer(200, {
            "success": True, "asOf": now_ms(),
            "tokens": [{"tokenHash": h, "expiresAt": e} for kind, h, e in page if kind == "t"],
            "subjects": [{"subHash": h, "revokedBeforeMs": m, "expiresAt": None} for kind, h, m in page if kind == "s"],
            "nextCursor": str(start + STUB.page_size) if more else None,
        })

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if self.path == "/revoke":
            STUB.revoke(body["token"])
            return self.answer(200, {"success": True, "message": "Token revoked successfully"})
        if self.path == "/revoke-subject":
            STUB.revoke_subject(body["sub"])
            return self.answer(200, {"success": True, "message": "ok", "revokedAt": now()})
        if self.path == "/mandate/verify":
            STUB.bodies.append(body)
            return self.answer(200, dict({"success": True, "result": "granted", "actionMatched": "a"}, **STUB.granted_extra))
        self.answer(404, {"success": False, "error": "Not found"})


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.daemon_threads = True
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % server.server_address[1]
STUB.issuer = "%s/projects/%s" % (BASE, PROJECT)

SIGNER = Signer()


def client(**options):
    options.setdefault("local_verify", True)
    options.setdefault("project_id", PROJECT)
    return PQAuth(KEY, base_url=BASE, **options)


def fresh(**options):
    Clock.offset = 0.0
    STUB.reset(options.pop("signer", SIGNER))
    return client(**options)


def outcome(pq, t):
    r = pq.verify(t)
    return "valid" if r.valid else r.failure


# ─── Tests ────────────────────────────────────────────────────────────────────

def test_both_forms_and_every_key_size():
    for algorithm in ALGORITHMS:
        signer = Signer(algorithm)
        pq = fresh(signer=signer)
        r = pq.verify(token(signer, role="admin"))
        assert r.valid and r.payload["role"] == "admin", (algorithm, r)
        assert outcome(pq, token(signer).to_dict()) == "valid"
        assert outcome(pq, jwt(signer)) == "valid"
        assert STUB.key_hits == 1, "one request for the keys, not one per token"


def test_what_is_refused():
    pq = fresh()
    good = token(SIGNER)
    assert outcome(pq, good) == "valid"
    sig = good.signature
    cases = {
        "a signature with a line break": dict(good.to_dict(), signature=sig[:40] + "\n" + sig[40:]),
        "payload that is not text": dict(good.to_dict(), payload=[good.payload]),
        "signature that is not text": dict(good.to_dict(), signature=[sig]),
        "a payload with a dot": dict(good.to_dict(), payload="a.b"),
        "an algorithm FIPSign does not use": dict(good.to_dict(), algorithm="none"),
        "a Mandate token": token(SIGNER, _mandate=True),
        "another project's token": token(SIGNER, _iss="proj_2"),
        "an expired token": token(SIGNER, exp=now() - 5),
        "a token without exp": token(SIGNER, exp=None),
        "a JWT of another issuer": jwt(SIGNER, iss="https://api.fipsign.dev/projects/proj_2"),
        "a JWT that asks for another algorithm": jwt(SIGNER, header={"alg": "none"}),
        "a JWT with crit": jwt(SIGNER, header={"crit": ["x"]}),
        "two parts": "aaa.bbb",
    }
    for name, t in cases.items():
        assert outcome(pq, t) == "rejected", (name, pq.verify(t))
    assert STUB.key_hits == 1, "none of these asks for the keys again"
    assert outcome(pq, object()) == "rejected"

    large = Signer("ML-DSA-87")          # its signatures end in "=="; those of ML-DSA-65 need no padding
    pq = fresh(signer=large)
    good = token(large)
    assert good.signature.endswith("==") and outcome(pq, good) == "valid"
    assert outcome(pq, dict(good.to_dict(), signature=good.signature[:-2])) == "rejected"


def test_forged_tokens_cannot_take_the_client_down():
    pq = fresh()
    real = token(SIGNER)
    assert outcome(pq, real) == "valid"
    assert {outcome(pq, forged(real)) for _ in range(300)} == {"rejected"}
    assert STUB.key_hits <= 2
    assert outcome(pq, real) == "valid"


def test_rotation():
    old, new = Signer(), Signer()
    pq = fresh(signer=old)
    before = token(old)
    assert outcome(pq, before) == "valid"
    STUB.signer, STUB.retired = new, [{"publicKey": old.public, "expiresAt": now() + 600}]
    after = token(new)
    assert outcome(pq, after) == "rejected", "less than 30 s after the last request, a new key is not asked for yet"
    Clock.offset += 31
    assert outcome(pq, after) == "valid"
    assert outcome(pq, before) == "valid"
    assert STUB.key_hits == 2
    Clock.offset += 700
    assert outcome(pq, before) == "rejected", "after the grace period, even if the server still lists it"
    assert outcome(pq, after) == "valid"


def test_keys_renewal_and_outages():
    pq = fresh()
    t = token(SIGNER, exp=now() + 90000)
    assert outcome(pq, t) == "valid"
    Clock.offset += 299
    assert outcome(pq, t) == "valid" and STUB.key_hits == 1
    Clock.offset += 2
    assert outcome(pq, t) == "valid" and STUB.key_hits == 2
    STUB.broken_keys = (500, {"success": False})
    Clock.offset += 301
    assert {outcome(pq, t) for _ in range(100)} == {"valid"} and STUB.key_hits == 3
    assert outcome(pq, forged(t)) == "unavailable", "it is not known that the token is bad"
    Clock.offset += 3600
    assert outcome(pq, t) == "unavailable", "keys older than 1 hour are not used"
    STUB.broken_keys = None
    assert outcome(pq, t) == "valid"

    pq = fresh()
    STUB.broken_keys = (429, {"success": False}, {"Retry-After": "7"})
    r = pq.verify(token(SIGNER))
    assert (r.valid, r.failure, r.retry_after) == (False, "rate_limited", 7)
    STUB.broken_keys = (200, {"success": True})
    assert outcome(pq, token(SIGNER)) == "unavailable"


def test_many_threads_share_one_request():
    pq = fresh(check_revocations=True)
    STUB.delay = 0.05
    t, results = token(SIGNER), []
    threads = [threading.Thread(target=lambda: results.append(outcome(pq, t))) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert set(results) == {"valid"} and STUB.key_hits == 1 and len(STUB.asked) == 1, (results, STUB.key_hits, STUB.asked)


def test_revoked_tokens_and_subjects():
    pq = fresh(check_revocations=True)
    one, two, third = token(SIGNER), token(SIGNER, sub="user_2"), jwt(SIGNER, sub="user_3")
    STUB.revoke(one)
    STUB.revoke(third)
    r = pq.verify(one)
    assert (r.valid, r.payload, r.error, r.failure) == (False, None, "Token has been revoked", "rejected")
    assert outcome(pq, third) == "rejected"
    assert outcome(pq, two) == "valid"
    assert len(STUB.asked) == 1
    assert outcome(client(), one) == "valid", "without check_revocations a revoked token passes"
    assert len(STUB.asked) == 1

    pq = fresh(check_revocations=True)
    before, before_jwt, bystander = token(SIGNER, sub="ana"), jwt(SIGNER, sub="ana"), token(SIGNER, sub="bob")
    STUB.revoke_subject("ana")
    time.sleep(0.02)
    afterwards = token(SIGNER, sub="ana", _iatms=now_ms())
    assert (outcome(pq, before), outcome(pq, before_jwt)) == ("rejected", "rejected")
    assert (outcome(pq, afterwards), outcome(pq, bystander)) == ("valid", "valid")
    assert outcome(pq, token(SIGNER, sub="ana", _iatms=None, iat=now() - 2)) == "rejected"


def test_when_the_list_is_asked_for():
    pq = fresh(check_revocations=True)
    t = token(SIGNER)
    assert outcome(pq, t) == "valid"
    STUB.revoke(t)
    Clock.offset += 59
    assert outcome(pq, t) == "valid" and len(STUB.asked) == 1
    Clock.offset += 2
    assert outcome(pq, t) == "rejected" and len(STUB.asked) == 2
    assert STUB.asked[1].startswith("?since=") and STUB.asked[1][7:].isdigit()
    STUB.tokens.clear()
    Clock.offset += 61
    assert outcome(pq, t) == "rejected", "a later answer without it does not bring it back"

    pq = fresh(check_revocations=True)
    mine, everywhere = token(SIGNER, sub="u1"), token(SIGNER, sub="u2")
    assert outcome(pq, mine) == "valid"
    pq.revoke(mine)
    assert outcome(pq, mine) == "rejected" and len(STUB.asked) == 2, "what this client revokes, at once"
    pq.revoke_subject("u2")
    assert outcome(pq, everywhere) == "rejected"

    pq = fresh(check_revocations=True)
    STUB.page_size = 2
    many = [token(SIGNER, sub="user_%d" % i) for i in range(5)]
    for t in many:
        STUB.revoke(t)
    STUB.revoke_subject("p5")
    assert outcome(pq, many[2]) == "rejected" and len(STUB.asked) == 3
    assert outcome(pq, token(SIGNER, sub="p5", _iatms=now_ms() - 1000)) == "rejected"

    pq = fresh(check_revocations=True)
    pq.preload_public_key()
    assert len(STUB.asked) == 1 and STUB.key_hits == 1
    assert outcome(pq, token(SIGNER)) == "valid" and len(STUB.asked) == 1


def test_when_the_list_cannot_be_had():
    for broken in ((500, {"success": False}), (403, {"success": False}), (200, {"success": True}), (200, b"<html>")):
        pq = fresh(check_revocations=True)
        STUB.broken = broken
        assert outcome(pq, token(SIGNER)) == "unavailable", broken
        STUB.broken = None
        assert outcome(pq, token(SIGNER)) == "valid", "and it recovers"

    pq = fresh(check_revocations=True)
    STUB.broken = (429, {"success": False}, {"Retry-After": "30"})
    r = pq.verify(token(SIGNER))
    assert (r.failure, r.retry_after) == ("rate_limited", 30)

    pq = fresh(check_revocations=True)
    STUB.page_size, STUB.fail_second_page = 1, True
    STUB.revoke(token(SIGNER, sub="a"))
    STUB.revoke(token(SIGNER, sub="b"))
    assert outcome(pq, token(SIGNER)) == "unavailable", "a first list that stops halfway is not used"

    pq = fresh(check_revocations=True)
    good, bad = token(SIGNER, exp=now() + 90000), token(SIGNER, sub="x", exp=now() + 90000)
    STUB.revoke(bad)
    assert outcome(pq, good) == "valid"
    STUB.broken = (500, {"success": False})
    Clock.offset += 120
    del STUB.asked[:]
    assert (outcome(pq, good), outcome(pq, bad)) == ("valid", "rejected"), "a failed renewal keeps the list it has"
    assert {outcome(pq, good) for _ in range(100)} == {"valid"} and len(STUB.asked) == 1, "without a request per token"
    Clock.offset += 3600
    assert outcome(pq, good) == "unavailable", "a list older than 1 hour is not used"

    pq = fresh(check_revocations=True, max_revocation_age_seconds=120)
    t = token(SIGNER)
    assert outcome(pq, t) == "valid"
    STUB.broken = (500, {"success": False})
    Clock.offset += 121
    assert outcome(pq, t) == "unavailable"


def code_of(make):
    try:
        make()
    except PQAuthError as exc:
        return exc.code
    except TypeError:
        return "TypeError"
    return "accepted"


def test_options():
    assert code_of(lambda: PQAuth(KEY, local_verify=True)) == "MISSING_PROJECT_ID"
    assert code_of(lambda: PQAuth(KEY, check_revocations="yes")) == "INVALID_ARGUMENT"
    assert code_of(lambda: PQAuth(KEY, max_revocation_age_seconds=30)) == "INVALID_ARGUMENT"
    assert code_of(lambda: PQAuth(KEY, check_revocation=True)) == "TypeError"
    assert code_of(lambda: PQAuth(KEY, local_verify=True, project_id=PROJECT, check_revocations=True,
                                  max_revocation_age_seconds=600)) == "accepted"


def test_required_agent_signature():
    pq = fresh()
    mandate = token(SIGNER)
    assert pq.mandate.verify(mandate, "a", 1).result == "granted" and "requireAgentSignature" not in STUB.bodies[-1]
    pq.mandate.verify(mandate, "a", 1, require_agent_signature=False)
    assert "requireAgentSignature" not in STUB.bodies[-1]
    r = pq.mandate.verify(mandate, "a", 1, require_agent_signature=True)
    assert r.result == "granted" and r.agentSignatureVerified is True and STUB.bodies[-1]["requireAgentSignature"] is True
    for extra in ({}, {"agentSignatureVerified": False}):
        STUB.granted_extra = extra
        r = pq.mandate.verify(mandate, "a", 1, require_agent_signature=True)
        assert (r.result, r.failure) == ("denied", "outcome_unknown"), r
    pq.mandate.verify(mandate, "a", 1, require_agent_signature="false")
    assert STUB.bodies[-1]["requireAgentSignature"] == "false", "not a bool: FIPSign refuses it"


def test_zes():
    from fipsign.utils import zes_hash
    pq = fresh(check_revocations=True)
    data = {"amount": 10}
    t = token(SIGNER, sub="zes:" + zes_hash(data), zes=True)
    r = pq.zes.verify(t, data)
    assert r.valid and r.dataMatches
    pq.revoke(t)
    r = pq.zes.verify(t, data)
    assert not r.valid and r.failure == "rejected"


def bearer(t):
    return "Bearer " + base64.b64encode(json.dumps(t.to_dict()).encode()).decode()


def test_flask_middleware():
    try:
        from flask import Flask
    except ImportError:
        return
    from fipsign import flask_middleware
    pq = fresh(check_revocations=True)
    app = Flask(__name__)

    @app.route("/me")
    @flask_middleware(pq)
    def me():
        return {"ok": True}

    web, t, j = app.test_client(), token(SIGNER), jwt(SIGNER)
    assert web.get("/me", headers={"Authorization": bearer(t)}).status_code == 200
    assert web.get("/me", headers={"Authorization": "Bearer " + j}).status_code == 200
    pq.revoke(t)
    assert web.get("/me", headers={"Authorization": bearer(t)}).status_code == 401
    STUB.broken = (500, {"success": False})
    Clock.offset += 3601
    assert web.get("/me", headers={"Authorization": bearer(token(SIGNER))}).status_code == 503


def test_fastapi_middleware():
    try:
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient
    except (ImportError, RuntimeError):
        return
    from fipsign import fastapi_middleware
    pq = fresh(check_revocations=True)
    app = FastAPI()

    @app.get("/me")
    def me(user=Depends(fastapi_middleware(pq))):
        return {"sub": user["sub"]}

    web, t = TestClient(app), token(SIGNER)
    assert web.get("/me", headers={"Authorization": bearer(t)}).json() == {"sub": "user_1"}
    pq.revoke_subject("user_1")
    assert web.get("/me", headers={"Authorization": bearer(t)}).status_code == 401


def test_async_client():
    if AsyncPQAuth is None:
        return

    async def run():
        async def verdict(pq, t):
            r = await pq.verify(t)
            return "valid" if r.valid else r.failure

        def make(**options):
            Clock.offset = 0.0
            return AsyncPQAuth(KEY, base_url=BASE, local_verify=True, project_id=PROJECT, **options)

        STUB.reset(SIGNER)
        async with make(check_revocations=True) as pq:
            t, j = token(SIGNER), jwt(SIGNER)
            STUB.delay = 0.02
            assert set(await asyncio.gather(*(verdict(pq, t) for _ in range(30)))) == {"valid"}
            assert STUB.key_hits == 1 and len(STUB.asked) == 1
            STUB.delay = 0.0
            assert await verdict(pq, j) == "valid"
            assert await verdict(pq, forged(t)) == "rejected"
            await pq.revoke(t)
            assert await verdict(pq, t) == "rejected"
            await pq.revoke_subject("user_1")
            assert await verdict(pq, j) == "rejected"
            assert (await pq.preload_public_key()) == SIGNER.public
            mandate = token(SIGNER)
            r = await pq.mandate.verify(mandate, "a", 1, require_agent_signature=True)
            assert r.result == "granted" and STUB.bodies[-1]["requireAgentSignature"] is True
            STUB.granted_extra = {}
            r = await pq.mandate.verify(mandate, "a", 1, require_agent_signature=True)
            assert (r.result, r.failure) == ("denied", "outcome_unknown")

        STUB.reset(SIGNER)
        STUB.broken = (500, {"success": False})
        async with make(check_revocations=True) as pq:
            STUB.delay = 0.02
            assert set(await asyncio.gather(*(verdict(pq, token(SIGNER)) for _ in range(20)))) == {"unavailable"}
            assert len(STUB.asked) == 1, "whoever waited gets the failure, without asking again"
            STUB.delay = 0.0
            STUB.broken = None
            assert await verdict(pq, token(SIGNER)) == "valid"

        new = Signer()
        STUB.reset(SIGNER)
        async with make() as pq:
            assert await verdict(pq, token(SIGNER)) == "valid"
            STUB.signer, STUB.retired = new, [{"publicKey": SIGNER.public, "expiresAt": now() + 600}]
            Clock.offset += 31
            assert await verdict(pq, token(new)) == "valid"
            assert STUB.key_hits == 2

    asyncio.run(run())


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in list(globals().items()) if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS  " + name)
        except Exception as exc:
            failed += 1
            print("FAIL  %s: %r" % (name, exc))
    print("\n%d passed, %d failed%s" % (len(tests) - failed, failed, "" if AsyncPQAuth else " (async not run: no httpx)"))
    sys.exit(1 if failed else 0)
