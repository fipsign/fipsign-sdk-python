#!/usr/bin/env python3
"""
Mandate budgets, retries, void and revoke_all: what the SDK sends and signs, what it reads back, and checking a
revocation offline.

Offline: no API key, no network, no tokens. A stub FIPSign on localhost answers the calls and records what was sent.
Runs the synchronous client and, when httpx is installed, the asynchronous one.

Usage:  python tests/test_mandate_v2.py        (also runs under pytest)
"""
import asyncio
import base64
import json
import os
import sys
import threading
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fipsign import (
    PQAuth,
    PQAuthError,
    PQToken,
    generate_agent_key_pair,
    public_key_fingerprint,
    sign_agent_call,
    verify_mandate_revocation,
)

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

SENT = []
REPLY = [200, {"success": True}]
PASSED = 0
FAILED = 0


def check(name, condition, why=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("PASS  " + name)
    else:
        FAILED += 1
        print("FAIL  " + name + "\n        " + str(why)[:500])


def same(name, got, expected):
    check(name, got == expected, "got %r" % (got,))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        text = self.rfile.read(length).decode("utf-8")
        SENT.append((self.command, self.path, json.loads(text) if text else None))
        status, body = REPLY
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = _answer


SERVER = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=SERVER.serve_forever, daemon=True).start()
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

KEY = "pqa_" + "a" * 64
BASE_URL = "http://127.0.0.1:%d" % SERVER.server_address[1]
TOKEN = PQToken(payload=base64.b64encode(b'{"sub":"mdt_1"}').decode(), signature="AAAA", algorithm="ML-DSA-65", issuedAt=1)


def reply(status, body):
    REPLY[0], REPLY[1] = status, body


def last():
    return SENT[-1]


class Sync:
    name = "sync"

    def __init__(self):
        self.pq = PQAuth(KEY, base_url=BASE_URL)

    def __call__(self, method, *args, **kwargs):
        return getattr(self.pq.mandate, method)(*args, **kwargs)

    def all(self, method, *args, **kwargs):
        return list(self(method, *args, **kwargs))


class Async:
    name = "async"

    def __call__(self, method, *args, **kwargs):
        async def go():
            async with AsyncPQAuth(KEY, base_url=BASE_URL) as pq:
                return await getattr(pq.mandate, method)(*args, **kwargs)
        return asyncio.run(go())

    def all(self, method, *args, **kwargs):
        async def go():
            async with AsyncPQAuth(KEY, base_url=BASE_URL) as pq:
                return [item async for item in getattr(pq.mandate, method)(*args, **kwargs)]
        return asyncio.run(go())


def error_of(fn):
    try:
        fn()
    except PQAuthError as exc:
        return exc
    return None


def run_client(call):
    tag = "[%s] " % call.name
    token = TOKEN.to_dict()

    # ── emit ──
    reply(200, {"success": True, "mandate": {
        "id": "mdt_1", "agentId": "payer", "issuedBy": "me", "scope": ["pay"], "budgetTotal": None, "expiresAt": 9,
        "status": "active", "token": token, "unit": "USDC", "decimals": 6, "limits": {"pay": {"maxCalls": 2}},
    }, "usage": {"freeRemaining": 1, "packRemaining": 0, "totalRemaining": 1, "month": "2026-12"}})
    emitted = call("emit", "payer", "me", ["pay"], None, 600, unit="USDC", decimals=6, limits={"pay": {"maxCalls": 2}})
    same(tag + "emit sends no limit as null, and unit, decimals, limits", last()[2], {
        "agentId": "payer", "issuedBy": "me", "scope": ["pay"], "budgetTotal": None, "expiresInSeconds": 600,
        "unit": "USDC", "decimals": 6, "limits": {"pay": {"maxCalls": 2}},
    })
    m = emitted.mandate
    same(tag + "and reads them back", (m.budgetTotal, m.unit, m.decimals, m.limits), (None, "USDC", 6, {"pay": {"maxCalls": 2}}))
    call("emit", "a", "me", ["pay"], 0, 600)
    same(tag + "an emit without them sends what it always sent", sorted(last()[2]),
         ["agentId", "budgetTotal", "expiresInSeconds", "issuedBy", "scope"])

    # ── verify ──
    reply(200, {"success": True, "result": "granted", "replayed": True, "authorizationSeq": 3, "budgetRemaining": "7.5",
                "actionBudgetRemaining": "2", "actionCallsRemaining": 1})
    r = call("verify", TOKEN, "pay", "12.50", resource="invoice-1", idempotency_key="k-1")
    same(tag + "verify sends the decimal cost, resource and idempotencyKey", last()[2],
         {"token": token, "action": "pay", "cost": "12.50", "resource": "invoice-1", "idempotencyKey": "k-1"})
    same(tag + "and reads what is left, the number and the replay",
         (r.replayed, r.authorizationSeq, r.budgetRemaining, r.actionBudgetRemaining, r.actionCallsRemaining),
         (True, 3, "7.5", "2", 1))

    reply(403, {"success": False, "result": "denied", "reason": "budget_exhausted",
                "mandateId": "mdt_1", "agentId": "payer", "issuedBy": "finance@acme.com"})
    r = call("verify", TOKEN, "pay", 2)
    same(tag + "says which mandate, agent and issuer", (r.mandateId, r.agentId, r.issuedBy), ("mdt_1", "payer", "finance@acme.com"))
    call("verify", TOKEN, "pay", 1)
    same(tag + "a verify without them sends what it always sent", last()[2], {"token": token, "action": "pay", "cost": 1})

    reply(403, {"result": "denied", "reason": "cost_over_limit", "maxPerCall": "5"})
    r = call("verify", TOKEN, "pay", "9")
    same(tag + "a denial carries its numbers", (r.reason, r.maxPerCall, r.failure, r.replayed), ("cost_over_limit", "5", "rejected", False))
    reply(409, {"success": False, "error": "used", "code": "idempotency_key_reused"})
    r = call("verify", TOKEN, "pay", 2, idempotency_key="k-1")
    same(tag + "a reused key is 'rejected', with its code", (r.failure, r.code), ("rejected", "idempotency_key_reused"))
    reply(409, {"success": False, "error": "wait", "code": "idempotency_in_progress"})
    r = call("verify", TOKEN, "pay", 2, idempotency_key="k-1")
    same(tag + "a key still in progress is 'unavailable', with its code", (r.failure, r.code), ("unavailable", "idempotency_in_progress"))

    for bad in (Decimal("1.5"), float("nan")):
        before = len(SENT)
        r = call("verify", TOKEN, "pay", bad)
        same(tag + "a cost that cannot be sent (%r) is 'rejected', not unknown, and nothing is sent" % (bad,),
             (r.result, r.failure, len(SENT) - before), ("denied", "rejected", 0))

    # ── narrow ──
    reply(200, {"success": True, "id": "mdt_1", "status": "active", "scope": ["pay"], "budgetTotal": "5",
                "limits": {"pay": {"maxPerCall": "1"}}})
    call("narrow", "mdt_1", ["read"])
    same(tag + "narrow with a list of actions", last(), ("PATCH", "/mandate/mdt_1", {"action": "narrow", "scope": ["read"]}))
    r = call("narrow", "mdt_1", budget_total="5", limits={"pay": {"maxPerCall": "1"}}, correlation_id="c")
    same(tag + "narrow with budget and limits", last()[2],
         {"action": "narrow", "budgetTotal": "5", "limits": {"pay": {"maxPerCall": "1"}}, "correlationId": "c"})
    same(tag + "and reads what is now in force", (r.budgetTotal, r.limits), ("5", {"pay": {"maxPerCall": "1"}}))

    # ── void ──
    reply(200, {"success": True, "mandateId": "mdt_1", "authorizationSeq": 3, "action": "pay", "cost": "2",
                "budgetRemaining": None, "alreadyVoided": True})
    r = call("void", "mdt_1", authorization_seq=3)
    same(tag + "void by authorization_seq", last(), ("POST", "/mandate/void", {"mandateId": "mdt_1", "authorizationSeq": 3}))
    same(tag + "and reads the answer", (r.cost, r.alreadyVoided, r.budgetRemaining), ("2", True, None))
    call("void", "mdt_1", idempotency_key="k-1", correlation_id="c")
    same(tag + "void by idempotency_key", last()[2], {"mandateId": "mdt_1", "idempotencyKey": "k-1", "correlationId": "c"})
    reply(404, {"success": False, "error": "no such authorization", "code": "authorization_not_found"})
    exc = error_of(lambda: call("void", "mdt_1", authorization_seq=9))
    check(tag + "void raises with the server code",
          exc is not None and exc.server_code == "authorization_not_found" and exc.status == 404, repr(exc))

    # ── revoke_all ──
    reply(200, {"success": True, "message": "done", "agentId": "bot", "revokedAt": 100, "note": "n", "receipt": {
        "signed": "s", "signature": "x", "algorithm": "ML-DSA-65", "keyFingerprint": "f"}})
    r = call("revoke_all", agent_id="bot", reason="leak")
    same(tag + "revoke_all by agent", last(), ("POST", "/mandate/revoke-all", {"agentId": "bot", "reason": "leak"}))
    same(tag + "and reads the answer", (r.agentId, r.issuedBy, r.revokedAt, r.receipt.signed), ("bot", None, 100, "s"))
    call("revoke_all", issued_by="alice")
    same(tag + "revoke_all by issuer", last()[2], {"issuedBy": "alice"})

    # ── list, events ──
    reply(200, {"success": True, "mandates": [], "count": 0, "nextCursor": None})
    call("list", limit=2, agent_id="a b", issued_by="x")
    same(tag + "list filters", last()[1], "/mandate?agentId=a+b&issuedBy=x&limit=2")
    call.all("list_all", agent_id="bot")
    same(tag + "list_all filters", last()[1], "/mandate?agentId=bot")
    call("list", status="suspended", agent_id="bot")
    same(tag + "list by status", last()[1], "/mandate?agentId=bot&status=suspended")
    call.all("list_all", status="active")
    same(tag + "list_all by status", last()[1], "/mandate?status=active")
    reply(200, {"success": True, "mandates": [{
        "id": "mdt_1", "agentId": "a", "issuedBy": "b", "scopeOriginal": ["pay"], "scopeCurrent": ["pay"],
        "budgetTotal": None, "budgetConsumed": "1.5", "budgetRemaining": None, "status": "expired", "issuedAt": 1,
        "expiresAt": 2, "expiresInSeconds": 0, "updatedAt": 1, "decimals": 6, "unit": "USDC",
        "consumedByAction": {"pay": "1.5"}, "callsByAction": {"pay": 1},
    }], "count": 1, "nextCursor": None})
    m = call("list").mandates[0]
    same(tag + "a mandate with decimals and no limit",
         (m.status, m.budgetTotal, m.budgetConsumed, m.consumedByAction, m.callsByAction, m.unit),
         ("expired", None, "1.5", {"pay": "1.5"}, {"pay": 1}, "USDC"))
    reply(200, {"success": True, "events": [], "count": 0, "nextCursor": None})
    call("query_events", resource="file 1")
    same(tag + "query_events by resource", last()[1], "/mandate/events?resource=file+1")
    call.all("query_events_all", resource="file 1")
    same(tag + "query_events_all by resource", last()[1], "/mandate/events?resource=file+1")


def run_agent_signature():
    pair = generate_agent_key_pair()

    def signed(**kwargs):
        sig = sign_agent_call("mdt_1", "pay", secret_key=pair.secretKey, algorithm=pair.algorithm, **kwargs)
        return json.loads(base64.b64decode(sig.payload))

    payload = signed(cost="12.50", resource=" invoice-1 ")
    same("the signature covers a decimal cost as written, and the resource",
         (payload["cost"], payload["resource"]), ("12.50", "invoice-1"))
    payload = signed(cost=3)
    check("it has no resource when the call names none", payload["cost"] == 3 and "resource" not in payload, payload)
    for bad in ({"cost": -1}, {"cost": 1.5}, {"cost": True}, {"cost": "-1"}, {"cost": "1e3"}, {"cost": ".5"},
                {"cost": "05"}, {"cost": "1\n"}, {"cost": "\u0661"}, {"cost": Decimal("1")}, {"cost": 1, "resource": " "}):
        exc = error_of(lambda bad=bad: signed(**bad))
        check("refuses %r" % (bad,), exc is not None and exc.code == "INVALID_ARGUMENT", repr(exc))

    # The mandate token says which variant the key of its agent is.
    def token_saying(**claims):
        payload = base64.b64encode(json.dumps({"sub": "mdt_1", "_mandate": True, **claims}).encode()).decode()
        return PQToken(payload=payload, signature="AA==", algorithm="ML-DSA-65", issuedAt=1)

    def outcome(mandate, secret_key, **kwargs):
        exc = error_of(lambda: sign_agent_call(mandate, "pay", 1, secret_key, **kwargs))
        return "signed" if exc is None else exc.code

    for algorithm in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        keys = generate_agent_key_pair(algorithm)
        token = token_saying(agentKeyAlgorithm=algorithm)
        same(algorithm + ": signs with the token and the key alone",
             sign_agent_call(token, "pay", 1, keys.secretKey).algorithm, algorithm)
        same(algorithm + ": repeating the variant of the token is fine", outcome(token, keys.secretKey, algorithm=algorithm), "signed")
        another = "ML-DSA-65" if algorithm == "ML-DSA-44" else "ML-DSA-44"
        same(algorithm + ": a variant that is not the one of the token is refused",
             outcome(token, keys.secretKey, algorithm=another), "INVALID_ARGUMENT")
    keys = generate_agent_key_pair("ML-DSA-87")
    same("a token that does not say it needs the algorithm", outcome(token_saying(), keys.secretKey), "INVALID_ARGUMENT")
    same("and takes it", outcome(token_saying(), keys.secretKey, algorithm="ML-DSA-87"), "signed")


def run_revocation():
    from cryptography.hazmat.primitives.asymmetric import mldsa

    def b64(data):
        return base64.b64encode(data).decode()

    project = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([7]) * 32)
    other = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes([8]) * 32)
    public_key = b64(project.public_key().public_bytes_raw())
    fingerprint = public_key_fingerprint(public_key)
    statement = json.dumps(
        {"v": 1, "kind": "mandate.revocation", "projectId": "proj_1", "by": "agentId", "value": "bot", "at": 100,
         "revokedBeforeMs": 100500},
        separators=(",", ":"), sort_keys=True,
    )
    receipt = {
        "signed": statement, "signature": b64(project.sign(("FIPSIGN-MANDATE-v1\n" + statement).encode())),
        "algorithm": "ML-DSA-65", "keyFingerprint": fingerprint,
    }
    good = verify_mandate_revocation(receipt, public_key=public_key, expect_agent_id="bot", expect_project_id="proj_1")
    same("a revocation receipt is valid with the project key",
         (good.valid, good.by, good.value, good.revokedAt, good.keyTrust), (True, "agentId", "bot", 100, "pinned"))
    check("and from the whole answer", verify_mandate_revocation(
        {"success": True, "receipt": receipt}, pin_fingerprint=fingerprint, keys=[public_key]).valid)
    for name, value, options in (
        ("an altered statement", {**receipt, "signed": statement.replace("bot", "cat")}, {"public_key": public_key}),
        ("another key", receipt, {"public_key": b64(other.public_key().public_bytes_raw())}),
        ("no key at all", receipt, {}),
        ("another agent expected", receipt, {"public_key": public_key, "expect_agent_id": "cat"}),
        ("an issuer expected", receipt, {"public_key": public_key, "expect_issued_by": "bot"}),
        ("not a receipt", "x", {"public_key": public_key}),
    ):
        result = verify_mandate_revocation(value, **options)
        check("is not valid: " + name, result.valid is False and len(result.problems) > 0, result)

    clients = [Sync()] + ([Async()] if AsyncPQAuth else [])
    reply(200, {"success": True, "keys": [{
        "fingerprint": fingerprint, "algorithm": "ML-DSA-65", "publicKey": public_key, "status": "current", "recordedAt": 1,
    }], "projectId": "proj_1", "count": 1})
    for call in clients:
        result = call("verify_revocation", receipt)
        same("[%s] mandate.verify_revocation() takes the keys FIPSign lists, and says so" % call.name,
             (result.valid, result.keyTrust, last()[1]), (True, "fipsign", "/public-keys"))


def main():
    global PASSED, FAILED
    PASSED = FAILED = 0
    run_client(Sync())
    if AsyncPQAuth:
        run_client(Async())
    else:
        print("SKIP  async client (httpx is not installed: pip install fipsign-sdk[async])")
    run_agent_signature()
    run_revocation()
    print("\n%d passed, %d failed" % (PASSED, FAILED))
    return 1 if FAILED else 0


def test_mandate_v2():     # for pytest
    assert main() == 0


if __name__ == "__main__":
    code = main()
    SERVER.shutdown()
    sys.exit(code)
