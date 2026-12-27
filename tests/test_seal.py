#!/usr/bin/env python3
"""
Document seals: what the SDK sends, what it makes of each answer, and checking a seal without FIPSign.

Offline: no API key, no network, no tokens. A stub FIPSign on localhost answers the calls and records what the SDK sent.
The seals in seal_fixtures.json were made by the FIPSign server code, one before and one after a key rotation.

Usage:  python tests/test_seal.py        (also runs under pytest)
"""
import asyncio
import base64
import hashlib
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import (
    AsyncPQAuth, PQAuth, PQAuthError, public_key_fingerprint, verify_seal, verify_seal_offline,
)

FX = json.loads(Path(HERE, "seal_fixtures.json").read_text("utf-8"))
DOC_A, DOC_B = base64.b64decode(FX["documentA"]), base64.b64decode(FX["documentB"])
SEAL_A, SEAL_B = FX["sealA"], FX["sealB"]
PIN_A, PIN_B = public_key_fingerprint(SEAL_A["publicKey"]), public_key_fingerprint(SEAL_B["publicKey"])
API_KEY = "pqa_" + "a" * 64


def sha512(data):
    return hashlib.sha512(data).hexdigest()


# ── A stub FIPSign ───────────────────────────────────────────────────────────

class Stub:
    def __init__(self):
        self.seen, self.status, self.body, self.headers = [], 200, {}, {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                stub.seen.append((self.command, self.path, self.headers.get("X-API-Key"), json.loads(raw) if raw else None))
                out = stub.body if isinstance(stub.body, str) else json.dumps(stub.body)
                self.send_response(stub.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out.encode())))
                for name, value in stub.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(out.encode())

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def reply(self, body, status=200, headers=None):
        self.seen, self.body, self.status, self.headers = [], body, status, headers or {}


STUB = Stub()


def raises(code, fn):
    try:
        fn()
    except PQAuthError as exc:
        assert exc.code == code, exc
        return exc
    raise AssertionError(f"expected PQAuthError {code}")


CREATED = {"success": True, "seal": SEAL_A, "sealId": "seal_1", "meta": {"tokenCost": 5}, "usage": {"freeRemaining": 1}}


# ── What is sent ─────────────────────────────────────────────────────────────

def test_create_sends_only_the_hash_and_the_reference():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    STUB.reply(CREATED, 201)
    made = pq.seal.create(DOC_A, reference="r")
    assert STUB.seen == [("POST", "/seal", API_KEY, {"hash": sha512(DOC_A), "reference": "r"})]
    assert made.seal == SEAL_A and made.meta.tokenCost == 5 and made.usage.freeRemaining == 1

    STUB.reply(CREATED, 201)
    pq.seal.create(sha512=sha512(DOC_A).upper())
    assert STUB.seen[0][3] == {"hash": sha512(DOC_A)}


def test_create_reads_a_path_in_pieces():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    big = os.urandom(3 * 1024 * 1024 + 5)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "big.bin")
        path.write_bytes(big)
        STUB.reply(CREATED, 201)
        pq.seal.create(path)
    assert STUB.seen[0][3] == {"hash": sha512(big)}


def test_create_refuses_what_is_not_a_document_without_calling():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    STUB.reply(CREATED, 201)
    for call in (
        lambda: pq.seal.create("contract.pdf"),
        lambda: pq.seal.create(),
        lambda: pq.seal.create(DOC_A, sha512=sha512(DOC_A)),
        lambda: pq.seal.create(sha512="abcd"),
        lambda: pq.seal.create({"a": 1}),
    ):
        raises("INVALID_ARGUMENT", call)
    assert STUB.seen == []


def test_create_errors():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    STUB.reply({"success": True})
    raises("API_ERROR", lambda: pq.seal.create(DOC_A))
    STUB.reply({"success": False, "error": "Token limit reached", "code": "token_quota_exhausted"}, 429)
    exc = raises("API_ERROR", lambda: pq.seal.create(DOC_A))
    assert (exc.server_code, exc.status) == ("token_quota_exhausted", 429)


def test_list_get_annul():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    row = {"sealId": "seal_1", "hash": "h", "reference": None, "sealedBy": "k", "sealedAt": 1, "annulledAt": None, "keyFingerprint": "f"}
    STUB.reply({"success": True, "seals": [row], "nextCursor": "1.seal_1"})
    listed = pq.seal.list()
    pq.seal.list(DOC_A, limit=5, cursor="1.seal_x")
    assert [seen[1] for seen in STUB.seen] == ["/seal", f"/seal?hash={sha512(DOC_A)}&limit=5&cursor=1.seal_x"]
    assert listed.seals[0].sealedBy == "k" and listed.nextCursor == "1.seal_1"

    STUB.reply({"success": True, "sealId": "seal_a/b", "annulledAt": 7, "seal": SEAL_A})
    assert pq.seal.get("seal_a/b").seal == SEAL_A
    assert pq.seal.annul("seal_a/b").annulledAt == 7
    assert [(seen[0], seen[1]) for seen in STUB.seen] == [("GET", "/seal/seal_a%2Fb"), ("POST", "/seal/seal_a%2Fb/annul")]


# ── Asking FIPSign ───────────────────────────────────────────────────────────

def test_verify_answers():
    STUB.reply({"success": True, "valid": True, "sealId": "seal_1", "sealedAt": 5})
    check = verify_seal(SEAL_A, DOC_A, base_url=STUB.url)
    assert STUB.seen == [("POST", "/seal/verify", None, {"seal": SEAL_A, "hash": sha512(DOC_A)})]   # no API key
    assert check.valid and check.sealedAt == 5 and check.failure is None

    pq = PQAuth(API_KEY, base_url=STUB.url)
    for reason in ("document_changed", "annulled", "not_on_record", "bad_signature"):
        STUB.reply({"success": True, "valid": False, "reason": reason})
        for check in (verify_seal(SEAL_A, DOC_A, base_url=STUB.url), pq.seal.verify(SEAL_A, DOC_A)):
            assert (check.valid, check.reason, check.failure) == (False, reason, "rejected")

    STUB.reply({"success": False, "error": "slow down"}, 429, {"Retry-After": "12"})
    check = verify_seal(SEAL_A, DOC_A, base_url=STUB.url)
    assert (check.valid, check.failure, check.retry_after, check.reason) == (False, "rate_limited", 12, None)

    for body, status in (({"success": False, "error": "x"}, 503), ("<html>", 200), ({"success": True}, 200)):
        STUB.reply(body, status)
        check = verify_seal(SEAL_A, DOC_A, base_url=STUB.url)
        assert (check.valid, check.failure, check.reason) == (False, "unavailable", None), (body, check)

    for check in (verify_seal(SEAL_A, DOC_A, base_url="http://127.0.0.1:1"),
                  PQAuth(API_KEY, base_url="http://127.0.0.1:1").seal.verify(SEAL_A, DOC_A)):
        assert (check.valid, check.failure) == (False, "unavailable")

    STUB.reply({"success": True, "valid": True})
    assert verify_seal({"hello": 1}, DOC_A, base_url=STUB.url).reason == "not_a_seal"
    assert STUB.seen == []


# ── Without FIPSign ──────────────────────────────────────────────────────────

def test_offline_real_seals():
    statement = json.loads(SEAL_A["signed"])
    check = verify_seal_offline(SEAL_A, DOC_A, pin_fingerprint=PIN_A)
    assert check.valid and check.sealId == statement["sealId"] and check.sealedAt == statement["at"]
    assert check.reference == statement["reference"] and check.reference   # accents and an emoji
    assert PIN_A != PIN_B
    assert verify_seal_offline(SEAL_A, DOC_A, pin_fingerprint=[PIN_A, PIN_B]).valid
    assert verify_seal_offline(SEAL_B, DOC_B, pin_fingerprint=[PIN_A, PIN_B]).valid


def test_offline_refusals():
    def reason(seal, document=DOC_A, pin=PIN_A):
        return verify_seal_offline(seal, document, pin_fingerprint=pin).reason

    flipped = ("B" if SEAL_A["signature"][0] == "A" else "A") + SEAL_A["signature"][1:]
    assert reason(SEAL_A, DOC_B) == "document_changed"
    assert reason(SEAL_B, DOC_B) == "untrusted_key"
    assert reason({**SEAL_A, "publicKey": SEAL_B["publicKey"]}, pin=[PIN_A, PIN_B]) == "untrusted_key"
    assert reason({**SEAL_A, "signed": SEAL_A["signed"].replace('"sealId":"seal_', '"sealId":"seam_')}) == "bad_signature"
    assert reason({**SEAL_A, "signature": flipped}) == "bad_signature"
    assert reason({**SEAL_A, "signature": "!!"}) == "bad_signature"
    assert reason({**SEAL_A, "algorithm": "none"}) == "bad_signature"
    assert reason({**SEAL_A, "signed": "x"}) == "not_a_seal"
    assert reason({**SEAL_A, "signed": '{"sub":"a"}'}) == "not_a_seal"
    assert reason({}) == "not_a_seal"
    for pin in (None, [], "abc"):
        raises("INVALID_ARGUMENT", lambda: verify_seal_offline(SEAL_A, DOC_A, pin_fingerprint=pin))


# ── Async client ─────────────────────────────────────────────────────────────

def test_async_client():
    async def run():
        async with AsyncPQAuth(API_KEY, base_url=STUB.url) as pq:
            STUB.reply(CREATED, 201)
            made = await pq.seal.create(DOC_A)
            assert made.sealId == "seal_1" and STUB.seen[0][3] == {"hash": sha512(DOC_A)}
            STUB.reply({"success": True, "valid": False, "reason": "annulled", "annulledAt": 3})
            check = await pq.seal.verify(SEAL_A, DOC_A)
            assert (check.reason, check.annulledAt, check.failure) == ("annulled", 3, "rejected")
            STUB.reply({"success": True, "seals": [], "nextCursor": None})
            assert (await pq.seal.list(sha512=sha512(DOC_A))).seals == []
            assert STUB.seen[0][1] == f"/seal?hash={sha512(DOC_A)}"
            STUB.reply({"success": True, "sealId": "seal_1", "annulledAt": 9, "seal": None})
            assert (await pq.seal.get("seal_1")).seal is None
            assert (await pq.seal.annul("seal_1")).annulledAt == 9
        async with AsyncPQAuth(API_KEY, base_url="http://127.0.0.1:1") as pq:
            assert (await pq.seal.verify(SEAL_A, DOC_A)).failure == "unavailable"

    asyncio.run(run())


if __name__ == "__main__":
    tests = [value for name, value in list(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print("PASS ", test.__name__)
    print(f"\n{len(tests)} passed")
