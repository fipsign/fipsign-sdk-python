#!/usr/bin/env python3
"""
Batch seals: many records under one seal, each provable on its own.

Offline: no API key, no network, no tokens. The batch in batch_fixtures.json was sealed by the FIPSign server code; the
same file is checked by the JS SDK, so both must compute the same bytes.

Usage:  python tests/test_batch_seal.py        (also runs under pytest)
"""
import asyncio
import base64
import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import AsyncPQAuth, PQAuth, PQAuthError, batch_proof, verify_proof_offline

FX = json.loads(Path(HERE, "batch_fixtures.json").read_text("utf-8"))
RECORDS = [r["text"] if "text" in r else base64.b64decode(r["base64"]) for r in FX["records"]]
BATCH, PROOFS = FX["batch"], FX["proofs"]
API_KEY = "pqa_" + "a" * 64
CREATED = {"success": True, "seal": BATCH["seal"], "sealId": "seal_1"}


def sealed_hash(count, root):
    return hashlib.sha512(f"FIPSIGN-BATCH-v1\ncount={count}\nroot={root}\n".encode()).hexdigest()


class Stub:
    def __init__(self):
        self.seen, self.status, self.body = [], 200, {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                stub.seen.append((self.path, json.loads(self.rfile.read(length))))
                out = json.dumps(stub.body).encode()
                self.send_response(stub.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def reply(self, body, status=200):
        self.seen, self.body, self.status = [], body, status


STUB = Stub()


def error_of(call):
    try:
        call()
    except PQAuthError as exc:
        return exc
    return None


def test_the_same_proofs_as_the_js_sdk():
    for i, record in enumerate(RECORDS):
        assert batch_proof(BATCH, RECORDS, i) == PROOFS[i], i
        got = verify_proof_offline(PROOFS[i], pin_fingerprint=FX["fingerprint"])
        assert got.valid and got.record == record and got.index == i and got.count == len(RECORDS), got
    assert not any(other in json.dumps(PROOFS[0]) for other in ("004512", "004513", "last one"))


def test_a_proof_that_was_touched():
    good = PROOFS[1]
    flip = lambda text: ("1" if text[0] == "0" else "0") + text[1:]
    without_record = {k: v for k, v in good.items() if k != "record"}
    cases = [
        ({**good, "record": good["record"].replace("874.0", "8.74")}, "document_changed"),
        ({**good, "salt": flip(good["salt"])}, "document_changed"),
        ({**good, "path": [flip(good["path"][0])] + good["path"][1:]}, "document_changed"),
        ({**good, "index": 0}, "document_changed"),
        ({**good, "path": good["path"][1:]}, "not_a_proof"),
        ({**good, "path": good["path"] + good["path"][:1]}, "not_a_proof"),
        ({**good, "index": 7}, "not_a_proof"),
        ({**good, "index": True}, "not_a_proof"),
        ({**good, "count": "7"}, "not_a_proof"),
        ({**good, "count": 2 ** 40}, "not_a_proof"),
        ({**good, "path": "aa"}, "not_a_proof"),
        ({**good, "recordBase64": "AAAA"}, "not_a_proof"),
        (without_record, "not_a_proof"),
        ({**without_record, "recordBase64": "%%%"}, "not_a_proof"),
        ({**good, "record": "\ud800"}, "not_a_proof"),
        (BATCH["seal"], "not_a_proof"),
        (BATCH, "not_a_proof"),
        (None, "not_a_proof"),
    ]
    for proof, reason in cases:
        got = verify_proof_offline(proof, pin_fingerprint=FX["fingerprint"])
        assert not got.valid and got.reason == reason and got.failure == "rejected" and got.record is None, (reason, got)
    assert not verify_proof_offline({**good, "count": 8}, pin_fingerprint=FX["fingerprint"]).valid
    assert verify_proof_offline(good, pin_fingerprint="f" * 64).reason == "untrusted_key"


def test_create_batch():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    STUB.reply(CREATED, 201)
    made = pq.seal.create_batch(RECORDS, reference="r")
    assert len(STUB.seen) == 1 and STUB.seen[0] == ("/seal", {"hash": sealed_hash(7, made.batch["root"]), "reference": "r"}), STUB.seen
    assert made.sealId == "seal_1" and made.batch["count"] == 7 and made.batch["seal"] == made.seal
    STUB.reply(CREATED, 201)
    assert pq.seal.create_batch(RECORDS).batch["secret"] != made.batch["secret"]
    for bad in ([], "abc", [{"m3": 1}], ["a", 2], ["\ud800"], None):
        STUB.reply(CREATED, 201)
        err = error_of(lambda: pq.seal.create_batch(bad))
        assert err is not None and err.code == "INVALID_ARGUMENT" and STUB.seen == [], (bad, err)
    STUB.reply({"success": False, "error": "Token limit reached", "code": "token_quota_exhausted"}, 429)
    assert error_of(lambda: pq.seal.create_batch(["a"])).server_code == "token_quota_exhausted"


def test_every_size():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33):
        records = [f"reading {i}" for i in range(n)]
        STUB.reply(CREATED, 201)
        batch = pq.seal.create_batch(records).batch
        for i in range(n):
            STUB.reply({"success": True, "valid": True, "sealId": "seal_1"})
            got = pq.seal.verify_proof(batch_proof(batch, records, i))
            assert got.valid and got.record == records[i] and STUB.seen[0][1]["hash"] == sealed_hash(n, batch["root"]), (i, n)


def test_batch_proof_refuses():
    for args, code in (
        ((BATCH, RECORDS[:6] + ["other"], 0), "INVALID_BATCH"),
        ((BATCH, RECORDS[::-1], 0), "INVALID_BATCH"),
        ((BATCH, RECORDS[1:], 0), "INVALID_BATCH"),
        ((BATCH["seal"], RECORDS, 0), "INVALID_BATCH"),
        ((BATCH, RECORDS, 7), "INVALID_ARGUMENT"),
        ((BATCH, RECORDS, -1), "INVALID_ARGUMENT"),
    ):
        err = error_of(lambda: batch_proof(*args))
        assert err is not None and err.code == code, (code, err)


def test_verify_with_fipsign():
    pq = PQAuth(API_KEY, base_url=STUB.url)
    good = PROOFS[1]
    STUB.reply({"success": True, "valid": True, "sealId": "seal_1", "projectId": "proj_1", "sealedAt": 1})
    got = pq.seal.verify_proof(good)
    assert got.valid and got.record == good["record"] and got.index == 1 and got.count == 7 and got.projectId == "proj_1"
    assert STUB.seen[0][0] == "/seal/verify" and STUB.seen[0][1]["hash"] == sealed_hash(BATCH["count"], BATCH["root"])
    STUB.reply({"success": True, "valid": False, "reason": "annulled", "annulledAt": 2})
    got = pq.seal.verify_proof(good)
    assert not got.valid and got.reason == "annulled" and got.record is None
    STUB.reply({"success": False, "error": "down"}, 503)
    got = pq.seal.verify_proof(good)
    assert not got.valid and got.failure == "unavailable" and got.reason is None


def test_async_client():
    async def run():
        async with AsyncPQAuth(API_KEY, base_url=STUB.url) as pq:
            STUB.reply(CREATED, 201)
            made = await pq.seal.create_batch(RECORDS)
            assert STUB.seen[0][1]["hash"] == sealed_hash(7, made.batch["root"])
            STUB.reply({"success": True, "valid": True, "sealId": "seal_1"})
            got = await pq.seal.verify_proof(batch_proof(made.batch, RECORDS, 4))
            assert got.valid and got.record == RECORDS[4]
    asyncio.run(run())


if __name__ == "__main__":
    failed = 0
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            try:
                test()
                print("PASS ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL ", name, repr(exc)[:600])
    print("FAILED" if failed else "all passed")
    sys.exit(1 if failed else 0)
