#!/usr/bin/env python3
"""
verify_webhook() and token_hash().

Offline: no API key, no network, no tokens. Requests are signed here the way the Standard Webhooks specification says,
which is what FIPSign does.

Usage:  python tests/test_webhooks.py        (also runs under pytest)
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(HERE, ".."))

from fipsign import PQAuthError, PQToken, WebhookEvent, token_hash, verify_webhook


def new_secret():
    return "whsec_" + base64.b64encode(os.urandom(32)).decode()


SECRET = new_secret()
EVENT = {"id": "evt_1", "type": "mandate.denied", "timestamp": "2026-01-01T00:00:00.000Z", "data": {"agentId": "bot", "unit": "€ ñ 🎟"}}
BODY = json.dumps(EVENT, ensure_ascii=False, separators=(",", ":"))


def sign(secret, event_id, timestamp, body):
    key = base64.b64decode(secret[6:])
    mac = hmac.new(key, f"{event_id}.{timestamp}.{body}".encode(), hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode()


def headers_for(body=BODY, secrets=None, age=0, event_id="evt_1"):
    timestamp = int(time.time()) - age
    return {
        "webhook-id": event_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": " ".join(sign(s, event_id, timestamp, body) for s in (secrets or [SECRET])),
    }


def code(call):
    try:
        call()
        return "accepted"
    except PQAuthError as error:
        return error.code


def test_returns_the_event():
    expected = WebhookEvent(**EVENT)
    assert verify_webhook(BODY, headers_for(), SECRET) == expected
    assert verify_webhook(BODY.encode(), headers_for(), SECRET) == expected
    upper = {name.upper(): value for name, value in headers_for().items()}
    assert verify_webhook(BODY.encode(), upper, SECRET) == expected


def test_either_secret_while_rotating():
    old = new_secret()
    headers = headers_for(secrets=[SECRET, old])
    assert code(lambda: verify_webhook(BODY, headers, SECRET)) == "accepted"
    assert code(lambda: verify_webhook(BODY, headers, old)) == "accepted"


def test_refuses_what_fipsign_did_not_send():
    refused = [
        (BODY, headers_for(), new_secret()),
        (BODY.replace("bot", "bat"), headers_for(), SECRET),
        (BODY, {**headers_for(), "webhook-id": "evt_2"}, SECRET),
        (BODY, {**headers_for(), "webhook-timestamp": str(int(time.time()) + 1)}, SECRET),
        (BODY, headers_for(age=301), SECRET),
        (BODY, headers_for(age=-320), SECRET),
        (BODY, {}, SECRET),
        (BODY, {**headers_for(), "webhook-timestamp": "²"}, SECRET),
        (BODY, {**headers_for(), "webhook-signature": "v1,%%% v2,abc nonsense"}, SECRET),
    ]
    for body, headers, secret in refused:
        assert code(lambda: verify_webhook(body, headers, secret)) == "INVALID_WEBHOOK", headers


def test_tolerance_can_be_given():
    assert code(lambda: verify_webhook(BODY, headers_for(age=301), SECRET, tolerance_seconds=600)) == "accepted"


def test_a_wrong_call_is_told_apart():
    for body, secret in [(EVENT, SECRET), (BODY, "abc"), (BODY, "whsec_%%%")]:
        assert code(lambda: verify_webhook(body, headers_for(), secret)) == "INVALID_ARGUMENT"


def test_token_hash():
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    token = PQToken(payload="p", signature="c2ln", algorithm="ML-DSA-65", issuedAt=1)
    assert token_hash(token) == sha("c2ln")
    assert token_hash(token.to_dict()) == sha("c2ln")
    assert token_hash("aGVhZA.Ym9keQ.c2lnbmF0dXJl") == sha("c2lnbmF0dXJl")
    for wrong in ["not-a-token", {}, None]:
        assert code(lambda: token_hash(wrong)) == "INVALID_TOKEN"


if __name__ == "__main__":
    tests = [value for name, value in list(globals().items()) if name.startswith("test_")]
    failed = 0
    for test in tests:
        try:
            test()
            print("PASS ", test.__name__)
        except Exception as error:  # noqa: BLE001
            failed += 1
            print("FAIL ", test.__name__, repr(error))
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
