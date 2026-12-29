#!/usr/bin/env python3
"""
FIPSign SDK — Integration test (Python)
Runs against the live backend using the published fipsign-sdk

Usage:
    FIPSIGN_API_KEY=pqa_... python tests/test_sdk.py

Optional:
    FIPSIGN_ROOT_CERT_JSON="$(cat root-cert.json)"  — enables offline verify_cert() and verify_crl() tests (PQCert CA)
    FIPSIGN_ROOT_CERT_PEM="$(cat root-ca.pem)"      — enables offline verify_x509_cert() and verify_crl() tests (X.509 CA)

Token cost: ~41 tokens per run. Runtime: ~3-4 minutes.
    Includes 2 expiry tests that sign with expires_in_seconds=60 and wait 62 seconds each.
    Mandate section (16): 1 emit + 3 granted verify() calls = 8 tokens (emit and a granted verify() cost 2 each).
    Mandate section (17): 3 emits + 1 granted verify() call = 8 tokens (a denied verify(), PATCH, GET and LIST are free).
    Section 18: 1 sign() + 1 verify() + 1 emit = 4 tokens; the rest runs against a stub server on localhost.

Prerequisites:
    1. Create a free account at https://app.fipsign.dev
    2. Create a project and an API key inside that project
    3. Create a CA for that project from the dashboard (PQCert or X.509)
    4. pip install fipsign-sdk
"""

import json
import os
import sys
import time
from datetime import datetime


try:
    from fipsign import PQAuth, PQAuthError, generate_key_pair, generate_agent_key_pair, sign_agent_call
    from fipsign.types import PQToken, PQCert, KeyPairResult
except ImportError:
    print("\033[31mError: fipsign package not found. Install it with: pip install fipsign-sdk\033[0m")
    sys.exit(1)

# ─── Required environment variables ───────────────────────────────────────────

API_KEY            = os.environ.get("FIPSIGN_API_KEY")

if not API_KEY:
    print("\033[31mError: FIPSIGN_API_KEY is required.\033[0m")
    print("Get your API key at https://app.fipsign.dev")
    sys.exit(1)


# ─── Helpers ──────────────────────────────────────────────────────────────────

GREEN = "\033[32m"
RED   = "\033[31m"
CYAN  = "\033[36m"
DIM   = "\033[2m"
RESET = "\033[0m"
BOLD  = "\033[1m"

passed = 0
failed = 0


def log(label: str, msg: str) -> None:
    print(f"  {DIM}{label:<32}{RESET} {msg}")


def pass_test(name: str) -> None:
    global passed
    passed += 1
    print(f"{GREEN}  ✓{RESET} {name}")


def fail_test(name: str, err) -> None:
    global failed
    failed += 1
    print(f"{RED}  ✗{RESET} {name}")
    print(f"    {DIM}→ {err}{RESET}")


def section(title: str) -> None:
    print(f"\n{CYAN}{BOLD}── {title}{RESET}")


def run() -> None:
    print(f"\n{BOLD}FIPSign SDK — Integration Test (Python){RESET}")
    from datetime import timezone
    print(f"{DIM}fipsign-sdk · {datetime.now(timezone.utc).isoformat()}Z{RESET}\n")

    pq = PQAuth(API_KEY)

    # ─── 01 Health ───────────────────────────────────────────────────────────
    section("01 · Health check")
    try:
        h = pq.health()
        if h.status != "ok":              raise AssertionError(f'status is "{h.status}", expected "ok"')
        if h.algorithm not in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-DSA-44/65/87"):   raise AssertionError(f'unexpected algorithm: {h.algorithm}')
        if h.standard != "NIST FIPS 204": raise AssertionError(f'standard is "{h.standard}", expected "NIST FIPS 204"')
        if not h.quantumResistant:        raise AssertionError("quantumResistant is False")
        if not h.version:                 raise AssertionError("missing version field")
        log("status",           h.status)
        log("algorithm",        h.algorithm)
        log("standard",         h.standard)
        log("quantumResistant", str(h.quantumResistant))
        log("version",          h.version)
        pass_test("health() returns correct fields including standard")
    except Exception as err:
        fail_test("health()", err)

    # ─── 02 Invalid API key rejection ────────────────────────────────────────
    section("02 · Invalid API key rejection")

    try:
        PQAuth("bad_key")
        fail_test("constructor rejects wrong prefix", "should have raised")
    except PQAuthError as err:
        if err.code == "INVALID_API_KEY":
            pass_test("constructor raises INVALID_API_KEY for wrong prefix")
        else:
            fail_test("constructor rejects wrong prefix", err)
    except Exception as err:
        fail_test("constructor rejects wrong prefix", err)

    try:
        PQAuth("pqa_")
        fail_test("constructor rejects pqa_ with no content", "should have raised")
    except PQAuthError as err:
        if err.code == "INVALID_API_KEY":
            pass_test("constructor raises INVALID_API_KEY for pqa_ with no content")
        else:
            fail_test("constructor rejects pqa_ with no content", err)
    except Exception as err:
        fail_test("constructor rejects pqa_ with no content", err)

    try:
        PQAuth("pqa_abc123")
        fail_test("constructor rejects pqa_ + too short", "should have raised")
    except PQAuthError as err:
        if err.code == "INVALID_API_KEY":
            pass_test("constructor raises INVALID_API_KEY for pqa_ + too short")
        else:
            fail_test("constructor rejects pqa_ + too short", err)
    except Exception as err:
        fail_test("constructor rejects pqa_ + too short", err)

    try:
        PQAuth("pqa_" + "Z" * 64)
        fail_test("constructor rejects pqa_ + non-hex chars", "should have raised")
    except PQAuthError as err:
        if err.code == "INVALID_API_KEY":
            pass_test("constructor raises INVALID_API_KEY for pqa_ + non-hex chars")
        else:
            fail_test("constructor rejects pqa_ + non-hex chars", err)
    except Exception as err:
        fail_test("constructor rejects pqa_ + non-hex chars", err)

    # ─── 03 sign() ───────────────────────────────────────────────────────────
    section("03 · sign()")
    user_token = order_token = doc_token = None

    try:
        r = pq.sign("user_test", email="test@example.com", role="admin", expires_in_seconds=3600)
        if not r.token.payload:               raise AssertionError("missing token.payload")
        if not r.token.signature:             raise AssertionError("missing token.signature")
        if r.token.algorithm not in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):  raise AssertionError(f"wrong algorithm: {r.token.algorithm}")
        if r.meta.tokenCost != 2:             raise AssertionError(f"tokenCost is {r.meta.tokenCost}, expected 2")
        if r.meta.source not in ("free", "pack", "free+pack"):
            raise AssertionError(f"unexpected source: {r.meta.source}")
        if not r.meta.projectId:              raise AssertionError("missing meta.projectId")
        if not r.meta.issuedFor:              raise AssertionError("missing meta.issuedFor")
        if r.meta.expiresIn != 3600:          raise AssertionError(f"meta.expiresIn is {r.meta.expiresIn}, expected 3600")
        if not isinstance(r.usage.freeRemaining, int):  raise AssertionError("missing usage.freeRemaining")
        if not isinstance(r.usage.packRemaining, int):  raise AssertionError("missing usage.packRemaining")
        if not isinstance(r.usage.totalRemaining, int): raise AssertionError("missing usage.totalRemaining")
        if not r.usage.month:                 raise AssertionError("missing usage.month")
        log("algorithm",     r.token.algorithm)
        log("tokenCost",     str(r.meta.tokenCost))
        log("source",        r.meta.source)
        log("expiresIn",     str(r.meta.expiresIn))
        log("usage.month",   r.usage.month)
        log("freeRemaining", str(r.usage.freeRemaining))
        user_token = r.token
        pass_test("sign() user session — correct shape and all fields present")
    except Exception as err:
        fail_test("sign() user session", err)

    try:
        r = pq.sign("order_456", amount=1500.00, currency="USD", expires_in_seconds=300)
        log("sub",      "order_456")
        log("amount",   "1500")
        log("currency", "USD")
        order_token = r.token
        pass_test("sign() payment order — custom fields accepted")
    except Exception as err:
        fail_test("sign() payment order", err)

    try:
        r = pq.sign("doc_789", hash="sha256:abc123", signedBy="alice")
        log("sub",      "doc_789")
        log("hash",     "sha256:abc123")
        log("signedBy", "alice")
        doc_token = r.token
        pass_test("sign() document — custom fields accepted")
    except Exception as err:
        fail_test("sign() document", err)

    try:
        pq.sign("")
        fail_test("sign() rejects empty sub", "should have raised")
    except PQAuthError as err:
        if err.code == "MISSING_SUB":
            pass_test("sign() raises PQAuthError(MISSING_SUB) when sub is empty")
        else:
            fail_test("sign() rejects empty sub", err)
    except Exception as err:
        fail_test("sign() rejects empty sub", err)

    try:
        pq.sign(
            "test_fields",
            f1="a", f2="b", f3="c", f4="d", f5="e",
            f6="f", f7="g", f8="h", f9="i", f10="j", f11="k",
        )
        fail_test("sign() rejects >10 custom fields", "should have raised")
    except PQAuthError as err:
        if err.code == "API_ERROR" and err.status == 400:
            pass_test("sign() raises API_ERROR(400) when >10 custom fields")
        else:
            fail_test("sign() rejects >10 custom fields", err)
    except Exception as err:
        fail_test("sign() rejects >10 custom fields", err)

    # ─── 04 verify() remote ──────────────────────────────────────────────────
    section("04 · verify() — remote")

    if user_token:
        try:
            r = pq.verify(user_token)
            if not r.valid:               raise AssertionError("valid is False")
            if not r.payload.get("sub"):  raise AssertionError("missing payload.sub")
            if r.payload["sub"] != "user_test":  raise AssertionError(f'sub is "{r.payload["sub"]}", expected "user_test"')
            if r.payload.get("role") != "admin": raise AssertionError(f'role is "{r.payload.get("role")}", expected "admin"')
            if not isinstance(r.payload.get("iat"), (int, float)): raise AssertionError("missing payload.iat")
            if not isinstance(r.payload.get("exp"), (int, float)): raise AssertionError("missing payload.exp")
            log("valid", str(r.valid))
            log("sub",   r.payload["sub"])
            log("role",  str(r.payload.get("role")))
            log("iat",   str(r.payload.get("iat")))
            log("exp",   str(r.payload.get("exp")))
            pass_test("verify() valid token — correct payload returned")
        except Exception as err:
            fail_test("verify() valid token", err)

        try:
            import dataclasses
            tampered = dataclasses.replace(user_token, payload="TAMPERED_PAYLOAD")
            r = pq.verify(tampered)
            if r.valid:     raise AssertionError("valid should be False for tampered token")
            if not r.error: raise AssertionError("missing error message")
            log("valid", str(r.valid))
            log("error", r.error)
            pass_test("verify() tampered token — returns valid=False without raising")
        except Exception as err:
            fail_test("verify() tampered token", err)

    if order_token:
        try:
            r = pq.verify(order_token)
            if not r.valid: raise AssertionError("valid is False")
            if r.payload["sub"] != "order_456": raise AssertionError(f'sub is "{r.payload["sub"]}"')
            if r.payload.get("amount") != 1500: raise AssertionError(f'amount is {r.payload.get("amount")}')
            log("sub",    r.payload["sub"])
            log("amount", str(r.payload.get("amount")))
            pass_test("verify() order token — custom fields preserved in payload")
        except Exception as err:
            fail_test("verify() order token", err)

    # ─── 05 revoke() ─────────────────────────────────────────────────────────
    section("05 · revoke()")
    revoked_token = None

    if doc_token:
        try:
            r = pq.revoke(doc_token, "integration test")
            if not r.success: raise AssertionError("success is False")
            if not r.message: raise AssertionError("missing message")
            if r.sub != "doc_789": raise AssertionError(f'sub is "{r.sub}", expected "doc_789"')
            if not isinstance(r.revokedAt, (int, float)): raise AssertionError("missing revokedAt")
            if not isinstance(r.expiresAt, (int, float)): raise AssertionError("missing expiresAt")
            if not r.note:    raise AssertionError("missing note")
            log("success",   str(r.success))
            log("message",   r.message)
            log("sub",       r.sub)
            log("revokedAt", str(r.revokedAt))
            log("expiresAt", str(r.expiresAt))
            revoked_token = doc_token
            pass_test("revoke() — token revoked, all fields present")
        except Exception as err:
            fail_test("revoke()", err)

    if revoked_token:
        try:
            r = pq.verify(revoked_token)
            if r.valid:  raise AssertionError("valid should be False for revoked token")
            if not r.error: raise AssertionError("missing error message")
            # No verificamos el mensaje exacto — el contrato es valid=False
            log("valid", str(r.valid))
            log("error", r.error)
            pass_test("verify() revoked token — returns valid=False with correct error")
        except Exception as err:
            fail_test("verify() after revoke", err)

        try:
            r = pq.revoke(revoked_token, "second revoke attempt")
            if not r.success: raise AssertionError("success should be True")
            if not r.message: raise AssertionError("missing message")
            log("message", r.message)
            pass_test("revoke() idempotent — revoking already-revoked token returns success")
        except Exception as err:
            fail_test("revoke() idempotent", err)

    try:
        r = pq.sign("expire_revoke_test", expires_in_seconds=60)
        print(f"  \033[2mWaiting 62 seconds for token to expire...\033[0m")
        time.sleep(62)
        pq.revoke(r.token, "revoke after expiry")
        fail_test("revoke() expired token returns 400", "should have raised")
    except PQAuthError as err:
        if err.code == "API_ERROR" and err.status == 400:
            pass_test("revoke() expired token — raises API_ERROR(400)")
        else:
            fail_test("revoke() expired token returns 400", err)
    except Exception as err:
        fail_test("revoke() expired token returns 400", err)

    # ─── 06 Expired token ────────────────────────────────────────────────────
    section("06 · Expired token")
    try:
        r = pq.sign("expiry_test", expires_in_seconds=60)
        pass_test("sign() with expires_in_seconds=60 — token created")
        print(f"  {DIM}Waiting 62 seconds for token to expire...{RESET}")
        time.sleep(62)
        v = pq.verify(r.token)
        if v.valid:     raise AssertionError("valid should be False for expired token")
        if not v.error: raise AssertionError("missing error message")
        log("valid", str(v.valid))
        log("error", v.error)
        pass_test("verify() expired token — returns valid=False")
    except Exception as err:
        fail_test("expired token test", err)

    # ─── 07 usage() ──────────────────────────────────────────────────────────
    section("07 · usage()")
    try:
        r = pq.usage()
        if not r.current.month:                           raise AssertionError("missing current.month")
        if not isinstance(r.current.freeUsed, int):      raise AssertionError("missing current.freeUsed")
        if not isinstance(r.current.freeRemaining, int): raise AssertionError("missing current.freeRemaining")
        if not isinstance(r.current.freeLimit, int):     raise AssertionError("missing current.freeLimit")
        if not isinstance(r.current.packRemaining, int): raise AssertionError("missing current.packRemaining")
        if not isinstance(r.current.totalRemaining, int):raise AssertionError("missing current.totalRemaining")
        if not isinstance(r.monthlyHistory, list):       raise AssertionError("monthlyHistory is not a list")
        if len(r.monthlyHistory) != 6:                   raise AssertionError(f"monthlyHistory has {len(r.monthlyHistory)} entries, expected 6")
        if not all(isinstance(m.operations, int) for m in r.monthlyHistory): raise AssertionError("missing monthlyHistory.operations")
        if not isinstance(r.packs, list):                raise AssertionError("packs is not a list")
        if not r.developer.get("email"):                 raise AssertionError("missing developer.email")
        log("month",          r.current.month)
        log("freeUsed",       str(r.current.freeUsed))
        log("freeRemaining",  str(r.current.freeRemaining))
        log("freeLimit",      str(r.current.freeLimit))
        log("packRemaining",  str(r.current.packRemaining))
        log("totalRemaining", str(r.current.totalRemaining))
        log("historyMonths",  str(len(r.monthlyHistory)))
        pass_test("usage() — correct shape, all fields present, 6-month history")
    except Exception as err:
        fail_test("usage()", err)

    # ─── 08 Default expiry ───────────────────────────────────────────────────
    section("08 · sign() — default expiry (no expires_in_seconds)")
    try:
        import base64
        r = pq.sign("default_expiry_test")
        payload = json.loads(base64.b64decode(r.token.payload).decode("utf-8"))
        expected_exp = payload["iat"] + 3600
        diff = abs(payload["exp"] - expected_exp)
        if diff > 5:
            raise AssertionError(f"exp is {payload['exp']}, expected ~{expected_exp} (1 hour from iat)")
        log("iat",          str(payload["iat"]))
        log("exp",          str(payload["exp"]))
        log("diff from 1h", f"{diff}s")
        pass_test("sign() — default expires_in_seconds is 3600 (1 hour)")
    except Exception as err:
        fail_test("sign() default expiry", err)

    # ─── 09 Malformed tokens ─────────────────────────────────────────────────
    section("09 · verify() — malformed token shapes")
    try:
        r = pq.verify(PQToken(payload="", signature="", algorithm="ML-DSA-65", issuedAt=0))
        if r.valid:     raise AssertionError("should be invalid")
        if not r.error: raise AssertionError("missing error message")
        log("valid", str(r.valid))
        log("error", r.error)
        pass_test("verify() empty payload/signature — returns valid=False without raising")
    except Exception as err:
        fail_test("verify() empty payload/signature", err)

    try:
        r = pq.verify(PQToken(payload="abc", signature="xyz", algorithm="UNKNOWN-ALG", issuedAt=0))
        if r.valid:     raise AssertionError("should be invalid")
        if not r.error: raise AssertionError("missing error message")
        log("valid", str(r.valid))
        log("error", r.error)
        pass_test("verify() unknown algorithm — returns valid=False without raising")
    except Exception as err:
        fail_test("verify() unknown algorithm", err)

    # ─── 10 Webhooks ─────────────────────────────────────────────────────────
    section("10 · webhooks — skipped (dashboard-only)")
    print(f"  [2mℹ Webhook management is dashboard-only. Configure at app.fipsign.dev[0m")
    print(f"  [2m  Webhooks report revocations, key rotations, mandate and balance events.[0m")

    # ─── 11 Distinct signatures for identical payloads ───────────────────────
    section("11 · Distinct signatures for identical payloads")
    try:
        r1 = pq.sign("replay_test", role="admin", expires_in_seconds=3600)
        time.sleep(1)
        r2 = pq.sign("replay_test", role="admin", expires_in_seconds=3600)
        if r1.token.signature == r2.token.signature:
            raise AssertionError("signatures are identical — possible replay attack vulnerability")
        if r1.token.payload == r2.token.payload:
            raise AssertionError("payloads are identical — iat should differ between calls")
        log("signature1", r1.token.signature[:24] + "...")
        log("signature2", r2.token.signature[:24] + "...")
        log("distinct",   "yes ✓")
        pass_test("signing same payload twice produces distinct signatures — no replay vulnerability")
    except Exception as err:
        fail_test("distinct signatures test", err)

    # ─── 12 Webhook delivery confirmation ────────────────────────────────────
    section("12 · Webhook delivery + HMAC — skipped (dashboard-only)")
    print(f"  [2mℹ Webhooks are configured from the dashboard, not via SDK.[0m")
    print(f"  [2m  Se verifican con fipsign.verify_webhook() (ver tests/test_webhooks.py).[0m")

    # ─── 13 generate_key_pair() ──────────────────────────────────────────────
    section("13 · generate_key_pair()")
    generated_public_key = None
    try:
        kp = generate_key_pair()
        if not isinstance(kp, KeyPairResult):
            raise AssertionError(f"expected KeyPairResult, got {type(kp)}")
        if not kp.publicKey:
            raise AssertionError("missing publicKey")
        if not kp.secretKey:
            raise AssertionError("missing secretKey")

        import base64
        pub_bytes  = base64.b64decode(kp.publicKey)
        seed_bytes = base64.b64decode(kp.secretKey)

        if len(pub_bytes) != 1952:
            raise AssertionError(f"publicKey decoded to {len(pub_bytes)} bytes, expected 1952")

        if len(seed_bytes) != 32:
            raise AssertionError(
                f"secretKey decoded to {len(seed_bytes)} bytes, expected 32 (seed form). "
                f"The JS SDK returns the same form from 0.39.0."
            )

        log("publicKey bytes",  f"{len(pub_bytes)} ✓ (ML-DSA-65 raw public key)")
        log("secretKey bytes",  f"{len(seed_bytes)} ✓ (seed form)")
        log("publicKey b64",    kp.publicKey[:24] + "...")
        log("secretKey b64",    kp.secretKey[:24] + "...")

        generated_public_key = kp.publicKey
        pass_test("generate_key_pair() — correct key sizes: publicKey=1952B, secretKey=32B (seed)")
    except Exception as err:
        fail_test("generate_key_pair()", err)

    try:
        if generated_public_key is None:
            raise AssertionError("skipped — generate_key_pair() failed")
        import base64
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        kp2         = generate_key_pair()
        seed_bytes2 = base64.b64decode(kp2.secretKey)
        private_key = MLDSA65PrivateKey.from_seed_bytes(seed_bytes2)

        msg       = b"test message for fipsign python sdk"
        signature = private_key.sign(msg)
        public_key = private_key.public_key()
        public_key.verify(signature, msg)

        if len(signature) != 3309:
            raise AssertionError(f"signature is {len(signature)} bytes, expected 3309")

        log("sign/verify roundtrip", "OK ✓")
        log("signature bytes",       f"{len(signature)} ✓ (ML-DSA-65)")
        pass_test("generate_key_pair() — secretKey sign/verify roundtrip via MLDSA65PrivateKey.from_seed_bytes()")
    except ImportError:
        print(f"  {DIM}  → sign/verify roundtrip skipped (cryptography < 48.0.0){RESET}")
    except Exception as err:
        fail_test("generate_key_pair() sign/verify roundtrip", err)

    # ─── 14 Certificate Authority ─────────────────────────────────────────────
    section("14 · Certificate Authority")

    if generated_public_key:
        device_public_key = generated_public_key
        log("key source", "generate_key_pair() — Python-native ML-DSA-65")
    else:
        device_public_key = (
            "sOrXgK8nt/l0UyzYW/P4YBC1cYJsn6uogYOuJ7l0YwkmnTWTxwAaN1W0HT60K3rr"
            "Fyyze/0hnIfyP9frre7aemAjmskGTCjLgPPNlQgamgKejoizYjGTAXgiVBSJL/ll"
            "QF91SY+yzBse6yHVLVBgLaHtLuw8Bg/wnzK4DQZ0LuT0mAtBlRTGaAXzcuAh5x/f"
            "/+dUptWdEdMuSVipsJ2UCz9yKZvGlIngPdc8uPYPMuT3Eq5GD+qC/pKKCqvSUYF7"
            "W3Q2JWq0hsxq0ong7bkXvx4FHzCjkVyHhxQPpW8m8iW+djxXzD9BpKn7tplXcw0I"
            "5VkY5lFrC8BAe9ji9ujHpaqcQbF+oBGM7/9/c65hASWaO8vwP97z0Fy73cLMcVg/"
            "dULLVpph4xFCinOzFh+q+88ZX0Tlxn3kgXUrBBhIyZtw/EEmF0BSVNGkzxc/Pfc4"
            "t2WCg1BZNz4+xetzaxBzRbqP2w/GgIcmuvmPm871LPRnP+/yTxU7wFFGb49CQglR"
            "PRQTWamuZTF0ZNKkG/c9nagbkLYLEYGroqKLC2ZZYKolHSTCI1iXr/QQILDx5+gp"
            "DYzmB3qt4h5eN2UO9s8nCgRP+E84KSz7JGaxhKyPa4czhKswOt26gMP0Lo2E7bAW"
            "+UhmSK29sA+yeRYYaXXM/6QKcRI9eYTpenDI00NjaIacgJvJb1nGwDaAm0BR0WPp"
            "eCbpT+NJ1cL2z1VEWdrQzkBNQFKIeJaJexlWIZBmHlFvTyg8ObqQMPV4WF0//cya"
            "KOV2JbaCx4NRUZQL9xNmFHeds0IU6xeTuFRMgRK4bnzHuIOQnUDWJik2xi0AK7ZC"
            "0RY5J5XlC4oWA+ARDY0EbooFrx65DLbTCKLT/WueIn8K4vS97jHSfS8MYGms+iGq"
            "T6VsHdYEoQaRA/bMgG33KwwxMvzUohOzcuQ8Q2uPsUMrDWSCesq/7u4FzOEqJuFU"
            "1svD1++W1uVmJaEK+2UKMZOUufY6C0ZbzllL06rJeHOHO6Gnjyd8AApqCBGSndOX"
            "4HmgCtCtRRTR2cq4epCQbcsR9b5DQ2CVm7PNxmnhFE4hZS5GXHejBFp0IbJoc/vU"
            "iZHbTUtm+wW8LzD91zCHQMJqHyUlY6t9s04QIqhpwV3A8bUXCc/TTkwdiTJljKCs"
            "4OwmIkd2YaAV65REtvRmsfNiyREnEOZtBoHLr8/38XeODkFpBqddUYg/YtTA2xmQ"
            "5IezymvlJqWa1KmWoK4nXPlUPSmZ2qbOvDFT9ZZ2Qu+M1QKiJO/qUHrG9Ym4sEtC"
            "JjxUs8ch6/GxEsi5H5KGXI8e9pY2S0NTjWOJP1QCkYMoFt1oJ9c32C3dhbZjf1ER"
            "YlWUxTH90xbMQflUGzTFEWTSENPZii6ZMCRM66sSrDUuTew1OR/H6d9T3KTVoXO1"
            "tb68fyyRzqtgXWComBuVgANRJ51BnmS42xsqcwrGHpvWDaEVIRWrLr7ZGhnV+WXN"
            "IWd9ip+42WYHV1py+1THwdqbScasguL5Zgo0wVRUd589cTBGkx6dwNQsqgPvK0Rh"
            "WsVIYOwV4GjzD3ChUPCekCZhxT3CuJvPSsv5RlKfRCe0MCVmHOoQug8dnAtV/my9"
            "migRjCxDViL/VQcOGU4cfX4iiJCFQCUnAwBtITzVGDsiaKOtVEzYpOuOGl3eruTY"
            "8oJu5dJtE8hiViMcmjllyI6iSU7yUY77hzkHvBIOpaWmwyN+jvxtGTeDOz7ZDv/V"
            "FH/Glc9H+5RJNEv3JcHrJInRw7CApiwSMB3gj94XRvR++4yq4+Sq3KuYyCtZnSP1"
            "TUkUOju7Nzbxv4A6PM8EbulaSMbR8I2otBW9HySEKhCv/oxQID8tT6jiKPsomqAb"
            "yx3HyvhiKE5iIALKDTBmvSrPn6/BJe0iuQ059/NMp3c5LK0TWHkLimF3OBujhC0s"
            "oBAUTlijGkCHjmg2wMRGtx4eRTWYiVJdzlEd1Bdiw43p0Ms6Bd6/bcnMNWH4Kn4S"
            "/f8dS9AIKAl11kovd1m5WfEQkPAtHyay/Y+dHNGbAKgHeHz/PRBTnGs38eey+Xph"
            "5J4jR3OzzgyUm3BOFbs90RpDpQZnMamDcxmzG506TwP4EIw8k7PgwnX+r8URcqYR"
            "rs+QXLn44Q2WTQXOjZsQEBGyYcScQLViPyL4p5RbuAjrPPzrpwL5NKqebUgpGouG"
            "rQ+dlzYALQTUtslvOx25o50NgtnY+VaZ1DdEPzIl7GWRPy/CyVhbL2nawQL0GVnu"
            "7H//W28M1SOPhFgBNwo+F3t4z2s3QuApQQAL/Bmdxip57ZpB4ZzSddwqqQeaUScux"
            "aEPtPM78aDDNbnf97Yxm4DMpTu5ydgNylCr3lp3wAEFFbXuEEL833yZUDLpReDN5"
            "XQbc/NZymBvOVQ3BOxtX8L6GBUynXWr1FRSr1Gy61H1EDttr2/qDvsM7Dzi+Gdfk"
            "qz9dqPREM3WgJUTs3aU9qaX3i7+8E0BEoqN1IvNkMHiHQoobtYSwhzmb28ohLcb0"
            "/iWNigFSx7YJsvMGVvnLRtq7xpTHqRVfdku4ndMPIpJArUyJMIgE6+6nh8frIO1e"
            "hw1GTXvVpyDYaTfNNZCOchlUvV18a102Qzei+KpPsE="
        )
        log("key source", "hardcoded JS-generated public key (fallback)")

    # 14.1 ca.issue() — happy path
    issued_cert    = None
    issued_cert_id = None
    is_x509        = False

    try:
        subject = f"device-test-{int(time.time() * 1000)}"

        try:
            r = pq.ca.issue(
                subject=subject,
                public_key=device_public_key,
                expires_in_seconds=86400,
                meta={"env": "test", "sdk": "fipsign-sdk-python"},
            )
            is_x509 = False
            log("meta", "accepted → PQCert CA detected")
        except PQAuthError as meta_err:
            if (meta_err.code == "API_ERROR"
                    and meta_err.status == 400
                    and "meta" in (meta_err.message or "").lower()):
                log("meta", "rejected with 400 → X.509 CA detected (expected)")
                pass_test("ca.issue() — X.509 CA correctly rejects meta with 400")
                r = pq.ca.issue(
                    subject=subject,
                    public_key=device_public_key,
                    expires_in_seconds=86400,
                )
                is_x509 = True
            else:
                raise

        if not r.certificate:                          raise AssertionError("missing certificate")
        if not r.meta.certId:                          raise AssertionError("missing meta.certId")
        if not isinstance(r.usage.freeRemaining, int): raise AssertionError("missing usage.freeRemaining")

        if is_x509:
            if "BEGIN CERTIFICATE" not in r.certificate:
                raise AssertionError("x509 certificate is not a valid PEM string")
            if not r.meta.caId:      raise AssertionError("missing meta.caId")
            if not r.meta.expiresAt: raise AssertionError("missing meta.expiresAt")
            log("format",     "x509")
            log("certId",     r.meta.certId)
            log("caId",       r.meta.caId)
            log("expiresAt",  str(r.meta.expiresAt))
            log("pem length", f"{len(r.certificate)} chars")
        else:
            if r.certificate.type != "CA_CERT":  raise AssertionError(f"expected CA_CERT, got {r.certificate.type}")
            if not r.certificate.id:             raise AssertionError("missing certificate.id")
            if not r.certificate.signature:      raise AssertionError("missing certificate.signature")
            if not r.certificate.caId:           raise AssertionError("missing certificate.caId")
            if not r.certificate.expiresAt:      raise AssertionError("missing certificate.expiresAt")
            log("format",    "pqcert")
            log("certId",    r.meta.certId)
            log("caId",      r.certificate.caId)
            log("subject",   r.certificate.subject)
            log("expiresAt", str(r.certificate.expiresAt))
            log("algorithm", r.certificate.algorithm)

        issued_cert    = r.certificate
        issued_cert_id = r.meta.certId
        pass_test("ca.issue() — certificate issued with correct shape")
    except Exception as err:
        fail_test("ca.issue()", err)

    # 14.2 ca.issue() — expires_in_seconds below minimum (< 60)
    try:
        pq.ca.issue(
            subject="device-expire-min-test",
            public_key=device_public_key,
            expires_in_seconds=30,
        )
        fail_test("ca.issue() rejects expires_in_seconds < 60", "should have raised")
    except PQAuthError as err:
        if err.code == "API_ERROR" and err.status == 400:
            log("expires_in_seconds", "30 → rejected")
            pass_test("ca.issue() — raises API_ERROR(400) when expires_in_seconds < 60")
        else:
            fail_test("ca.issue() rejects expires_in_seconds < 60", err)
    except Exception as err:
        fail_test("ca.issue() rejects expires_in_seconds < 60", err)

    # 14.3 ca.issue() — expires_in_seconds above maximum (> 10 years)
    try:
        pq.ca.issue(
            subject="device-expire-max-test",
            public_key=device_public_key,
            expires_in_seconds=400_000_000,
        )
        fail_test("ca.issue() rejects expires_in_seconds > 10 years", "should have raised")
    except PQAuthError as err:
        if err.code == "API_ERROR" and err.status == 400:
            log("expires_in_seconds", "400_000_000 → rejected")
            pass_test("ca.issue() — raises API_ERROR(400) when expires_in_seconds > 10 years")
        else:
            fail_test("ca.issue() rejects expires_in_seconds > 10 years", err)
    except Exception as err:
        fail_test("ca.issue() rejects expires_in_seconds > 10 years", err)

    # 14.4 ca.verify_cert() — offline verification (PQCert only)
    ROOT_CERT_JSON_STR = os.environ.get("FIPSIGN_ROOT_CERT_JSON")

    if not ROOT_CERT_JSON_STR:
        print(f"  {DIM}ℹ FIPSIGN_ROOT_CERT_JSON not set — ca.verify_cert() tests skipped.{RESET}")
        print(f"  {DIM}  To enable: FIPSIGN_ROOT_CERT_JSON='$(cat root-cert.json)' python tests/test_sdk.py{RESET}")
    elif is_x509:
        print(f"  {DIM}ℹ ca.verify_cert() tests skipped — X.509 CA detected (PQCert only).{RESET}")
        print(f"  {DIM}  For X.509 offline verify use pq.ca.verify_x509_cert() (see below).{RESET}")
    else:
        # 14.4a — valid certificate verifies correctly
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            root_cert_dict = json.loads(ROOT_CERT_JSON_STR)
            from fipsign.types import PQCert as _PQCert
            root_cert = _PQCert.from_dict(root_cert_dict)
            result = pq.ca.verify_cert(issued_cert, root_cert)
            if not result.valid:
                raise AssertionError(f"verify_cert returned invalid: {result.error}")
            if result.cert is None:
                raise AssertionError("result.cert should not be None when valid=True")
            if result.cert.subject != issued_cert.subject:
                raise AssertionError(f"result.cert.subject mismatch: {result.cert.subject}")
            log("valid",   str(result.valid))
            log("subject", result.cert.subject)
            pass_test("ca.verify_cert() — valid certificate verified offline against root cert")
        except Exception as err:
            fail_test("ca.verify_cert() valid cert", err)

        # 14.4b — tampered certificate is rejected
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            import dataclasses
            tampered = dataclasses.replace(issued_cert, subject="TAMPERED-SUBJECT")
            result = pq.ca.verify_cert(tampered, root_cert)
            if result.valid:
                raise AssertionError("tampered cert should be invalid")
            if not result.error:
                raise AssertionError("missing error message")
            log("valid", str(result.valid))
            log("error", result.error)
            pass_test("ca.verify_cert() — tampered certificate correctly rejected")
        except Exception as err:
            fail_test("ca.verify_cert() tampered cert", err)

        # 14.4c — wrong root CA is rejected
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            wrong_root = dataclasses.replace(root_cert, id="ca_wrong_000000000000000000000000")
            result = pq.ca.verify_cert(issued_cert, wrong_root)
            if result.valid:
                raise AssertionError("wrong CA should be rejected")
            if "caId mismatch" not in (result.error or ""):
                raise AssertionError(f"unexpected error: {result.error}")
            log("valid", str(result.valid))
            log("error", result.error)
            pass_test("ca.verify_cert() — wrong root CA correctly rejected (caId mismatch)")
        except Exception as err:
            fail_test("ca.verify_cert() wrong CA", err)

        # 14.4d — cert with meta verifies correctly (validates key ordering)
        try:
            if not is_x509:
                r_meta = pq.ca.issue(
                    subject=f"device-meta-{int(time.time() * 1000)}",
                    public_key=device_public_key,
                    expires_in_seconds=86400,
                    meta={"model": "lock-v2", "batch": "2026-05"},
                )
                result = pq.ca.verify_cert(r_meta.certificate, root_cert)
                if not result.valid:
                    raise AssertionError(f"cert with meta failed: {result.error}")
                log("valid", str(result.valid))
                log("meta",  str(r_meta.certificate.meta))
                pass_test("ca.verify_cert() — certificate with meta correctly verified (key ordering preserved)")
                pq.ca.revoke_cert(r_meta.meta.certId, "test cleanup").revokedAt  # noqa
        except Exception as err:
            fail_test("ca.verify_cert() cert with meta", err)

    # 14.4x ca.verify_x509_cert() — offline verification (X.509 only)
    # Requires FIPSIGN_ROOT_CERT_PEM env var (the PEM saved at CA creation).
    # Skipped for PQCert CAs — use pq.ca.verify_cert() for PQCert.
    ROOT_CERT_PEM_STR = os.environ.get("FIPSIGN_ROOT_CERT_PEM")

    if not ROOT_CERT_PEM_STR:
        print(f"  {DIM}ℹ FIPSIGN_ROOT_CERT_PEM not set — ca.verify_x509_cert() tests skipped.{RESET}")
        print(f"  {DIM}  To enable: FIPSIGN_ROOT_CERT_PEM='$(cat root-ca.pem)' python tests/test_sdk.py{RESET}")
    elif not is_x509:
        print(f"  {DIM}ℹ ca.verify_x509_cert() tests skipped — PQCert CA detected (X.509 only).{RESET}")
        print(f"  {DIM}  For PQCert offline verify use pq.ca.verify_cert() (see 14.4 above).{RESET}")
    else:
        # 14.4x-a — valid certificate verifies correctly
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            result = pq.ca.verify_x509_cert(issued_cert, ROOT_CERT_PEM_STR)
            if not result.valid:
                raise AssertionError(f"verify_x509_cert returned invalid: {result.error}")
            if result.cert is None:
                raise AssertionError("result.cert should not be None when valid=True")
            if not result.cert.startswith("-----BEGIN CERTIFICATE-----"):
                raise AssertionError(f"result.cert is not a PEM string: {result.cert[:40]}")
            log("valid",   str(result.valid))
            log("cert",    result.cert[:27] + "...")
            pass_test("ca.verify_x509_cert() — valid certificate verified offline against root PEM")
        except Exception as err:
            fail_test("ca.verify_x509_cert() valid cert", err)

        # 14.4x-b — tampered certificate (modified PEM content) is rejected
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            lines = issued_cert.strip().split("\n")
            tampered_lines = []
            corrupted = False
            for line in lines:
                if not corrupted and not line.startswith("-----") and len(line) > 10:
                    mid = len(line) // 2
                    char = line[mid]
                    replacement = "B" if char != "B" else "C"
                    line = line[:mid] + replacement + line[mid + 1:]
                    corrupted = True
                tampered_lines.append(line)
            tampered_pem = "\n".join(tampered_lines) + "\n"
            result = pq.ca.verify_x509_cert(tampered_pem, ROOT_CERT_PEM_STR)
            if result.valid:
                raise AssertionError("tampered cert should be invalid")
            if not result.error:
                raise AssertionError("missing error message")
            log("valid", str(result.valid))
            log("error", result.error)
            pass_test("ca.verify_x509_cert() — tampered certificate correctly rejected")
        except Exception as err:
            fail_test("ca.verify_x509_cert() tampered cert", err)

        # 14.4x-c — wrong root CA is rejected (using leaf cert as fake root)
        try:
            if issued_cert is None:
                raise AssertionError("skipped — ca.issue() failed")
            result = pq.ca.verify_x509_cert(issued_cert, issued_cert)
            if result.valid:
                raise AssertionError("wrong CA should be rejected")
            if not result.error:
                raise AssertionError("missing error message")
            log("valid", str(result.valid))
            log("error", result.error)
            pass_test("ca.verify_x509_cert() — wrong root CA correctly rejected")
        except Exception as err:
            fail_test("ca.verify_x509_cert() wrong CA", err)

    # 14.5 ca.get_crl() — before revocation
    crl_before = None
    try:
        r = pq.ca.get_crl()
        if not r.caId:                         raise AssertionError("missing caId")
        if not r.subject:                      raise AssertionError("missing subject")
        if not isinstance(r.crl, list):        raise AssertionError("crl is not a list")
        if not isinstance(r.generatedAt, int): raise AssertionError("missing generatedAt")
        if r.format not in ("pqcert", "x509"): raise AssertionError(f"unexpected format: {r.format}")
        log("caId",        r.caId)
        log("subject",     r.subject)
        log("format",      r.format)
        log("crl entries", str(len(r.crl)))
        if r.raw is None or not r.raw.get("signature"):
            raise AssertionError("the signed list is missing from raw")
        log("raw.signature", r.raw["signature"][:16] + "...")
        crl_before = r.crl
        pass_test("ca.get_crl() — CRL returned with correct shape (incl. the signed list in raw)")
    except Exception as err:
        fail_test("ca.get_crl()", err)

    # 14.6 ca.is_cert_revoked() — before revocation (certId string)
    try:
        if issued_cert_id is None or crl_before is None:
            raise AssertionError("skipped — previous steps failed")
        revoked = pq.ca.is_cert_revoked(issued_cert_id, crl_before)
        if revoked: raise AssertionError("cert should NOT be revoked yet")
        log("certId",  issued_cert_id[:24] + "...")
        log("revoked", str(revoked))
        pass_test("ca.is_cert_revoked() with certId string — cert not in CRL before revocation")
    except Exception as err:
        fail_test("ca.is_cert_revoked() before revocation", err)

    # 14.6b ca.is_cert_revoked() with PQCert object (pqcert format only)
    if not is_x509 and issued_cert is not None and crl_before is not None:
        try:
            revoked = pq.ca.is_cert_revoked(issued_cert, crl_before)
            if revoked: raise AssertionError("cert should NOT be revoked yet")
            log("revoked", str(revoked))
            pass_test("ca.is_cert_revoked() with PQCert object — cert not in CRL before revocation")
        except Exception as err:
            fail_test("ca.is_cert_revoked() with PQCert object before revocation", err)

    # 14.6 ca.get_cert() — existing cert
    try:
        if not issued_cert_id: raise AssertionError("skipped — ca.issue() failed")
        r = pq.ca.get_cert(issued_cert_id)
        if not r.certificate:              raise AssertionError("missing certificate")
        if not r.status:                   raise AssertionError("missing status")
        if r.status.revoked:               raise AssertionError("cert should not be revoked yet")
        if r.status.expired:               raise AssertionError("cert should not be expired")
        if r.status.revokedAt is not None: raise AssertionError("revokedAt should be None")
        if isinstance(r.certificate, str):
            log("format",  "x509")
            log("pem",     r.certificate[:27] + "...")
            if r.meta is None:
                raise AssertionError("x509 get_cert(): meta should not be None")
            if not r.meta.certId:    raise AssertionError("meta.certId missing")
            if not r.meta.caId:      raise AssertionError("meta.caId missing")
            if not r.meta.subject:   raise AssertionError("meta.subject missing")
            if not r.meta.format:    raise AssertionError("meta.format missing")
            if not r.meta.algorithm: raise AssertionError("meta.algorithm missing")
            log("meta.certId",    r.meta.certId)
            log("meta.format",    r.meta.format)
        else:
            log("format",  "pqcert")
            log("certId",  r.certificate.id)
            if r.meta is not None:
                raise AssertionError("pqcert get_cert(): meta should be None")
        log("revoked", str(r.status.revoked))
        log("expired", str(r.status.expired))
        pass_test("ca.get_cert() — certificate retrieved with correct status and meta")
    except Exception as err:
        fail_test("ca.get_cert()", err)

    # 14.7 ca.get_cert() — non-existent certId returns 404
    try:
        pq.ca.get_cert("cert_nonexistent_000000000000000000000000")
        fail_test("ca.get_cert() non-existent certId — should have raised", "did not raise")
    except PQAuthError as err:
        if err.code == "API_ERROR" and err.status == 404:
            log("certId", "cert_nonexistent_... → 404")
            pass_test("ca.get_cert() — raises API_ERROR(404) for non-existent certId")
        else:
            fail_test("ca.get_cert() non-existent certId", err)
    except Exception as err:
        fail_test("ca.get_cert() non-existent certId", err)

    # 14.8 ca.revoke_cert()
    try:
        if not issued_cert_id: raise AssertionError("skipped — ca.issue() failed")
        r = pq.ca.revoke_cert(issued_cert_id, "python sdk integration test")
        if not r.certId:                           raise AssertionError("missing certId")
        if not r.revokedAt:                        raise AssertionError("missing revokedAt")
        if r.reason != "python sdk integration test": raise AssertionError(f"wrong reason: {r.reason}")
        if not isinstance(r.usage.freeRemaining, int): raise AssertionError("missing usage")
        if is_x509:
            if r.format != "x509":
                raise AssertionError(f"x509 revoke_cert(): expected format='x509', got {r.format!r}")
            log("format", r.format)
        log("certId",    r.certId)
        log("revokedAt", str(r.revokedAt))
        log("reason",    r.reason)
        pass_test("ca.revoke_cert() — certificate revoked successfully")
    except Exception as err:
        fail_test("ca.revoke_cert()", err)

    # 14.9 ca.revoke_cert() — already revoked should return 409
    try:
        if not issued_cert_id: raise AssertionError("skipped — ca.issue() failed")
        pq.ca.revoke_cert(issued_cert_id, "duplicate revocation")
        fail_test("ca.revoke_cert() duplicate — should have raised", "did not raise")
    except PQAuthError as err:
        if err.status == 409:
            pass_test("ca.revoke_cert() duplicate — correctly returns 409")
        else:
            fail_test("ca.revoke_cert() duplicate", err)
    except Exception as err:
        fail_test("ca.revoke_cert() duplicate", err)

    # 14.10 ca.get_crl() — after revocation
    crl_after = None
    crl_after_result = None
    try:
        r = pq.ca.get_crl()
        if not isinstance(r.crl, list): raise AssertionError("crl is not a list")
        if r.raw is None or not r.raw.get("signature"):
            raise AssertionError("CRL after revocation: the signed list (raw.signature) is missing")
        crl_after = r.crl
        crl_after_result = r
        entry = next((e for e in r.crl if e.certId == issued_cert_id), None)
        if entry:
            reason_is_valid = entry.reason is None or isinstance(entry.reason, str)
            if not reason_is_valid:
                raise AssertionError(f"reason must be str or None, got: {type(entry.reason)}")
            log("reason type", "None" if entry.reason is None else f'"{entry.reason}"')
        log("crl entries after revocation", str(len(r.crl)))
        pass_test("ca.get_crl() after revocation — CRL fetched, reason field is str or None")
    except Exception as err:
        fail_test("ca.get_crl() after revocation", err)

    # 14.10b ca.verify_crl() — optional (requires FIPSIGN_ROOT_CERT_JSON or FIPSIGN_ROOT_CERT_PEM, as 14.4)
    if ROOT_CERT_JSON_STR or ROOT_CERT_PEM_STR:
        try:
            if crl_after_result is None:
                raise AssertionError("skipped — previous steps failed")
            if crl_after_result.format == "x509":
                crl_root = ROOT_CERT_PEM_STR
            else:
                from fipsign.types import PQCert as _PQCert
                crl_root = _PQCert.from_dict(json.loads(ROOT_CERT_JSON_STR)) if ROOT_CERT_JSON_STR else None
            if not crl_root:
                raise AssertionError(f"no root certificate for this kind of CA ({crl_after_result.format})")
            ok = pq.ca.verify_crl(crl_after_result, crl_root)
            if not ok.valid:
                raise AssertionError(f"the list did not verify: {ok.error}")
            if abs(time.time() - ok.generatedAt) > 120:
                raise AssertionError(f"generatedAt is not recent: {ok.generatedAt}")
            hidden = dict(crl_after_result.raw)
            hidden["revokedCerts"] = [e for e in hidden["revokedCerts"] if e["certId"] != issued_cert_id]
            if pq.ca.verify_crl(hidden, crl_root).valid:
                raise AssertionError("the same list without the revocation must not verify")
            log("generatedAt", datetime.fromtimestamp(ok.generatedAt).isoformat())
            pass_test("ca.verify_crl() — the signed list verifies with the root; without the revocation it does not")
        except Exception as err:
            fail_test("ca.verify_crl()", err)
    else:
        print(f"  {DIM}  → ca.verify_crl() tests skipped (no FIPSIGN_ROOT_CERT_JSON / FIPSIGN_ROOT_CERT_PEM){RESET}")

    # 14.11 ca.is_cert_revoked() — after revocation, using certId string
    try:
        if issued_cert_id is None or crl_after is None:
            raise AssertionError("skipped — previous steps failed")
        revoked = pq.ca.is_cert_revoked(issued_cert_id, crl_after)
        if not revoked: raise AssertionError("cert SHOULD be revoked now")
        log("certId",  issued_cert_id[:24] + "...")
        log("revoked", str(revoked))
        pass_test("ca.is_cert_revoked() with certId string — cert found in CRL after revocation")
    except Exception as err:
        fail_test("ca.is_cert_revoked() after revocation", err)

    # 14.11b ca.is_cert_revoked() with PQCert object after revocation (pqcert only)
    if not is_x509 and issued_cert is not None and crl_after is not None:
        try:
            revoked = pq.ca.is_cert_revoked(issued_cert, crl_after)
            if not revoked: raise AssertionError("cert SHOULD be revoked now")
            log("revoked", str(revoked))
            pass_test("ca.is_cert_revoked() with PQCert object — cert found in CRL after revocation")
        except Exception as err:
            fail_test("ca.is_cert_revoked() with PQCert object after revocation", err)

    # 14.12 ca.get_cert() — status after revocation
    try:
        if not issued_cert_id: raise AssertionError("skipped — ca.issue() failed")
        r = pq.ca.get_cert(issued_cert_id)
        if not r.status.revoked:   raise AssertionError("cert should be revoked now")
        if not r.status.revokedAt: raise AssertionError("revokedAt should be set")
        log("revoked",   str(r.status.revoked))
        log("revokedAt", str(r.status.revokedAt))
        pass_test("ca.get_cert() after revocation — status.revoked is True")
    except Exception as err:
        fail_test("ca.get_cert() after revocation", err)

    # ─── 15 zes.sign() / zes.verify() ────────────────────────────────────────
    section("15 · zes.sign() / zes.verify()")
    try:
        import base64
        data = {"patient": "Jane Doe", "diagnosis": "confidential", "record_id": "MR-2026-4491"}

        r = pq.zes.sign(data)
        if not r.token.payload: raise AssertionError("missing token.payload")
        if not r.hash:          raise AssertionError("missing hash")
        if len(r.hash) != 64:   raise AssertionError(f"hash is {len(r.hash)} chars, expected 64 (hex)")
        if not r.salt or len(r.salt) != 64: raise AssertionError("missing salt")
        decoded_sub = json.loads(base64.b64decode(r.token.payload))["sub"]
        if decoded_sub != "zes:" + r.hash:
            raise AssertionError(f'token sub is "{decoded_sub}", expected "zes:{r.hash}"')
        log("hash", r.hash)
        log("sub",  decoded_sub)
        pass_test("zes.sign() — hashes data locally with a salt and signs zes:<hash>")

        v = pq.zes.verify(r.token, data, r.salt)
        if not v.valid:       raise AssertionError("valid is False")
        if not v.dataMatches: raise AssertionError("dataMatches should be True for original data")
        log("valid",       str(v.valid))
        log("dataMatches", str(v.dataMatches))
        pass_test("zes.verify() — original data matches token hash")

        tampered_data = {**data, "diagnosis": "tampered"}
        v_tampered = pq.zes.verify(r.token, tampered_data, r.salt)
        if not v_tampered.valid:   raise AssertionError("signature itself should still be cryptographically valid")
        if v_tampered.dataMatches: raise AssertionError("dataMatches should be False for tampered data")
        log("valid (tampered data)",       str(v_tampered.valid))
        log("dataMatches (tampered data)", str(v_tampered.dataMatches))
        pass_test("zes.verify() — tampered data correctly reported as not matching")

        # Misma data logica, distinto orden de keys — debe seguir coincidiendo
        # (canonicalizacion recursiva y deterministica, independiente del orden).
        reordered = {"record_id": data["record_id"], "diagnosis": data["diagnosis"], "patient": data["patient"]}
        if not pq.zes.verify(r.token, reordered, r.salt).dataMatches:
            raise AssertionError("dataMatches is False for same data with reordered keys — canonicalization is not deterministic")
        pass_test("zes.verify() — matches regardless of key order")

        try:
            pq.zes.verify(r.token, data)
        except Exception as missing:
            if getattr(missing, "code", None) != "MISSING_SALT": raise
        else:
            raise AssertionError("a salted token verified without its salt")
        pass_test("zes.verify() — a salted token without its salt raises MISSING_SALT")

        pq.revoke(r.token, "zes integration test cleanup")
        pass_test("revoke() on a zes token — works exactly like any other token, no zes-specific call needed")
    except Exception as err:
        fail_test("zes.sign()/zes.verify()", err)

    section("16 · Mandate")

    mandate_id = None
    mandate_token = None

    # 16.1 mandate.emit()
    try:
        r = pq.mandate.emit(
            agent_id=f"agent_test_{int(time.time())}",
            issued_by="sdk_integration_test",
            scope=["read_tickets", "send_reply"],
            budget_total=3,
            expires_in_seconds=3600,
            bearer=True,
        )
        if not r.mandate.id:                 raise AssertionError("missing mandate.id")
        if not r.mandate.token.payload:      raise AssertionError("missing mandate.token.payload")
        if not r.mandate.token.signature:    raise AssertionError("missing mandate.token.signature")
        if r.mandate.status != "active":     raise AssertionError(f'status is "{r.mandate.status}", expected "active"')
        if r.mandate.budgetTotal != 3:       raise AssertionError(f"budgetTotal is {r.mandate.budgetTotal}, expected 3")
        if r.mandate.scope != ["read_tickets", "send_reply"]:
            raise AssertionError(f"scope is {r.mandate.scope}")
        if not isinstance(r.usage.freeRemaining, int): raise AssertionError("missing usage.freeRemaining")
        mandate_id = r.mandate.id
        mandate_token = r.mandate.token
        log("id",     mandate_id)
        log("status", r.mandate.status)
        log("scope",  ", ".join(r.mandate.scope))
        pass_test("mandate.emit() — mandate created with correct fields")
    except Exception as err:
        fail_test("mandate.emit()", err)

    # 16.2 mandate.verify() — granted, in-scope action
    try:
        if not mandate_id: raise AssertionError("skipped — mandate.emit() failed")
        v = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v.result != "granted": raise AssertionError(f'result is "{v.result}", expected "granted" (reason: {v.reason})')
        if v.actionMatched != "read_tickets": raise AssertionError(f'actionMatched is "{v.actionMatched}"')
        if v.budgetRemaining != 2: raise AssertionError(f"budgetRemaining is {v.budgetRemaining}, expected 2")
        log("result",          v.result)
        log("budgetRemaining", str(v.budgetRemaining))
        pass_test("mandate.verify() — in-scope action granted, budget decremented correctly")
    except Exception as err:
        fail_test("mandate.verify() — granted", err)

    # 16.3 mandate.verify() — denied, out-of-scope action (must NOT consume budget)
    try:
        if not mandate_id: raise AssertionError("skipped")
        v = pq.mandate.verify(mandate_token, "delete_everything", 1)
        if v.result != "denied": raise AssertionError(f'result is "{v.result}", expected "denied"')
        if v.reason != "scope_not_authorized": raise AssertionError(f'reason is "{v.reason}", expected "scope_not_authorized"')
        if not v.authorizedScope: raise AssertionError("missing authorizedScope on denial")
        log("reason",          v.reason)
        log("authorizedScope", ", ".join(v.authorizedScope))
        pass_test("mandate.verify() — out-of-scope action denied with reason and authorizedScope")
    except Exception as err:
        fail_test("mandate.verify() — denied (scope)", err)

    # 16.4 mandate.get() — budgetConsumed reflects ONLY the granted call, scope untouched
    try:
        if not mandate_id: raise AssertionError("skipped")
        g = pq.mandate.get(mandate_id)
        if g.mandate.budgetConsumed != 1:
            raise AssertionError(f"budgetConsumed is {g.mandate.budgetConsumed}, expected 1 — a denied verify() must never consume budget")
        if g.mandate.budgetRemaining != 2: raise AssertionError(f"budgetRemaining is {g.mandate.budgetRemaining}, expected 2")
        if g.mandate.scopeCurrent != ["read_tickets", "send_reply"]:
            raise AssertionError("scopeCurrent should be unchanged before narrow()")
        log("budgetConsumed", str(g.mandate.budgetConsumed))
        log("status",         g.mandate.status)
        pass_test("mandate.get() — state reflects only the granted verify(), denial did not consume budget")
    except Exception as err:
        fail_test("mandate.get()", err)

    # 16.5 mandate.list() — mandate appears in the project's list
    try:
        if not mandate_id: raise AssertionError("skipped")
        l = pq.mandate.list()
        found = next((m for m in l.mandates if m.id == mandate_id), None)
        if not found: raise AssertionError(f"mandate {mandate_id} not found in the first page of list() (count: {l.count})")
        if l.count != len(l.mandates): raise AssertionError(f"count is {l.count}, but the page holds {len(l.mandates)} mandates")
        log("count", str(l.count))
        pass_test("mandate.list() — created mandate appears in the first page")
    except Exception as err:
        fail_test("mandate.list()", err)

    # 16.6 mandate.narrow() — shrink scope, confirm the removed action is now denied
    try:
        if not mandate_id: raise AssertionError("skipped")
        p = pq.mandate.narrow(mandate_id, ["read_tickets"])
        if p.scope != ["read_tickets"]: raise AssertionError(f'scope after narrow is {p.scope}, expected ["read_tickets"]')
        log("scope after narrow", ", ".join(p.scope))
        pass_test("mandate.narrow() — scope correctly reduced")

        v_removed = pq.mandate.verify(mandate_token, "send_reply", 1)
        if v_removed.result != "denied": raise AssertionError(f'send_reply should be denied after narrow, got "{v_removed.result}"')
        if v_removed.reason != "scope_not_authorized": raise AssertionError(f'reason is "{v_removed.reason}"')
        pass_test("mandate.verify() — action removed by narrow() is correctly denied")
    except Exception as err:
        fail_test("mandate.narrow()", err)

    # 16.7 Budget exhaustion — 2 remaining, cost=1 each, 3rd consuming call denied
    try:
        if not mandate_id: raise AssertionError("skipped")
        v1 = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v1.result != "granted" or v1.budgetRemaining != 1:
            raise AssertionError(f"unexpected state after 1st consuming call: {v1}")
        v2 = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v2.result != "granted" or v2.budgetRemaining != 0:
            raise AssertionError(f"unexpected state after 2nd consuming call: {v2}")
        v3 = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v3.result != "denied": raise AssertionError(f'3rd call should be denied — budget exhausted, got "{v3.result}"')
        if v3.reason != "budget_exhausted": raise AssertionError(f'reason is "{v3.reason}", expected "budget_exhausted"')
        if v3.budgetConsumedUnits != 3 or v3.budgetTotalUnits != 3:
            raise AssertionError(f"budgetConsumedUnits/budgetTotalUnits mismatch: {v3}")
        log("budgetConsumedUnits", str(v3.budgetConsumedUnits))
        log("budgetTotalUnits",    str(v3.budgetTotalUnits))
        pass_test("mandate.verify() — budget correctly exhausted after 3 granted calls, 4th denied")
    except Exception as err:
        fail_test("mandate — budget exhaustion", err)

    # 16.8 mandate.suspend() → verify() denied specifically for suspension (checked before budget)
    try:
        if not mandate_id: raise AssertionError("skipped")
        p = pq.mandate.suspend(mandate_id)
        if p.status != "suspended": raise AssertionError(f'status is "{p.status}", expected "suspended"')
        pass_test("mandate.suspend() — status set to suspended")

        v = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v.result != "denied": raise AssertionError("verify should be denied while suspended")
        if v.reason != "mandate_suspended":
            raise AssertionError(f'reason is "{v.reason}", expected "mandate_suspended" — suspension must be checked before budget')
        log("reason", v.reason)
        pass_test("mandate.verify() — denied for suspension even with budget already exhausted (confirms check order)")
    except Exception as err:
        fail_test("mandate.suspend()", err)

    # 16.9 mandate.suspend() — idempotent on an already-suspended mandate
    try:
        if not mandate_id: raise AssertionError("skipped")
        p = pq.mandate.suspend(mandate_id)
        if p.status != "suspended": raise AssertionError(f'status is "{p.status}", expected "suspended"')
        if p.message != "Already suspended": raise AssertionError(f'missing/unexpected message: "{p.message}"')
        log("message", p.message)
        pass_test('mandate.suspend() — idempotent, second call reports "Already suspended"')
    except Exception as err:
        fail_test("mandate.suspend() — idempotent", err)

    # 16.10 mandate.resume()
    try:
        if not mandate_id: raise AssertionError("skipped")
        p = pq.mandate.resume(mandate_id)
        if p.status != "active": raise AssertionError(f'status is "{p.status}", expected "active"')
        pass_test("mandate.resume() — status set back to active")
    except Exception as err:
        fail_test("mandate.resume()", err)

    # 16.11 mandate.revoke() → verify() denied specifically for revocation
    try:
        if not mandate_id: raise AssertionError("skipped")
        p = pq.mandate.revoke(mandate_id)
        if p.status != "revoked": raise AssertionError(f'status is "{p.status}", expected "revoked"')
        pass_test("mandate.revoke() — status set to revoked")

        v = pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v.result != "denied": raise AssertionError("verify should be denied after revoke")
        if v.reason != "mandate_revoked": raise AssertionError(f'reason is "{v.reason}", expected "mandate_revoked"')
        log("reason", v.reason)
        pass_test("mandate.verify() — denied after revoke()")
    except Exception as err:
        fail_test("mandate.revoke()", err)

    # 16.12 mandate.narrow() on a revoked mandate — revoke is irreversible, must raise
    try:
        if not mandate_id: raise AssertionError("skipped")
        try:
            pq.mandate.narrow(mandate_id, ["read_tickets"])
            raise AssertionError("narrow() should have raised for a revoked mandate, but succeeded")
        except PQAuthError as err:
            log("error", err.message)
            pass_test("mandate.narrow() — correctly rejected on a revoked (irreversible) mandate")
    except Exception as err:
        fail_test("mandate.narrow() on revoked", err)

    # 16.13 Regression test — invalid API key must surface a real reason, not None
    # (this is exactly the gap found and fixed while building mandate.verify(): generic
    # backend failures like an invalid API key don't carry a "result" field, and must be
    # normalized into result="denied" with a real reason instead of silently dropping it)
    try:
        bad_pq = PQAuth("pqa_" + "0" * 64)
        v = bad_pq.mandate.verify(mandate_token, "read_tickets", 1)
        if v.result != "denied": raise AssertionError(f'expected "denied" for an invalid API key, got "{v.result}"')
        if not v.reason: raise AssertionError("reason is missing/None — the generic-failure normalization regressed")
        log("reason", v.reason)
        pass_test("mandate.verify() — invalid API key surfaces a real reason, not None (regression test)")
    except Exception as err:
        fail_test("mandate.verify() — invalid API key", err)

    # ─── 17 Mandate — proof of possession and pagination ─────────────────────
    section("17 · Mandate — proof of possession and pagination")

    pop_id = None
    pop_token = None
    agent_kp = None

    # 17.1 mandate.emit() with agent_public_key — the mandate requires the agent's signature
    try:
        agent_kp = generate_agent_key_pair()
        if agent_kp.algorithm != "ML-DSA-65": raise AssertionError(f'default algorithm is "{agent_kp.algorithm}", expected "ML-DSA-65"')
        r = pq.mandate.emit(
            agent_id=f"agent_pop_{int(time.time())}",
            issued_by="sdk_integration_test",
            scope=["read_tickets"],
            budget_total=5,
            expires_in_seconds=3600,
            agent_public_key=agent_kp.publicKey,
        )
        if r.mandate.requiresAgentSignature is not True:
            raise AssertionError("emit() result should report requiresAgentSignature=True")
        g = pq.mandate.get(r.mandate.id)
        if g.mandate.requiresAgentSignature is not True:
            raise AssertionError("get() should report requiresAgentSignature=True")
        pop_id = r.mandate.id
        pop_token = r.mandate.token
        log("id", pop_id)
        log("requiresAgentSignature", str(g.mandate.requiresAgentSignature))
        pass_test("mandate.emit(agent_public_key=...) — mandate requires the agent's signature")
    except Exception as err:
        fail_test("mandate.emit() with agent_public_key", err)

    # 17.2 verify() without agent_signature — denied, free
    try:
        if not pop_id: raise AssertionError("skipped")
        v = pq.mandate.verify(pop_token, "read_tickets", 1)
        if v.result != "denied": raise AssertionError(f'result is "{v.result}", expected "denied"')
        if v.reason != "agent_signature_required": raise AssertionError(f'reason is "{v.reason}", expected "agent_signature_required"')
        pass_test("mandate.verify() — denied with agent_signature_required when the agent does not sign")
    except Exception as err:
        fail_test("mandate.verify() — no agent_signature", err)

    # 17.3 sign_agent_call() + verify() — granted
    try:
        if not pop_id: raise AssertionError("skipped")
        sig = sign_agent_call(pop_token, "read_tickets", 1, agent_kp.secretKey)
        v = pq.mandate.verify(pop_token, "read_tickets", 1, agent_signature=sig)
        if v.result != "granted": raise AssertionError(f'result is "{v.result}", expected "granted" (reason: {v.reason})')
        if v.budgetRemaining != 4: raise AssertionError(f"budgetRemaining is {v.budgetRemaining}, expected 4")
        log("result", v.result)
        pass_test("sign_agent_call() + mandate.verify(agent_signature=...) — granted")

        # 17.4 the same signature cannot be used twice
        again = pq.mandate.verify(pop_token, "read_tickets", 1, agent_signature=sig)
        if again.result != "denied" or again.reason != "agent_signature_replayed":
            raise AssertionError(f"reusing a signature should be denied with agent_signature_replayed, got {again.result}/{again.reason}")
        pass_test("mandate.verify() — a signature that already authorized a call is denied (agent_signature_replayed)")
    except Exception as err:
        fail_test("sign_agent_call() + verify()", err)

    # 17.5 a signature is bound to one mandate, action and cost
    try:
        if not pop_id: raise AssertionError("skipped")
        sig = sign_agent_call(pop_token, "read_tickets", 1, agent_kp.secretKey, algorithm=agent_kp.algorithm)
        v = pq.mandate.verify(pop_token, "read_tickets", 2, agent_signature=sig)
        if v.result != "denied" or v.reason != "agent_signature_mismatch":
            raise AssertionError(f"a signature made for cost=1 must not authorize cost=2, got {v.result}/{v.reason}")
        pass_test("mandate.verify() — signature made for another cost is denied (agent_signature_mismatch)")
    except Exception as err:
        fail_test("mandate.verify() — signature bound to the call", err)

    # 17.6 a signature made with another key is rejected
    try:
        if not pop_id: raise AssertionError("skipped")
        other = generate_agent_key_pair()
        sig = sign_agent_call(pop_token, "read_tickets", 1, other.secretKey, algorithm=other.algorithm)
        v = pq.mandate.verify(pop_token, "read_tickets", 1, agent_signature=sig)
        if v.result != "denied" or v.reason != "agent_signature_invalid":
            raise AssertionError(f"a signature from another key must be denied with agent_signature_invalid, got {v.result}/{v.reason}")
        pass_test("mandate.verify() — signature made with another key is denied (agent_signature_invalid)")
    except Exception as err:
        fail_test("mandate.verify() — wrong agent key", err)

    # 17.7 local argument checks (no network)
    try:
        if not pop_id: raise AssertionError("skipped")
        try:
            sign_agent_call(pop_id, "read_tickets", 1, agent_kp.secretKey)  # an id does not say the variant
            raise AssertionError("sign_agent_call() with the id and no algorithm should be rejected")
        except PQAuthError as err:
            if err.code != "INVALID_ARGUMENT": raise AssertionError(f"code is {err.code}, expected INVALID_ARGUMENT")
        try:
            sign_agent_call(pop_token, "read_tickets", 1, "AAAA", algorithm="ML-DSA-65")
            raise AssertionError("a 3-byte secret_key should be rejected")
        except PQAuthError as err:
            if err.code != "INVALID_SECRET_KEY": raise AssertionError(f"code is {err.code}, expected INVALID_SECRET_KEY")
        try:
            sign_agent_call(pop_token, "read_tickets", 1, agent_kp.secretKey, algorithm="ML-DSA-65", expires_in_seconds=61)
            raise AssertionError("a 61-second lifetime should be rejected")
        except PQAuthError as err:
            if err.code != "INVALID_ARGUMENT": raise AssertionError(f"code is {err.code}, expected INVALID_ARGUMENT")
        try:
            sign_agent_call(pop_token, "read_tickets", 1, agent_kp.secretKey, algorithm="ML-DSA-99")
            raise AssertionError("an unknown algorithm should be rejected")
        except PQAuthError as err:
            if err.code != "UNSUPPORTED_ALGORITHM": raise AssertionError(f"code is {err.code}, expected UNSUPPORTED_ALGORITHM")
        pass_test("sign_agent_call() — missing algorithm, bad key, long lifetime and unknown algorithm are rejected locally")
    except Exception as err:
        fail_test("sign_agent_call() — argument checks", err)

    # 17.7b the signed action is trimmed like the backend trims it (JavaScript trim():
    # U+FEFF and U+00A0 are removed, \x1c is not), or a granted call would come back as a mismatch
    try:
        if not pop_id: raise AssertionError("skipped")
        import base64 as _b64, json as _json
        def _signed_action(raw: str) -> str:
            sig = sign_agent_call(pop_id, raw, 1, agent_kp.secretKey, algorithm=agent_kp.algorithm)
            return _json.loads(_b64.b64decode(sig.payload))["action"]
        if _signed_action("\ufeff\u00a0 read_tickets \u3000") != "read_tickets":
            raise AssertionError("JavaScript whitespace around the action was not trimmed")
        if _signed_action("\x1cread_tickets\x1c") != "\x1cread_tickets\x1c":
            raise AssertionError("\\x1c is not whitespace for the backend and must be kept")
        pass_test("sign_agent_call() — the action is trimmed exactly like the backend trims it")
    except Exception as err:
        fail_test("sign_agent_call() — action trimming", err)

    # 17.8 ML-DSA-44 and ML-DSA-87 agent keys. A signature made for another cost is denied with
    # agent_signature_mismatch only AFTER its cryptographic signature verified, so the result
    # proves the variant works without spending budget.
    for variant in ("ML-DSA-44", "ML-DSA-87"):
        try:
            kp = generate_agent_key_pair(variant)
            r = pq.mandate.emit(
                agent_id=f"agent_{variant[-2:]}_{int(time.time())}",
                issued_by="sdk_integration_test",
                scope=["read_tickets"],
                budget_total=5,
                expires_in_seconds=3600,
                agent_public_key=kp.publicKey,
            )
            sig = sign_agent_call(r.mandate.token, "read_tickets", 1, kp.secretKey)
            v = pq.mandate.verify(r.mandate.token, "read_tickets", 2, agent_signature=sig)
            if v.result != "denied" or v.reason != "agent_signature_mismatch":
                raise AssertionError(f"expected denied/agent_signature_mismatch (the signature itself must verify), got {v.result}/{v.reason}")
            pass_test(f"{variant} agent key — the backend verifies the signature made in Python")
        except Exception as err:
            fail_test(f"{variant} agent key", err)

    # 17.9 pagination
    try:
        if not pop_id: raise AssertionError("skipped")
        page1 = pq.mandate.list(limit=1)
        if page1.count != 1 or len(page1.mandates) != 1: raise AssertionError(f"limit=1 should return exactly 1 mandate, got {page1.count}")
        if not page1.nextCursor: raise AssertionError("nextCursor is missing although the project has more mandates")
        page2 = pq.mandate.list(limit=1, cursor=page1.nextCursor)
        if not page2.mandates: raise AssertionError("the second page is empty")
        if page2.mandates[0].id == page1.mandates[0].id: raise AssertionError("the second page repeats the first mandate")
        log("page 1", page1.mandates[0].id)
        log("page 2", page2.mandates[0].id)
        pass_test("mandate.list(limit, cursor) — pages follow each other without repeating")

        found = next((m for m in pq.mandate.list_all(limit=100) if m.id == pop_id), None)
        if not found: raise AssertionError(f"mandate {pop_id} not found by list_all()")
        if found.requiresAgentSignature is not True: raise AssertionError("list_all() should report requiresAgentSignature=True")
        pass_test("mandate.list_all() — walks the pages and reports requiresAgentSignature")
    except Exception as err:
        fail_test("mandate.list() pagination", err)

    # 17.10 a mandate id is escaped: it can only ever name a mandate, never another endpoint
    try:
        try:
            pq.mandate.get("../usage")
            raise AssertionError('get("../usage") returned a result — it reached another endpoint')
        except PQAuthError as err:
            log("error", err.message)
            if err.status != 404: raise AssertionError(f"expected the API to answer 404, got status {err.status}")
        for bad in ("..", ".", "", "  "):
            try:
                pq.mandate.get(bad)
                raise AssertionError(f"get({bad!r}) should be refused")
            except PQAuthError as err:
                if err.code != "INVALID_ARGUMENT": raise AssertionError(f"get({bad!r}): code is {err.code}, expected INVALID_ARGUMENT")
        pass_test("mandate.get() — path characters are escaped, and ids like '..' or '' are refused before any request")
    except Exception as err:
        fail_test("mandate.get() — id escaping", err)

    # 17.11 verify() never raises, even for arguments that are not tokens
    try:
        v = pq.mandate.verify("not a token", "read_tickets", 1)
        if v.result != "denied" or not v.reason: raise AssertionError(f"expected denied with a reason, got {v}")
        v = pq.mandate.verify(pop_token or mandate_token, "read_tickets", 1, agent_signature="not a signature")
        if v.result != "denied" or not v.reason: raise AssertionError(f"expected denied with a reason, got {v}")
        pass_test("mandate.verify() — never raises, even when token or agent_signature is not a PQToken")
    except Exception as err:
        fail_test("mandate.verify() — never raises", err)

    # ─── 18 A failed check is not a rejected token ───────────────────────────
    section("18 · verify() / PQAuthError — a failed check is not a rejected token")

    try:
        token = pq.sign("failure_test", expires_in_seconds=3600).token
        bad = token.to_dict()
        bad["payload"] = "TAMPERED_PAYLOAD"
        r = pq.verify(PQToken.from_dict(bad))
        if r.valid:
            raise Exception("a tampered token was accepted")
        if r.failure != "rejected":
            raise Exception(f"failure is {r.failure!r}, expected 'rejected'")
        if r.retry_after is not None:
            raise Exception("retry_after is set on a rejection")
        log("error", r.error)
        pass_test('verify() — a tampered token is failure="rejected"')
    except Exception as err:
        fail_test('verify() — a tampered token is failure="rejected"', err)

    # A stub FIPSign on localhost answers with exactly the replies we need (no tokens spent, no waiting).
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    reply = {"status": 200, "headers": {}, "body": {"success": True, "valid": True, "payload": {"sub": "u"}}}

    class Stub(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
            data = json.dumps(reply["body"]).encode()
            self.send_response(reply["status"])
            self.send_header("Content-Type", "application/json")
            for k, v in reply["headers"].items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    stub = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    pq_stub = PQAuth("pqa_" + "a" * 64, base_url=f"http://127.0.0.1:{stub.server_address[1]}", timeout=2)
    some_token = PQToken(payload="eyJ4IjoxfQ==", signature="AAAA", algorithm="ML-DSA-65", issuedAt=1)
    RATE = {"success": False, "error": "Rate limit exceeded. Maximum 300 requests per minute per API key.", "code": "rate_limited"}
    QUOTA = {"success": False, "error": "Token limit reached.", "code": "token_quota_exhausted"}

    try:
        cases = [
            ("401 valid:false (revoked)",        401, {},                    {"success": False, "valid": False, "error": "Token has been revoked"}, "rejected", None),
            ("400 malformed token",              400, {},                    {"success": False, "error": "Invalid token format"},                  "rejected", None),
            ("429 rate_limited + Retry-After 7", 429, {"Retry-After": "7"},  RATE,                                                                  "rate_limited", 7),
            ("429 token_quota_exhausted",        429, {},                    QUOTA,                                                                 "quota_exhausted", None),
            ("401 invalid API key (no valid)",   401, {},                    {"success": False, "error": "API key required or invalid."},           "unavailable", None),
            ("500 server error",                 500, {},                    {"success": False, "error": "Internal server error"},                  "unavailable", None),
        ]
        for label, status, headers, body, failure, retry_after in cases:
            reply.update(status=status, headers=headers, body=body)
            r = pq_stub.verify(some_token)
            if r.valid is not False or r.failure != failure or r.retry_after != retry_after:
                raise Exception(f"{label} → valid={r.valid} failure={r.failure} retry_after={r.retry_after}, expected {failure} / {retry_after}")
            log(label, failure + ("" if retry_after is None else f" (retry_after {retry_after})"))
        pass_test("verify() — rejected / rate_limited / quota_exhausted / unavailable are told apart")
    except Exception as err:
        fail_test("verify() — failure kinds", err)

    try:
        reply.update(status=429, headers={"Retry-After": "7"}, body=RATE)
        try:
            pq_stub.sign("x")
            raise Exception("sign() did not raise")
        except PQAuthError as e1:
            if (e1.code, e1.status, e1.server_code, e1.retry_after) != ("API_ERROR", 429, "rate_limited", 7):
                raise Exception(f"rate limit error is {(e1.code, e1.status, e1.server_code, e1.retry_after)}")
        reply.update(status=429, headers={}, body=QUOTA)
        try:
            pq_stub.sign("x")
            raise Exception("sign() did not raise")
        except PQAuthError as e2:
            if (e2.server_code, e2.retry_after) != ("token_quota_exhausted", None):
                raise Exception(f"quota error is {(e2.server_code, e2.retry_after)}")
        pass_test("PQAuthError — server_code and retry_after tell a rate limit from an exhausted quota")
    except Exception as err:
        fail_test("PQAuthError — server_code and retry_after", err)

    try:
        reply.update(status=429, headers={"Retry-After": "7"}, body=RATE)
        z = pq_stub.zes.verify(some_token, {"a": 1})
        if (z.valid, z.dataMatches, z.failure, z.retry_after) != (False, False, "rate_limited", 7):
            raise Exception(f"zes.verify() answered {(z.valid, z.dataMatches, z.failure, z.retry_after)}")
        pass_test("zes.verify() — carries failure and retry_after")
    except Exception as err:
        fail_test("zes.verify() — failure and retry_after", err)

    try:
        from flask import Flask, jsonify
        from fipsign import flask_middleware

        app = Flask(__name__)

        @app.route("/api/profile")
        @flask_middleware(pq_stub)
        def profile():
            return jsonify(ok=True)

        import base64
        import dataclasses

        headers = {"Authorization": "Bearer " + base64.b64encode(json.dumps(dataclasses.asdict(some_token)).encode()).decode()}
        client = app.test_client()
        reply.update(status=401, headers={}, body={"success": False, "valid": False, "error": "Token has been revoked"})
        rejected = client.get("/api/profile", headers=headers)
        if rejected.status_code != 401:
            raise Exception(f"a refused token gave {rejected.status_code}, expected 401")
        reply.update(status=429, headers={"Retry-After": "7"}, body=RATE)
        limited = client.get("/api/profile", headers=headers)
        if (limited.status_code, limited.headers.get("Retry-After")) != (503, "7"):
            raise Exception(f"a rate limit gave {limited.status_code} / Retry-After {limited.headers.get('Retry-After')}, expected 503 / 7")
        reply.update(status=500, headers={}, body={"success": False, "error": "Internal server error"})
        down = client.get("/api/profile", headers=headers)
        if down.status_code != 503 or "Retry-After" in down.headers:
            raise Exception(f"a server error gave {down.status_code}, expected a plain 503")
        pass_test("flask_middleware() — 401 only for a refused token, 503 when FIPSign could not check")
    except ImportError:
        log("flask_middleware()", "skipped — Flask is not installed")
    except Exception as err:
        fail_test("flask_middleware() — 401 vs 503", err)

    stub.shutdown()

    try:
        em = pq.mandate.emit(agent_id="failure_test", issued_by="test-sdk", scope=["read", "write"], budget_total=1, expires_in_seconds=600, bearer=True).mandate
        steps = [("suspend", pq.mandate.suspend), ("resume", pq.mandate.resume), ("revoke", pq.mandate.revoke)]
        for name, fn in steps:
            r = fn(em.id)
            if r.scope != ["read", "write"] or not r.updatedAt:
                raise Exception(f"{name}() came back with scope={r.scope} updatedAt={r.updatedAt}")
            log(name + "()", f"status={r.status} scope={r.scope} updatedAt={r.updatedAt}")
        pass_test("mandate.suspend() / resume() / revoke() — the result carries scope and updatedAt")
    except Exception as err:
        fail_test("mandate PATCH results — scope and updatedAt", err)

    # ─── Summary ─────────────────────────────────────────────────────────────
    total = passed + failed
    print("\n" + "─" * 48)
    print(f"{BOLD}Results: {passed}/{total} passed{RESET}")
    if failed == 0:
        print(f"{GREEN}{BOLD}All tests passed. SDK is working correctly.{RESET}\n")
    else:
        print(f"{RED}{BOLD}{failed} test(s) failed. See above for details.{RESET}\n")
        sys.exit(1)


if __name__ == "__main__":
    try:
        run()
    except Exception as err:
        print(f"\n{RED}Unexpected error:{RESET}", err)
        import traceback
        traceback.print_exc()
        sys.exit(1)
