"""
ca.authenticate() — is whoever presented this certificate its holder, and is the certificate still good?

Offline: no API key, no network, no tokens. A stub FIPSign on localhost serves the revocation list.

Usage:  python tests/test_ca_auth.py        (also runs under pytest)

ca_auth_fixtures.json holds certificates and lists issued by FIPSign (a test CA, with the test devices' private keys),
for PQCert and X.509, the same file the JavaScript SDK tests with. ``expired`` was issued for 60 seconds.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime as real_datetime
import json
import os
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey  # noqa: E402

from fipsign import (  # noqa: E402
    AsyncPQAuth, PQAuth, PQAuthError, PQCert, create_challenge, generate_key_pair, sign_challenge,
)
from fipsign import certificates  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "ca_auth_fixtures.json"), encoding="utf-8") as fh:
    FX = json.load(fh)

AUDIENCE = "doors.example.com"
LONG = 100 * 365 * 24 * 3600   # the lists of the fixtures were signed when they were captured

PASSED: list = []
FAILED: list = []


def check(name: str, cond: bool, why: object = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"PASS  {name}")
    else:
        FAILED.append(name)
        print(f"FAIL  {name}\n        {why}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def ser(value: object) -> str:
    """A serializer written for this test, apart from the SDK's: keys sorted at every level."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ─── A stub FIPSign ───────────────────────────────────────────────────────────

STUB = {"answer": {}, "status": 200, "requests": 0}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        STUB["requests"] += 1
        time.sleep(0.05)
        body = json.dumps(STUB["answer"]).encode()
        self.send_response(STUB["status"])
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve(answer: dict, status: int = 200) -> None:
    STUB.update(answer=answer, status=status)


@contextlib.contextmanager
def later(seconds: float):
    """The clock the SDK reads, moved forward."""
    real = time.time
    time.time = lambda: real() + seconds
    try:
        yield
    finally:
        time.time = real


@contextlib.contextmanager
def years_ago(years: int):
    """The clock certificates.py reads for X.509 dates, moved back."""
    class Past(real_datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return real_datetime.datetime.now(tz) - real_datetime.timedelta(days=365 * years)

    original = certificates.datetime
    certificates.datetime = types.SimpleNamespace(
        datetime=Past, timezone=real_datetime.timezone, timedelta=real_datetime.timedelta,
    )
    try:
        yield
    finally:
        certificates.datetime = original


def attempt(f: dict, device: dict, **overrides) -> dict:
    """One attempt: a new challenge, answered by ``device``."""
    challenge = create_challenge()
    signature = sign_challenge(
        certificate=device["certificate"], secret_key=device["secretKey"], challenge=challenge, audience=AUDIENCE,
    )
    options = dict(
        certificate=device["certificate"], root_certificate=f["root"], challenge=challenge, audience=AUDIENCE,
        signature=signature, crl=f["crl"], max_crl_age_seconds=LONG,
    )
    options.update(overrides)
    return options


def run_format(fmt: str, port: int) -> None:
    f = FX[fmt]
    print(f"\n{fmt}")
    client = lambda: PQAuth(api_key="pqa_" + "0" * 64, base_url=f"http://127.0.0.1:{port}")  # noqa: E731
    pq = client()
    good = f["seeded"]                    # the devices whose keys are seeds, as Python makes them
    good_name = "door-19"

    def refused(name: str, options: dict, code: str, target: PQAuth = pq) -> None:
        r = target.ca.authenticate(**options)
        check(name, r.valid is False and r.code == code, r)

    options = attempt(f, good)
    who = pq.ca.authenticate(**options)
    check("the holder of a certificate of this CA is recognized", who.valid, who)
    check("and it says who it is", who.subject == good_name and who.certId == good["certId"]
          and who.publicKey == good["publicKey"] and who.expiresAt > time.time(), who)
    MLDSA65PublicKey.from_public_bytes(base64.b64decode(good["publicKey"])).verify(
        base64.b64decode(options["signature"]),
        ser({"type": "fipsign-cert-auth", "certId": good["certId"], "audience": AUDIENCE,
             "challenge": options["challenge"]}).encode(),
    )
    check("what is signed: type, certId, audience and challenge", True)

    # Answers signed beforehand by each SDK for the same device: what one signs, the other recognizes.
    for sdk_name, answered in f["answers"].items():
        r = pq.ca.authenticate(**{**attempt(f, good), **answered})
        check(f"the answer of a device that runs the {sdk_name} SDK is recognized", r.valid and r.subject == good_name, r)

    refused("a revoked certificate", attempt(f, f["revokedSeeded"]), "CERT_REVOKED")
    refused("a certificate presented by someone without its key",
            attempt(f, {"certificate": f["good"]["certificate"], "secretKey": good["secretKey"]}), "INVALID_SIGNATURE")
    refused("the answer to another challenge", attempt(f, good, challenge=create_challenge()), "INVALID_SIGNATURE")
    refused("the answer given to another service", attempt(f, good, audience="other.example.com"), "INVALID_SIGNATURE")
    refused("a signature that is not one", attempt(f, good, signature="not-base64 !!"), "INVALID_SIGNATURE")
    refused("a certificate of another CA",
            attempt(f, good, certificate=f["stranger"]["certificate"]), "INVALID_CERT")
    refused("the wrong root", attempt(f, good, root_certificate=f["otherRoot"]), "INVALID_CERT")
    refused("the root presented as a device certificate", {**attempt(f, good), "certificate": f["root"]}, "INVALID_CERT")

    if fmt == "pqcert":
        altered: object = {**good["certificate"], "subject": "door-1"}
    else:
        der = bytearray(x509.load_pem_x509_certificate(good["certificate"].encode())
                        .public_bytes(serialization.Encoding.DER))
        at = bytes(der).index(b"door-19")
        der[at + 6] = ord("1")
        altered = f"-----BEGIN CERTIFICATE-----\n{b64(bytes(der))}\n-----END CERTIFICATE-----\n"
    refused("an altered certificate", {**attempt(f, good), "certificate": altered}, "INVALID_CERT")
    refused("something that is not a certificate",
            {**attempt(f, good), "certificate": "hello" if fmt == "x509" else {"hello": 1}}, "INVALID_CERT")

    expired = f["expired"]
    assert expired["expiresAt"] < time.time(), "the fixtures are less than 60 s old: run again"
    refused("an expired certificate", attempt(f, good, certificate=expired["certificate"]), "CERT_EXPIRED")

    refused("a revocation list of another CA", attempt(f, good, crl=f["otherCrl"]), "INVALID_CRL")
    refused("a list with a revocation removed", attempt(f, good, crl={**f["crl"], "revokedCerts": []}), "INVALID_CRL")
    refused("a list older than accepted", attempt(f, good, max_crl_age_seconds=-1), "CRL_TOO_OLD")

    refused("no challenge", attempt(f, good, challenge=""), "INVALID_ARGUMENT")
    refused("no audience", attempt(f, good, audience=None), "INVALID_ARGUMENT")
    refused("no signature", attempt(f, good, signature=None), "INVALID_ARGUMENT")
    refused("no root", attempt(f, good, root_certificate=None), "INVALID_ARGUMENT")

    serve({"success": True, "crl": f["crl"]})
    result = client().ca.get_crl()
    check("a get_crl() result can be passed as `crl`", pq.ca.authenticate(**attempt(f, good, crl=result)).valid)
    check("and still verifies with verify_crl()", pq.ca.verify_crl(result, f["root"]).valid)

    revoked, fine = f["revoked"], f["good"]
    cert_of = (lambda d: PQCert.from_dict(d["certificate"])) if fmt == "pqcert" else (lambda d: d["certificate"])
    check("is_cert_revoked(): the certificate itself, or its certId",
          pq.ca.is_cert_revoked(cert_of(revoked), result.crl) and pq.ca.is_cert_revoked(revoked["certId"], result.crl)
          and not pq.ca.is_cert_revoked(cert_of(fine), result.crl)
          and not pq.ca.is_cert_revoked(fine["certId"], result.crl))

    verified = (pq.ca.verify_cert(fine["certificate"], f["root"]) if fmt == "pqcert"
                else pq.ca.verify_x509_cert(fine["certificate"], f["root"]))
    check("verifying the certificate alone also says who it belongs to",
          verified.valid and verified.subject == "door-17" and verified.certId == fine["certId"]
          and verified.publicKey == fine["publicKey"] and verified.expiresAt > time.time(), verified)

    if fmt == "x509":
        # Issued before the serial number was the identifier: the list has the certId it was given then, and its serial.
        legacy = f["legacy"]
        entry = next(e for e in f["crl"]["revokedCerts"] if e["certId"] == legacy["certId"])
        check("fixture: the certId of the old certificate is not its serial",
              entry["certId"] != f"cert_{entry['serial']}")
        refused("an old certificate is found revoked by its serial number", attempt(f, legacy), "CERT_REVOKED")
        check("also by is_cert_revoked()", pq.ca.is_cert_revoked(legacy["certificate"], result.crl))

        refused("a root that is not a certificate", attempt(f, good, root_certificate="hello"), "INVALID_ARGUMENT")
        check("verify_x509_cert() refuses a CA certificate as a device certificate",
              not pq.ca.verify_x509_cert(f["root"], f["root"]).valid)
        with years_ago(3):
            refused("a certificate that is not valid yet", attempt(f, good), "CERT_NOT_YET_VALID")


# ─── Things that need a CA made here ──────────────────────────────────────────

class OwnCa:
    def __init__(self) -> None:
        self.key = MLDSA65PrivateKey.generate()
        self.device = generate_key_pair()
        now = int(time.time())
        self.root = self.sign({
            "type": "CA_ROOT", "id": "ca_test", "subject": "Test CA",
            "publicKey": b64(self.key.public_key().public_bytes_raw()), "issuedAt": 1, "expiresAt": now + 100_000,
            "algorithm": "ML-DSA-65", "standard": "NIST FIPS 204",
        })
        self.certificate = self.sign({
            "type": "CA_CERT", "id": "cert_test", "caId": "ca_test", "subject": "door-1",
            "publicKey": self.device.publicKey, "issuedAt": now, "expiresAt": now + 100_000,
            "algorithm": "ML-DSA-65", "standard": "NIST FIPS 204", "meta": {"site": "Córdoba 🏭"},
        })

    def sign(self, obj: dict) -> dict:
        return {**obj, "signature": b64(self.key.sign(ser(obj).encode()))}

    def list_of(self, revoked: list, at: float | None = None) -> dict:
        return {"success": True, "crl": self.sign({
            "caId": "ca_test", "subject": "Test CA", "format": "pqcert", "algorithm": "ML-DSA-65",
            "generatedAt": int(time.time() if at is None else at), "revokedCerts": revoked,
        })}

    def attempt(self, **overrides) -> dict:
        challenge = create_challenge()
        options = dict(
            certificate=self.certificate, root_certificate=self.root, challenge=challenge, audience=AUDIENCE,
            signature=sign_challenge(certificate=self.certificate, secret_key=self.device.secretKey,
                                     challenge=challenge, audience=AUDIENCE),
        )
        options.update(overrides)
        return options


REVOKED = [{"certId": "cert_test", "revokedAt": 1, "reason": "stolen"}]


def run_cache(port: int) -> None:
    print("\nthe revocation list the SDK keeps")
    ca = OwnCa()
    client = lambda: PQAuth(api_key="pqa_" + "0" * 64, base_url=f"http://127.0.0.1:{port}")  # noqa: E731

    pq = client()
    serve(ca.list_of([]))
    STUB["requests"] = 0
    results: list = []
    threads = [threading.Thread(target=lambda: results.append(pq.ca.authenticate(**ca.attempt()))) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("several attempts at once share one request for the list",
          len(results) == 5 and all(r.valid for r in results) and STUB["requests"] == 1, (results, STUB["requests"]))
    who = pq.ca.authenticate(**ca.attempt())
    check("the list is kept, and the meta of the certificate comes back",
          STUB["requests"] == 1 and who.meta == {"site": "Córdoba 🏭"}, who)

    serve(ca.list_of(REVOKED))
    with later(301):
        r = pq.ca.authenticate(**ca.attempt())
    check("a revocation is seen once the list is renewed (5 minutes)",
          r.code == "CERT_REVOKED" and STUB["requests"] == 2, (r, STUB["requests"]))

    pq = client()
    serve(ca.list_of([]))
    pq.ca.authenticate(**ca.attempt())
    serve({"success": False, "error": "boom"}, 500)
    STUB["requests"] = 0
    with later(400):
        first = pq.ca.authenticate(**ca.attempt())
        second = pq.ca.authenticate(**ca.attempt())
    check("if the list cannot be renewed, the one it has serves while it is young enough", first.valid and second.valid)
    check("and it does not ask again for half a minute", STUB["requests"] == 1, STUB["requests"])
    with later(3700):
        r = pq.ca.authenticate(**ca.attempt())
    check("and after that the answer is no", r.code == "CRL_UNAVAILABLE", r)

    r = client().ca.authenticate(**ca.attempt())
    check("no list at all: no", r.code == "CRL_UNAVAILABLE", r)
    serve(ca.list_of([], at=time.time() - 7200))
    r = client().ca.authenticate(**ca.attempt())
    check("a list signed two hours ago is too old", r.code == "CRL_TOO_OLD", r)

    STUB["requests"] = 0
    client().ca.authenticate(**ca.attempt(signature="AAAA"))
    client().ca.authenticate(**ca.attempt(certificate={**ca.certificate, "subject": "x"}))
    check("a bad certificate or a bad answer causes no request to FIPSign", STUB["requests"] == 0, STUB["requests"])

    print("\nsign_challenge(), get_root() and verify_cert()")

    def signing_error(**overrides) -> str | None:
        args = dict(certificate=ca.certificate, secret_key=ca.device.secretKey, challenge="c", audience="a")
        args.update(overrides)
        try:
            sign_challenge(**args)
            return None
        except PQAuthError as exc:
            return exc.code

    check("a private key that is not one", signing_error(secret_key="AAAA") == "INVALID_SECRET_KEY"
          and signing_error(secret_key="!!!") == "INVALID_SECRET_KEY")
    try:
        sign_challenge(certificate=ca.certificate, secret_key=b64(bytes(4032)), challenge="c", audience="a")
        expanded = ""
    except PQAuthError as exc:
        expanded = str(exc)
    check("the JavaScript key is refused with what to do", "JavaScript" in expanded, expanded)
    check("a missing argument", signing_error(challenge="") == "INVALID_ARGUMENT")
    check("a certificate that cannot be read", signing_error(certificate="-----BEGIN x") == "INVALID_CERT")

    pq = client()
    serve({"success": True, "caId": "ca_test", "subject": "Test CA", "format": "pqcert",
           "expiresAt": ca.root["expiresAt"], "rootCertificate": ca.root})
    root = pq.ca.get_root()
    check("get_root() returns the root certificate", isinstance(root.rootCertificate, PQCert) and root.caId == "ca_test", root)

    ok = all(pq.ca.verify_cert(bad, ca.root).valid is False and pq.ca.verify_cert(ca.certificate, bad).valid is False
             for bad in (None, 5, {}, "x"))
    check("verify_cert() never raises, whatever it is given", ok)
    check("verify_cert() takes the dict of the JSON", pq.ca.verify_cert(ca.certificate, ca.root).valid)

    async def run_async() -> None:
        print("\nAsyncPQAuth")
        apq = AsyncPQAuth(api_key="pqa_" + "0" * 64, base_url=f"http://127.0.0.1:{port}")
        serve(ca.list_of([]))
        STUB["requests"] = 0
        results = await asyncio.gather(*[apq.ca.authenticate(**ca.attempt()) for _ in range(5)])
        check("recognizes, sharing one request for the list",
              all(r.valid and r.subject == "door-1" for r in results) and STUB["requests"] == 1, (results, STUB["requests"]))
        serve(ca.list_of(REVOKED))
        with later(301):
            r = await apq.ca.authenticate(**ca.attempt())
        check("sees a revocation once the list is renewed", r.code == "CERT_REVOKED", r)
        r = await apq.ca.authenticate(**ca.attempt(signature="AAAA"))
        check("refuses a bad answer", r.code == "INVALID_SIGNATURE", r)
        check("verify_cert() and is_cert_revoked()", apq.ca.verify_cert(ca.certificate, ca.root).subject == "door-1"
              and apq.ca.is_cert_revoked(ca.certificate, (await apq.ca.get_crl()).crl))
        check("verify_x509_cert()", apq.ca.verify_x509_cert(FX["x509"]["good"]["certificate"], FX["x509"]["root"]).subject == "door-17")
        serve({"success": True, "caId": "ca_test", "subject": "Test CA", "format": "pqcert",
               "expiresAt": ca.root["expiresAt"], "rootCertificate": ca.root})
        check("get_root()", (await apq.ca.get_root()).rootCertificate.id == "ca_test")

    asyncio.run(run_async())


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        check("create_challenge(): 32 random bytes in hex",
              len(create_challenge()) == 64 and create_challenge() != create_challenge())
        for fmt in ("pqcert", "x509"):
            run_format(fmt, server.server_port)
        run_cache(server.server_port)
    finally:
        server.shutdown()
    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    return 1 if FAILED else 0


def test_ca_auth():                                    # pytest entry point
    PASSED.clear()
    FAILED.clear()
    assert main() == 0, FAILED


if __name__ == "__main__":
    sys.exit(main())
