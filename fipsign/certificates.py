"""
Certificates of your CA: checking them offline, and proving that whoever presents one holds its private key.

Everything here is shared by ``CA`` and ``AsyncCA``; none of it calls FIPSign.
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Union

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.x509.oid import NameOID

from .errors import PQAuthError
from .types import CaAuthResult, CaGetCrlResult, CrlEntry, PQCert, VerifyCertResult, VerifyCrlResult
from .utils import canonicalize_for_signing

# OID for ML-DSA-65 per RFC 9881
_OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"

_CLOCK_SKEW_SECONDS = 300          # a verifier whose clock is a little behind still takes a certificate just issued
_CRL_RENEW_SECONDS = 300           # ask for the revocation list again after this
_CRL_ASK_GAP_SECONDS = 30          # while there is a list to work with, the least time between two requests for it
DEFAULT_MAX_CRL_AGE_SECONDS = 3600


class _Refused(Exception):
    """Why a certificate, or whoever presents it, is not accepted."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class _Holder:
    """What a verified certificate says about who it belongs to."""
    certId:    str
    subject:   str
    publicKey: str
    expiresAt: Optional[int]
    serial:    Optional[str]            = None   # X.509
    meta:      Optional[Dict[str, Any]] = None


# ─── Reading certificates ─────────────────────────────────────────────────────

def _load_pem(pem: str, code: str, message: str) -> "x509.Certificate":
    try:
        return x509.load_pem_x509_certificate(pem.encode())
    except Exception:
        raise _Refused(code, message) from None


def _serial_of_pem(pem: str) -> str:
    """The serial number as the revocation list writes it: lowercase hex without leading zeros."""
    try:
        return format(x509.load_pem_x509_certificate(pem.encode()).serial_number, "x")
    except Exception:
        raise PQAuthError("Not an X.509 certificate in PEM form", "INVALID_CERT") from None


def _as_pqcert(value: Any, message: str) -> PQCert:
    if isinstance(value, PQCert):
        return value
    try:
        return PQCert.from_dict(value)
    except Exception:
        raise _Refused("INVALID_CERT", message) from None


def _check_pqcert(cert: Any, root: Any) -> _Holder:
    cert = _as_pqcert(cert, "Not a PQCert certificate")
    root = _as_pqcert(root, "Expected a CA_ROOT certificate")
    if cert.type != "CA_CERT":
        raise _Refused("INVALID_CERT", "Expected a CA_CERT certificate")
    if root.type != "CA_ROOT":
        raise _Refused("INVALID_CERT", "Expected a CA_ROOT certificate")
    if cert.caId != root.id:
        raise _Refused("INVALID_CERT", "Certificate was not issued by this CA (caId mismatch)")

    now = int(time.time())
    if root.expiresAt is not None and root.expiresAt < now:
        raise _Refused("CERT_EXPIRED", "Root CA certificate has expired")
    if cert.expiresAt is not None and cert.expiresAt < now:
        raise _Refused("CERT_EXPIRED", "Certificate has expired")

    # ML-DSA-65 by the CA over the canonical JSON of the certificate without its signature (meta included).
    unsigned = cert.to_dict()
    unsigned.pop("signature", None)
    try:
        key = MLDSA65PublicKey.from_public_bytes(base64.b64decode(root.publicKey))
        key.verify(base64.b64decode(cert.signature), canonicalize_for_signing(unsigned).encode("utf-8"))
    except Exception:
        raise _Refused("INVALID_CERT", "Invalid certificate signature") from None

    return _Holder(cert.id, cert.subject, cert.publicKey, cert.expiresAt, meta=cert.meta)


def _is_ca(cert: "x509.Certificate") -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _check_x509(cert_pem: str, root_pem: str) -> _Holder:
    cert = _load_pem(cert_pem, "INVALID_CERT", "Not an X.509 certificate in PEM form")
    root = _load_pem(root_pem, "INVALID_ARGUMENT", "root_certificate is not a certificate in PEM form")

    now = datetime.datetime.now(datetime.timezone.utc)
    if cert.not_valid_after_utc < now:
        raise _Refused("CERT_EXPIRED", "Certificate has expired")
    if root.not_valid_after_utc < now:
        raise _Refused("CERT_EXPIRED", "Root CA certificate has expired")
    if cert.not_valid_before_utc > now + datetime.timedelta(seconds=_CLOCK_SKEW_SECONDS):
        raise _Refused("CERT_NOT_YET_VALID", "Certificate is not valid yet")

    cert_oid = cert.signature_algorithm_oid.dotted_string
    if cert_oid != _OID_ML_DSA_65:
        raise _Refused("INVALID_CERT", f"Unsupported signature algorithm: {cert_oid}. Expected ML-DSA-65 ({_OID_ML_DSA_65})")
    root_oid = root.signature_algorithm_oid.dotted_string
    if root_oid != _OID_ML_DSA_65:
        raise _Refused("INVALID_CERT", f"Unsupported root CA algorithm: {root_oid}. Expected ML-DSA-65 ({_OID_ML_DSA_65})")

    if not _is_ca(root):
        raise _Refused("INVALID_CERT", "The root certificate is not a CA certificate")
    if _is_ca(cert):
        raise _Refused("INVALID_CERT", "This is a CA certificate, not a certificate issued to a device")

    try:
        root.public_key().verify(cert.signature, cert.tbs_certificate_bytes)
    except Exception:
        raise _Refused("INVALID_CERT", "Invalid certificate signature — not signed by this root CA") from None
    if cert.issuer != root.subject:
        raise _Refused("INVALID_CERT", "Certificate was not issued by this CA")

    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    serial = format(cert.serial_number, "x")
    return _Holder(
        certId    = f"cert_{serial}",
        subject   = str(names[0].value) if names else "",
        publicKey = base64.b64encode(cert.public_key().public_bytes_raw()).decode(),
        expiresAt = int(cert.not_valid_after_utc.timestamp()),
        serial    = serial,
    )


def _verified(cert: Any, holder: _Holder) -> VerifyCertResult:
    return VerifyCertResult(
        valid=True, cert=cert, certId=holder.certId, subject=holder.subject,
        publicKey=holder.publicKey, expiresAt=holder.expiresAt,
    )


def _verify_cert(cert: Any, root: Any) -> VerifyCertResult:
    """Shared by CA.verify_cert() and AsyncCA.verify_cert(). Never raises."""
    try:
        holder = _check_pqcert(cert, root)
        return _verified(cert if isinstance(cert, PQCert) else PQCert.from_dict(cert), holder)
    except Exception as exc:  # noqa: BLE001 - verify_cert() never raises
        return VerifyCertResult(valid=False, error=str(exc) or "Unknown error")


def _verify_x509_cert(cert_pem: str, root_pem: str) -> VerifyCertResult:
    """Shared by CA.verify_x509_cert() and AsyncCA.verify_x509_cert(). Never raises."""
    try:
        return _verified(cert_pem, _check_x509(cert_pem, root_pem))
    except Exception as exc:  # noqa: BLE001 - verify_x509_cert() never raises
        return VerifyCertResult(valid=False, error=str(exc) or "Unknown error")


def _is_cert_revoked(cert: Any, crl: List[CrlEntry]) -> bool:
    if isinstance(cert, str) and "-----BEGIN" in cert:
        serial = _serial_of_pem(cert)
        return any(entry.serial == serial or entry.certId == f"cert_{serial}" for entry in crl)
    if isinstance(cert, str):
        cert_id = cert
    else:
        cert_id = cert["id"] if isinstance(cert, dict) else cert.id
    return any(entry.certId == cert_id for entry in crl)


# ─── Revocation list verification (offline) ───────────────────────────────────

class _CrlInvalid(Exception):
    """The list is not valid; the message says why. Internal: verify_crl() turns it into a VerifyCrlResult."""


def _crl_entry(e: Any) -> Dict[str, Any]:
    """An entry (CrlEntry or dict) as the fields that are signed, to compare what was read with what was signed."""
    if isinstance(e, CrlEntry):
        return {"certId": e.certId, "reason": e.reason, "revokedAt": e.revokedAt, "serial": e.serial}
    if isinstance(e, dict):
        return {"certId": e.get("certId"), "reason": e.get("reason"), "revokedAt": e.get("revokedAt"), "serial": e.get("serial")}
    return {"not an entry": repr(e)}


def _crl_check(crl: Any, root: Any) -> int:
    """Return the signed generatedAt of the list, or raise _CrlInvalid."""
    # ── The signed object: the list itself (a dict), or the ``raw`` of a get_crl() result ────────────────────
    if isinstance(crl, CaGetCrlResult):
        signed = crl.raw
        if not isinstance(signed, dict) or not isinstance(signed.get("signature"), str):
            raise _CrlInvalid(
                "This list is not signed: pass the result of get_crl() or the signed crl object, "
                "from a FIPSign that signs the list"
            )
        # What the caller reads from the result (crl, caId, subject, generatedAt) has to be what was signed.
        signed_entries = signed.get("revokedCerts")
        if (
            not isinstance(signed_entries, list) or not isinstance(crl.crl, list)
            or crl.caId != signed.get("caId") or crl.subject != signed.get("subject")
            or crl.generatedAt != signed.get("generatedAt")
            or canonicalize_for_signing([_crl_entry(e) for e in crl.crl])
            != canonicalize_for_signing([_crl_entry(e) for e in signed_entries])
        ):
            raise _CrlInvalid("The entries of this result (crl, caId, subject, generatedAt) are not the signed ones (raw)")
    elif isinstance(crl, dict):
        if not isinstance(crl.get("signature"), str):
            raise _CrlInvalid(
                "This list is not signed: pass the result of get_crl() or the signed crl object, "
                "from a FIPSign that signs the list"
            )
        signed = crl
    else:
        raise _CrlInvalid("Expected the result of get_crl() or the signed list (the crl dict of GET /ca/crl)")

    ca_id, generated_at = signed.get("caId"), signed.get("generatedAt")
    if (
        not isinstance(ca_id, str) or not isinstance(signed.get("revokedCerts"), list)
        or not isinstance(generated_at, int) or isinstance(generated_at, bool)
    ):
        raise _CrlInvalid("Malformed list: caId, generatedAt and revokedCerts are required")
    if signed.get("algorithm") != "ML-DSA-65":
        raise _CrlInvalid(f"Unsupported algorithm: {signed.get('algorithm')}. Expected ML-DSA-65")

    # ── The public key of the CA, from its root certificate ──────────────────────────────────────────────────
    fmt = signed.get("format")
    public_key: Any
    if fmt == "pqcert":
        pqcert_hint = "This list is from a PQCert CA: pass its CA_ROOT certificate (a PQCert, or the dict of its JSON)"
        if isinstance(root, dict):
            try:
                root = PQCert.from_dict(root)
            except Exception:
                raise _CrlInvalid(pqcert_hint) from None
        if not isinstance(root, PQCert) or root.type != "CA_ROOT":
            raise _CrlInvalid(pqcert_hint)
        if ca_id != root.id:
            raise _CrlInvalid("This list was not issued by this CA")
        try:
            public_key = MLDSA65PublicKey.from_public_bytes(base64.b64decode(root.publicKey, validate=True))
        except Exception:
            raise _CrlInvalid("The CA_ROOT certificate has a publicKey that is not a valid ML-DSA-65 key") from None
    elif fmt == "x509":
        if not isinstance(root, str):
            raise _CrlInvalid("This list is from an X.509 CA: pass its root certificate in PEM form (a string)")
        try:
            root_cert = x509.load_pem_x509_certificate(root.encode())
            root_oid = root_cert.signature_algorithm_oid.dotted_string
            public_key = root_cert.public_key()
        except Exception:
            raise _CrlInvalid("The root certificate could not be read: pass the PEM of the CA root certificate") from None
        if root_oid != _OID_ML_DSA_65:
            raise _CrlInvalid(f"Unsupported root CA algorithm: {root_oid}. Expected ML-DSA-65 ({_OID_ML_DSA_65})")
        if not isinstance(public_key, MLDSA65PublicKey):
            raise _CrlInvalid("The root certificate does not hold an ML-DSA-65 public key")
    else:
        raise _CrlInvalid(f"Unknown list format: {fmt}")

    # ── The signature: ML-DSA-65 over the canonical JSON of the list without its signature ────────────────────
    try:
        message = canonicalize_for_signing({k: v for k, v in signed.items() if k != "signature"}).encode("utf-8")
    except Exception:
        raise _CrlInvalid("Malformed list: it cannot be written as JSON") from None
    try:
        public_key.verify(base64.b64decode(signed["signature"], validate=True), message)
    except (InvalidSignature, ValueError):
        # a signature of the wrong size or encoding is simply not a valid signature
        raise _CrlInvalid("Invalid list signature — not signed by this CA") from None
    return generated_at


def _verify_crl(crl: Any, root: Any) -> VerifyCrlResult:
    """Shared by CA.verify_crl() and AsyncCA.verify_crl(). Never raises."""
    try:
        return VerifyCrlResult(valid=True, generatedAt=_crl_check(crl, root))
    except _CrlInvalid as exc:
        return VerifyCrlResult(valid=False, error=str(exc))
    except Exception as exc:  # noqa: BLE001 - verify_crl() never raises
        return VerifyCrlResult(valid=False, error=str(exc) or "Unknown error")


# ─── CA sub-client ────────────────────────────────────────────────────────────


# ─── Proof that the holder of a certificate has its private key ───────────────

def create_challenge() -> str:
    """A new challenge: 32 random bytes, in hex. Make one for every attempt and accept it only once."""
    return secrets.token_hex(32)


def _challenge_message(cert_id: str, audience: str, challenge: str) -> bytes:
    """What a device signs. It says what the signature is for, so it cannot be taken for a signature of anything else."""
    return canonicalize_for_signing(
        {"type": "fipsign-cert-auth", "certId": cert_id, "audience": audience, "challenge": challenge}
    ).encode("utf-8")


def _require_text(value: Any, name: str) -> None:
    if not isinstance(value, str) or not value:
        raise PQAuthError(f'"{name}" is required', "INVALID_ARGUMENT")


def sign_challenge(
    *,
    certificate: Union[PQCert, Dict[str, Any], str],
    secret_key: str,
    challenge: str,
    audience: str,
) -> str:
    """
    On the device: answer the challenge of a service, to prove that it holds the private key of its certificate.
    Offline, no API key needed, and the private key never leaves the device. Mirrors ``signChallenge()`` of the JS SDK.

    Parameters
    ----------
    certificate : PQCert | dict | str
        The device's own certificate: a PQCert (or its dict), or an X.509 PEM string.
    secret_key : str
        The private key that goes with it, as ``generate_key_pair()`` returns it (the 32-byte seed, in base64).
    challenge : str
        The challenge the service sent.
    audience : str
        The name of the service that is asking. A signature made for one service is refused by any other.

    Returns
    -------
    str
        The signature, in base64. Send it to the service together with the certificate.

    Examples
    --------
    >>> signature = sign_challenge(certificate=cert, secret_key=kp.secretKey,
    ...                            challenge=challenge, audience="doors.example.com")
    """
    _require_text(challenge, "challenge")
    _require_text(audience, "audience")
    _require_text(secret_key, "secret_key")
    if isinstance(certificate, str):
        cert_id: Any = f"cert_{_serial_of_pem(certificate)}"
    elif isinstance(certificate, dict):
        cert_id = certificate.get("id")
    else:
        cert_id = getattr(certificate, "id", None)
    _require_text(cert_id, "certificate")

    try:
        key = base64.b64decode(secret_key, validate=True)
    except Exception:
        raise PQAuthError("secret_key is not valid base64", "INVALID_SECRET_KEY") from None
    if len(key) == 4032:
        raise PQAuthError(
            "This is the expanded private key of the JavaScript SDK (4032 bytes). Python signs with the 32-byte seed: "
            "make the device keys with generate_key_pair() of this SDK, or sign with the JavaScript SDK.",
            "INVALID_SECRET_KEY",
        )
    if len(key) != 32:
        raise PQAuthError(f"secret_key is not an ML-DSA-65 seed ({len(key)} bytes; expected 32)", "INVALID_SECRET_KEY")
    signature = MLDSA65PrivateKey.from_seed_bytes(key).sign(_challenge_message(cert_id, audience, challenge))
    return base64.b64encode(signature).decode()


def _check_presented(certificate: Any, root_certificate: Any, challenge: Any, audience: Any, signature: Any) -> _Holder:
    """Everything about an attempt that does not depend on the revocation list."""
    for value, name in ((challenge, "challenge"), (audience, "audience"), (signature, "signature")):
        if not isinstance(value, str) or not value:
            raise _Refused("INVALID_ARGUMENT", f'"{name}" is required')
    if certificate is None or root_certificate is None or isinstance(certificate, str) != isinstance(root_certificate, str):
        raise _Refused("INVALID_ARGUMENT", '"certificate" and "root_certificate" are required, both of the same format')

    if isinstance(certificate, str):
        holder = _check_x509(certificate, root_certificate)
    else:
        holder = _check_pqcert(certificate, root_certificate)

    try:
        key = MLDSA65PublicKey.from_public_bytes(base64.b64decode(holder.publicKey, validate=True))
        key.verify(base64.b64decode(signature, validate=True), _challenge_message(holder.certId, audience, challenge))
    except (InvalidSignature, ValueError):
        raise _Refused(
            "INVALID_SIGNATURE", "The answer to the challenge was not signed with the private key of this certificate"
        ) from None
    return holder


def _judge_revocation(holder: _Holder, crl: Any, root_certificate: Any, max_age: int) -> CaAuthResult:
    """The last check: the list is the one this CA signed, recent enough, and the certificate is not in it."""
    try:
        generated_at = _crl_check(crl, root_certificate)
    except Exception as exc:  # noqa: BLE001
        return CaAuthResult(valid=False, code="INVALID_CRL", error=str(exc))
    if time.time() - generated_at > max_age:
        return CaAuthResult(valid=False, code="CRL_TOO_OLD", error=f"The revocation list is older than {max_age} seconds")

    signed = crl.raw if isinstance(crl, CaGetCrlResult) else crl
    for entry in signed["revokedCerts"]:
        if entry.get("certId") == holder.certId or (holder.serial is not None and entry.get("serial") == holder.serial):
            return CaAuthResult(valid=False, code="CERT_REVOKED", error="This certificate has been revoked")
    return CaAuthResult(
        valid=True, certId=holder.certId, subject=holder.subject, publicKey=holder.publicKey,
        expiresAt=holder.expiresAt, meta=holder.meta,
    )


# ─── The revocation list that authenticate() keeps ────────────────────────────

class _ListKept:
    """What the sync and async caches decide alike."""

    def __init__(self) -> None:
        self.value: Optional[CaGetCrlResult] = None
        self.loaded_at = 0.0
        self.asked_at = 0.0

    def usable(self, max_age: int) -> bool:
        return self.value is not None and time.time() - self.value.generatedAt <= max_age

    def fresh(self) -> bool:
        """No need to ask: it was just loaded, or a renewal was just tried."""
        now = time.time()
        return now - self.loaded_at < _CRL_RENEW_SECONDS or now - self.asked_at < _CRL_ASK_GAP_SECONDS


class _RevocationList(_ListKept):
    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()   # one request at a time, shared by everyone waiting for it

    def get(self, load: Callable[[], CaGetCrlResult], max_age: int) -> CaGetCrlResult:
        with self._lock:
            usable = self.usable(max_age)
            if usable and self.fresh():
                return self.value  # type: ignore[return-value]
            self.asked_at = time.time()
            try:
                value = load()
            except Exception:
                if usable:          # a renewal that fails keeps a list that is still young enough
                    return self.value  # type: ignore[return-value]
                raise
            self.value, self.loaded_at = value, time.time()
            return value


class _AsyncRevocationList(_ListKept):
    def __init__(self) -> None:
        super().__init__()
        self._lock: Optional[asyncio.Lock] = None

    async def get(self, load: Callable[[], Awaitable[CaGetCrlResult]], max_age: int) -> CaGetCrlResult:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            usable = self.usable(max_age)
            if usable and self.fresh():
                return self.value  # type: ignore[return-value]
            self.asked_at = time.time()
            try:
                value = await load()
            except Exception:
                if usable:
                    return self.value  # type: ignore[return-value]
                raise
            self.value, self.loaded_at = value, time.time()
            return value
