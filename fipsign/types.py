"""
Typed result objects returned by PQAuth methods.
All are plain dataclasses — no behaviour, just structure.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, TypedDict, Union


# ─── Token ────────────────────────────────────────────────────────────────────

@dataclass
class PQToken:
    """
    A signed FIPSign token. Pass this object, or its dict, to verify() and revoke().
    Store it as JSON; reconstruct with PQToken.from_dict(data).
    """
    payload: str
    signature: str
    algorithm: str
    issuedAt: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "payload":   self.payload,
            "signature": self.signature,
            "algorithm": self.algorithm,
            "issuedAt":  self.issuedAt,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PQToken":
        return cls(
            payload   = data["payload"],
            signature = data["signature"],
            algorithm = data["algorithm"],
            issuedAt  = data["issuedAt"],
        )


# ─── sign() ───────────────────────────────────────────────────────────────────

@dataclass
class SignMeta:
    algorithm:        str
    standard:         str
    quantumResistant: bool
    expiresIn:        int
    issuedFor:        str
    projectId:        str
    tokenCost:        int
    source:           Literal["free", "pack", "free+pack"]
    format:           Optional[str] = None   # "jwt" from sign_jwt()
    issuer:           Optional[str] = None   # the "iss" of that JWT


@dataclass
class SignUsage:
    freeRemaining:  int
    packRemaining:  int
    totalRemaining: int
    month:          str


@dataclass
class SignResult:
    token: PQToken
    meta:  SignMeta
    usage: SignUsage


@dataclass
class JwtSignResult:
    """What sign_jwt() returns: the same as sign(), with the token written as a JWT."""
    token: str            # "header.claims.signature". Send it as "Authorization: Bearer <token>"
    meta:  SignMeta
    usage: SignUsage


# ─── verify() ─────────────────────────────────────────────────────────────────

# Why verify() answered valid=False.
#   "rejected"         FIPSign looked at the token and it is not acceptable: bad signature, expired, revoked,
#                      malformed, issued for another project, or a Mandate token. Answer 401.
#   "rate_limited"     Your API key sent too many requests in the current minute. The token was NOT checked:
#                      wait ``retry_after`` seconds and try again.
#   "quota_exhausted"  Your free tokens and your packs are used up. The token was NOT checked and waiting
#                      does not help: buy a pack from the dashboard.
#   "unavailable"      FIPSign could not answer: timeout, network failure, a server error, or an invalid
#                      API key. The token was NOT checked.
# Only "rejected" says something about the token. Do not log a user out because of the other three.
VerifyFailure = Literal["rejected", "rate_limited", "quota_exhausted", "unavailable"]

# Why mandate.verify() answered result="denied": the values of VerifyFailure, plus "outcome_unknown".
#   "rejected"         FIPSign looked at the call and refused it (``reason`` says why: scope, budget, expired, revoked,
#                      suspended, agent signature...) or the request was not well formed. Nothing was consumed.
#   "rate_limited"     Too many requests in the current minute, for your API key or for this mandate. Nothing was
#                      consumed: wait ``retry_after`` seconds and try again.
#   "quota_exhausted"  Your free tokens and your packs are used up. Nothing was consumed (the mandate budget is given
#                      back) and waiting does not help: buy a pack from the dashboard.
#   "unavailable"      FIPSign answered but could not check the call (an invalid API key, or
#                      ``code="idempotency_in_progress"``). Nothing was consumed.
#   "outcome_unknown"  NO usable answer arrived: timeout, network failure, an answer that could not be read, or a server
#                      error. FIPSign may have granted the call, used up its budget and charged its tokens without you
#                      ever hearing about it. Do not act as if it was granted. Repeat it with the same ``idempotency_key``:
#                      it is applied once, whatever happened before. See Mandate 02c in the guide.
# Decide on ``failure``, not on the text of ``reason``. A call that was not granted is always result="denied", so code
# that only checks ``result != "granted"`` keeps working: it never acts on a call that may not have been granted.
MandateVerifyFailure = Literal["rejected", "rate_limited", "quota_exhausted", "unavailable", "outcome_unknown"]


@dataclass
class VerifyResult:
    """
    Returned by verify(). Never raises — check ``valid`` before using ``payload``.

    Attributes
    ----------
    valid : bool
        True if the token is cryptographically valid, unexpired, and not revoked.
    payload : dict | None
        Decoded token payload. Contains ``sub``, ``iat``, ``exp``, and any
        custom fields passed to sign(). None when valid=False.
    error : str | None
        Human-readable error message when valid=False. For your logs: decide on
        ``failure``, not on this text.
    failure : VerifyFailure | None
        Why ``valid`` is False: ``"rejected"`` (the token is not acceptable) or one of
        ``"rate_limited"``, ``"quota_exhausted"``, ``"unavailable"`` (the check could not
        be done). None when ``valid`` is True.
    retry_after : int | None
        Seconds to wait before trying again. Only set with ``failure="rate_limited"``.
    """
    valid:       bool
    payload:     Optional[Dict[str, Any]] = None
    error:       Optional[str]            = None
    failure:     Optional[VerifyFailure]  = None
    retry_after: Optional[int]            = None


# ─── zes ──────────────────────────────────────────────────────────────────────

@dataclass
class ZesSignResult:
    """
    Returned by zes.sign() / AsyncZes.sign(). Same fields as SignResult,
    plus the hex digest that was actually signed and its salt.

    ``salt`` is not part of the token and is never sent to the API: store it
    with the data and pass it to verify(). None with ``salted=False``.
    """
    token: PQToken
    hash:  str
    meta:  SignMeta
    usage: SignUsage
    salt:  Optional[str] = None


@dataclass
class ZesVerifyResult:
    """
    Returned by zes.verify() / AsyncZes.verify(). Same fields as
    VerifyResult, plus whether the supplied data matches the token's hash.

    Attributes
    ----------
    valid : bool
        True if the token itself is cryptographically valid, unexpired,
        and not revoked (same meaning as VerifyResult.valid).
    dataMatches : bool
        True if the data passed to verify() hashes to the same value
        stored in the token. False if the data was altered — even when
        valid is True (the token itself can be legitimate while the data
        given to verify() does not match what was originally signed).
    payload, error, failure, retry_after : same as VerifyResult.
    """
    valid:       bool
    dataMatches: bool
    payload:     Optional[Dict[str, Any]] = None
    error:       Optional[str]            = None
    failure:     Optional[VerifyFailure]  = None
    retry_after: Optional[int]            = None


# ─── seal ─────────────────────────────────────────────────────────────────────

@dataclass
class SealMeta:
    projectId: str
    tokenCost: int
    source:    str


@dataclass
class SealCreateResult:
    """
    Returned by seal.create(). ``seal`` is the seal file, as a dict: keep it, as JSON, next to the document.
    """
    seal:           Dict[str, Any]
    sealId:         str
    sealedAt:       int
    hash:           str
    keyFingerprint: str
    reference:      Optional[str]
    meta:           SealMeta
    usage:          SignUsage


@dataclass
class SealCheck:
    """
    Returned by verify_seal(), verify_seal_offline() and seal.verify().

    ``reason`` says why a seal is not good: ``"document_changed"``, ``"annulled"``, ``"not_on_record"``,
    ``"bad_signature"``, ``"untrusted_key"`` (offline) or ``"not_a_seal"``. ``failure`` is ``"rejected"`` when the seal
    was checked and is not good, and ``"rate_limited"`` or ``"unavailable"`` when it could not be checked.
    ``reference`` is what whoever sealed it wrote: their words, not checked by FIPSign.
    """
    valid:          bool
    reason:         Optional[str] = None
    sealId:         Optional[str] = None
    projectId:      Optional[str] = None
    sealedAt:       Optional[int] = None
    annulledAt:     Optional[int] = None
    keyFingerprint: Optional[str] = None
    reference:      Optional[str] = None
    failure:        Optional[str] = None
    error:          Optional[str] = None
    retry_after:    Optional[int] = None


@dataclass
class SealBatchResult(SealCreateResult):
    """
    Returned by seal.create_batch(): what create() returns, and ``batch``. Keep it, as JSON, next to the records: with
    them, batch_proof() proves any single one later. Its ``secret`` is private: what you hand out is a proof.
    """
    batch:          Dict[str, Any]


@dataclass
class ProofCheck(SealCheck):
    """
    Returned by verify_proof(), verify_proof_offline() and seal.verify_proof(). Like SealCheck; ``reason`` can also be
    ``"not_a_proof"``, and ``"document_changed"`` means that the record or its proof is not what was sealed. ``record``
    (a str, or bytes), ``index`` and ``count`` are filled only when ``valid``.
    """
    record:         Union[str, bytes, None] = None
    index:          Optional[int] = None
    count:          Optional[int] = None


@dataclass
class SealSummary:
    sealId:         str
    hash:           str
    reference:      Optional[str]
    sealedBy:       Optional[str]   # name of the API key that made it, or "dashboard"
    sealedAt:       int
    annulledAt:     Optional[int]
    keyFingerprint: str


@dataclass
class SealListResult:
    seals:      List[SealSummary]
    nextCursor: Optional[str] = None


@dataclass
class SealGetResult:
    sealId:         str
    hash:           str
    reference:      Optional[str]
    sealedBy:       Optional[str]
    sealedAt:       int
    annulledAt:     Optional[int]
    keyFingerprint: str
    seal:           Optional[Dict[str, Any]] = None


@dataclass
class SealAnnulResult:
    sealId:     str
    annulledAt: int


# ─── revoke() ─────────────────────────────────────────────────────────────────

@dataclass
class RevokeResult:
    success:   bool
    message:   str
    revokedAt: Optional[int] = None
    sub:       Optional[str] = None
    expiresAt: Optional[int] = None
    note:      Optional[str] = None


# ─── revoke_subject() ─────────────────────────────────────────────────────────

@dataclass
class RevokeSubjectResult:
    success:   bool
    message:   str
    sub:       Optional[str] = None
    revokedAt: Optional[int] = None   # Unix seconds: what was signed for sub until then is revoked
    note:      Optional[str] = None


# ─── usage() ──────────────────────────────────────────────────────────────────

@dataclass
class MonthlyEntry:
    month:      str
    tokensUsed: int
    fromFree:   int
    fromPack:   int
    operations: int = 0   # calls of the month that cost tokens


@dataclass
class PackEntry:
    id:              str
    packType:        str
    tokensPurchased: int
    purchasedAt:     int
    paymentRef:      Optional[str]


@dataclass
class UsageCurrent:
    month:          str
    freeUsed:       int
    freeRemaining:  int
    freeLimit:      int
    packRemaining:  int
    totalRemaining: int
    lowBalanceThreshold: Optional[int] = None   # the balance the account is warned at; set in the dashboard


@dataclass
class UsageResult:
    current:        UsageCurrent
    monthlyHistory: List[MonthlyEntry]
    packs:          List[PackEntry]
    developer:      Dict[str, str]
    note:           str


# ─── webhooks ─────────────────────────────────────────────────────────────────

WebhookEventType = Literal[
    "token.revoked",
    "certificate.revoked",
    "certificate.expiring",
    "ca.changed",
    "keys.rotated",
    "api_key.created",
    "api_key.revoked",
    "mandate.denied",
    "mandate.budget_low",
    "mandate.budget_exhausted",
    "mandate.narrowed",
    "mandate.suspended",
    "mandate.resumed",
    "mandate.revoked",
    "mandate.revoked_all",
    "balance.low",
    "balance.exhausted",
    "webhook.test",      # only sent by the test button of the dashboard
]


@dataclass
class WebhookEvent:
    """What FIPSign sends to a webhook address: verify_webhook() returns it."""
    id:        str               # one per event, the same on every retry and resend: keep it to ignore repeats
    type:      str               # one of WebhookEventType
    timestamp: str               # when it happened, ISO 8601
    data:      Dict[str, Any]    # depends on the type: see the webhooks section of the developer guide


# ─── health() ─────────────────────────────────────────────────────────────────

@dataclass
class HealthResult:
    status:           str
    algorithm:        str
    standard:         str   # "NIST FIPS 204"
    quantumResistant: bool
    version:          str


# ─── Certificate Authority ─────────────────────────────────────────────────────
#
# Two CA formats are supported by the FIPSign backend:
#
#   pqcert — FIPSign's native JSON certificate format.
#            certificate field is a PQCert dataclass.
#
#   x509   — Standard X.509 v3 certificate with ML-DSA-65 signature.
#            certificate field is a PEM string (str).
#            Interoperable with OpenSSL 3.5+, standard PKI tooling.
#
# The Python SDK handles both formats transparently. The format of a CA is
# determined at creation time (dashboard) and cannot be changed afterwards.
# All CA operations (issue, revoke, get_cert, get_crl) work with both formats.
#
# Offline cryptographic operations:
#   verify_cert()      — verifies PQCert certificates locally (ca.py).
#   verify_x509_cert() — verifies X.509 PEM certificates locally (ca.py).
#   Both use pyca/cryptography >= 48.0.0, included as a dependency.
#   generate_key_pair() IS available via pyca/cryptography >= 48.0.0 —
#   see ca.py and README for usage and the seed-vs-expanded-key distinction.

CaFormat = Literal["pqcert", "x509"]
CaAlgorithm = Literal["ML-DSA-65", "ML-DSA-87"]
# "active": the CA that issues. "retired": replaced, its certificates keep being valid. "compromised": nothing it
# signed is to be accepted.
CaStatus = Literal["active", "retired", "compromised"]


@dataclass
class PQCert:
    """A post-quantum certificate in FIPSign's native PQCert format."""
    type:      str
    id:        str
    subject:   str
    publicKey: str
    issuedAt:  int
    algorithm: str
    standard:  str
    signature: str
    caId:      Optional[str]            = None
    expiresAt: Optional[int]            = None
    meta:      Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "type":      self.type,
            "id":        self.id,
            "subject":   self.subject,
            "publicKey": self.publicKey,
            "issuedAt":  self.issuedAt,
            "algorithm": self.algorithm,
            "standard":  self.standard,
            "signature": self.signature,
        }
        if self.caId      is not None: d["caId"]      = self.caId
        if self.expiresAt is not None: d["expiresAt"] = self.expiresAt
        if self.meta      is not None: d["meta"]      = self.meta
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PQCert":
        return cls(
            type      = data["type"],
            id        = data["id"],
            subject   = data["subject"],
            publicKey = data["publicKey"],
            issuedAt  = data["issuedAt"],
            algorithm = data["algorithm"],
            standard  = data["standard"],
            signature = data["signature"],
            caId      = data.get("caId"),
            expiresAt = data.get("expiresAt"),
            meta      = data.get("meta"),
        )


def _root_result(data: Dict[str, Any]) -> CaRootResult:
    """The answer of GET /ca/root."""
    root = data.get("rootCertificate")
    return CaRootResult(
        caId=data.get("caId"), subject=data.get("subject"), format=data.get("format"),
        expiresAt=data.get("expiresAt"), algorithm=data.get("algorithm"),
        rootCertificate=None if root is None else _parse_certificate(root),
        acceptedRoots=[_parse_certificate(r) for r in data.get("acceptedRoots", [])],
        cas=[
            CaInfo(
                caId=c["caId"], subject=c["subject"], format=c["format"], algorithm=c["algorithm"],
                status=c["status"], expiresAt=c["expiresAt"], keyId=c["keyId"],
            )
            for c in data.get("cas", [])
        ],
    )


def _parse_certificate(raw: Any) -> Union[PQCert, str]:
    """
    Parse a certificate from a backend response.

    The backend returns either:
      - A dict (pqcert format) → PQCert
      - A string (x509 PEM format) → str

    This helper is used internally by ca.issue(), ca.get_cert(), etc.
    """
    if isinstance(raw, str):
        return raw          # x509 PEM
    if isinstance(raw, dict):
        return PQCert.from_dict(raw)
    raise ValueError(f"Unexpected certificate type: {type(raw)}")


@dataclass
class CaExpiry:
    """
    Present in CaIssueMeta when the requested expiresInSeconds was truncated
    to fit within the CA root's remaining lifetime (RFC 5280 compliance).
    """
    truncated:                 bool
    requestedExpiresInSeconds: int
    resolvedExpiresInSeconds:  int


@dataclass
class CaIssueMeta:
    certId:    str
    caId:      str
    subject:   str
    issuedAt:  int
    expiresAt: int
    algorithm: str
    standard:  str
    format:    str = "pqcert"  # "pqcert" | "x509"
    caExpiry:  Optional["CaExpiry"] = None  # present only when lifetime was truncated


@dataclass
class CaIssueUsage:
    freeRemaining:  int
    packRemaining:  int
    totalRemaining: int


@dataclass
class CaIssueResult:
    """
    Result of ca.issue().

    Attributes
    ----------
    certificate : PQCert | str
        For pqcert CAs: a PQCert dataclass.
        For x509 CAs: a PEM string (-----BEGIN CERTIFICATE-----...).
    meta : CaIssueMeta
        certId, caId, subject, issuedAt, expiresAt, algorithm, standard, format.
    usage : CaIssueUsage
        Token balance after the operation.
    """
    certificate: Union[PQCert, str]
    meta:        CaIssueMeta
    usage:       CaIssueUsage


@dataclass
class CaRevokeCertResult:
    certId:    str
    revokedAt: int
    reason:    Optional[str]
    usage:     CaIssueUsage
    format:    Optional[str] = None  # "x509" for X.509 CAs, absent for pqcert


@dataclass
class CaCertStatus:
    revoked:   bool
    expired:   bool
    revokedAt: Optional[int]
    expiresAt: int
    caStatus:  Optional[str] = None   # what became of the CA that issued it (CaStatus)


@dataclass
class CaGetCertMeta:
    """
    Additional metadata returned by get_cert() for X.509 CAs.
    Not present in pqcert CA responses.
    """
    certId:    str
    caId:      str
    subject:   str
    format:    str   # "x509"
    algorithm: str


@dataclass
class CaGetCertResult:
    """
    Result of ca.get_cert().

    Attributes
    ----------
    certificate : PQCert | str
        For pqcert CAs: a PQCert dataclass.
        For x509 CAs: a PEM string.
    status : CaCertStatus
        revoked, expired, revokedAt, expiresAt.
    meta : CaGetCertMeta | None
        Additional metadata for X.509 CAs (certId, caId, subject, format,
        algorithm). None for pqcert CAs.
    """
    certificate: Union[PQCert, str]
    status:      CaCertStatus
    meta:        Optional[CaGetCertMeta] = None


@dataclass
class CrlEntry:
    certId:    str
    revokedAt: int
    reason:    Optional[str]
    serial:    Optional[str] = None  # X.509 CAs: the serial number of the revoked certificate, in hex


@dataclass
class CaGetCrlResult:
    """
    Result of ca.get_crl().

    Attributes
    ----------
    caId : str
    subject : str
    crl : list[CrlEntry]
        Revoked certificate entries. Empty list if nothing has been revoked.
    generatedAt : int
        Unix timestamp when the CRL was generated.
    format : str
        "pqcert" or "x509". The CRL is signed with ML-DSA-65 by the CA, for both
        formats: check the signature with ca.verify_crl().
    raw : dict | None
        The full signed CRL object from the backend, including its ``signature``
        field (both formats). None only for an answer that is a plain array
        without a signature.
    """
    caId:        str
    subject:     str
    crl:         List[CrlEntry]
    generatedAt: int
    format:      str        = "pqcert"
    raw:         Optional[Dict[str, Any]] = None


@dataclass
class VerifyCertResult:
    """
    Returned by ca.verify_cert() and ca.verify_x509_cert().

    Attributes
    ----------
    valid : bool
        True if the certificate signature is valid and the certificate has not expired.
        Does NOT check revocation — call is_cert_revoked() for that.
    cert : PQCert | str | None
        For ca.verify_cert() (PQCert format): the verified PQCert dataclass.
        For ca.verify_x509_cert() (X.509 format): the verified PEM string.
        None when valid=False.
    error : str | None
        Human-readable error message when valid=False.

        From ca.verify_cert() (PQCert):
            'Expected a CA_CERT certificate'
            'Expected a CA_ROOT certificate'
            'Certificate was not issued by this CA (caId mismatch)'
            'Root CA certificate has expired'
            'Certificate has expired'
            'Invalid certificate signature'

        From ca.verify_x509_cert() (X.509):
            'Root CA certificate has expired'
            'Certificate has expired'
            'Invalid certificate signature — not signed by this root CA'
            'Unsupported signature algorithm: <OID>. Expected ML-DSA-65 (2.16.840.1.101.3.4.3.18)'
            'Unsupported root CA algorithm: <OID>. Expected ML-DSA-65 (2.16.840.1.101.3.4.3.18)'
    """
    valid: bool
    cert:  Optional[Union[PQCert, str]] = None  # PQCert for pqcert, str (PEM) for x509
    error: Optional[str]                = None
    # Who the certificate belongs to. Only when valid.
    certId:    Optional[str] = None
    subject:   Optional[str] = None
    publicKey: Optional[str] = None
    expiresAt: Optional[int] = None


@dataclass
class CaInfo:
    """One CA of the project, as ca.get_root() lists it."""
    caId:      str
    subject:   str
    format:    str
    algorithm: str
    status:    str   # CaStatus
    expiresAt: int
    keyId:     str   # names the CA by its public key: what ca.get_crl(key_id=...) takes


@dataclass
class CaRootResult:
    """
    Returned by ca.get_root(). The first fields are of the CA that issues today, and are None after a CA was declared
    compromised, until another one is made.
    """
    caId:            Optional[str]
    subject:         Optional[str]
    format:          Optional[str]
    expiresAt:       Optional[int]
    rootCertificate: Optional[Union[PQCert, str]]  # PQCert for pqcert, str (PEM) for x509
    algorithm:       Optional[str]               = None
    # What a verifier should accept today: the root of the active CA and of the retired ones.
    acceptedRoots:   List[Union[PQCert, str]]    = field(default_factory=list)
    cas:             List[CaInfo]                = field(default_factory=list)


@dataclass
class CaAuthResult:
    """
    Returned by ca.authenticate(). Never raises — check ``valid``.

    Attributes
    ----------
    valid : bool
        True if the certificate is from your CA and in date, whoever presented it holds its private key, and it
        has not been revoked.
    certId, subject, publicKey, expiresAt, meta
        Who it is. Only when valid.
    code : str | None
        Why not: INVALID_ARGUMENT, INVALID_CERT, CERT_EXPIRED, CERT_NOT_YET_VALID, INVALID_SIGNATURE,
        CERT_REVOKED, CRL_UNAVAILABLE, INVALID_CRL, CRL_TOO_OLD or CA_COMPROMISED.
    error : str | None
        The same, for your logs.
    """
    valid:     bool
    certId:    Optional[str]            = None
    subject:   Optional[str]            = None
    publicKey: Optional[str]            = None
    expiresAt: Optional[int]            = None
    meta:      Optional[Dict[str, Any]] = None
    code:      Optional[str]            = None
    error:     Optional[str]            = None


@dataclass
class VerifyCrlResult:
    """
    Returned by ca.verify_crl().

    Attributes
    ----------
    valid : bool
        True if the revocation list was signed by the CA whose root you passed, and
        what you read from it is what was signed.
    generatedAt : int | None
        Unix time (seconds) at which the CA generated and signed the list. Only when
        valid. The signature covers it, so it cannot be moved forward: how old a list
        you are willing to accept is up to you (``time.time() - generatedAt``).
    error : str | None
        Why the list is not valid, when valid=False.
    """
    valid:       bool
    generatedAt: Optional[int] = None
    error:       Optional[str] = None


# ─── Key generation ───────────────────────────────────────────────────────────

@dataclass
class KeyPairResult:
    """
    Result of generate_key_pair().

    Attributes
    ----------
    publicKey : str
        Base64-encoded ML-DSA-65 public key (1952 bytes decoded).
        Compatible with the FIPSign backend and the JS SDK.
    secretKey : str
        Base64-encoded ML-DSA-65 key seed (32 bytes decoded).

        The same form generateKeyPair() of the JS SDK returns from 0.39.0.

        To sign from Python using this secretKey::

            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
            import base64

            private_key = MLDSA65PrivateKey.from_seed_bytes(
                base64.b64decode(secret_key)
            )
            signature = private_key.sign(message)
    """
    publicKey: str  # base64(1952 bytes)
    secretKey: str  # base64(32 bytes — seed form, see docstring)


# ─── Mandate ──────────────────────────────────────────────────────────────────
#
# Bounded, revocable authorization for AI agents, IoT devices, and automated
# services. Two layers:
#
#   Immutable — covered by the ML-DSA signature: agentId, issuedBy,
#               scopeOriginal, budgetTotal, unit, decimals, limits,
#               expiresAt. Cannot change.
#   Mutable   — stored server-side: scopeCurrent, the budget and limits in
#               force (narrow() only lowers them), what was consumed, status.
#               Updated via narrow()/suspend()/resume()/revoke() without
#               invalidating the token.
#
# See the developer guide's Mandate section for the full explanation of
# the lifecycle and budget semantics.

MandateStatus = Literal["active", "suspended", "revoked", "expired"]

#: A budget, a cost or a maximum. A mandate without ``decimals`` counts whole units: an int (``25``). A mandate with
#: ``decimals`` (crypto, cents) takes and gives every amount as a decimal string (``"12.5"``), never a float.
MandateAmount = Union[int, str]


class MandateActionLimit(TypedDict, total=False):
    """
    The rules of one action of a mandate, with the names the API uses. All are optional.

    ``cost``: the price of one call (the caller cannot choose another). ``maxPerCall``: the most one call may cost.
    ``maxTotal``: the most all the calls of this action may cost together. ``maxCalls``: how many calls it has.
    """
    cost:       MandateAmount
    maxPerCall: MandateAmount
    maxTotal:   MandateAmount
    maxCalls:   int


#: Rules per action, keyed by the action name: ``{"pay": {"maxPerCall": "100", "maxCalls": 20}}``.
MandateLimits = Dict[str, MandateActionLimit]

# Every value `reason` takes when mandate.verify() denies a call. `reason` can also
# hold the plain error text of a failure that never reaches the mandate checks
# (invalid API key, rate limit, token quota, network error), so the field itself
# is typed as a plain str.
MandateDenyReason = Literal[
    "invalid_signature",         # the token was not issued by this project, or was altered
    "mandate_expired",
    "mandate_revoked",
    "mandate_suspended",
    "scope_not_authorized",
    "budget_exhausted",
    "cost_mismatch",             # the action has a fixed cost and the call asked for another one
    "cost_over_limit",           # over the maximum of one call of this action
    "action_calls_exhausted",    # this action has no calls left
    "action_budget_exhausted",   # this action has used up its own budget
    "authorization_voided",      # the call with this idempotency_key was given back with mandate.void()
    "agent_signature_required",  # the mandate needs an agent_signature and none was sent
    "agent_signature_invalid",   # bad signature, wrong key, wrong algorithm, or lives too long
    "agent_signature_mismatch",  # valid signature, but for another mandate, action, cost or resource
    "agent_signature_replayed",  # this signature already authorized a call
    "mandate_has_no_agent_key",  # require_agent_signature was set and the mandate asks for no signature
]

# ML-DSA variants an agent key can use (proof of possession).
AgentAlgorithm = Literal["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


@dataclass
class AgentKeyPairResult:
    """
    Result of generate_agent_key_pair() — the key pair of an agent that must
    prove possession of its mandate. See fipsign/agent.py.

    Attributes
    ----------
    publicKey : str
        Base64 of the raw public key (1312 / 1952 / 2592 bytes for ML-DSA-44 /
        65 / 87). Pass it to mandate.emit(agent_public_key=...).
    secretKey : str
        Base64 of the 32-byte seed. Keep it on the agent; never send it anywhere.
        The same form the JS SDK returns from 0.39.0.
    algorithm : str
        The ML-DSA variant of the pair. sign_agent_call() reads it from the mandate
        token; you only pass it when you sign with the mandate id.
    """
    publicKey: str
    secretKey: str
    algorithm: str  # AgentAlgorithm


@dataclass
class Mandate:
    """
    Full state of a mandate, as returned by mandate.get() and mandate.list().
    Not the same shape as the ``mandate`` field on mandate.emit()'s result —
    see MandateEmitMandate for that.

    ``requiresAgentSignature`` is True when the mandate was emitted with an
    agent_public_key: every verify() must then carry an agent_signature. The
    public key itself is never returned by the API.

    ``keyRevoked`` is True when an emergency rotation of the project keys cut this mandate: ``status`` is then
    "revoked" and it can never be verified again. False otherwise.

    Amounts (see MandateAmount) are ints, or decimal strings when the mandate has ``decimals``. ``budgetTotal`` and
    ``budgetRemaining`` are None when the mandate has no budget limit; 0 is a budget of nothing.
    ``limits`` are the rules per action in force now; ``consumedByAction`` and ``callsByAction`` say what each action
    has used.
    """
    id:               str
    agentId:          str
    issuedBy:         str
    scopeOriginal:    List[str]
    scopeCurrent:     List[str]
    budgetTotal:      Optional[MandateAmount]
    budgetConsumed:   MandateAmount
    budgetRemaining:  Optional[MandateAmount]
    status:           str  # MandateStatus
    issuedAt:         int
    expiresAt:        int
    expiresInSeconds: int
    updatedAt:        int
    requiresAgentSignature: bool = False
    keyRevoked:       bool = False
    unit:             Optional[str]            = None
    decimals:         Optional[int]            = None
    limits:           Optional[MandateLimits]  = None
    consumedByAction: Dict[str, MandateAmount] = field(default_factory=dict)
    callsByAction:    Dict[str, int]           = field(default_factory=dict)


def _parse_mandate(d: Dict[str, Any]) -> "Mandate":
    """Internal helper — parses a mandate dict from get()/list() into Mandate."""
    return Mandate(
        id=d["id"], agentId=d["agentId"], issuedBy=d["issuedBy"],
        scopeOriginal=d["scopeOriginal"], scopeCurrent=d["scopeCurrent"],
        budgetTotal=d["budgetTotal"], budgetConsumed=d["budgetConsumed"],
        budgetRemaining=d["budgetRemaining"], status=d["status"],
        issuedAt=d["issuedAt"], expiresAt=d["expiresAt"],
        expiresInSeconds=d["expiresInSeconds"], updatedAt=d["updatedAt"],
        requiresAgentSignature=bool(d.get("requiresAgentSignature", False)),
        keyRevoked=bool(d.get("keyRevoked", False)),
        unit=d.get("unit"),
        decimals=d.get("decimals"),
        limits=d.get("limits"),
        consumedByAction=d.get("consumedByAction") or {},
        callsByAction=d.get("callsByAction") or {},
    )


@dataclass
class MandateEmitMandate:
    """
    The ``mandate`` field on MandateEmitResult — lighter than Mandate.

    ``requiresAgentSignature`` is True when the mandate was emitted with an
    agent_public_key (proof of possession).
    """
    id:          str
    agentId:     str
    issuedBy:    str
    scope:       List[str]
    budgetTotal: Optional[MandateAmount]  # None: no limit
    expiresAt:   int
    status:      str  # MandateStatus
    token:       PQToken
    requiresAgentSignature: bool = False
    unit:        Optional[str]           = None
    decimals:    Optional[int]           = None
    limits:      Optional[MandateLimits] = None


@dataclass
class MandateEmitUsage:
    freeRemaining:  int
    packRemaining:  int
    totalRemaining: int
    month:          str


@dataclass
class MandateEmitResult:
    """
    Result of mandate.emit().

    ``receipt`` is FIPSign's signature over the event "emitted" of this mandate (see MandateReceipt).
    Keep it next to your own record of the mandate. None only if the answer carried none.
    """
    mandate: MandateEmitMandate
    usage:   MandateEmitUsage
    receipt: Optional["MandateReceipt"] = None


@dataclass
class MandateVerifyResult:
    """
    Returned by mandate.verify(). **Never raises** — every failure,
    including a denied check and an invalid API key, comes back as
    result="denied", never an exception.

    Attributes
    ----------
    result : str
        "granted" or "denied".
    reason : str | None
        Set when denied. One of MandateDenyReason — "invalid_signature",
        "mandate_expired", "mandate_revoked", "mandate_suspended",
        "scope_not_authorized", "budget_exhausted", "cost_mismatch",
        "cost_over_limit", "action_calls_exhausted", "action_budget_exhausted",
        "authorization_voided", "agent_signature_required",
        "agent_signature_invalid", "agent_signature_mismatch",
        "agent_signature_replayed", "mandate_has_no_agent_key" — or the real error text of a failure that
        never reaches the mandate checks (an invalid API key, a rate limit, an
        exhausted token quota, a network error).
    mandateId, agentId, issuedBy : str | None
        Which mandate this was, its agent and who gave the permission, as its signed token says (0.31.0). Set when
        FIPSign recognised the token as a mandate of your project: granted, or denied by a check of the mandate.
        None when it did not (``invalid_signature``) and when there was no answer from it.
    actionMatched, budgetRemaining, expiresInSeconds : set when granted.
        budgetRemaining is None when the mandate has no budget limit.
    authorizationSeq : int | None
        The number of this authorization, when granted: what mandate.void() takes.
    replayed : bool
        True when this answers a repeat of an idempotency_key: it was granted the first time and nothing was spent now.
    actionBudgetRemaining, actionCallsRemaining : set when granted and the action has its own maximum.
    authorizedScope : set when denied for scope_not_authorized.
    budgetConsumedUnits, budgetTotalUnits : set when denied for budget_exhausted.
    requiredCost : set when denied for cost_mismatch.
    maxPerCall : set when denied for cost_over_limit.
    actionConsumedUnits, actionMaxTotalUnits : set when denied for action_budget_exhausted.
    actionCalls, actionMaxCalls : set when denied for action_calls_exhausted.
    code : str | None
        A stable name for a refusal that is not a mandate check: "idempotency_key_reused",
        "idempotency_in_progress", "rate_limited", "token_quota_exhausted".
    failure : MandateVerifyFailure | None
        Why ``result`` is "denied": ``"rejected"`` (FIPSign refused the call), ``"rate_limited"``,
        ``"quota_exhausted"`` or ``"unavailable"`` (FIPSign answered and nothing was consumed), or
        ``"outcome_unknown"`` (no usable answer: the call MAY have been granted and charged; see
        MandateVerifyFailure for what to do). None when granted. Decide on ``failure``, not on ``reason``.
    retry_after : int | None
        Seconds to wait before trying again. Only set with ``failure="rate_limited"``.
    receipt : MandateReceipt | None
        FIPSign's signature over the event this call produced. Only with ``receipt=True`` passed to
        verify(), and only when FIPSign recorded the call (granted, or denied by a mandate check). None otherwise.
    receiptOmitted : str | None
        Only on a denial of a call that asked for a receipt: why there is none (0.36.0). ``"token_quota_exhausted"``: the
        receipt of a denial costs tokens and there were none. ``"denial_limit_reached"``: past the first 20 denials of that
        reason in an hour, per mandate, denials are only counted, so there is no event to sign, and nothing is charged.
        The answer to the call is the same either way.
    """
    result:               str  # "granted" | "denied"
    reason:               Optional[str]              = None
    actionMatched:        Optional[str]               = None
    budgetRemaining:      Optional[MandateAmount]      = None
    expiresInSeconds:     Optional[int]                 = None
    authorizedScope:      Optional[List[str]]            = None
    budgetConsumedUnits:  Optional[MandateAmount]         = None
    budgetTotalUnits:     Optional[MandateAmount]          = None
    usage:                Optional[MandateEmitUsage]        = None
    failure:              Optional[MandateVerifyFailure]     = None
    retry_after:          Optional[int]                       = None
    receipt:              Optional["MandateReceipt"]          = None
    receiptOmitted:       Optional[str]                        = None
    authorizationSeq:      Optional[int]           = None
    replayed:              bool                    = False
    actionBudgetRemaining: Optional[MandateAmount] = None
    actionCallsRemaining:  Optional[int]           = None
    requiredCost:          Optional[MandateAmount] = None
    maxPerCall:            Optional[MandateAmount] = None
    actionConsumedUnits:   Optional[MandateAmount] = None
    actionMaxTotalUnits:   Optional[MandateAmount] = None
    actionCalls:           Optional[int]           = None
    actionMaxCalls:        Optional[int]           = None
    code:                  Optional[str]           = None
    agentSignatureVerified: Optional[bool]         = None   # only when granted
    mandateId:             Optional[str]           = None
    agentId:               Optional[str]           = None
    issuedBy:              Optional[str]           = None


@dataclass
class MandatePatchResult:
    """Result of narrow()/suspend()/resume()/revoke()."""
    id:        str
    status:    str  # MandateStatus
    scope:     Optional[List[str]] = None
    updatedAt: Optional[int]       = None
    message:   Optional[str]       = None  # only set by suspend() on an already-suspended mandate
    receipt:   Optional["MandateReceipt"] = None  # FIPSign's signature over the event this change produced; None when nothing changed
    budgetTotal: Optional[MandateAmount] = None  # set by narrow(): the budget now in force (None: no limit)
    limits:      Optional[MandateLimits] = None  # set by narrow(): the limits now in force


@dataclass
class MandateVoidResult:
    """
    Result of mandate.void(): the authorization given back, and what the mandate has left.

    ``alreadyVoided`` is True when it had been given back before (nothing more was returned).
    """
    mandateId:             str
    authorizationSeq:      int
    action:                str
    cost:                  MandateAmount
    budgetRemaining:       Optional[MandateAmount] = None  # None: no budget limit
    actionBudgetRemaining: Optional[MandateAmount] = None
    actionCallsRemaining:  Optional[int]           = None
    alreadyVoided:         bool                    = False
    receipt:               Optional["MandateReceipt"] = None


@dataclass
class MandateRevocationReceipt:
    """FIPSign's signature over a revoke_all(). Check it with mandate.verify_revocation() or verify_mandate_revocation()."""
    signed:         str
    signature:      str
    algorithm:      str
    keyFingerprint: str

    def to_dict(self) -> Dict[str, str]:
        """The receipt as a plain dict, ready to store as JSON."""
        return {
            "signed": self.signed, "signature": self.signature,
            "algorithm": self.algorithm, "keyFingerprint": self.keyFingerprint,
        }


@dataclass
class MandateRevokeAllResult:
    """
    Result of mandate.revoke_all(). ``agentId`` or ``issuedBy`` says what was revoked; every mandate of it emitted up to
    ``revokedAt`` (Unix seconds) is revoked.
    """
    message:   str
    revokedAt: int
    agentId:   Optional[str] = None
    issuedBy:  Optional[str] = None
    note:      Optional[str] = None
    receipt:   Optional[MandateRevocationReceipt] = None


@dataclass
class MandateRevocationCheck:
    """
    What checking the receipt of a revoke_all() found. ``valid`` is True only if everything checks out; ``problems`` says
    what did not. ``by`` is "agentId" or "issuedBy", ``value`` which one, ``revokedAt`` when (Unix seconds).
    """
    valid:           bool
    keyTrust:        str  # MandateKeyTrust
    problems:        List[str]     = field(default_factory=list)
    projectId:       Optional[str] = None
    by:              Optional[str] = None
    value:           Optional[str] = None
    revokedAt:       Optional[int] = None
    revokedBeforeMs: Optional[int] = None


@dataclass
class MandateGetResult:
    mandate: Mandate


@dataclass
class MandateListResult:
    """
    One page of mandate.list(), most recent first.

    Attributes
    ----------
    mandates : list[Mandate]
        The mandates of this page.
    count : int
        How many mandates this page holds (len(mandates)). Not the total of the
        project: a page can hold fewer than ``limit`` and still have a next one.
    nextCursor : str | None
        Pass it to list(cursor=...) to get the next page. None on the last page.
    """
    mandates:   List[Mandate]
    count:      int
    nextCursor: Optional[str] = None


# ─── Mandate audit: events, receipts, export ──────────────────────────────────
#
# FIPSign keeps a log of everything that happens to a mandate (who emitted it, every call it granted or denied,
# every change) as a chain of events, and signs what it records. These are the objects of that log.
# Everything that carries a signature can be checked on your own machine: see fipsign/mandate_audit.py.

#: What can be recorded about a mandate. The audit log keeps one event per occurrence.
MandateEventType = Literal[
    "emitted",
    "verify_granted",
    "verify_denied",
    "verify_released",
    "verify_replayed",
    "verify_voided",
    "narrowed",
    "suspended",
    "resumed",
    "revoked",
    "chain_started",
    "checkpoint",
    "denials_omitted",
    "log_limit_reached",
]

#: ``"pinned"``: the key was fixed by you (``public_key`` or ``pin_fingerprint``): the check does not depend on
#: FIPSign's word. ``"fipsign"``: you gave neither, so the keys came from FIPSign itself (mandate.verify_receipt() and
#: mandate.verify_export() only): the check detects a receipt or a log that was altered, but cannot tell a key that
#: FIPSign (or somebody who can write its database) replaced.
MandateKeyTrust = Literal["pinned", "fipsign"]


@dataclass
class MandateEvent:
    """
    One entry of the audit log of a mandate. Entries are chained: ``hash`` is the SHA-256 (lowercase hex) of
    ``prevHash + "\\n" + body``, where ``prevHash`` is the ``hash`` of the entry before it (64 zeros for the first).

    ``body`` is a string: the exact text that was hashed (canonical JSON). Parse it with ``json.loads()`` to read the
    event; never re-serialize it. ``at`` is Unix seconds.
    """
    seq:      int
    type:     str  # MandateEventType
    at:       int
    prevHash: str
    hash:     str
    body:     str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq, "type": self.type, "at": self.at,
            "prevHash": self.prevHash, "hash": self.hash, "body": self.body,
        }


@dataclass
class MandateProjectEvent(MandateEvent):
    """An event as mandate.query_events() lists it: the event plus the mandate it belongs to."""
    mandateId: str

    def to_dict(self) -> Dict[str, Any]:
        d = MandateEvent.to_dict(self)
        d["mandateId"] = self.mandateId
        return d


@dataclass
class MandateReceipt:
    """
    FIPSign's signature over one event of one mandate, returned by mandate.emit(), the change calls (narrow, suspend,
    resume, revoke) and, when you ask for it, mandate.verify(receipt=True). Keep it: it commits to the whole history of
    the mandate up to that event, so the history cannot be rewritten later without the receipt showing it.

    Check it with mandate.verify_receipt() or verify_mandate_receipt(). To keep it as JSON: ``json.dumps(receipt.to_dict())``;
    what ``json.loads()`` gives back can be passed to verify_mandate_receipt() as it is.

    Attributes
    ----------
    signed : str
        The text that was signed: canonical JSON of ``{v, kind, projectId, mandateId, seq, hash, at}``.
    signature : str
        Base64, ML-DSA detached signature (FIPS 204) made with the project key.
    algorithm : str
        "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87".
    keyFingerprint : str
        SHA-256 (lowercase hex) of the public key that made the signature.
    event : MandateEvent
        The event the signature is about.
    """
    signed:         str
    signature:      str
    algorithm:      str
    keyFingerprint: str
    event:          MandateEvent

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signed": self.signed, "signature": self.signature, "algorithm": self.algorithm,
            "keyFingerprint": self.keyFingerprint, "event": self.event.to_dict(),
        }


@dataclass
class MandatePublicKey:
    """
    One public key of the project, as GET /public-keys lists it.

    ``fingerprint`` is the SHA-256 (lowercase hex) of the public key bytes: the value a receipt carries as
    ``keyFingerprint``. ``status`` is "current" or "retired". ``recordedAt`` is Unix seconds: when FIPSign wrote the key
    down (not when the key was made). ``retiredAt`` is Unix seconds: when the project rotated it away; None for the
    current key and for a key retired before the history existed. ``revokedAt`` is Unix seconds: when an emergency
    rotation stopped accepting the key; None otherwise.
    """
    fingerprint: str
    algorithm:   str
    publicKey:   str  # base64
    status:      str  # "current" | "retired"
    recordedAt:  int
    retiredAt:   Optional[int] = None
    revokedAt:   Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint, "algorithm": self.algorithm, "publicKey": self.publicKey,
            "status": self.status, "recordedAt": self.recordedAt, "retiredAt": self.retiredAt,
            "revokedAt": self.revokedAt,
        }


@dataclass
class MandatePublicKeysResult:
    """
    Every public key this project has signed with: ``keys`` lists the current one first, then the retired ones, the
    most recently retired first. A receipt is checked with the key that made it, so after a key rotation the old key
    is still needed.
    """
    projectId: str
    keys:      List[MandatePublicKey]
    count:     int


@dataclass
class MandateLogHead:
    """The end of the chain of a mandate as it is right now (mandate.events())."""
    seq:               int
    hash:              str
    lastCheckpointSeq: int


@dataclass
class MandateEventsResult:
    """
    One page of mandate.events(), oldest event first.

    ``nextAfter``: pass it as ``after`` to get the next page; None on the last page.
    ``head``: the end of the chain as it is right now, or None when the mandate has no log yet.
    """
    mandateId: str
    events:    List[MandateEvent]
    count:     int
    nextAfter: Optional[int] = None
    head:      Optional[MandateLogHead] = None


@dataclass
class MandateEventsQueryResult:
    """
    One page of mandate.query_events(), newest event first.

    ``nextCursor``: pass it as ``cursor`` to get the next page, exactly as received; None on the last page.
    ``from_`` and ``to`` are the period that was searched (Unix seconds).
    """
    events:     List[MandateProjectEvent]
    count:      int
    nextCursor: Optional[str] = None
    from_:      Optional[int] = None
    to:         Optional[int] = None


@dataclass
class MandateExportHead:
    """
    The end of the chain, signed by FIPSign: at the moment of the export while the mandate is alive (``source="live"``),
    or when its log was closed, before the mandate was deleted (``source="final"``; its signed text says ``"final": true``).
    """
    seq:               int
    hash:              str
    at:                int
    source:            str
    lastCheckpointSeq: int
    signed:            str
    signature:         str
    algorithm:         str
    keyFingerprint:    str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq, "hash": self.hash, "at": self.at, "source": self.source,
            "lastCheckpointSeq": self.lastCheckpointSeq, "signed": self.signed, "signature": self.signature,
            "algorithm": self.algorithm, "keyFingerprint": self.keyFingerprint,
        }


@dataclass
class MandateExportPage:
    """
    One page of mandate.export(): the events, FIPSign's signature over the end of the chain at this moment (``head``)
    and the public keys of the project (``publicKeys``, the retired ones too, so a signature made before a key rotation
    can still be checked). Check the pages, in order, with mandate.verify_export() or verify_mandate_export().

    ``nextAfter``: pass it as ``after`` to get the next page; None on the last page.
    To keep the export as JSON: ``json.dumps([p.to_dict() for p in pages])``.
    """
    format:      str
    projectId:   str
    mandateId:   str
    generatedAt: int
    events:      List[MandateEvent]
    count:       int
    nextAfter:   Optional[int] = None
    head:        Optional[MandateExportHead] = None
    publicKeys:  List[MandatePublicKey] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": self.format, "projectId": self.projectId, "mandateId": self.mandateId,
            "generatedAt": self.generatedAt, "events": [e.to_dict() for e in self.events], "count": self.count,
            "nextAfter": self.nextAfter, "head": self.head.to_dict() if self.head is not None else None,
            "publicKeys": [k.to_dict() for k in self.publicKeys],
        }


@dataclass
class MandateReceiptCheck:
    """
    What verify_mandate_receipt() / mandate.verify_receipt() found.

    ``valid`` is True only if the signature, the event and the hash all check out and ``problems`` is empty.
    ``keyTrust``: see MandateKeyTrust. ``projectId``, ``mandateId`` and ``event`` are what the receipt says, when it could be read.
    """
    valid:     bool
    problems:  List[str]
    keyTrust:  str  # MandateKeyTrust
    projectId: Optional[str] = None
    mandateId: Optional[str] = None
    event:     Optional[MandateEvent] = None


@dataclass
class MandateExportCheck:
    """
    What verify_mandate_export() / mandate.verify_export() found.

    Attributes
    ----------
    valid : bool
        Every event follows the one before it and is what it says it is, and every signature that is in the export
        verifies. ``problems`` lists what does not.
    problems : list[str]
    notes : list[str]
        Things that are not wrong but limit what was checked (for example: the export starts at event 40).
    keyTrust : str
        See MandateKeyTrust.
    projectId, mandateId : str
    events : int
        Events checked.
    lastSeq : int
    checkpoints : int
        Checkpoints whose signature and covered event were checked.
    sealedThrough : int
        Every event up to this seq is sealed by a verified checkpoint.
    headChecked : bool
        The signed head was there and matches the chain: nothing was missing when it was signed (``head.at``).
    complete : bool
        The log starts at event 1, ends with a verified checkpoint that seals everything before it, and the signed head
        says that nothing follows.
    final : bool
        That head was signed when FIPSign closed the log, after the mandate was over: nothing was added later.
    receiptsMatched : int
        How many of the ``receipts`` you passed are good and were found in the log as they say. 0 when you passed none.
    """
    valid:         bool
    problems:      List[str]
    notes:         List[str]
    keyTrust:      str  # MandateKeyTrust
    projectId:     str = ""
    mandateId:     str = ""
    events:        int = 0
    lastSeq:       int = 0
    checkpoints:   int = 0
    sealedThrough: int = 0
    headChecked:   bool = False
    complete:      bool = False
    final:         bool = False
    receiptsMatched: int = 0
