"""
fipsign-sdk · Post-quantum signing SDK for Python.
Uses ML-DSA-65 (NIST FIPS 204) — resistant to quantum computers.

Sign anything: users, orders, documents, devices, events.
The only required field is `sub` — any string identifying the entity.

CA formats supported:
  pqcert — FIPSign native JSON certificate format
  x509   — Standard X.509 v3 with ML-DSA-65, interoperable with OpenSSL 3.5+

Key pair generation:
  generate_key_pair() — generates an ML-DSA-65 key pair using pyca/cryptography >= 48.0.0.
  publicKey: 1952-byte raw key (base64), compatible with ca.issue() and the JS SDK.
  secretKey: 32-byte seed (base64) — see KeyPairResult docstring for signing usage.

Mandate proof of possession (agent side):
  generate_agent_key_pair() — key pair of an agent (ML-DSA-44/65/87); the agent keeps secretKey.
  sign_agent_call()         — signs ONE mandate call; pass it to pq.mandate.verify(agent_signature=...).

Mandate audit (FIPSign signs what it records about a mandate; you check it on your own machine):
  verify_mandate_receipt()  — checks a receipt (pq.mandate.emit()/suspend()/... return one) with a key you trust.
  verify_mandate_export()   — checks the whole log of a mandate (pq.mandate.export_all()): chain, checkpoints, signed head.
  verify_mandate_revocation() — checks the receipt of pq.mandate.revoke_all().
  public_key_fingerprint()  — the fingerprint of a public key: save it and pass it as pin_fingerprint.
"""

from typing import TYPE_CHECKING

from .client import PQAuth
from .errors import PQAuthError
from .middleware import flask_middleware, fastapi_middleware
from .ca import generate_key_pair
from .certificates import create_challenge, sign_challenge
from .agent import generate_agent_key_pair, sign_agent_call
from .webhooks import verify_webhook, token_hash
from .mandate_audit import (
    public_key_fingerprint,
    verify_mandate_export,
    verify_mandate_receipt,
    verify_mandate_revocation,
)
from .batch import batch_proof
from .seal import verify_seal, verify_seal_offline, verify_proof, verify_proof_offline
from .types import (
    # Token
    PQToken,
    # Key pair
    KeyPairResult,
    AgentKeyPairResult, AgentAlgorithm,
    # sign()
    SignResult, SignMeta, SignUsage, JwtSignResult,
    # verify()
    VerifyResult, VerifyFailure,
    # zes
    ZesSignResult, ZesVerifyResult,
    # revoke()
    RevokeResult,
    # revoke_subject()
    RevokeSubjectResult,
    # usage()
    UsageResult, UsageCurrent, MonthlyEntry, PackEntry,
    # webhooks
    WebhookEvent, WebhookEventType,
    # health
    HealthResult,
    # CA
    PQCert, CaFormat, CaAlgorithm, CaStatus,
    CaIssueResult, CaIssueMeta, CaIssueUsage,
    CaRevokeCertResult,
    CaGetCertResult, CaGetCertMeta, CaCertStatus,
    CaGetCrlResult, CrlEntry,
    CaRootResult, CaInfo, CaAuthResult,
    VerifyCertResult, VerifyCrlResult,
    # Mandate
    Mandate, MandateStatus,
    MandateEmitResult, MandateEmitMandate, MandateEmitUsage,
    MandateVerifyResult, MandateVerifyFailure, MandatePatchResult,
    MandateGetResult, MandateListResult,
    MandateDenyReason,
    MandateAmount, MandateActionLimit, MandateLimits,
    MandateVoidResult, MandateRevokeAllResult, MandateRevocationReceipt, MandateRevocationCheck,
    # Mandate audit
    MandateEvent, MandateEventType, MandateProjectEvent, MandateReceipt,
    MandatePublicKey, MandatePublicKeysResult,
    MandateLogHead, MandateEventsResult, MandateEventsQueryResult,
    MandateExportHead, MandateExportPage,
    MandateKeyTrust, MandateReceiptCheck, MandateExportCheck,
    # Seals
    SealCreateResult, SealMeta, SealCheck, SealSummary, SealListResult, SealGetResult, SealAnnulResult,
    SealBatchResult, ProofCheck,
)

if TYPE_CHECKING:
    # Solo se importa para type checkers estaticos (mypy, autocompletado).
    # En runtime, AsyncPQAuth se importa de forma perezosa via __getattr__
    # mas abajo, para que `import fipsign` / `from fipsign import PQAuth`
    # funcionen sin httpx instalado -- httpx solo hace falta si de verdad
    # se usa AsyncPQAuth.
    from .async_client import AsyncPQAuth

__all__ = [
    "PQAuth",
    "AsyncPQAuth",
    "PQAuthError",
    "verify_seal", "verify_seal_offline",
    "batch_proof", "verify_proof", "verify_proof_offline", "SealBatchResult", "ProofCheck",
    "SealCreateResult", "SealMeta", "SealCheck", "SealSummary", "SealListResult", "SealGetResult", "SealAnnulResult",
    "flask_middleware",
    "fastapi_middleware",
    "generate_key_pair",
    "create_challenge",
    "sign_challenge",
    "generate_agent_key_pair",
    "sign_agent_call",
    # Token
    "PQToken",
    # Key pair
    "KeyPairResult",
    "AgentKeyPairResult", "AgentAlgorithm",
    # sign()
    "SignResult", "SignMeta", "SignUsage", "JwtSignResult",
    # verify()
    "VerifyResult", "VerifyFailure",
    # zes
    "ZesSignResult", "ZesVerifyResult",
    # revoke()
    "RevokeResult",
    # revoke_subject()
    "RevokeSubjectResult",
    # usage()
    "UsageResult", "UsageCurrent", "MonthlyEntry", "PackEntry",
    # webhooks
    "verify_webhook", "token_hash", "WebhookEvent", "WebhookEventType",
    # health
    "HealthResult",
    # CA
    "PQCert", "CaFormat", "CaAlgorithm", "CaStatus",
    "CaIssueResult", "CaIssueMeta", "CaIssueUsage",
    "CaRevokeCertResult",
    "CaGetCertResult", "CaGetCertMeta", "CaCertStatus",
    "CaGetCrlResult", "CrlEntry",
    "CaRootResult", "CaInfo", "CaAuthResult",
    "VerifyCertResult", "VerifyCrlResult",
    # Mandate
    "Mandate", "MandateStatus",
    "MandateEmitResult", "MandateEmitMandate", "MandateEmitUsage",
    "MandateVerifyResult", "MandateVerifyFailure", "MandatePatchResult",
    "MandateGetResult", "MandateListResult",
    "MandateDenyReason",
    "MandateAmount", "MandateActionLimit", "MandateLimits",
    "MandateVoidResult", "MandateRevokeAllResult", "MandateRevocationReceipt", "MandateRevocationCheck",
    # Mandate audit
    "verify_mandate_receipt", "verify_mandate_export", "verify_mandate_revocation", "public_key_fingerprint",
    "MandateEvent", "MandateEventType", "MandateProjectEvent", "MandateReceipt",
    "MandatePublicKey", "MandatePublicKeysResult",
    "MandateLogHead", "MandateEventsResult", "MandateEventsQueryResult",
    "MandateExportHead", "MandateExportPage",
    "MandateKeyTrust", "MandateReceiptCheck", "MandateExportCheck",
]


def __getattr__(name: str):
    """
    Import perezoso a nivel de modulo (PEP 562). AsyncPQAuth exige httpx
    (dependencia opcional -- pip install fipsign-sdk[async]); importarla
    sin condicion aca rompia `import fipsign` para quien solo usa el
    cliente sync y nunca instalo el extra [async].
    """
    if name == "AsyncPQAuth":
        from .async_client import AsyncPQAuth
        return AsyncPQAuth
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


try:
    from importlib.metadata import version as _version
    __version__ = _version("fipsign-sdk")
except Exception:
    __version__ = "0.34.0"  # fallback si el paquete no está instalado
