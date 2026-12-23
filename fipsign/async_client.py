"""
AsyncPQAuth — async variant of PQAuth using httpx.

Install extra: pip install fipsign-sdk[async]   (pulls in httpx)

All methods are identical to PQAuth but async.
Use this in FastAPI, aiohttp, or any asyncio-based application.
"""

from __future__ import annotations

import re
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Union

try:
    import httpx
except ImportError:
    raise ImportError(
        "AsyncPQAuth requires httpx. Install it with: pip install fipsign-sdk[async]"
    )

from .ca import _verify_crl
from .errors import PQAuthError
from .utils import (
    api_error, canonicalize_for_signing, parse_retry_after, verify_failure_result, zes_hash,
    ZES_SALTED_ALGORITHM, zes_match, zes_new_salt,
    sign_body, sign_meta, sign_usage, token_value,
)
from .types import (
    JwtSignResult,
    CaGetCertMeta,
    CaGetCertResult,
    CaGetCrlResult,
    CaIssueMeta,
    CaIssueResult,
    CaIssueUsage,
    CaRevokeCertResult,
    CaCertStatus,
    CrlEntry,
    HealthResult,
    MandateEmitMandate,
    MandateEmitResult,
    MandateEmitUsage,
    MandateEvent,
    MandateEventsQueryResult,
    MandateEventsResult,
    MandateExportCheck,
    MandateExportPage,
    MandateGetResult,
    MandateListResult,
    MandatePatchResult,
    MandateProjectEvent,
    MandatePublicKeysResult,
    MandateReceiptCheck,
    MandateAmount,
    MandateLimits,
    MandateRevocationCheck,
    MandateRevokeAllResult,
    MandateVoidResult,
    MandateVerifyResult,
    MonthlyEntry,
    PackEntry,
    PQCert,
    PQToken,
    RevokeResult,
    RevokeSubjectResult,
    
    SignResult,
    
    UsageCurrent,
    UsageResult,
    VerifyResult,
    VerifyCertResult,
    VerifyCrlResult,
    ZesSignResult,
    ZesVerifyResult,
    _parse_certificate,
    _parse_mandate,
    MandateStatus,
)
from .types import Mandate as MandateState
from .mandate import (
    _change_body,
    _emit_body as _mandate_emit_body,
    _events_path,
    _export_path,
    _list_path as _mandate_list_path,
    _mandate_path,
    _narrow_body,
    _parse_emit_result as _mandate_parse_emit_result,
    _parse_events_query_result,
    _parse_events_result,
    _parse_export_page,
    _parse_list_result as _mandate_parse_list_result,
    _parse_patch_result,
    _parse_public_keys_result,
    _parse_revoke_all_result,
    _parse_verify_response as _mandate_parse_verify_response,
    _parse_void_result,
    _query_events_path,
    _revoke_all_body,
    _verify_body as _mandate_verify_body,
    _void_body,
)
from .mandate_audit import _as_list, _run_export_check, _run_receipt_check, _run_revocation_check

DEFAULT_BASE_URL = "https://api.fipsign.dev"
DEFAULT_TIMEOUT  = 10

# API keys must be "pqa_" followed by exactly 64 lowercase hex characters.
# Mirrors the validation in the JS SDK: /^pqa_[0-9a-f]{64}$/
_API_KEY_RE = re.compile(r"^pqa_[0-9a-f]{64}$")

# OID for ML-DSA-65 per RFC 9881
_OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"


# ─── AsyncCA ──────────────────────────────────────────────────────────────────

class AsyncCA:
    """
    Async Certificate Authority sub-client.

    Mirrors CA (sync) 1:1. Supports both pqcert and x509 CA formats.
    See ca.py for full documentation on formats, generate_key_pair(), and
    offline operation alternatives.

    Usage
    -----
    async with AsyncPQAuth("pqa_your_key") as pq:
        result = await pq.ca.issue(
            subject="device-serial-00123",
            public_key=device_public_key_b64,
            expires_in_seconds=365 * 24 * 60 * 60,
        )
        # pqcert CA: result.certificate is PQCert
        # x509 CA:   result.certificate is a PEM string

        crl    = await pq.ca.get_crl()
        if pq.ca.is_cert_revoked(result.certificate, crl.crl):
            raise PermissionError("Certificate revoked")
    """

    def __init__(self, client: "AsyncPQAuth") -> None:
        self._client = client

    async def issue(
        self,
        subject: str,
        public_key: str,
        expires_in_seconds: int,
        meta: Optional[Dict[str, Any]] = None,
    ) -> CaIssueResult:
        """
        Issue a certificate signed by this project's CA.

        Works with both pqcert and x509 CA formats.
        Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        subject : str
            Entity identifier. Max 256 characters.
        public_key : str
            Base64-encoded ML-DSA-65 public key (1952 bytes decoded).
            Generate with ``fipsign.ca.generate_key_pair()`` or the JS SDK.
        expires_in_seconds : int
            Certificate lifetime. Min 60, max 157_680_000 (5 years).
        meta : dict, optional
            Up to 10 key-value pairs (pqcert only; returns 400 for x509 CAs).

        Returns
        -------
        CaIssueResult
            .certificate — PQCert (pqcert) or PEM string (x509)
            .meta        — certId, caId, subject, issuedAt, expiresAt, format
            .usage       — token balance

        Examples
        --------
        >>> result = await pq.ca.issue("device-001", pub_key_b64, 86400 * 365)
        >>> cert_id = result.meta.certId
        """
        body: Dict[str, Any] = {
            "subject":          subject,
            "publicKey":        public_key,
            "expiresInSeconds": expires_in_seconds,
        }
        if meta is not None:
            body["meta"] = meta

        data = await self._client._request("POST", "/ca/issue", json=body)
        m    = data["meta"]
        u    = data["usage"]

        return CaIssueResult(
            certificate = _parse_certificate(data["certificate"]),
            meta        = CaIssueMeta(
                certId    = m["certId"],
                caId      = m["caId"],
                subject   = m["subject"],
                issuedAt  = m["issuedAt"],
                expiresAt = m["expiresAt"],
                algorithm = m["algorithm"],
                standard  = m["standard"],
                format    = m.get("format", "pqcert"),
            ),
            usage = CaIssueUsage(
                freeRemaining  = u["freeRemaining"],
                packRemaining  = u["packRemaining"],
                totalRemaining = u["totalRemaining"],
            ),
        )

    async def revoke_cert(
        self, cert_id: str, reason: Optional[str] = None
    ) -> CaRevokeCertResult:
        """
        Revoke a certificate immediately.

        Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        cert_id : str
            The certificate ID. For pqcert: PQCert.id. For x509: CaIssueMeta.certId.
        reason : str, optional
            Human-readable reason for revocation.

        Examples
        --------
        >>> await pq.ca.revoke_cert("cert_...", "device decommissioned")
        """
        body: Dict[str, Any] = {"certId": cert_id}
        if reason is not None:
            body["reason"] = reason

        data = await self._client._request("POST", "/ca/revoke", json=body)
        u    = data["usage"]
        return CaRevokeCertResult(
            certId    = data["certId"],
            revokedAt = data["revokedAt"],
            reason    = data.get("reason"),
            usage     = CaIssueUsage(
                freeRemaining  = u["freeRemaining"],
                packRemaining  = u["packRemaining"],
                totalRemaining = u["totalRemaining"],
            ),
            format = data.get("format"),  # "x509" for X.509 CAs, absent for pqcert
        )

    async def get_cert(self, cert_id: str) -> CaGetCertResult:
        """
        Get a certificate by ID. Free — no token cost.

        Parameters
        ----------
        cert_id : str
            The certificate ID. For pqcert: PQCert.id. For x509: CaIssueMeta.certId.

        Returns
        -------
        CaGetCertResult
            .certificate — PQCert (pqcert) or PEM string (x509)
            .status      — revoked, expired, revokedAt, expiresAt
            .meta        — certId, caId, subject, format, algorithm
                           (x509 CAs only; None for pqcert)

        Examples
        --------
        >>> result = await pq.ca.get_cert("cert_...")
        >>> if result.status.revoked:
        ...     raise PermissionError("Certificate revoked")
        """
        data = await self._client._request("GET", f"/ca/certificate/{cert_id}")
        s    = data["status"]

        raw_meta = data.get("meta")
        parsed_meta: Optional[CaGetCertMeta] = None
        if raw_meta is not None:
            parsed_meta = CaGetCertMeta(
                certId    = raw_meta["certId"],
                caId      = raw_meta["caId"],
                subject   = raw_meta["subject"],
                format    = raw_meta["format"],
                algorithm = raw_meta["algorithm"],
            )

        return CaGetCertResult(
            certificate = _parse_certificate(data["certificate"]),
            status      = CaCertStatus(
                revoked   = s["revoked"],
                expired   = s["expired"],
                revokedAt = s.get("revokedAt"),
                expiresAt = s["expiresAt"],
            ),
            meta = parsed_meta,
        )

    async def get_crl(self) -> CaGetCrlResult:
        """
        Get the Certificate Revocation List. Free — no token cost.

        Returns
        -------
        CaGetCrlResult
            .crl    — list of CrlEntry (certId, revokedAt, reason)
            .format — "pqcert" or "x509"
            .raw    — the full signed CRL object with the ML-DSA-65 signature (both
                      formats); check it with verify_crl(). None for a plain array answer.

        Examples
        --------
        >>> crl = await pq.ca.get_crl()
        >>> for entry in crl.crl:
        ...     print(entry.certId, entry.revokedAt)
        """
        data    = await self._client._request("GET", "/ca/crl")
        raw_crl = data.get("crl")

        if isinstance(raw_crl, dict):
            entries = [
                CrlEntry(
                    certId    = e["certId"],
                    revokedAt = e["revokedAt"],
                    reason    = e.get("reason"),
                )
                for e in raw_crl.get("revokedCerts", [])
            ]
            return CaGetCrlResult(
                caId        = raw_crl.get("caId",        data.get("caId",    "")),
                subject     = raw_crl.get("subject",     data.get("subject", "")),
                crl         = entries,
                generatedAt = raw_crl.get("generatedAt", data.get("generatedAt", 0)),
                format      = raw_crl.get("format", "x509"),
                raw         = raw_crl,
            )
        else:
            entries = [
                CrlEntry(
                    certId    = e["certId"],
                    revokedAt = e["revokedAt"],
                    reason    = e.get("reason"),
                )
                for e in (raw_crl or [])
            ]
            return CaGetCrlResult(
                caId        = data.get("caId",        ""),
                subject     = data.get("subject",     ""),
                crl         = entries,
                generatedAt = data.get("generatedAt", 0),
                format      = "pqcert",
                raw         = None,
            )

    def verify_cert(
        self,
        cert: PQCert,
        root_cert: PQCert,
    ) -> VerifyCertResult:
        """
        Verify a PQCert certificate offline using the CA root certificate.

        Not async — cryptographic verification is purely in-memory.
        Mirrors CA.verify_cert() exactly. For X.509 certificates use
        verify_x509_cert() instead.

        Never raises — returns VerifyCertResult(valid=False, error=...) on failure.

        Parameters
        ----------
        cert : PQCert
            The leaf certificate to verify (type must be "CA_CERT").
        root_cert : PQCert
            The root CA certificate (type must be "CA_ROOT").

        Returns
        -------
        VerifyCertResult
            .valid — True if valid and not expired.
            .cert  — The verified PQCert. None when valid=False.
            .error — Error message when valid=False.

        Examples
        --------
        >>> result = pq.ca.verify_cert(device_cert, root_cert)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        """
        import time as _time
        import base64

        try:
            if cert.type != "CA_CERT":
                return VerifyCertResult(valid=False, error="Expected a CA_CERT certificate")
            if root_cert.type != "CA_ROOT":
                return VerifyCertResult(valid=False, error="Expected a CA_ROOT certificate")
            if cert.caId != root_cert.id:
                return VerifyCertResult(
                    valid=False,
                    error="Certificate was not issued by this CA (caId mismatch)",
                )

            now = int(_time.time())
            if cert.expiresAt is not None and cert.expiresAt < now:
                return VerifyCertResult(valid=False, error="Certificate has expired")

            cert_dict = cert.to_dict()
            cert_dict.pop("signature", None)
            canonical = canonicalize_for_signing(cert_dict)
            msg_bytes = canonical.encode("utf-8")

            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
            from cryptography.exceptions import InvalidSignature

            pub_key_bytes = base64.b64decode(root_cert.publicKey)
            sig_bytes     = base64.b64decode(cert.signature)
            public_key    = MLDSA65PublicKey.from_public_bytes(pub_key_bytes)
            public_key.verify(sig_bytes, msg_bytes)

            return VerifyCertResult(valid=True, cert=cert)

        except InvalidSignature:
            return VerifyCertResult(valid=False, error="Invalid certificate signature")
        except Exception as exc:
            return VerifyCertResult(valid=False, error=str(exc))

    def verify_x509_cert(
        self,
        cert_pem: str,
        root_pem: str,
    ) -> VerifyCertResult:
        """
        Verify an X.509 ML-DSA-65 certificate offline using the root CA PEM.

        Not async — cryptographic verification is purely in-memory.
        Mirrors CA.verify_x509_cert() exactly. For PQCert certificates use
        verify_cert() instead.

        Never raises — returns VerifyCertResult(valid=False, error=...) on failure.

        Parameters
        ----------
        cert_pem : str
            The leaf certificate PEM string to verify.
        root_pem : str
            The root CA PEM string shown once at CA creation time.

        Returns
        -------
        VerifyCertResult
            .valid — True if valid and not expired.
            .cert  — The verified PEM string. None when valid=False.
            .error — Error message when valid=False. One of:
                'Certificate has expired'
                'Invalid certificate signature — not signed by this root CA'
                'Unsupported signature algorithm: <OID>. Expected ML-DSA-65 (2.16.840.1.101.3.4.3.18)'
                'Unsupported root CA algorithm: <OID>. Expected ML-DSA-65 (2.16.840.1.101.3.4.3.18)'

        Examples
        --------
        >>> result = pq.ca.verify_x509_cert(cert_pem, root_pem)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        """
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature
        except ImportError:
            return VerifyCertResult(
                valid=False,
                error="verify_x509_cert() requires cryptography >= 48.0.0. "
                      "Install with: pip install 'cryptography>=48.0.0'",
            )

        try:
            import datetime

            leaf_cert = x509.load_pem_x509_certificate(cert_pem.encode())
            root_cert = x509.load_pem_x509_certificate(root_pem.encode())

            now = datetime.datetime.now(datetime.timezone.utc)
            if leaf_cert.not_valid_after_utc < now:
                return VerifyCertResult(valid=False, error="Certificate has expired")

            leaf_oid = leaf_cert.signature_algorithm_oid.dotted_string
            if leaf_oid != _OID_ML_DSA_65:
                return VerifyCertResult(
                    valid=False,
                    error=(
                        f"Unsupported signature algorithm: {leaf_oid}. "
                        f"Expected ML-DSA-65 ({_OID_ML_DSA_65})"
                    ),
                )

            root_oid = root_cert.signature_algorithm_oid.dotted_string
            if root_oid != _OID_ML_DSA_65:
                return VerifyCertResult(
                    valid=False,
                    error=(
                        f"Unsupported root CA algorithm: {root_oid}. "
                        f"Expected ML-DSA-65 ({_OID_ML_DSA_65})"
                    ),
                )

            # MLDSA65PublicKey.verify(signature, data) — no algorithm parameter
            root_cert.public_key().verify(
                leaf_cert.signature,
                leaf_cert.tbs_certificate_bytes,
            )

            return VerifyCertResult(valid=True, cert=cert_pem)

        except InvalidSignature:
            return VerifyCertResult(
                valid=False,
                error="Invalid certificate signature — not signed by this root CA",
            )
        except Exception as exc:
            return VerifyCertResult(valid=False, error=str(exc))

    def verify_crl(
        self,
        crl: Union[CaGetCrlResult, Dict[str, Any]],
        root: Union[PQCert, Dict[str, Any], str],
    ) -> VerifyCrlResult:
        """
        Check that a revocation list was signed by this CA.

        Not async — cryptographic verification is purely in-memory.
        Mirrors CA.verify_crl() exactly: see its documentation. Never raises.

        Examples
        --------
        >>> crl = await pq.ca.get_crl()
        >>> check = pq.ca.verify_crl(crl, root_cert)
        >>> if not check.valid:
        ...     raise PermissionError(check.error)
        """
        return _verify_crl(crl, root)

    def is_cert_revoked(
        self,
        cert: Union[PQCert, str],
        crl: List[CrlEntry],
    ) -> bool:
        """
        Check if a certificate appears in a CRL. Offline — no API call.

        Parameters
        ----------
        cert : PQCert | str
            PQCert object (uses .id) or certId string (for x509).
        crl : list[CrlEntry]
            The CRL entries from get_crl().crl.

        Returns
        -------
        bool
            True if the certificate has been revoked.

        Examples
        --------
        >>> crl = await pq.ca.get_crl()
        >>> if pq.ca.is_cert_revoked(result.meta.certId, crl.crl):
        ...     raise PermissionError("Revoked")
        """
        cert_id = cert if isinstance(cert, str) else cert.id
        return any(entry.certId == cert_id for entry in crl)


# ─── AsyncZes ─────────────────────────────────────────────────────────────────

class AsyncZes:
    """
    Async ZES (Zero-Exposure Signing) sub-client.

    Usage
    -----
    pq = AsyncPQAuth("pqa_your_key")

    result = await pq.zes.sign({"patient": "Jane Doe", "diagnosis": "confidential"})
    check  = await pq.zes.verify(result.token, {"patient": "Jane Doe", "diagnosis": "confidential"}, result.salt)
    if not check.valid or not check.dataMatches:
        raise PermissionError("invalid or tampered")
    """

    def __init__(self, client: "AsyncPQAuth") -> None:
        self._client = client

    async def sign(
        self, data: Any, *, expires_in_seconds: Optional[int] = None, salted: bool = True
    ) -> ZesSignResult:
        """
        Hash ``data`` locally (keys sorted recursively — nested objects too)
        and sign only the hash. Costs the same as sign().

        Parameters
        ----------
        data : Any
            JSON-serializable data to hash. Never sent to the API. For a file,
            pass a hash of the file as a string.
        expires_in_seconds : int, optional
            Token lifetime in seconds. Default: 3600 (1 hour).
        salted : bool, optional
            True (default): the hash is HMAC-SHA256 keyed with a new random
            salt. False: plain SHA-256, only for data nobody can guess, or for
            verifiers on fipsign-sdk 0.16.0 or older.

        Returns
        -------
        ZesSignResult
            .token — pass to zes.verify() or revoke()
            .salt  — store it with the data and pass it to verify()
            .hash  — the hex digest that was signed
            .meta, .usage — same as SignResult

        Examples
        --------
        >>> result = await pq.zes.sign({"patient": "Jane Doe", "diagnosis": "confidential"})
        """
        salt = zes_new_salt() if salted else None
        digest = zes_hash(data, salt)

        kwargs: Dict[str, Any] = {"zes": True}
        if salt is not None:
            kwargs["zesAlg"] = ZES_SALTED_ALGORITHM
        if expires_in_seconds is not None:
            kwargs["expires_in_seconds"] = expires_in_seconds

        result = await self._client.sign("zes:" + digest, **kwargs)

        return ZesSignResult(
            token=result.token,
            hash=digest,
            meta=result.meta,
            usage=result.usage,
            salt=salt,
        )

    async def verify(self, token: Union[PQToken, Dict[str, Any], str], data: Any, salt: Optional[str] = None) -> ZesVerifyResult:
        """
        Verify the token and confirm that the hash inside it matches ``data``.
        ``data`` and ``salt`` are never sent to the API.

        Parameters
        ----------
        token : PQToken, dict or str
            The token returned by zes.sign().
        data : Any
            The data to check against the token's hash.
        salt : str, optional
            The salt that zes.sign() returned. Unsalted tokens (salted=False,
            or fipsign-sdk 0.16.0 or older) need none.

        Returns
        -------
        ZesVerifyResult
            .valid       — True if the token is cryptographically valid
            .dataMatches — True if data hashes to the same value in the token.
                           A wrong salt is just a mismatch.
            .payload, .error, .failure, .retry_after — same as VerifyResult

        Raises
        ------
        PQAuthError
            code="MISSING_SALT" for a valid salted token without its salt.
        TypeError
            If ``data`` is not JSON serializable.

        Examples
        --------
        >>> check = await pq.zes.verify(token, record, salt)
        >>> if not check.valid or not check.dataMatches:
        ...     raise PermissionError("invalid or tampered")
        """
        canonicalize_for_signing(data)   # data that cannot be hashed fails before a call is spent
        result = await self._client.verify(token)

        data_matches, error = False, result.error
        if result.valid and result.payload is not None:
            data_matches, error = zes_match(result.payload, data, salt)

        return ZesVerifyResult(
            valid=result.valid,
            dataMatches=data_matches,
            payload=result.payload,
            error=error,
            failure=result.failure,
            retry_after=result.retry_after,
        )


# ─── AsyncMandate ─────────────────────────────────────────────────────────────

class AsyncMandate:
    """
    Async Mandate sub-client. Mirrors MandateClient (sync) 1:1 — see
    mandate.py for full documentation on the lifecycle, budget semantics,
    proof of possession, and the never-raises contract of verify(). The code
    that builds requests and parses responses is shared with the sync client.
    """

    def __init__(self, client: "AsyncPQAuth") -> None:
        self._client = client

    async def emit(
        self,
        agent_id: str,
        issued_by: str,
        scope: List[str],
        budget_total: Optional[MandateAmount],
        expires_in_seconds: int,
        agent_public_key: Optional[str] = None,
        *,
        correlation_id: Optional[str] = None,
        unit: Optional[str] = None,
        decimals: Optional[int] = None,
        limits: Optional[MandateLimits] = None,
    ) -> MandateEmitResult:
        """Issue a new mandate. See MandateClient.emit() for full docs."""
        body = _mandate_emit_body(
            agent_id, issued_by, scope, budget_total, expires_in_seconds, agent_public_key, correlation_id,
            unit, decimals, limits,
        )
        data = await self._client._request("POST", "/mandate", json=body)
        return _mandate_parse_emit_result(data)

    async def verify(
        self,
        token: PQToken,
        action: str,
        cost: MandateAmount,
        *,
        agent_signature: Optional[PQToken] = None,
        receipt: bool = False,
        correlation_id: Optional[str] = None,
        resource: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> MandateVerifyResult:
        """
        Check authorization. Never raises. See MandateClient.verify() for
        the full explanation, including why this bypasses self._client._request().
        ``receipt=True`` asks for FIPSign's signature over the event of this call;
        ``correlation_id`` is your own id for it; ``resource`` says what it acts on; ``idempotency_key`` makes
        repeating it safe.
        """
        body, problem = _mandate_verify_body(
            token, action, cost, agent_signature, receipt, correlation_id, resource, idempotency_key
        )
        if body is None:
            return MandateVerifyResult(result="denied", reason=problem, failure="rejected")

        try:
            resp = await self._client._http.request(
                "POST",
                f"{self._client._base_url}/mandate/verify",
                json=body,
            )
        except Exception as exc:
            # No usable answer (timeout, network, an answer that broke off): the call may have been applied.
            return MandateVerifyResult(
                result="denied", reason=f"Network error: {exc}", failure="outcome_unknown"
            )

        try:
            data = resp.json()
        except ValueError:
            data = None  # not JSON: _parse_verify_response() decides from the status alone

        return _mandate_parse_verify_response(
            resp.status_code, data, parse_retry_after(resp.headers.get("Retry-After"))
        )

    async def narrow(
        self,
        mandate_id: str,
        scope: Optional[List[str]] = None,
        *,
        correlation_id: Optional[str] = None,
        budget_total: Optional[MandateAmount] = None,
        limits: Optional[MandateLimits] = None,
    ) -> MandatePatchResult:
        """Lower scope, budget or limits. Free, monotonic. See MandateClient.narrow() for full docs."""
        data = await self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_narrow_body(scope, budget_total, limits, correlation_id)
        )
        return _parse_patch_result(data)

    async def void(
        self,
        mandate_id: str,
        *,
        authorization_seq: Optional[int] = None,
        idempotency_key: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> MandateVoidResult:
        """Give back what an authorization took, when its action did not happen. See MandateClient.void()."""
        data = await self._client._request(
            "POST", "/mandate/void", json=_void_body(mandate_id, authorization_seq, idempotency_key, correlation_id)
        )
        return _parse_void_result(data)

    async def revoke_all(
        self,
        *,
        agent_id: Optional[str] = None,
        issued_by: Optional[str] = None,
        reason: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> MandateRevokeAllResult:
        """Revoke every mandate of an agent or of an issuer emitted until now. See MandateClient.revoke_all()."""
        data = await self._client._request(
            "POST", "/mandate/revoke-all", json=_revoke_all_body(agent_id, issued_by, reason, correlation_id)
        )
        return _parse_revoke_all_result(data)

    async def suspend(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """Pause a mandate. Free, idempotent. See MandateClient.suspend() for full docs."""
        data = await self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("suspend", correlation_id)
        )
        return _parse_patch_result(data, with_message=True)

    async def resume(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """Reactivate a suspended mandate. Free. See MandateClient.resume() for full docs."""
        data = await self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("resume", correlation_id)
        )
        return _parse_patch_result(data)

    async def revoke(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """Permanently terminate a mandate. Free, irreversible. See MandateClient.revoke()."""
        data = await self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("revoke", correlation_id)
        )
        return _parse_patch_result(data)

    async def get(self, mandate_id: str) -> MandateGetResult:
        """Get a mandate's current state by id. Free. See MandateClient.get() for full docs."""
        data = await self._client._request("GET", _mandate_path(mandate_id))
        return MandateGetResult(mandate=_parse_mandate(data["mandate"]))

    async def list(
        self,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        *,
        agent_id: Optional[str] = None,
        issued_by: Optional[str] = None,
        status: Optional[MandateStatus] = None,
    ) -> MandateListResult:
        """
        One page of this project's mandates, most recent first. Free.
        See MandateClient.list() for full docs.
        """
        data = await self._client._request("GET", _mandate_list_path(limit, cursor, agent_id, issued_by, status))
        return _mandate_parse_list_result(data)

    async def list_all(
        self, limit: Optional[int] = None, *, agent_id: Optional[str] = None, issued_by: Optional[str] = None,
        status: Optional[MandateStatus] = None,
    ) -> AsyncIterator[MandateState]:
        """
        Every mandate of this project, following the pages for you. Free.
        Use ``async for``. See MandateClient.list_all() for full docs.

        Examples
        --------
        >>> async for m in pq.mandate.list_all():
        ...     print(m.id, m.status)
        """
        cursor: Optional[str] = None
        while True:
            page = await self.list(limit=limit, cursor=cursor, agent_id=agent_id, issued_by=issued_by, status=status)
            for m in page.mandates:
                yield m
            if page.nextCursor is None:
                return
            if page.nextCursor == cursor:
                raise PQAuthError(
                    "The API returned the same cursor twice; stopping to avoid an endless loop",
                    "API_ERROR",
                )
            cursor = page.nextCursor

    # ── audit: events, export, receipts ──────────────────────────────────────
    # Mirrors MandateClient: see mandate.py for the full documentation. All of these are free and need the project API key.

    async def events(
        self, mandate_id: str, *, after: Optional[int] = None, limit: Optional[int] = None
    ) -> MandateEventsResult:
        """One page of the audit log of a mandate, oldest first. See MandateClient.events()."""
        data = await self._client._request("GET", _events_path(mandate_id, after, limit))
        return _parse_events_result(data, mandate_id)

    async def events_all(self, mandate_id: str, *, limit: Optional[int] = None) -> AsyncIterator[MandateEvent]:
        """
        Every event of a mandate, oldest first, following ``nextAfter``. Use ``async for``.
        See MandateClient.events_all().

        Examples
        --------
        >>> async for e in pq.mandate.events_all(mandate_id):
        ...     print(e.seq, e.type)
        """
        after = 0
        while True:
            page = await self.events(mandate_id, after=after, limit=limit)
            for e in page.events:
                yield e
            if page.nextAfter is None:
                return
            if page.nextAfter <= after:
                raise PQAuthError("Pagination did not advance: the API returned a nextAfter that is not after the last one", "API_ERROR")
            after = page.nextAfter

    async def query_events(
        self,
        *,
        mandate_id: Optional[str] = None,
        type: Optional[str] = None,
        action: Optional[str] = None,
        key_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        from_: Optional[int] = None,
        to: Optional[int] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        resource: Optional[str] = None,
    ) -> MandateEventsQueryResult:
        """Search the events of all the mandates of the project, newest first. See MandateClient.query_events()."""
        data = await self._client._request(
            "GET",
            _query_events_path(
                mandate_id, type, action, key_id, correlation_id, trace_id, from_, to, limit, cursor, resource
            ),
        )
        return _parse_events_query_result(data)

    async def query_events_all(
        self,
        *,
        mandate_id: Optional[str] = None,
        type: Optional[str] = None,
        action: Optional[str] = None,
        key_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        from_: Optional[int] = None,
        to: Optional[int] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        resource: Optional[str] = None,
    ) -> AsyncIterator[MandateProjectEvent]:
        """
        Every event that matches the filters, newest first, following ``nextCursor``. Use ``async for``.
        See MandateClient.query_events_all().

        Examples
        --------
        >>> async for e in pq.mandate.query_events_all(type="verify_denied"):
        ...     print(e.mandateId, e.at)
        """
        while True:
            page = await self.query_events(
                mandate_id=mandate_id, type=type, action=action, key_id=key_id, correlation_id=correlation_id,
                trace_id=trace_id, from_=from_, to=to, limit=limit, cursor=cursor, resource=resource,
            )
            for e in page.events:
                yield e
            if page.nextCursor is None:
                return
            if page.nextCursor == cursor:
                raise PQAuthError("Pagination did not advance: the API returned the same cursor twice", "API_ERROR")
            cursor = page.nextCursor

    async def export(
        self, mandate_id: str, *, after: Optional[int] = None, limit: Optional[int] = None
    ) -> MandateExportPage:
        """One page of the export of a mandate. See MandateClient.export()."""
        data = await self._client._request("GET", _export_path(mandate_id, after, limit))
        return _parse_export_page(data)

    async def export_all(self, mandate_id: str, *, limit: Optional[int] = None) -> List[MandateExportPage]:
        """Every page of the export of a mandate, in order, ready for verify_mandate_export(). See MandateClient.export_all()."""
        pages: List[MandateExportPage] = []
        after = 0
        while True:
            page = await self.export(mandate_id, after=after, limit=limit)
            pages.append(page)
            if page.nextAfter is None:
                return pages
            if page.nextAfter <= after:
                raise PQAuthError("Pagination did not advance: the API returned a nextAfter that is not after the last one", "API_ERROR")
            after = page.nextAfter

    async def public_keys(self) -> MandatePublicKeysResult:
        """Every public key this project has signed with, the retired ones too. See MandateClient.public_keys()."""
        data = await self._client._request("GET", "/public-keys")
        return _parse_public_keys_result(data)

    async def verify_receipt(
        self,
        receipt: Any,
        *,
        public_key: Union[str, Sequence[Any], None] = None,
        pin_fingerprint: Union[str, Sequence[Any], None] = None,
        keys: Any = None,
        expect_project_id: Optional[str] = None,
        expect_mandate_id: Optional[str] = None,
    ) -> MandateReceiptCheck:
        """
        Check a receipt on your own machine; with neither ``public_key`` nor ``pin_fingerprint`` it uses the keys FIPSign
        lists and says ``keyTrust="fipsign"``. See MandateClient.verify_receipt().
        """
        only_public_key = len(_as_list(public_key)) > 0 and len(_as_list(pin_fingerprint)) == 0
        listed = (await self.public_keys()).keys if keys is None and not only_public_key else []
        return _run_receipt_check(
            receipt, public_key, pin_fingerprint, keys, expect_project_id, expect_mandate_id, listed, "fipsign"
        )

    async def verify_revocation(
        self,
        receipt: Any,
        *,
        public_key: Union[str, Sequence[Any], None] = None,
        pin_fingerprint: Union[str, Sequence[Any], None] = None,
        keys: Any = None,
        expect_project_id: Optional[str] = None,
        expect_agent_id: Optional[str] = None,
        expect_issued_by: Optional[str] = None,
    ) -> MandateRevocationCheck:
        """Check the receipt of a revoke_all() on your own machine. See MandateClient.verify_revocation()."""
        only_public_key = len(_as_list(public_key)) > 0 and len(_as_list(pin_fingerprint)) == 0
        listed = (await self.public_keys()).keys if keys is None and not only_public_key else []
        return _run_revocation_check(
            receipt, public_key, pin_fingerprint, keys, expect_project_id, expect_agent_id, expect_issued_by,
            listed, "fipsign",
        )

    async def verify_export(
        self,
        pages: Any,
        *,
        public_key: Union[str, Sequence[Any], None] = None,
        pin_fingerprint: Union[str, Sequence[Any], None] = None,
        keys: Any = None,
    ) -> MandateExportCheck:
        """Check the pages of an export on your own machine. Makes no request. See MandateClient.verify_export()."""
        return _run_export_check(pages, public_key, pin_fingerprint, keys, "fipsign")


# ─── AsyncPQAuth ──────────────────────────────────────────────────────────────

class AsyncPQAuth:
    """
    Async version of PQAuth. Use with ``async with`` or call ``await pq.aclose()`` when done.

    Examples
    --------
    >>> async with AsyncPQAuth("pqa_your_key") as pq:
    ...     result = await pq.sign("user_123", role="admin")
    ...     v      = await pq.verify(result.token)
    ...
    ...     # CA operations
    ...     cert   = await pq.ca.issue("device-001", pub_key_b64, 86400 * 365)
    ...     crl    = await pq.ca.get_crl()
    ...     if pq.ca.is_cert_revoked(cert.certificate, crl.crl):
    ...         raise PermissionError("Revoked")
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str  = DEFAULT_BASE_URL,
        timeout:  float = DEFAULT_TIMEOUT,
    ) -> None:
        if not api_key or not _API_KEY_RE.match(api_key):
            raise PQAuthError(
                'Invalid API key — keys must be "pqa_" followed by 64 lowercase hex '
                "characters. Get one at https://app.fipsign.dev",
                "INVALID_API_KEY",
            )
        self._api_key  = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout  = timeout
        self._http     = httpx.AsyncClient(
            headers={
                "Content-Type": "application/json",
                "X-API-Key":    self._api_key,
            },
            timeout=timeout,
        )
        self.ca       = AsyncCA(self)
        self.zes      = AsyncZes(self)
        self.mandate  = AsyncMandate(self)

    async def __aenter__(self) -> "AsyncPQAuth":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _send(
        self,
        method: str,
        path:   str,
        *,
        json: Optional[Dict[str, Any]] = None,
    ) -> "httpx.Response":
        """One call to the API. Returns the response whatever its status; raises PQAuthError
        only when no response arrived (TIMEOUT or NETWORK_ERROR)."""
        url = f"{self._base_url}{path}"
        try:
            return await self._http.request(method, url, json=json)
        except httpx.TimeoutException:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except httpx.NetworkError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        except Exception as exc:
            # Catch other httpx exceptions (ProtocolError, etc.) and wrap them
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")

    async def _request(
        self,
        method: str,
        path:   str,
        *,
        json: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        resp = await self._send(method, path, json=json)

        try:
            data = resp.json()
        except ValueError:
            raise PQAuthError(
                f"Request failed with status {resp.status_code}",
                "API_ERROR",
                resp.status_code,
            )

        if not resp.is_success or not data.get("success", False):
            raise api_error(resp.status_code, data, parse_retry_after(resp.headers.get("Retry-After")))

        return data

    async def sign(
        self,
        sub: str,
        *,
        expires_in_seconds: Optional[int] = None,
        **fields: Any,
    ) -> SignResult:
        """
        Sign any payload with ML-DSA-65. Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        sub : str
            Required. Entity identifier. Max 128 characters.
        expires_in_seconds : int, optional
            Token lifetime in seconds. Default: 3600 (1 hour).
        **fields
            Any additional custom fields (max 10).

        Examples
        --------
        >>> result = await pq.sign("user_123", role="admin", expires_in_seconds=3600)
        """
        data = await self._request("POST", "/sign", json=sign_body(sub, expires_in_seconds, fields))
        t = data["token"]
        return SignResult(
            token = PQToken(
                payload   = t["payload"],
                signature = t["signature"],
                algorithm = t["algorithm"],
                issuedAt  = t["issuedAt"],
            ),
            meta  = sign_meta(data["meta"]),
            usage = sign_usage(data["usage"]),
        )

    async def sign_jwt(
        self,
        sub: str,
        *,
        expires_in_seconds: Optional[int] = None,
        **fields: Any,
    ) -> JwtSignResult:
        """
        The same as sign(), with the token written as a JWT. See PQAuth.sign_jwt().

        Examples
        --------
        >>> result = await pq.sign_jwt("user_123", aud="billing-api")
        """
        data = await self._request("POST", "/sign?format=jwt", json=sign_body(sub, expires_in_seconds, fields))
        return JwtSignResult(token=data["token"], meta=sign_meta(data["meta"]), usage=sign_usage(data["usage"]))

    async def verify(self, token: Union[PQToken, Dict[str, Any], str]) -> VerifyResult:
        """
        Verify a FIPSign token. Never raises — returns valid=False on failure.

        ``failure`` tells a token that was refused (``"rejected"``) from a check that
        could not be done (``"rate_limited"``, ``"quota_exhausted"``, ``"unavailable"``).
        Decide on ``failure``, not on the text of ``error``. See PQAuth.verify().

        Examples
        --------
        >>> result = await pq.verify(token)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        """
        try:
            body = {"token": token_value(token)}
        except Exception as exc:
            # Not a token object at all: nothing to send, so nothing for FIPSign to refuse or fail on.
            return VerifyResult(valid=False, error=str(exc), failure="rejected")
        try:
            resp = await self._send("POST", "/verify", json=body)
            try:
                data = resp.json()
            except ValueError:
                data = None
            if resp.is_success and isinstance(data, dict) and data.get("success", False):
                return VerifyResult(valid=True, payload=data.get("payload"))
            return verify_failure_result(
                resp.status_code, data, parse_retry_after(resp.headers.get("Retry-After"))
            )
        except PQAuthError as exc:
            # No response arrived (timeout, network): the token was not checked.
            return VerifyResult(valid=False, error=exc.message, failure="unavailable")
        except Exception as exc:
            return VerifyResult(valid=False, error=str(exc), failure="unavailable")

    async def revoke(self, token: Union[PQToken, Dict[str, Any], str], reason: Optional[str] = None) -> RevokeResult:
        """
        Revoke a token immediately. Token cost: see https://fipsign.dev/guide#cost02

        Examples
        --------
        >>> await pq.revoke(token, "user logged out")
        """
        body: Dict[str, Any] = {"token": token_value(token)}
        if reason is not None:
            body["reason"] = reason
        data = await self._request("POST", "/revoke", json=body)
        return RevokeResult(
            success   = data.get("success", False),
            message   = data.get("message", ""),
            revokedAt = data.get("revokedAt"),
            sub       = data.get("sub"),
            expiresAt = data.get("expiresAt"),
            note      = data.get("note"),
        )

    async def revoke_subject(self, sub: str, reason: Optional[str] = None) -> RevokeSubjectResult:
        """
        Revoke every token signed for a ``sub`` until now. See PQAuth.revoke_subject().

        Examples
        --------
        >>> await pq.revoke_subject("user_123", "password changed")
        """
        if not sub:
            raise PQAuthError('"sub" is required', "MISSING_SUB")
        body: Dict[str, Any] = {"sub": sub}
        if reason is not None:
            body["reason"] = reason
        data = await self._request("POST", "/revoke-subject", json=body)
        return RevokeSubjectResult(
            success   = data.get("success", False),
            message   = data.get("message", ""),
            sub       = data.get("sub"),
            revokedAt = data.get("revokedAt"),
            note      = data.get("note"),
        )

    async def usage(self) -> UsageResult:
        """Get current token balance and 6-month usage history."""
        data = await self._request("GET", "/usage")
        c    = data["current"]
        return UsageResult(
            current = UsageCurrent(
                month          = c["month"],
                freeUsed       = c["freeUsed"],
                freeRemaining  = c["freeRemaining"],
                freeLimit      = c["freeLimit"],
                packRemaining  = c["packRemaining"],
                totalRemaining = c["totalRemaining"],
            ),
            monthlyHistory = [
                MonthlyEntry(
                    month      = e["month"],
                    tokensUsed = e["tokensUsed"],
                    fromFree   = e["fromFree"],
                    fromPack   = e["fromPack"],
                )
                for e in data.get("monthlyHistory", [])
            ],
            packs = [
                PackEntry(
                    id              = p["id"],
                    packType        = p["packType"],
                    tokensPurchased = p["tokensPurchased"],
                    purchasedAt     = p["purchasedAt"],
                    paymentRef      = p.get("paymentRef"),
                )
                for p in data.get("packs", [])
            ],
            developer = data.get("developer", {}),
            note      = data.get("note", ""),
        )

    async def preload_public_key(self) -> str:
        """Fetch and return the server's ML-DSA-65 public key (base64)."""
        try:
            resp = await self._http.get(f"{self._base_url}/public-key")
            resp.raise_for_status()
            data = resp.json()
        except httpx.TimeoutException:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except httpx.NetworkError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        if "publicKey" not in data:
            raise PQAuthError("Public key response missing publicKey field", "NETWORK_ERROR")
        return data["publicKey"]

    async def health(self) -> HealthResult:
        """
        Check the health of the FIPSign service.

        Returns
        -------
        HealthResult
            .status, .algorithm, .standard ("NIST FIPS 204"),
            .quantumResistant, .version
        """
        try:
            resp = await self._http.get(f"{self._base_url}/health")
            data = resp.json()
        except httpx.TimeoutException:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except httpx.NetworkError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        except Exception as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        return HealthResult(
            status           = data.get("status", ""),
            algorithm        = data.get("algorithm", ""),
            standard         = data.get("standard", ""),
            quantumResistant = data.get("quantumResistant", False),
            version          = data.get("version", ""),
        )
