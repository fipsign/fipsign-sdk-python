"""
CA sub-client — mirrors pq.ca.* from the JS SDK.
Accessed via pq.ca.issue(...), pq.ca.get_crl(), etc.

The CA root is created once per project from the dashboard.
Use ca.issue() to certify devices, services, or any entity at scale.

Two CA formats are supported:

  pqcert  FIPSign's native JSON certificate format. certificate field is a
          PQCert dataclass. Fully supported in Python.

  x509    Standard X.509 v3 with ML-DSA-65 signature. certificate field is
          a PEM string. All server-side operations (issue, revoke, get_cert,
          get_crl) are fully supported in Python.

generate_key_pair()
-------------------
Available as a top-level function in this module. Generates an ML-DSA-65
key pair using pyca/cryptography >= 48.0.0 (required). Works out of the
box with a standard ``pip install cryptography`` since cryptography 48.0.0
ships wheels with OpenSSL 4.0.0 which includes ML-DSA support.

    from fipsign.ca import generate_key_pair

    kp = generate_key_pair()
    # kp.publicKey — base64(1952 bytes) — pass to ca.issue()
    # kp.secretKey — base64(32 bytes, seed form) — store on device

    # To sign from Python using secretKey:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    import base64
    private_key = MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(kp.secretKey))
    signature   = private_key.sign(message)

**secretKey format note:** The ``secretKey`` returned by ``generate_key_pair()``
is the 32-byte ML-DSA-65 seed — NOT the 4032-byte expanded key returned by
the JS SDK's ``generateKeyPair()``. The formats are not interchangeable.
If the device signs using the JS SDK, generate the key pair with
``generateKeyPair()`` from the JS SDK instead.

Note on offline cryptographic operations
-----------------------------------------
ca.verify_cert(cert, root_cert)
    Verifies a PQCert certificate signature offline (no API call).
    Never raises — returns VerifyCertResult(valid, cert, error).

ca.verify_x509_cert(cert_pem, root_pem)
    Verifies an X.509 PEM certificate offline (no API call).
    Uses pyca/cryptography directly (included as a dependency).
    Never raises — returns VerifyCertResult(valid, cert, error).
    Mirrors ca.verifyX509Cert() from the JS SDK.

ca.verify_crl(crl, root)
    Verifies offline (no API call) that a revocation list was signed by the CA,
    for both formats: the CA_ROOT of a PQCert CA, or the root PEM of an X.509 CA.
    Never raises — returns VerifyCrlResult(valid, generatedAt, error).
    Mirrors ca.verifyCrl() from the JS SDK.

The typical FIPSign workflow is:
  1. Server (or device setup script) generates keypair with generate_key_pair()
  2. Server issues cert with Python SDK (pq.ca.issue())
  3. Server or device verifies cert with pq.ca.verify_cert() (PQCert)
     or pq.ca.verify_x509_cert() (X.509)
  4. Server checks revocation with Python SDK (pq.ca.get_crl() + pq.ca.verify_crl() + is_cert_revoked())

All operations work fully from Python.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Union
from urllib.parse import urlencode

from .errors import PQAuthError
from .types import (
    CaExpiry,
    CaGetCertMeta,
    CaGetCertResult,
    CaGetCrlResult,
    CaIssueMeta,
    CaIssueResult,
    CaIssueUsage,
    CaRevokeCertResult,
    CaAuthResult,
    CaCertStatus,
    CaRootResult,
    CrlEntry,
    KeyPairResult,
    PQCert,
    VerifyCertResult,
    VerifyCrlResult,
    _parse_certificate,
    _root_result,
)
from .certificates import (
    DEFAULT_MAX_CRL_AGE_SECONDS,
    _Refused,
    _RevocationList,
    _check_presented,
    _key_id,
    _is_cert_revoked,
    _judge_revocation,
    _verify_cert,
    _verify_crl,
    _verify_x509_cert,
)

if TYPE_CHECKING:
    from .client import PQAuth



# ─── generate_key_pair() ──────────────────────────────────────────────────────

def generate_key_pair(algorithm: str = "ML-DSA-65") -> KeyPairResult:
    """
    Generate the key pair of a device or entity that will get a certificate. ``algorithm`` has to be the one of
    your CA: "ML-DSA-65" (default, a public key of 1952 bytes) or "ML-DSA-87" (2592 bytes).

    Requires ``pyca/cryptography >= 48.0.0``. Install with::

        pip install "cryptography>=48.0.0"

    The standard ``pip install cryptography`` gives you 48.0.0 or later,
    which ships wheels with OpenSSL 4.0.0 — ML-DSA support is included
    out of the box.

    Returns
    -------
    KeyPairResult
        .publicKey — base64(1952 bytes). Pass to ``pq.ca.issue()``.
                     Compatible with the FIPSign backend and the JS SDK.
        .secretKey — base64(32 bytes, seed form). Store securely on the device.
                     **Not** the 4032-byte expanded key returned by the JS SDK.

    Notes
    -----
    The ``secretKey`` is the 32-byte ML-DSA-65 seed, not the expanded key.
    The JS SDK's ``generateKeyPair()`` returns a 4032-byte expanded key.
    These formats are NOT interchangeable.

    Use this function when the device runs Python. If the device runs
    JavaScript (Node.js, browser, firmware), use ``generateKeyPair()``
    from the JS SDK instead — the JS secretKey cannot be reconstructed
    from the Python secretKey.

    To sign from Python using the returned secretKey::

        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        import base64

        private_key = MLDSA65PrivateKey.from_seed_bytes(
            base64.b64decode(kp.secretKey)
        )
        signature = private_key.sign(message)  # bytes

    Examples
    --------
    Server-side device provisioning:

    >>> kp = generate_key_pair()
    >>> # kp.secretKey: store on device (32-byte seed, base64)
    >>> result = pq.ca.issue(
    ...     subject="device-serial-00123",
    ...     public_key=kp.publicKey,   # 1952 bytes raw, base64
    ...     expires_in_seconds=365 * 24 * 60 * 60,
    ... )

    Raises
    ------
    ImportError
        If ``cryptography`` is not installed or version < 48.0.0.
    cryptography.exceptions.UnsupportedAlgorithm
        If the installed cryptography build does not support ML-DSA
        (requires OpenSSL 3.5+ / AWS-LC / BoringSSL backend).
    """
    if algorithm not in ("ML-DSA-65", "ML-DSA-87"):
        raise PQAuthError("A CA certifies ML-DSA-65 or ML-DSA-87 keys", "UNSUPPORTED_ALGORITHM")
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey
    except ImportError:
        raise ImportError(
            "generate_key_pair() requires cryptography >= 48.0.0. "
            "Install with: pip install 'cryptography>=48.0.0'"
        )

    private_key = (MLDSA87PrivateKey if algorithm == "ML-DSA-87" else MLDSA65PrivateKey).generate()
    public_key  = private_key.public_key()

    pub_b64  = base64.b64encode(public_key.public_bytes_raw()).decode()
    seed_b64 = base64.b64encode(private_key.private_bytes_raw()).decode()

    return KeyPairResult(publicKey=pub_b64, secretKey=seed_b64)


class CA:
    """
    Certificate Authority sub-client.

    Supports both pqcert and x509 CA formats transparently.
    The format is determined at CA creation time (dashboard) and cannot change.

    Usage
    -----
    pq = PQAuth("pqa_your_key")

    # Generate a key pair for a device (Python server-side)
    from fipsign.ca import generate_key_pair
    kp = generate_key_pair()

    # Issue a certificate for a device (works for both pqcert and x509 CAs)
    result = pq.ca.issue(
        subject="device-serial-00123",
        public_key=kp.publicKey,
        expires_in_seconds=365 * 24 * 60 * 60,
        meta={"model": "lock-v2", "batch": "2026-05"},  # pqcert only
    )

    # pqcert CA: result.certificate is a PQCert dataclass
    # x509 CA:   result.certificate is a PEM string

    # Check revocation (works for both formats). verify_crl() checks that the list was signed by the CA
    # (root_cert: the CA_ROOT PQCert you saved when the CA was created, or the PEM string of an X.509 CA)
    crl_result = pq.ca.get_crl()
    if not pq.ca.verify_crl(crl_result, root_cert).valid:
        raise PermissionError("The revocation list is not the one the CA signed")
    if pq.ca.is_cert_revoked(result.certificate, crl_result.crl):
        raise PermissionError("Device certificate has been revoked")

    # For x509: is_cert_revoked also accepts a certId string
    if pq.ca.is_cert_revoked(result.meta.certId, crl_result.crl):
        raise PermissionError("Device certificate has been revoked")
    """

    def __init__(self, client: "PQAuth") -> None:
        self._client = client
        self._revocation_lists: Dict[str, _RevocationList] = {}   # one per CA, by its keyId

    def issue(
        self,
        subject: str,
        public_key: str,
        expires_in_seconds: int,
        meta: Optional[Dict[str, Any]] = None,
        *,
        organization: Optional[str] = None,
        organizational_unit: Optional[str] = None,
    ) -> CaIssueResult:
        """
        Issue a certificate signed by this project's CA.

        Works with both pqcert and x509 CA formats. The returned
        ``certificate`` field reflects the CA format:
          - pqcert CA → PQCert dataclass
          - x509 CA   → PEM string (-----BEGIN CERTIFICATE-----)

        Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        subject : str
            Entity identifier (e.g. device serial number, service name).
            Max 256 characters.
        public_key : str
            Base64-encoded public key of the entity to certify, of the same kind as the CA: ML-DSA-65
            (1952 bytes decoded) or ML-DSA-87 (2592).

            Generate using generate_key_pair() from this module, or from
            the JS SDK: ``const { publicKey, secretKey } = await generateKeyPair()``
        expires_in_seconds : int
            Certificate lifetime in seconds. Required.
            Minimum: 60 (1 minute). Maximum: 315_360_000 (10 years).
        meta : dict, optional
            Up to 10 key-value pairs stored in the certificate (pqcert only).
            Passing meta to an x509 CA returns a 400 error from the backend.

        Returns
        -------
        CaIssueResult
            .certificate — PQCert (pqcert) or PEM string (x509)
            .meta        — certId, caId, subject, issuedAt, expiresAt,
                           algorithm, standard, format
            .usage       — freeRemaining, packRemaining, totalRemaining

        Raises
        ------
        PQAuthError(code="API_ERROR", status=400)
            If expires_in_seconds is below 60 or above 315_360_000,
            if the public_key is not a key of the kind of the CA,
            or if meta is passed to an x509 CA.
        PQAuthError(code="API_ERROR", status=404)
            If no active CA exists for this project.
        PQAuthError(code="API_ERROR", status=429)
            If token quota is exhausted.

        Examples
        --------
        >>> # pqcert CA
        >>> result = pq.ca.issue(
        ...     subject="lock-serial-00123",
        ...     public_key=kp.publicKey,
        ...     expires_in_seconds=365 * 24 * 60 * 60,
        ...     meta={"model": "lock-v3", "batch": "2026-05"},
        ... )
        >>> cert = result.certificate  # PQCert
        >>> print(cert.id)

        >>> # x509 CA
        >>> result = pq.ca.issue(
        ...     subject="device-serial-00123",
        ...     public_key=kp.publicKey,
        ...     expires_in_seconds=365 * 24 * 60 * 60,
        ... )
        >>> pem = result.certificate  # str — PEM
        >>> cert_id = result.meta.certId
        """
        body: Dict[str, Any] = {
            "subject":          subject,
            "publicKey":        public_key,
            "expiresInSeconds": expires_in_seconds,
        }
        if meta is not None:
            body["meta"] = meta
        if organization is not None:
            body["organization"] = organization
        if organizational_unit is not None:
            body["organizationalUnit"] = organizational_unit

        data = self._client._request("POST", "/ca/issue", json=body, carries=("certificate", "meta"))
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
                caExpiry  = CaExpiry(**m["caExpiry"]) if m.get("caExpiry") else None,
            ),
            usage = CaIssueUsage(
                freeRemaining  = u["freeRemaining"],
                packRemaining  = u["packRemaining"],
                totalRemaining = u["totalRemaining"],
            ),
        )

    def revoke_cert(self, cert_id: str, reason: Optional[str] = None) -> CaRevokeCertResult:
        """
        Revoke a certificate immediately. Free — no token cost.

        Works with both pqcert and x509 CA formats.
        The certificate will appear in the CRL from this point on.

        Parameters
        ----------
        cert_id : str
            The certificate ID (cert_...).
            For pqcert: use PQCert.id
            For x509:   use CaIssueMeta.certId returned by ca.issue()
        reason : str, optional
            Human-readable reason for revocation.

        Returns
        -------
        CaRevokeCertResult
            .certId, .revokedAt, .reason, .usage, .format

        Raises
        ------
        PQAuthError(code="API_ERROR", status=409)
            If the certificate is already revoked.

        Examples
        --------
        >>> # pqcert CA
        >>> pq.ca.revoke_cert(cert.id, "device decommissioned")

        >>> # x509 CA
        >>> pq.ca.revoke_cert(result.meta.certId, "device decommissioned")
        """
        body: Dict[str, Any] = {"certId": cert_id}
        if reason is not None:
            body["reason"] = reason

        data = self._client._request("POST", "/ca/revoke", json=body, carries=("revokedAt",))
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

    def get_cert(self, cert_id: str) -> CaGetCertResult:
        """
        Get a certificate by ID.

        Free — no token cost.
        Works with both pqcert and x509 CA formats.

        Use this when you need the real-time revocation status of a specific
        certificate — for example, before authorizing a high-value operation.
        For bulk offline checks, use get_crl() + is_cert_revoked() instead.

        Parameters
        ----------
        cert_id : str
            The certificate ID (cert_...).
            For pqcert: use PQCert.id
            For x509:   use CaIssueMeta.certId

        Returns
        -------
        CaGetCertResult
            .certificate — PQCert (pqcert) or PEM string (x509)
            .status      — revoked, expired, revokedAt, expiresAt
            .meta        — certId, caId, subject, format, algorithm
                           (x509 CAs only; None for pqcert)

        Raises
        ------
        PQAuthError(code="API_ERROR", status=404)
            If the certificate does not exist or belongs to a different project.

        Examples
        --------
        >>> result = pq.ca.get_cert("cert_...")
        >>> if result.status.revoked:
        ...     raise PermissionError("Certificate revoked")
        >>>
        >>> # X.509 CA: access additional metadata
        >>> if result.meta:
        ...     print(result.meta.certId)
        """
        data = self._client._request("GET", f"/ca/certificate/{cert_id}")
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
                caStatus  = s.get("caStatus"),
            ),
            meta = parsed_meta,
        )

    def get_crl(self, *, key_id: Optional[str] = None, ca_id: Optional[str] = None) -> CaGetCrlResult:
        """
        Get the revocation list of this project's CA.

        Free — no token cost.
        Works with both pqcert and x509 CA formats.

        Without arguments, the list of the CA that issues today. For a CA that was replaced, name it by ``key_id``
        (from get_root()) or ``ca_id``. A CA declared compromised has no list: the call raises PQAuthError with
        server_code "ca_compromised".

        Use get_crl() when you need to verify revocation offline or in bulk —
        download the list once and check multiple certificates against it locally
        using is_cert_revoked(). For a single real-time check, use get_cert().

        Returns
        -------
        CaGetCrlResult
            .caId        — CA identifier
            .subject     — CA subject string
            .crl         — list of CrlEntry (certId, revokedAt, reason, and serial for X.509)
            .generatedAt — Unix timestamp
            .format      — "pqcert" or "x509"
            .raw         — the full signed CRL object including the ML-DSA-65
                           signature field (both formats). None only when the
                           answer is a plain array without a signature.

        Notes
        -----
        The CRL is signed with ML-DSA-65 by the CA private key, for both formats.
        Check the signature with ``verify_crl(result, root)`` before you trust the
        list; the signed object (including ``signature``) is in ``result.raw``.

        CrlEntry.reason may be None if no reason was provided at revocation time.

        Examples
        --------
        >>> result = pq.ca.get_crl()
        >>> print(f"{len(result.crl)} revoked certificates")
        >>> for entry in result.crl:
        ...     print(f"{entry.certId} — revoked at {entry.revokedAt}")
        >>>
        >>> # Check that the list was signed by the CA
        >>> check = pq.ca.verify_crl(result, root_cert)
        >>> if not check.valid:
        ...     raise PermissionError(check.error)
        """
        query = urlencode({k: v for k, v in (("keyId", key_id), ("caId", ca_id)) if v is not None})
        data = self._client._request("GET", f"/ca/crl?{query}" if query else "/ca/crl")

        # The answer carries the list signed by the CA, for both formats:
        #
        #   { success, crl: { caId, subject, format, algorithm, generatedAt,
        #                     revokedCerts: [ {certId, revokedAt, reason, serial (X.509)} ],
        #                     signature }, generatedAt }
        #
        # An answer with a plain array, { success, caId, subject, crl: [ ... ], generatedAt }, has no signature:
        # it is still read, with raw=None.
        # We normalize both into CaGetCrlResult with a flat crl: List[CrlEntry].

        raw_crl = data.get("crl")

        if isinstance(raw_crl, dict):
            # the signed list — nested object with revokedCerts
            entries = [
                CrlEntry(
                    certId    = e["certId"],
                    revokedAt = e["revokedAt"],
                    reason    = e.get("reason"),
                    serial    = e.get("serial"),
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
            # a plain array of entries (no signature)
            entries = [
                CrlEntry(
                    certId    = e["certId"],
                    revokedAt = e["revokedAt"],
                    reason    = e.get("reason"),
                    serial    = e.get("serial"),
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

    def get_root(self) -> CaRootResult:
        """
        The root certificate of your CA: what certificates are checked against. Free — no token cost.
        Download it once and keep it with whoever verifies.

        Returns
        -------
        CaRootResult
            .acceptedRoots   — the roots to accept today, more than one after a CA was replaced. Pass them to
                               authenticate().
            .rootCertificate — the root of the CA that issues today: a PQCert (PQCert CA) or a PEM string (X.509 CA).
                               None after a CA was declared compromised, until another one is made.
            .caId, .subject, .format, .algorithm, .expiresAt — of that same CA.
            .cas             — every CA the project has had (CaInfo), with its status and keyId.
        """
        data = self._client._request("GET", "/ca/root")
        return _root_result(data)

    def authenticate(
        self,
        *,
        certificate: Union[PQCert, Dict[str, Any], str],
        root_certificate: Union[PQCert, Dict[str, Any], str, Sequence[Union[PQCert, Dict[str, Any], str]]],
        challenge: str,
        audience: str,
        signature: str,
        crl: Optional[Union[CaGetCrlResult, Dict[str, Any], Sequence[Union[CaGetCrlResult, Dict[str, Any]]]]] = None,
        max_crl_age_seconds: int = DEFAULT_MAX_CRL_AGE_SECONDS,
    ) -> CaAuthResult:
        """
        Is whoever presented this certificate really its holder, and is the certificate still good?
        One call that checks that your CA issued it and it has not expired, that the one answering holds its private
        key, and that it has not been revoked. Never raises, and refuses when revocation cannot be checked.
        Mirrors ``ca.authenticate()`` of the JS SDK.

        1. The service makes a challenge (``create_challenge()``) and sends it to the device.
        2. The device answers with ``sign_challenge()``, and sends its certificate.
        3. The service calls ``authenticate()``.

        Parameters
        ----------
        certificate : PQCert | dict | str
            The certificate that was presented (a PEM string for an X.509 CA).
        root_certificate : PQCert | dict | str | list
            The root certificate of your CA, which you keep yourself (``get_root()``). After a CA is replaced, pass
            both roots in a list while devices are being changed: the one that issued the certificate is used.
        challenge : str
            The challenge you made for this attempt. Accept each one only once.
        audience : str
            The name of your service, the same the device passed to ``sign_challenge()``.
        signature : str
            What the device answered.
        crl : CaGetCrlResult | dict | list, optional
            The revocation list to check against. Leave it out and the SDK asks FIPSign for it and keeps it for
            5 minutes. With several roots, pass a list with the list of each CA.
        max_crl_age_seconds : int
            The oldest list accepted, counted from the moment the CA signed it. Default 3600.

        Returns
        -------
        CaAuthResult
            .valid — True only if every check passed; then .certId, .subject, .publicKey, .expiresAt (and .meta).
            .code  — when not: INVALID_ARGUMENT, INVALID_CERT, CERT_EXPIRED, CERT_NOT_YET_VALID, INVALID_SIGNATURE,
                     CERT_REVOKED, CRL_UNAVAILABLE, INVALID_CRL, CRL_TOO_OLD or CA_COMPROMISED (the CA that
                     issued it was declared compromised: remove its root certificate).

        Examples
        --------
        >>> who = pq.ca.authenticate(certificate=cert, signature=signature, challenge=challenge,
        ...                          audience="doors.example.com", root_certificate=root)
        >>> if not who.valid:
        ...     raise PermissionError(who.code)
        """
        try:
            holder, root = _check_presented(certificate, root_certificate, challenge, audience, signature)
        except _Refused as exc:
            return CaAuthResult(valid=False, code=exc.code, error=exc.message)
        except Exception as exc:  # noqa: BLE001 - authenticate() never raises
            return CaAuthResult(valid=False, code="INVALID_CERT", error=str(exc))
        # Last, so that nobody without a valid certificate and its key causes a request to FIPSign. The list is the
        # one of the CA that issued the certificate.
        if crl is None:
            try:
                key_id = _key_id(root)
                kept = self._revocation_lists.setdefault(key_id, _RevocationList())
                crl = kept.get(lambda: self.get_crl(key_id=key_id), max_crl_age_seconds)
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, PQAuthError) and exc.server_code == "ca_compromised":
                    return CaAuthResult(valid=False, code="CA_COMPROMISED", error=exc.message)
                return CaAuthResult(valid=False, code="CRL_UNAVAILABLE", error=f"Revocation could not be checked: {exc}")
        return _judge_revocation(holder, crl, root, max_crl_age_seconds)

    def verify_cert(
        self,
        cert: PQCert,
        root_cert: PQCert,
    ) -> "VerifyCertResult":
        """
        Verify a PQCert certificate offline using the CA root certificate.

        No API call — verifies the ML-DSA signature locally using
        pyca/cryptography (included as a dependency).

        Does NOT check revocation — call get_crl() + is_cert_revoked() for that.
        Never raises — always returns a VerifyCertResult.

        This method is for PQCert format only. For X.509 certificates use
        ca.verify_x509_cert() instead.

        Parameters
        ----------
        cert : PQCert
            The leaf certificate to verify (type must be "CA_CERT").
        root_cert : PQCert
            The root CA certificate (type must be "CA_ROOT"). This is the
            certificate shown once at CA creation time — store it securely.

        Returns
        -------
        VerifyCertResult
            .valid — True if the signature is valid and cert has not expired.
            .cert  — The verified PQCert dataclass. None when valid=False.
            .error — Error message when valid=False:
                'Expected a CA_CERT certificate'
                'Expected a CA_ROOT certificate'
                'Certificate was not issued by this CA (caId mismatch)'
                'Certificate has expired'
                'Invalid certificate signature'

        Examples
        --------
        >>> import json
        >>> with open("root-cert.json") as f:
        ...     root_cert = PQCert.from_dict(json.load(f))
        >>>
        >>> result = pq.ca.verify_cert(device_cert, root_cert)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        >>> print(result.cert.subject)   # "device-serial-00123"
        >>> print(result.cert.expiresAt) # Unix timestamp
        >>>
        >>> # Then check revocation
        >>> crl = pq.ca.get_crl()
        >>> if pq.ca.is_cert_revoked(device_cert, crl.crl):
        ...     raise PermissionError("Certificate revoked")
        """
        return _verify_cert(cert, root_cert)

    def verify_x509_cert(
        self,
        cert_pem: str,
        root_pem: str,
    ) -> "VerifyCertResult":
        """
        Verify an X.509 ML-DSA certificate offline using the root CA PEM.

        No API call — uses pyca/cryptography (included as a dependency).
        Does NOT check revocation — call get_crl() + is_cert_revoked() for that.
        Never raises — always returns a VerifyCertResult.

        This method is for X.509 format only. For PQCert certificates use
        ca.verify_cert() instead.

        Mirrors ``ca.verifyX509Cert()`` from the JS SDK.

        Parameters
        ----------
        cert_pem : str
            The leaf certificate PEM string to verify (-----BEGIN CERTIFICATE-----...).
            This is the ``certificate`` field returned by ``ca.issue()`` for X.509 CAs.
        root_pem : str
            The root CA PEM string shown once at CA creation time.
            Store it securely — treat it like a private key.

        Returns
        -------
        VerifyCertResult
            .valid — True if the signature is valid and cert has not expired.
            .cert  — The verified PEM string (cert_pem). None when valid=False.
            .error — Error message when valid=False. One of:
                'Certificate has expired'
                'Invalid certificate signature — not signed by this root CA'
                'Unsupported signature algorithm: <OID>. Expected ML-DSA-65 or ML-DSA-87'
                'Unsupported root CA algorithm: <OID>. Expected ML-DSA-65 or ML-DSA-87'

        Examples
        --------
        >>> root_pem = os.environ["FIPSIGN_ROOT_CERT_PEM"]
        >>>
        >>> result = pq.ca.verify_x509_cert(cert_pem, root_pem)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        >>> print(result.cert[:27])  # "-----BEGIN CERTIFICATE-----"
        >>>
        >>> # Then check revocation using certId from ca.issue()
        >>> crl = pq.ca.get_crl()
        >>> if pq.ca.is_cert_revoked(cert_id, crl.crl):
        ...     raise PermissionError("Certificate revoked")
        """
        return _verify_x509_cert(cert_pem, root_pem)

    def verify_crl(
        self,
        crl: Union[CaGetCrlResult, Dict[str, Any]],
        root: Union[PQCert, Dict[str, Any], str],
    ) -> VerifyCrlResult:
        """
        Check that a revocation list was signed by this CA. Offline: no API call.

        Pass the result of ``get_crl()`` (or the signed ``crl`` dict of the REST answer) and the root certificate of
        the CA: the CA_ROOT ``PQCert`` (or the dict of its JSON) of a PQCert CA, or the PEM string of an X.509 CA.
        When ``valid`` is True, the list is exactly what the CA signed at ``generatedAt``: nobody hid, added or changed
        a revocation, and it is not a list of another CA. When you pass the result of ``get_crl()``, it also has to be
        the signed list (what you read from ``.crl`` is what was signed).

        The signature covers ``generatedAt``, so an old list cannot pass as a new one, but an old list that was
        signed is still valid: decide how old a list you accept (``time.time() - result.generatedAt``).
        The expiry of the root is not checked: ``verify_cert()`` and ``verify_x509_cert()`` do that for certificates.

        Never raises — always returns a VerifyCrlResult.
        Mirrors ``ca.verifyCrl()`` from the JS SDK.

        Parameters
        ----------
        crl : CaGetCrlResult | dict
            The result of ``get_crl()``, or the signed list (the ``crl`` object of GET /ca/crl).
        root : PQCert | dict | str
            PQCert CA: the CA_ROOT certificate shown once at CA creation time (a ``PQCert``, or its dict).
            X.509 CA: the root certificate PEM string.

        Returns
        -------
        VerifyCrlResult
            .valid       — True if the list is the one this CA signed.
            .generatedAt — Unix time at which the CA generated and signed the list. None when valid=False.
            .error       — Why the list is not valid, when valid=False.

        Examples
        --------
        >>> crl = pq.ca.get_crl()
        >>> check = pq.ca.verify_crl(crl, root_cert)
        >>> if not check.valid:
        ...     raise PermissionError(check.error)
        >>> if pq.ca.is_cert_revoked(device_cert, crl.crl):
        ...     raise PermissionError("Device revoked")
        """
        return _verify_crl(crl, root)

    def is_cert_revoked(
        self,
        cert: Union[PQCert, str],
        crl: List[CrlEntry],
    ) -> bool:
        """
        Check if a certificate appears in a CRL.

        Offline — pass the result of get_crl().crl.
        Works with both pqcert and x509 CA formats.

        Parameters
        ----------
        cert : PQCert | str
            For pqcert CAs: pass the PQCert dataclass (uses PQCert.id).
            For x509 CAs:   pass the PEM string of the certificate, or its certId.
            Also accepts a certId string for pqcert CAs.
        crl : list[CrlEntry]
            The CRL entries from get_crl().crl.

        Returns
        -------
        bool
            True if the certificate has been revoked.

        Examples
        --------
        >>> crl_result = pq.ca.get_crl()

        >>> # pqcert CA — pass the PQCert object
        >>> if pq.ca.is_cert_revoked(device_cert, crl_result.crl):
        ...     raise PermissionError("Device revoked")

        >>> # x509 CA — pass the certId string
        >>> if pq.ca.is_cert_revoked(result.meta.certId, crl_result.crl):
        ...     raise PermissionError("Device revoked")

        >>> # certId string also works for pqcert CAs
        >>> if pq.ca.is_cert_revoked(result.meta.certId, crl_result.crl):
        ...     raise PermissionError("Device revoked")
        """
        return _is_cert_revoked(cert, crl)

