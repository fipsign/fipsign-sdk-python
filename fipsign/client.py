"""
PQAuth — main client class.

Mirrors the JavaScript fipsign-sdk PQAuth class 1:1 in method names,
behaviour, and error semantics. All I/O is synchronous (requests library).
For async usage see the async_client module (httpx-based).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple, Union

import requests
from requests.exceptions import ConnectionError, Timeout

from .errors import PQAuthError
from .utils import (
    checked_answer, parse_retry_after, sign_body, sign_meta, sign_usage, token_value, verify_failure_result,
    verify_success_result,
)
from .types import (
    HealthResult,
    MonthlyEntry,
    PackEntry,
    PQToken,
    JwtSignResult,
    RevokeResult,
    RevokeSubjectResult,
    SignResult,
    UsageCurrent,
    UsageResult,
    VerifyResult,
)
from .ca import CA
from .zes import Zes
from .mandate import MandateClient

DEFAULT_BASE_URL = "https://api.fipsign.dev"
DEFAULT_TIMEOUT = 10  # seconds

# API keys must be "pqa_" followed by exactly 64 lowercase hex characters.
# Mirrors the validation in the JS SDK: /^pqa_[0-9a-f]{64}$/
_API_KEY_RE = re.compile(r"^pqa_[0-9a-f]{64}$")


class PQAuth:
    """
    FIPSign post-quantum signing client.

    Parameters
    ----------
    api_key : str
        Your FIPSign API key. Must match ``pqa_`` followed by 64 lowercase
        hex characters. Constructor raises ``INVALID_API_KEY`` immediately
        if the key does not match this format.
        Get one at https://app.fipsign.dev
    base_url : str, optional
        Override the API base URL (useful for self-hosted instances).
        Defaults to https://api.fipsign.dev
    timeout : int | float, optional
        Request timeout in seconds. Default: 10.
    session : requests.Session, optional
        Supply a custom requests Session (e.g. for custom TLS or proxies).

    Raises
    ------
    PQAuthError(code="INVALID_API_KEY")
        Raised immediately in the constructor if the key doesn't match
        ``pqa_`` + 64 lowercase hex characters.

    Examples
    --------
    Simple form — just the API key:

    >>> pq = PQAuth("pqa_your_api_key")

    All options:

    >>> pq = PQAuth(
    ...     api_key="pqa_your_api_key",
    ...     base_url="https://api.fipsign.dev",
    ...     timeout=10,
    ... )
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        session: Optional[requests.Session] = None,
    ) -> None:
        if not api_key or not _API_KEY_RE.match(api_key):
            raise PQAuthError(
                'Invalid API key — keys must be "pqa_" followed by 64 lowercase hex '
                "characters. Get one at https://app.fipsign.dev",
                "INVALID_API_KEY",
            )
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._session = session or requests.Session()
        self._session.headers.update(
            {
                "Content-Type": "application/json",
                "X-API-Key": self._api_key,
            }
        )
        self.ca = CA(self)
        self.zes = Zes(self)
        self.mandate = MandateClient(self)

    # ── Private: HTTP wrapper ─────────────────────────────────────────────────

    def _send(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Dict[str, Any]] = None,
    ) -> requests.Response:
        """One call to the API. Returns the response whatever its status; raises PQAuthError
        only when no response arrived (TIMEOUT or NETWORK_ERROR)."""
        url = f"{self._base_url}{path}"
        try:
            return self._session.request(
                method,
                url,
                json=json,
                timeout=self._timeout,
            )
        except Timeout:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except ConnectionError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        except Exception as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: Optional[Dict[str, Any]] = None,
        carries: Tuple[str, ...] = (),
    ) -> Dict[str, Any]:
        resp = self._send(method, path, json=json)

        try:
            data = resp.json()
        except ValueError:
            raise PQAuthError(
                f"Request failed with status {resp.status_code}",
                "API_ERROR",
                resp.status_code,
            )

        retry_after = parse_retry_after(resp.headers.get("Retry-After"))
        return checked_answer(resp.status_code, resp.ok, data, retry_after, carries)

    # ── sign() ────────────────────────────────────────────────────────────────

    def sign(self, sub: str, *, expires_in_seconds: Optional[int] = None, **fields: Any) -> SignResult:
        """
        Sign any payload with ML-DSA-65.

        The only required argument is ``sub`` — any string identifying the entity:
        a user, an order, a document, a device, an event, anything.
        All extra keyword arguments are stored in the payload and returned on verify.

        Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        sub : str
            Required. Entity identifier. Max 128 characters.
        expires_in_seconds : int, optional
            Token lifetime in seconds, from 60 to 86400 (24 hours). Default: 3600
            (1 hour). Every token expires.
        **fields
            Any additional custom fields (max 10; string values max 256 chars).

        Returns
        -------
        SignResult
            .token   — PQToken (pass to verify() / revoke())
            .meta    — algorithm, standard, expiresIn, tokenCost, source, …
            .usage   — freeRemaining, packRemaining, totalRemaining, month

        Raises
        ------
        PQAuthError(code="MISSING_SUB")
            If sub is empty.
        PQAuthError(code="API_ERROR", status=400)
            If more than 10 custom fields are provided, or field values exceed limits.
        PQAuthError(code="API_ERROR", status=429)
            If rate limit or token quota is exceeded.

        Examples
        --------
        >>> result = pq.sign("user_123", email="user@example.com", role="admin", expires_in_seconds=3600)
        >>> result = pq.sign("order_456", amount=299.99, currency="USD", expires_in_seconds=300)
        >>> result = pq.sign("doc_789", hash="sha256:abc...", signed_by="alice")
        """
        data = self._request(
            "POST", "/sign", json=sign_body(sub, expires_in_seconds, fields),
            carries=("token", "meta", "usage")
        )
        t = data["token"]
        return SignResult(
            token=PQToken(
                payload=t["payload"],
                signature=t["signature"],
                algorithm=t["algorithm"],
                issuedAt=t["issuedAt"],
            ),
            meta=sign_meta(data["meta"]),
            usage=sign_usage(data["usage"]),
        )

    def sign_jwt(self, sub: str, *, expires_in_seconds: Optional[int] = None, **fields: Any) -> JwtSignResult:
        """
        The same as sign(), with the token written as a JWT (RFC 7515, ML-DSA names
        of RFC 9964), for software that expects one. Same cost. verify() and
        revoke() take the string as it is, and the Flask and FastAPI helpers read
        it from ``Authorization: Bearer``.

        FIPSign sets ``iss``, ``jti``, ``iat`` and ``exp``: sending one of them, or
        ``nbf``, is an HTTP 400. ``aud`` may be sent (a string or a list of
        strings). verify() does not check it: compare ``payload["aud"]`` yourself.

        To verify without this SDK you need a JOSE library that knows ML-DSA
        (``jwcrypto``; PyJWT does not yet) and the project's public keys: publish
        them from the dashboard. Whoever verifies on their own does not learn
        about revoked tokens.

        Examples
        --------
        >>> result = pq.sign_jwt("user_123", aud="billing-api")
        >>> headers = {"Authorization": f"Bearer {result.token}"}
        """
        data = self._request(
            "POST", "/sign?format=jwt", json=sign_body(sub, expires_in_seconds, fields),
            carries=("token", "meta", "usage")
        )
        return JwtSignResult(token=data["token"], meta=sign_meta(data["meta"]), usage=sign_usage(data["usage"]))

    # ── verify() ──────────────────────────────────────────────────────────────

    def verify(self, token: Union[PQToken, Dict[str, Any], str]) -> VerifyResult:
        """
        Verify a FIPSign token.

        **Never raises.** Returns a VerifyResult with ``valid=False`` and an
        ``error`` message on any failure (invalid signature, expired, revoked,
        network error, etc.).

        ``failure`` tells a token that was refused (``"rejected"``) from a check
        that could not be done (``"rate_limited"``, ``"quota_exhausted"``,
        ``"unavailable"``; see VerifyFailure). Decide on ``failure``, not on the
        text of ``error``. Only ``"rejected"`` means the token is bad.

        Checks: ML-DSA-65 signature · token expiry · revocation list.

        Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        token : PQToken, dict or str
            The token returned by sign() (or its dict), or the JWT string of sign_jwt().

        Returns
        -------
        VerifyResult
            .valid   — True if the token is valid
            .payload — decoded payload dict (sub, iat, exp + custom fields)
            .error   — error message string when valid=False
            .failure — "rejected" | "rate_limited" | "quota_exhausted" | "unavailable" when valid=False
            .retry_after — seconds to wait, only with failure="rate_limited"

        Examples
        --------
        >>> result = pq.verify(token)
        >>> if not result.valid:
        ...     raise PermissionError(result.error)
        >>> user_id = result.payload["sub"]
        """
        try:
            body = {"token": token_value(token)}
        except Exception as exc:
            # Not a token object at all: nothing to send, so nothing for FIPSign to refuse or fail on.
            return VerifyResult(valid=False, error=str(exc), failure="rejected")
        try:
            resp = self._send("POST", "/verify", json=body)
            try:
                data = resp.json()
            except ValueError:
                data = None
            if resp.ok and isinstance(data, dict) and data.get("success", False):
                return verify_success_result(resp.status_code, data)
            return verify_failure_result(
                resp.status_code, data, parse_retry_after(resp.headers.get("Retry-After"))
            )
        except PQAuthError as exc:
            # No response arrived (timeout, network): the token was not checked.
            return VerifyResult(valid=False, error=exc.message, failure="unavailable")
        except Exception as exc:
            return VerifyResult(valid=False, error=str(exc), failure="unavailable")

    # ── revoke() ──────────────────────────────────────────────────────────────

    def revoke(self, token: Union[PQToken, Dict[str, Any], str], reason: Optional[str] = None) -> RevokeResult:
        """
        Immediately and permanently revoke a token.

        Future verify() calls will reject it even if the signature is still
        valid and the token has not expired.

        Revoking an already-revoked token returns success without consuming
        an extra token — the operation is idempotent.

        Free — no token cost.

        Parameters
        ----------
        token : PQToken, dict or str
            The token to revoke, in either form.
        reason : str, optional
            Human-readable reason stored server-side (e.g. "user logged out").

        Returns
        -------
        RevokeResult
            .success, .message, .revokedAt, .sub, .expiresAt, .note

        Raises
        ------
        PQAuthError(code="API_ERROR", status=400)
            If the token is already expired (expired tokens cannot be revoked).

        Examples
        --------
        >>> pq.revoke(token, "user logged out")
        >>> pq.revoke(token, "suspicious activity detected")
        """
        body: Dict[str, Any] = {"token": token_value(token)}
        if reason is not None:
            body["reason"] = reason

        data = self._request("POST", "/revoke", json=body, carries=("message",))
        return RevokeResult(
            success=data.get("success", False),
            message=data.get("message", ""),
            revokedAt=data.get("revokedAt"),
            sub=data.get("sub"),
            expiresAt=data.get("expiresAt"),
            note=data.get("note"),
        )

    # ── revoke_subject() ──────────────────────────────────────────────────────

    def revoke_subject(self, sub: str, reason: Optional[str] = None) -> RevokeSubjectResult:
        """
        Revoke every token signed for a ``sub`` until now, without having any of
        them: sign a user out of every device after a lost phone, a changed
        password or a closed account. Tokens signed afterwards work as usual.
        Works for both forms, sign() and sign_jwt().

        verify() against the API rejects the revoked tokens. Whoever verifies on
        their own machine (the published keys of a JWT) does not learn about it
        and keeps accepting them until they expire. Mandates have their own:
        mandate.revoke().

        Needs a key with full access or with the "Tokens" permissions.

        Free — no token cost.

        Parameters
        ----------
        sub : str
            The subject, exactly as it was signed.
        reason : str, optional
            Sent with the token.revoked webhook (256 characters at most).

        Returns
        -------
        RevokeSubjectResult
            .success, .message, .sub, .revokedAt, .note

        Examples
        --------
        >>> pq.revoke_subject("user_123", "password changed")
        """
        if not sub:
            raise PQAuthError('"sub" is required', "MISSING_SUB")
        body: Dict[str, Any] = {"sub": sub}
        if reason is not None:
            body["reason"] = reason

        data = self._request("POST", "/revoke-subject", json=body, carries=("revokedAt",))
        return RevokeSubjectResult(
            success=data.get("success", False),
            message=data.get("message", ""),
            sub=data.get("sub"),
            revokedAt=data.get("revokedAt"),
            note=data.get("note"),
        )

    # ── usage() ───────────────────────────────────────────────────────────────

    def usage(self) -> UsageResult:
        """
        Get current token balance and 6-month usage history.

        No token cost.

        Free tokens reset on the 1st of each month (UTC). Unused free tokens
        do not carry over. Pack tokens never expire and accumulate across
        purchases. All projects under the same account share a single pool.

        Returns
        -------
        UsageResult
            .current        — month, freeUsed, freeRemaining, freeLimit, packRemaining, totalRemaining
            .monthlyHistory — list of 6 MonthlyEntry (oldest → newest): month, tokensUsed, fromFree,
                              fromPack, operations (calls of the month that cost tokens)
            .packs          — list of PackEntry for purchased packs
            .developer      — {"email": "..."}
            .note           — informational string

        Examples
        --------
        >>> u = pq.usage()
        >>> print(f"{u.current.freeRemaining} / {u.current.freeLimit} free tokens remaining")
        >>> for entry in u.monthlyHistory:
        ...     print(f"{entry.month}: {entry.tokensUsed} used")
        """
        data = self._request("GET", "/usage")
        c = data["current"]
        return UsageResult(
            current=UsageCurrent(
                month=c["month"],
                freeUsed=c["freeUsed"],
                freeRemaining=c["freeRemaining"],
                freeLimit=c["freeLimit"],
                packRemaining=c["packRemaining"],
                totalRemaining=c["totalRemaining"],
            ),
            monthlyHistory=[
                MonthlyEntry(
                    month=e["month"],
                    tokensUsed=e["tokensUsed"],
                    fromFree=e["fromFree"],
                    fromPack=e["fromPack"],
                    operations=e.get("operations", 0),
                )
                for e in data.get("monthlyHistory", [])
            ],
            packs=[
                PackEntry(
                    id=p["id"],
                    packType=p["packType"],
                    tokensPurchased=p["tokensPurchased"],
                    purchasedAt=p["purchasedAt"],
                    paymentRef=p.get("paymentRef"),
                )
                for p in data.get("packs", [])
            ],
            developer=data.get("developer", {}),
            note=data.get("note", ""),
        )

    # ── preload_public_key() ──────────────────────────────────────────────────

    def preload_public_key(self) -> str:
        """
        Fetch and return the server's ML-DSA-65 public key.

        The FIPSign Python SDK performs all verification server-side, so this
        method is provided for interoperability — e.g. if you want to verify
        tokens locally in Python using a third-party ML-DSA-65 library.

        Returns
        -------
        str
            Base64-encoded ML-DSA-65 public key.

        Examples
        --------
        >>> pub_key_b64 = pq.preload_public_key()
        """
        try:
            resp = self._session.get(
                f"{self._base_url}/public-key",
                timeout=self._timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except Timeout:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except ConnectionError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")
        if "publicKey" not in data:
            raise PQAuthError("Public key response missing publicKey field", "NETWORK_ERROR")
        return data["publicKey"]

    # ── health() ──────────────────────────────────────────────────────────────

    def health(self) -> HealthResult:
        """
        Check the health of the FIPSign service.

        Public endpoint — no API key required, no token cost.

        Returns
        -------
        HealthResult
            .status ("ok"), .algorithm ("ML-DSA-65"), .standard ("NIST FIPS 204"),
            .quantumResistant (True), .version

        Examples
        --------
        >>> h = pq.health()
        >>> assert h.status == "ok"
        >>> assert h.standard == "NIST FIPS 204"
        """
        try:
            resp = self._session.get(
                f"{self._base_url}/health",
                timeout=self._timeout,
            )
            data = resp.json()
        except Timeout:
            raise PQAuthError("Request timed out", "TIMEOUT")
        except ConnectionError as exc:
            raise PQAuthError(f"Network error: {exc}", "NETWORK_ERROR")

        return HealthResult(
            status=data.get("status", ""),
            algorithm=data.get("algorithm", ""),
            standard=data.get("standard", ""),
            quantumResistant=data.get("quantumResistant", False),
            version=data.get("version", ""),
        )
