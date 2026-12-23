"""
ZES (Zero-Exposure Signing) sub-client — mirrors pq.zes.* from the JS SDK.
Accessed via pq.zes.sign(...), pq.zes.verify(...).

Hashes data locally (recursive key sort via canonicalize_for_signing) and
signs only the hash — the original data never reaches the API. The hash is
HMAC-SHA256 keyed with a random salt that sign() returns and that is not in
the token, so whoever sees the token cannot find the data by trying guesses.
This is a convenience wrapper over sign()/verify(), with sub="zes:<hash>",
zes=True and zesAlg="HMAC-SHA256".

revoke(), middleware, and everything else work unchanged with a ZES token —
it is a regular token as far as they are concerned. There is no zes.revoke():
use pq.revoke(token) directly, same as any other token. zes.verify() also
respects the caller's normal verify() behaviour, so any future local/offline
verification support would apply to it automatically.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional, Union

from .utils import ZES_SALTED_ALGORITHM, canonicalize_for_signing, zes_hash, zes_match, zes_new_salt
from .types import PQToken, ZesSignResult, ZesVerifyResult

if TYPE_CHECKING:
    from .client import PQAuth


class Zes:
    """
    ZES (Zero-Exposure Signing) sub-client.

    Usage
    -----
    pq = PQAuth("pqa_your_key")

    result = pq.zes.sign({"patient": "Jane Doe", "diagnosis": "confidential"})
    # result.token — pass to zes.verify() or revoke() like any token
    # result.salt  — store it with the data: verify() needs it
    # result.hash  — the 64-char hex digest that was signed

    check = pq.zes.verify(result.token, {"patient": "Jane Doe", "diagnosis": "confidential"}, result.salt)
    if not check.valid or not check.dataMatches:
        raise PermissionError("invalid or tampered")
    """

    def __init__(self, client: "PQAuth") -> None:
        self._client = client

    def sign(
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
        >>> result = pq.zes.sign({"patient": "Jane Doe", "diagnosis": "confidential"})
        """
        salt = zes_new_salt() if salted else None
        digest = zes_hash(data, salt)

        kwargs: Dict[str, Any] = {"zes": True}
        if salt is not None:
            kwargs["zesAlg"] = ZES_SALTED_ALGORITHM
        if expires_in_seconds is not None:
            kwargs["expires_in_seconds"] = expires_in_seconds

        result = self._client.sign("zes:" + digest, **kwargs)

        return ZesSignResult(
            token=result.token,
            hash=digest,
            meta=result.meta,
            usage=result.usage,
            salt=salt,
        )

    def verify(self, token: Union[PQToken, Dict[str, Any], str], data: Any, salt: Optional[str] = None) -> ZesVerifyResult:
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
        >>> check = pq.zes.verify(token, record, salt)
        >>> if not check.valid or not check.dataMatches:
        ...     raise PermissionError("invalid or tampered")
        """
        canonicalize_for_signing(data)   # data that cannot be hashed fails before a call is spent
        result = self._client.verify(token)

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
