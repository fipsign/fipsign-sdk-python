"""
Seals of documents: pq.seal.*, AsyncPQAuth.seal.*, verify_seal() and verify_seal_offline().

A seal says "this document, exactly so, was sealed by this project at this time". It does not expire and signs nobody
in. The document never leaves your machine: only its SHA-512 is sent. What is signed is SEAL_DOMAIN + the canonical
JSON in ``seal["signed"]``. Mirrors pq.seal.*, verifySeal() and verifySealOffline() of the JS SDK.

A document is given as its bytes, as a ``pathlib.Path`` (read in pieces, any size), or, if you have hashed it yourself,
as ``sha512=``. A text is not taken, so that a file path is never sealed in place of the file.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Union
from urllib.parse import quote, urlencode

import requests

from .batch import BatchRecord, _batch_document, _batch_tree, _open_proof, _Opened
from .errors import PQAuthError
from .mandate_audit import _b64decode, public_key_fingerprint
from .types import (
    ProofCheck, SealAnnulResult, SealBatchResult, SealCheck, SealCreateResult, SealGetResult, SealListResult, SealMeta,
    SealSummary, SignUsage,
)
from .utils import parse_retry_after

if TYPE_CHECKING:
    from .async_client import AsyncPQAuth
    from .client import PQAuth

SEAL_DOMAIN = "FIPSIGN-SEAL-v1\n"
_DEFAULT_BASE_URL = "https://api.fipsign.dev"
_HEX_128 = re.compile(r"[0-9a-fA-F]{128}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")
_KEY_CLASS = {"ML-DSA-44": "MLDSA44PublicKey", "ML-DSA-65": "MLDSA65PublicKey", "ML-DSA-87": "MLDSA87PublicKey"}

Document = Union[bytes, bytearray, memoryview, "os.PathLike[str]"]


def _document_hash(document: Optional[Document], sha512: Optional[str]) -> str:
    """The SHA-512 (hex) of what the caller gave: one of the two, never both."""
    if (document is None) == (sha512 is None):
        raise PQAuthError("Pass the document, or sha512= with its SHA-512 in hex: one of the two", "INVALID_ARGUMENT")
    if sha512 is not None:
        if not isinstance(sha512, str) or not _HEX_128.fullmatch(sha512):
            raise PQAuthError('"sha512" must be 128 hexadecimal characters', "INVALID_ARGUMENT")
        return sha512.lower()
    if isinstance(document, (bytes, bytearray, memoryview)):
        return hashlib.sha512(document).hexdigest()
    if isinstance(document, os.PathLike):
        digest = hashlib.sha512()
        with open(document, "rb") as handle:
            for piece in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(piece)
        return digest.hexdigest()
    raise PQAuthError(
        "Pass the bytes of the document, or a pathlib.Path to the file. A text is not taken: it could be a file name",
        "INVALID_ARGUMENT",
    )


def _is_seal_file(seal: Any) -> bool:
    return (
        isinstance(seal, dict)
        and seal.get("fipsignSeal") == 1
        and all(isinstance(seal.get(name), str) for name in ("signed", "signature", "publicKey"))
    )


def _not_good(reason: str, **about: Any) -> SealCheck:
    return SealCheck(valid=False, reason=reason, failure="rejected", **about)


def _check_from_answer(status: int, ok: bool, data: Any, retry_after: Optional[int]) -> SealCheck:
    """What the answer of POST /seal/verify means."""
    body = data if isinstance(data, dict) else {}
    if ok and body.get("success") is True and isinstance(body.get("valid"), bool):
        about = {
            name: body.get(name)
            for name in ("sealId", "projectId", "sealedAt", "annulledAt", "keyFingerprint", "reference")
        }
        if body["valid"]:
            return SealCheck(valid=True, **about)
        return SealCheck(valid=False, reason=body.get("reason"), failure="rejected", **about)
    message = body.get("error") or f"Request failed with status {status}"
    if status == 429:
        return SealCheck(valid=False, failure="rate_limited", error=message, retry_after=retry_after)
    if status == 400:   # what was sent is not a seal FIPSign can read
        return SealCheck(valid=False, reason="not_a_seal", failure="rejected", error=message)
    return SealCheck(valid=False, failure="unavailable", error=message)


def _check_from_response(status: int, ok: bool, response: Any) -> SealCheck:
    try:
        data = response.json()
    except ValueError:
        data = None
    return _check_from_answer(status, ok, data, parse_retry_after(response.headers.get("Retry-After")))


def verify_seal(
    seal: Dict[str, Any],
    document: Optional[Document] = None,
    *,
    sha512: Optional[str] = None,
    base_url: str = _DEFAULT_BASE_URL,
    timeout: float = 10,
) -> SealCheck:
    """
    Ask FIPSign whether this seal is good for this document. No API key and no tokens: whoever receives a document can
    check it. It does not raise for a seal that is not good or could not be checked: read ``valid`` and ``failure``.

    Examples
    --------
    >>> seal = json.loads(Path("contract.pdf.seal.json").read_text("utf-8"))
    >>> check = verify_seal(seal, Path("contract.pdf"))
    >>> if not check.valid:
    ...     print(check.reason or check.error)
    """
    digest = _document_hash(document, sha512)
    if not _is_seal_file(seal):
        return _not_good("not_a_seal")
    try:
        response = requests.post(f"{base_url.rstrip('/')}/seal/verify", json={"seal": seal, "hash": digest}, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - no answer: it was not checked
        return SealCheck(valid=False, failure="unavailable", error=f"Network error: {exc}")
    return _check_from_response(response.status_code, response.ok, response)


def verify_seal_offline(
    seal: Dict[str, Any],
    document: Optional[Document] = None,
    *,
    sha512: Optional[str] = None,
    pin_fingerprint: Union[str, List[str]],
) -> SealCheck:
    """
    Check a seal on your own machine, without asking FIPSign. Give the fingerprint of the project's key
    (public_key_fingerprint()), or several if it has been rotated: without it anyone could make a "seal" with a key of
    theirs.

    It cannot see what only FIPSign knows: whether the seal was annulled, or whether FIPSign has it on record (which is
    what tells a seal made with a stolen signing key apart). Use verify_seal() whenever FIPSign can be reached.
    """
    given = [pin_fingerprint] if isinstance(pin_fingerprint, str) else list(pin_fingerprint or [])
    pins = [str(pin).strip().lower() for pin in given]
    if not pins or not all(_HEX_64.fullmatch(pin) for pin in pins):
        raise PQAuthError(
            '"pin_fingerprint" is required: the 64 hexadecimal characters of public_key_fingerprint()', "INVALID_ARGUMENT"
        )
    digest = _document_hash(document, sha512)

    if not _is_seal_file(seal):
        return _not_good("not_a_seal")
    try:
        statement = json.loads(seal["signed"])
    except ValueError:
        return _not_good("not_a_seal")
    if not (
        isinstance(statement, dict)
        and type(statement.get("v")) is int and statement["v"] == 1
        and statement.get("kind") == "seal" and statement.get("hashAlg") == "SHA-512"
        and all(isinstance(statement.get(name), str) for name in ("hash", "sealId", "projectId", "keyFingerprint"))
        and type(statement.get("at")) is int
    ):
        return _not_good("not_a_seal")

    try:
        fingerprint = public_key_fingerprint(seal["publicKey"])
    except PQAuthError:
        return _not_good("not_a_seal")
    if fingerprint not in pins or statement["keyFingerprint"] != fingerprint:
        return _not_good("untrusted_key")

    algorithm = seal.get("algorithm")
    class_name = _KEY_CLASS.get(algorithm) if isinstance(algorithm, str) else None
    if class_name is None:
        return _not_good("bad_signature")
    from cryptography.hazmat.primitives.asymmetric import mldsa
    try:
        getattr(mldsa, class_name).from_public_bytes(_b64decode(seal["publicKey"])).verify(
            _b64decode(seal["signature"]), (SEAL_DOMAIN + seal["signed"]).encode("utf-8")
        )
    except Exception:  # noqa: BLE001 - InvalidSignature, a wrong size, bad base64: all the same answer
        return _not_good("bad_signature")

    reference = statement.get("reference")
    about = {
        "sealId": statement["sealId"], "projectId": statement["projectId"], "sealedAt": statement["at"],
        "keyFingerprint": fingerprint, "reference": reference if isinstance(reference, str) else None,
    }
    if statement["hash"] != digest:
        return _not_good("document_changed", **about)
    return SealCheck(valid=True, **about)


# ─── Proofs of one record of a batch (see batch.py) ───────────────────────────

def _proof_check(check: SealCheck, opened: _Opened) -> ProofCheck:
    given = {"record": opened.record, "index": opened.index, "count": opened.count} if check.valid else {}
    return ProofCheck(**vars(check), **given)


def _not_a_proof() -> ProofCheck:
    return ProofCheck(valid=False, reason="not_a_proof", failure="rejected")


def verify_proof(proof: Dict[str, Any], *, base_url: str = _DEFAULT_BASE_URL, timeout: float = 10) -> ProofCheck:
    """
    Ask FIPSign whether this proof is good: that the record it carries was sealed, and when. No API key and no tokens.
    It does not raise for a proof that is not good or could not be checked: read ``valid`` and ``failure``.

    Examples
    --------
    >>> check = verify_proof(json.loads(Path("reading-41.proof.json").read_text("utf-8")))
    >>> if check.valid:
    ...     print(check.record, check.sealedAt, check.projectId)
    """
    opened = _open_proof(proof)
    if opened is None:
        return _not_a_proof()
    return _proof_check(verify_seal(opened.seal, opened.document, base_url=base_url, timeout=timeout), opened)


def verify_proof_offline(proof: Dict[str, Any], *, pin_fingerprint: Union[str, List[str]]) -> ProofCheck:
    """The same without asking FIPSign, with the limits of verify_seal_offline(): read there what it cannot see."""
    opened = _open_proof(proof)
    if opened is None:
        return _not_a_proof()
    return _proof_check(verify_seal_offline(opened.seal, opened.document, pin_fingerprint=pin_fingerprint), opened)


# ─── What both clients share ──────────────────────────────────────────────────

def _new_batch(records: Any) -> Dict[str, Any]:
    """The batch of these records, still without its seal."""
    if not isinstance(records, (list, tuple)) or not records:
        raise PQAuthError("Pass the records to seal: a list with at least one", "INVALID_ARGUMENT")
    secret = secrets.token_bytes(32)
    root = _batch_tree(records, secret)[-1][0].hex()
    return {"fipsignBatch": 1, "secret": secret.hex(), "count": len(records), "root": root}


def _batched(made: SealCreateResult, batch: Dict[str, Any]) -> SealBatchResult:
    return SealBatchResult(**vars(made), batch={**batch, "seal": made.seal})

def _create_body(digest: str, reference: Optional[str]) -> Dict[str, Any]:
    return {"hash": digest} if reference is None else {"hash": digest, "reference": reference}


def _list_path(digest: Optional[str], limit: Optional[int], cursor: Optional[str]) -> str:
    query = {name: value for name, value in (("hash", digest), ("limit", limit), ("cursor", cursor)) if value is not None}
    return f"/seal?{urlencode(query)}" if query else "/seal"


def _seal_path(seal_id: str, tail: str = "") -> str:
    return f"/seal/{quote(seal_id, safe='')}{tail}"


def _created(data: Dict[str, Any]) -> SealCreateResult:
    meta, usage = data.get("meta") or {}, data.get("usage") or {}
    return SealCreateResult(
        seal=data["seal"],
        sealId=data["sealId"],
        sealedAt=data.get("sealedAt"),
        hash=data.get("hash"),
        keyFingerprint=data.get("keyFingerprint"),
        reference=data.get("reference"),
        meta=SealMeta(projectId=meta.get("projectId"), tokenCost=meta.get("tokenCost"), source=meta.get("source")),
        usage=SignUsage(
            freeRemaining=usage.get("freeRemaining"), packRemaining=usage.get("packRemaining"),
            totalRemaining=usage.get("totalRemaining"), month=usage.get("month"),
        ),
    )


def _summary_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    names = ("sealId", "hash", "reference", "sealedBy", "sealedAt", "annulledAt", "keyFingerprint")
    return {name: data.get(name) for name in names}


def _listed(data: Dict[str, Any]) -> SealListResult:
    return SealListResult(
        seals=[SealSummary(**_summary_fields(seal)) for seal in data["seals"]], nextCursor=data.get("nextCursor")
    )


class Seal:
    """
    pq.seal. Creating a seal costs tokens and needs a full-access key or a "Seal" key; list(), get() and annul() need a
    full-access key; verify() is free.

    Examples
    --------
    >>> made = pq.seal.create(Path("contract.pdf"), reference="Contract 2027-14")
    >>> Path("contract.pdf.seal.json").write_text(json.dumps(made.seal), "utf-8")   # keep the two together
    >>> pq.seal.verify(made.seal, Path("contract.pdf")).valid
    True
    """

    def __init__(self, client: "PQAuth") -> None:
        self._client = client

    def create(
        self, document: Optional[Document] = None, *, sha512: Optional[str] = None, reference: Optional[str] = None
    ) -> SealCreateResult:
        body = _create_body(_document_hash(document, sha512), reference)
        return _created(self._client._request("POST", "/seal", json=body, carries=("seal", "sealId")))

    def create_batch(self, records: List[BatchRecord], *, reference: Optional[str] = None) -> SealBatchResult:
        """
        Seal many records with one seal, at the price of one. Keep the records as they are and the ``batch`` that comes
        back: with them, batch_proof() proves any single record later without showing the others.
        """
        batch = _new_batch(records)
        return _batched(self.create(_batch_document(batch["count"], batch["root"]), reference=reference), batch)

    def verify_proof(self, proof: Dict[str, Any]) -> ProofCheck:
        """The same as verify_proof(), against the server of this client."""
        opened = _open_proof(proof)
        if opened is None:
            return _not_a_proof()
        return _proof_check(self.verify(opened.seal, opened.document), opened)

    def verify(self, seal: Dict[str, Any], document: Optional[Document] = None, *, sha512: Optional[str] = None) -> SealCheck:
        """The same as verify_seal(), against the server of this client."""
        digest = _document_hash(document, sha512)
        if not _is_seal_file(seal):
            return _not_good("not_a_seal")
        try:
            response = self._client._send("POST", "/seal/verify", json={"seal": seal, "hash": digest})
        except PQAuthError as exc:
            return SealCheck(valid=False, failure="unavailable", error=exc.message)
        return _check_from_response(response.status_code, response.ok, response)

    def list(
        self, document: Optional[Document] = None, *, sha512: Optional[str] = None,
        limit: Optional[int] = None, cursor: Optional[str] = None,
    ) -> SealListResult:
        """The seals of the project, newest first; only those of one document if one is given."""
        digest = None if document is None and sha512 is None else _document_hash(document, sha512)
        return _listed(self._client._request("GET", _list_path(digest, limit, cursor), carries=("seals",)))

    def get(self, seal_id: str) -> SealGetResult:
        """One seal, with its file again (``seal`` is None if it can no longer be given)."""
        data = self._client._request("GET", _seal_path(seal_id), carries=("sealId",))
        return SealGetResult(seal=data.get("seal"), **_summary_fields(data))

    def annul(self, seal_id: str) -> SealAnnulResult:
        """Say that a seal no longer counts. It cannot be undone."""
        data = self._client._request("POST", _seal_path(seal_id, "/annul"), json={}, carries=("annulledAt",))
        return SealAnnulResult(sealId=data.get("sealId"), annulledAt=data["annulledAt"])


class AsyncSeal:
    """AsyncPQAuth.seal: the same as Seal, awaited. A Path is read and hashed outside the event loop."""

    def __init__(self, client: "AsyncPQAuth") -> None:
        self._client = client

    async def _hash(self, document: Optional[Document], sha512: Optional[str]) -> str:
        return await asyncio.get_running_loop().run_in_executor(None, _document_hash, document, sha512)

    async def create(
        self, document: Optional[Document] = None, *, sha512: Optional[str] = None, reference: Optional[str] = None
    ) -> SealCreateResult:
        body = _create_body(await self._hash(document, sha512), reference)
        return _created(await self._client._request("POST", "/seal", json=body, carries=("seal", "sealId")))

    async def create_batch(self, records: List[BatchRecord], *, reference: Optional[str] = None) -> SealBatchResult:
        batch = await asyncio.get_running_loop().run_in_executor(None, _new_batch, records)
        return _batched(await self.create(_batch_document(batch["count"], batch["root"]), reference=reference), batch)

    async def verify_proof(self, proof: Dict[str, Any]) -> ProofCheck:
        opened = _open_proof(proof)
        if opened is None:
            return _not_a_proof()
        return _proof_check(await self.verify(opened.seal, opened.document), opened)

    async def verify(
        self, seal: Dict[str, Any], document: Optional[Document] = None, *, sha512: Optional[str] = None
    ) -> SealCheck:
        digest = await self._hash(document, sha512)
        if not _is_seal_file(seal):
            return _not_good("not_a_seal")
        try:
            response = await self._client._send("POST", "/seal/verify", json={"seal": seal, "hash": digest})
        except PQAuthError as exc:
            return SealCheck(valid=False, failure="unavailable", error=exc.message)
        return _check_from_response(response.status_code, response.is_success, response)

    async def list(
        self, document: Optional[Document] = None, *, sha512: Optional[str] = None,
        limit: Optional[int] = None, cursor: Optional[str] = None,
    ) -> SealListResult:
        digest = None if document is None and sha512 is None else await self._hash(document, sha512)
        return _listed(await self._client._request("GET", _list_path(digest, limit, cursor), carries=("seals",)))

    async def get(self, seal_id: str) -> SealGetResult:
        data = await self._client._request("GET", _seal_path(seal_id), carries=("sealId",))
        return SealGetResult(seal=data.get("seal"), **_summary_fields(data))

    async def annul(self, seal_id: str) -> SealAnnulResult:
        data = await self._client._request("POST", _seal_path(seal_id, "/annul"), json={}, carries=("annulledAt",))
        return SealAnnulResult(sealId=data.get("sealId"), annulledAt=data["annulledAt"])
