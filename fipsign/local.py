"""
Verification on your own machine (``PQAuth(local_verify=True)``): the same answer as POST /verify, from the project's
public keys and, with ``check_revocations=True``, its revocation list. The rules are those of the JavaScript SDK.

Internal. Not part of the public API.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey

from .errors import PQAuthError
from .types import VerifyResult
from .utils import parse_retry_after
from .webhooks import token_hash

_PUBLIC_KEYS = {"ML-DSA-44": MLDSA44PublicKey, "ML-DSA-65": MLDSA65PublicKey, "ML-DSA-87": MLDSA87PublicKey}

_KEY_RENEW_SECONDS = 300        # ask for the keys again after this
_KEY_MAX_AGE_SECONDS = 3600     # never verify with keys older than this, even if FIPSign does not answer
_KEY_ASK_GAP_SECONDS = 30       # the least time between two requests made while there are keys to work with
_REVOCATIONS_RENEW_SECONDS = 60
_REVOCATIONS_ASK_GAP_SECONDS = 10      # after a request that failed, while there is a list to work with
_REVOCATIONS_MAX_PAGES = 1000
DEFAULT_MAX_REVOCATION_AGE_SECONDS = 3600

_BAD_SIGNATURE = "Invalid signature — token was tampered with or not issued by this server"
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


class Rejected(Exception):
    """The token was looked at and is not acceptable."""


class BadSignature(Rejected):
    """None of the keys signed it. They may have been rotated since they were asked for."""


def check_options(local_verify: bool, project_id: Optional[str], check_revocations: Any, max_age: Any) -> None:
    if not isinstance(check_revocations, bool):
        raise PQAuthError('"check_revocations" must be True or False', "INVALID_ARGUMENT")
    if isinstance(max_age, bool) or not isinstance(max_age, (int, float)) or not max_age >= 60:
        raise PQAuthError('"max_revocation_age_seconds" must be a number of seconds, 60 or more', "INVALID_ARGUMENT")
    if local_verify and not project_id:
        raise PQAuthError(
            "project_id is required when local_verify is True — get it from the dashboard or the meta.projectId field "
            "of /sign response",
            "MISSING_PROJECT_ID",
        )


# ─── What FIPSign answers ─────────────────────────────────────────────────────

@dataclass
class ProjectKeys:
    current:   str
    retired:   List[Tuple[str, float]]      # (public key, accepted until) of the keys a rotation replaced
    algorithm: Optional[str] = None         # these two are what a JWT is checked against
    issuer:    Optional[str] = None
    _loaded:   Dict[Tuple[str, str], Any] = field(default_factory=dict)

    def key(self, algorithm: str, public_key: str) -> Any:
        key = self._loaded.get((algorithm, public_key))
        if key is None:
            key = _PUBLIC_KEYS[algorithm].from_public_bytes(base64.b64decode(public_key))
            self._loaded[(algorithm, public_key)] = key
        return key


def parse_keys(status: int, data: Any, retry_after: Optional[str]) -> ProjectKeys:
    """The answer of GET /public-key."""
    if not 200 <= status < 300:
        raise PQAuthError(
            f"Failed to fetch public key: {status}", "NETWORK_ERROR", status, retry_after=parse_retry_after(retry_after),
        )
    if not isinstance(data, dict) or not isinstance(data.get("publicKey"), str) or not data["publicKey"]:
        raise PQAuthError("Public key response missing publicKey field", "NETWORK_ERROR")
    retired = [
        (k["publicKey"], k["expiresAt"]) for k in data.get("retiredKeys") or []
        if isinstance(k, dict) and isinstance(k.get("publicKey"), str) and isinstance(k.get("expiresAt"), (int, float))
    ]
    algorithm, issuer = data.get("algorithm"), data.get("issuer")
    return ProjectKeys(
        data["publicKey"], retired,
        algorithm if isinstance(algorithm, str) else None,
        issuer if isinstance(issuer, str) else None,
    )


@dataclass
class Revocations:
    tokens:   Dict[str, float]                          # tokenHash -> when the token expires
    subjects: Dict[str, Tuple[int, Optional[float]]]    # subHash -> (issued up to this, in ms, is revoked; expires)
    as_of:    int                                       # what the next request asks "since"


def revocations_query(since: Optional[int], cursor: Optional[str]) -> str:
    query = [f"since={since}"] if since is not None else []
    if cursor is not None:
        query.append(f"cursor={cursor}")     # digits, letters and dots: nothing to escape
    return "/revocations" + ("?" + "&".join(query) if query else "")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_revocation_page(status: int, data: Any, retry_after: Optional[str]) -> Dict[str, Any]:
    """The answer of GET /revocations. One that is not the list is not an empty list: nothing was checked."""
    ok = (
        200 <= status < 300 and isinstance(data, dict) and _is_int(data.get("asOf"))
        and isinstance(data.get("tokens"), list) and isinstance(data.get("subjects"), list)
        and (data.get("nextCursor") is None or re.fullmatch(r"[0-9a-z.]+", str(data["nextCursor"])))
        and all(isinstance(t, dict) and isinstance(t.get("tokenHash"), str) and _is_int(t.get("expiresAt")) for t in data["tokens"])
        and all(
            isinstance(s, dict) and isinstance(s.get("subHash"), str) and _is_int(s.get("revokedBeforeMs"))
            and (s.get("expiresAt") is None or _is_int(s.get("expiresAt")))
            for s in data["subjects"]
        )
    )
    if not ok:
        raise PQAuthError(
            f"Failed to fetch the revocation list: {status}", "NETWORK_ERROR", status,
            retry_after=parse_retry_after(retry_after),
        )
    return data


class _ListBuilder:
    """Adds the pages of one request to a copy of the list: it replaces the old one only once it is whole."""

    def __init__(self, old: Optional[Revocations]) -> None:
        self.since = old.as_of if old else None
        self.tokens = dict(old.tokens) if old else {}
        self.subjects = dict(old.subjects) if old else {}
        self.cursor: Optional[str] = None
        self.as_of: Optional[int] = None
        self.pages = 0

    def add(self, page: Dict[str, Any]) -> bool:
        """True when there is another page to ask for."""
        if self.as_of is None:
            self.as_of = page["asOf"]
        for t in page["tokens"]:
            self.tokens[t["tokenHash"]] = t["expiresAt"]
        for s in page["subjects"]:
            before = max(s["revokedBeforeMs"], self.subjects.get(s["subHash"], (0, None))[0])
            self.subjects[s["subHash"]] = (before, s["expiresAt"])
        following = page.get("nextCursor")
        if following is None:
            return False
        self.pages += 1
        if following == self.cursor or self.pages > _REVOCATIONS_MAX_PAGES:
            raise PQAuthError("The revocation list does not end", "NETWORK_ERROR")
        self.cursor = following
        return True

    def result(self) -> Revocations:
        over = time.time() - 60       # what no token that is still alive can be covered by
        tokens = {h: e for h, e in self.tokens.items() if e >= over}
        subjects = {h: s for h, s in self.subjects.items() if s[1] is None or s[1] >= over}
        return Revocations(tokens, subjects, self.as_of or 0)


def load_revocations(fetch: Callable[[str], Dict[str, Any]], old: Optional[Revocations]) -> Revocations:
    builder = _ListBuilder(old)
    while builder.add(fetch(revocations_query(builder.since, builder.cursor))):
        pass
    return builder.result()


async def load_revocations_async(
    fetch: Callable[[str], Awaitable[Dict[str, Any]]], old: Optional[Revocations]
) -> Revocations:
    builder = _ListBuilder(old)
    while builder.add(await fetch(revocations_query(builder.since, builder.cursor))):
        pass
    return builder.result()


# ─── What is kept of those answers ────────────────────────────────────────────

_USE, _MUST, _RENEW = "use", "must", "renew"     # what there is can be used; there is nothing to use; it is due


class _Kept:
    """What the sync and async caches decide alike."""

    def __init__(self) -> None:
        self.value: Any = None
        self.loaded_at = 0.0
        self.asked_at = 0.0
        self.failure: Optional[PQAuthError] = None   # why the last request failed, until one works
        self.failures = 0
        self.generation = 0          # moves on when what is kept is known to be out of date
        self.loaded_generation = 0

    def decide(self, max_age: float) -> str:
        raise NotImplementedError

    def raise_failure_since(self, failures: int) -> None:
        """Whoever waited for a request that failed gets its failure, instead of asking again one after the other."""
        if self.failures != failures and self.failure is not None:
            raise self.failure.with_traceback(None)

    def started(self) -> Tuple[float, int]:
        self.asked_at = time.time()
        return self.asked_at, self.generation

    def loaded(self, value: Any, start: Tuple[float, int]) -> Any:
        self.value, (self.loaded_at, self.loaded_generation), self.failure = value, start, None
        return value

    def failed(self, exc: PQAuthError) -> None:
        self.failure = exc
        self.failures += 1


class _KeysKept(_Kept):
    """
    Anyone can send a token with a bad signature, so nothing a token says may throw the keys away or cause one request
    per token: that uses up the rate limit of /public-key and leaves the application unable to verify anything.
    """

    def may_ask(self) -> bool:
        return time.time() - self.asked_at >= _KEY_ASK_GAP_SECONDS

    def decide(self, max_age: float) -> str:
        age = time.time() - self.loaded_at
        if self.value is None or age >= max_age:
            return _MUST
        return _RENEW if age >= _KEY_RENEW_SECONDS and self.may_ask() else _USE


class _RevocationsKept(_Kept):
    """Entries are only ever added (and dropped once no token they cover can be alive)."""

    def __init__(self) -> None:
        super().__init__()
        self.retry_at = 0.0

    def outdate(self) -> None:
        """This client revoked something: the list it has does not say so yet."""
        self.generation += 1
        self.retry_at = 0.0

    def decide(self, max_age: float) -> str:
        age = time.time() - self.loaded_at
        if self.value is None or age > max_age:
            return _MUST
        due = age >= _REVOCATIONS_RENEW_SECONDS or self.loaded_generation != self.generation
        return _RENEW if due and time.time() >= self.retry_at else _USE

    def failed(self, exc: PQAuthError) -> None:
        super().failed(exc)
        self.retry_at = time.time() + max(_REVOCATIONS_ASK_GAP_SECONDS, exc.retry_after or 0)


def _sync_get(kept: Any, load: Callable[[Any], Any], max_age: float) -> Any:
    failures = kept.failures
    with kept.lock:      # one request at a time, shared by everyone waiting for it
        what = kept.decide(max_age)
        if what == _USE:
            return kept.value
        if what == _MUST:
            kept.raise_failure_since(failures)
            return _sync_ask(kept, load)
        try:
            return _sync_ask(kept, load)
        except PQAuthError:
            return kept.value      # still young enough: a renewal that fails keeps it


def _sync_ask(kept: Any, load: Callable[[Any], Any]) -> Any:
    start = kept.started()
    try:
        return kept.loaded(load(kept.value), start)
    except PQAuthError as exc:
        kept.failed(exc)
        raise


async def _async_get(kept: Any, load: Callable[[Any], Awaitable[Any]], max_age: float) -> Any:
    failures = kept.failures
    async with kept.alock():
        what = kept.decide(max_age)
        if what == _USE:
            return kept.value
        if what == _MUST:
            kept.raise_failure_since(failures)
            return await _async_ask(kept, load)
        try:
            return await _async_ask(kept, load)
        except PQAuthError:
            return kept.value


async def _async_ask(kept: Any, load: Callable[[Any], Awaitable[Any]]) -> Any:
    start = kept.started()
    try:
        return kept.loaded(await load(kept.value), start)
    except PQAuthError as exc:
        kept.failed(exc)
        raise


class KeyCache(_KeysKept):
    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()

    def get(self, load: Callable[[], ProjectKeys]) -> ProjectKeys:
        return _sync_get(self, lambda _: load(), _KEY_MAX_AGE_SECONDS)

    def newer_than(self, tried: ProjectKeys, load: Callable[[], ProjectKeys]) -> Optional[ProjectKeys]:
        """
        For a signature that matches none of ``tried``: newer keys, or None when they were asked for too recently to ask
        again. Raises when the keys could not be confirmed, because then it is not known that the token is bad.
        """
        with self.lock:
            if self.value is not tried:
                return self.value      # renewed while this token was being checked
            if self.may_ask():
                return _sync_ask(self, lambda _: load())
            if self.failure is not None:
                raise self.failure.with_traceback(None)
            return None


class AsyncKeyCache(_KeysKept):
    def __init__(self) -> None:
        super().__init__()
        self._lock: Optional[asyncio.Lock] = None

    def alock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def get(self, load: Callable[[], Awaitable[ProjectKeys]]) -> ProjectKeys:
        return await _async_get(self, lambda _: load(), _KEY_MAX_AGE_SECONDS)

    async def newer_than(
        self, tried: ProjectKeys, load: Callable[[], Awaitable[ProjectKeys]]
    ) -> Optional[ProjectKeys]:
        async with self.alock():
            if self.value is not tried:
                return self.value
            if self.may_ask():
                return await _async_ask(self, lambda _: load())
            if self.failure is not None:
                raise self.failure.with_traceback(None)
            return None


class RevocationCache(_RevocationsKept):
    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()

    def get(self, load: Callable[[Optional[Revocations]], Revocations], max_age: float) -> Revocations:
        return _sync_get(self, load, max_age)


class AsyncRevocationCache(_RevocationsKept):
    def __init__(self) -> None:
        super().__init__()
        self._lock: Optional[asyncio.Lock] = None

    def alock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def get(
        self, load: Callable[[Optional[Revocations]], Awaitable[Revocations]], max_age: float
    ) -> Revocations:
        return await _async_get(self, load, max_age)


# ─── Checking a token ─────────────────────────────────────────────────────────

def _signed_by_project(algorithm: str, signature: bytes, message: bytes, keys: ProjectKeys) -> bool:
    """Whether one of the project's keys signed ``message``: the current one, then the retired ones still accepted."""
    now = time.time()
    for public_key in [keys.current, *(k for k, until in keys.retired if until > now)]:
        try:
            keys.key(algorithm, public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def _accept_claims(payload: Dict[str, Any], from_this_project: bool) -> Dict[str, Any]:
    """What is checked once the signature is known to be good. The same for both forms of token."""
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        raise Rejected(_BAD_SIGNATURE)
    now = int(time.time())
    if exp < now:
        raise Rejected(f"Token expired {now - int(exp)} seconds ago")
    if not from_this_project:
        raise Rejected(_BAD_SIGNATURE)
    # A Mandate token is not a normal token: only mandate.verify() knows whether it was revoked or suspended.
    if payload.get("_mandate") is True:
        raise Rejected("This is a Mandate token. Verify it with mandate.verify()")
    return payload


def _json_object(raw: bytes) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _from_base64url(text: str) -> Optional[bytes]:
    """Strict, one written form per value, like the server. None for anything else."""
    if not _BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return raw if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == text else None


def _verify_jwt(jwt: str, keys: ProjectKeys, project_id: str) -> Dict[str, Any]:
    """The JWT form, as POST /sign?format=jwt writes it."""
    # Without these two, which FIPSign sends with the keys, there is nothing to check a JWT against.
    if not keys.algorithm or keys.algorithm not in _PUBLIC_KEYS or not keys.issuer:
        raise PQAuthError("Public key response missing algorithm or issuer field", "NETWORK_ERROR")
    parts = jwt.split(".")
    decoded = [_from_base64url(p) for p in parts] if len(parts) == 3 else [None, None, None]
    header = _json_object(decoded[0]) if decoded[0] is not None else None
    claims = _json_object(decoded[1]) if decoded[1] is not None else None
    signature = decoded[2]
    # "crit" names extensions a verifier must understand (RFC 7515, 4.1.11). FIPSign writes none.
    if header is None or claims is None or signature is None or "crit" in header:
        raise Rejected("Invalid token format — not a JWT")
    # The algorithm is the one of the project, never the one the token asks for.
    if header.get("alg") != keys.algorithm:
        raise Rejected(f"Invalid token — this project signs with {keys.algorithm}")
    if not _signed_by_project(keys.algorithm, signature, f"{parts[0]}.{parts[1]}".encode("ascii"), keys):
        raise BadSignature(_BAD_SIGNATURE)
    issued = claims.get("iss") == keys.issuer and keys.issuer.endswith(f"/projects/{project_id}")
    return _accept_claims(claims, issued)


def verify_locally(token: Union[Dict[str, Any], str], keys: ProjectKeys, project_id: str) -> Dict[str, Any]:
    """The claims of a token that is good, as POST /verify judges it, apart from the revocation list."""
    if isinstance(token, str):
        return _verify_jwt(token, keys, project_id)
    payload_text, signature_text, algorithm = token.get("payload"), token.get("signature"), token.get("algorithm")
    if not isinstance(payload_text, str) or not isinstance(signature_text, str):
        raise Rejected("Invalid token — payload and signature must be strings")
    if not isinstance(algorithm, str) or algorithm not in _PUBLIC_KEYS:
        raise Rejected(f"Unsupported algorithm: {algorithm}")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except ValueError:
        raise Rejected("Invalid token — signature is not valid base64") from None
    # FIPSign accepts a signature in one written form only, so this does too.
    if base64.b64encode(signature).decode("ascii") != signature_text:
        raise Rejected("Invalid token — signature must be standard base64 with padding and no line breaks")
    # A JWT is signed over text with a dot in it, which this form never is: one cannot be passed off as the other.
    if "." in payload_text:
        raise Rejected(_BAD_SIGNATURE)
    try:
        message = payload_text.encode("utf-8")
    except UnicodeEncodeError:
        raise Rejected(_BAD_SIGNATURE) from None
    if not _signed_by_project(algorithm, signature, message, keys):
        raise BadSignature(_BAD_SIGNATURE)
    try:
        payload = _json_object(base64.b64decode(payload_text, validate=True))
    except ValueError:
        payload = None
    if payload is None:
        raise Rejected("Invalid token payload — not valid UTF-8 JSON")
    return _accept_claims(payload, payload.get("_iss") == project_id)


def is_revoked(revocations: Revocations, token: Union[Dict[str, Any], str], payload: Dict[str, Any]) -> bool:
    """The same two checks as POST /verify, on a token whose signature was already found good."""
    if revocations.tokens and token_hash(token) in revocations.tokens:
        return True
    sub = payload.get("sub")
    if not revocations.subjects or not isinstance(sub, str):
        return False
    cut = revocations.subjects.get(hashlib.sha256(sub.encode("utf-8", "surrogatepass")).hexdigest())
    if cut is None:
        return False
    issued_at = payload.get("_iatms")
    if not isinstance(issued_at, (int, float)):
        iat = payload.get("iat")
        if not isinstance(iat, (int, float)):
            return False
        issued_at = iat * 1000
    return issued_at <= cut[0]


# ─── The answer of verify() ───────────────────────────────────────────────────

def revoked_result() -> VerifyResult:
    return VerifyResult(valid=False, error="Token has been revoked", failure="rejected")


def failed_result(exc: Exception) -> VerifyResult:
    """Why verify() does not say "valid". Only a token that was looked at and refused is "rejected"."""
    if isinstance(exc, Rejected):
        return VerifyResult(valid=False, error=str(exc), failure="rejected")
    if isinstance(exc, PQAuthError):     # the keys or the list could not be had: nothing was checked
        if exc.status == 429:
            return VerifyResult(valid=False, error=exc.message, failure="rate_limited", retry_after=exc.retry_after)
        return VerifyResult(valid=False, error=exc.message, failure="unavailable")
    return VerifyResult(valid=False, error=str(exc), failure="unavailable")
