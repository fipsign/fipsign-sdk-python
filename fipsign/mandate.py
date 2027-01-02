"""
Mandate sub-client — mirrors pq.mandate.* from the JS SDK.
Accessed via pq.mandate.emit(...), pq.mandate.verify(...), etc.

Bounded, revocable authorization for AI agents, IoT devices, and automated
services. A mandate has two layers:

  Immutable layer — covered by the ML-DSA signature: agent_id, issued_by,
                     scope (original), budget_total, unit, decimals, limits,
                     expires_at. Cannot be altered — any change invalidates
                     the signature.
  Mutable layer   — stored server-side, not covered by the signature:
                     scope (current), the budget and limits in force, what was
                     consumed, status. Can be updated at any time via narrow()/
                     suspend()/resume()/revoke() without invalidating the token.

By default a mandate is a bearer credential: whoever holds the token and an API
key of your project can use it. Pass ``agent_public_key`` to emit() and every
verify() must also carry an ``agent_signature`` made with the agent's private key
(proof of possession) — see fipsign/agent.py for generate_agent_key_pair() and
sign_agent_call().

See the Mandate section of the developer guide for the full explanation of
the lifecycle and budget semantics: https://fipsign.dev/guide (Python tab,
"mandate" — same REST contract, no dashboard setup needed beyond an API key).

Usage
-----
pq = PQAuth("pqa_your_key")

result = pq.mandate.emit(
    agent_id="agent-reporting-v2",
    issued_by="user@empresa.com",
    scope=["sign", "verify", "read:crm"],
    budget_total=1000,
    expires_in_seconds=28800,
    agent_public_key=agent_public_key,   # the agent's (generate_agent_key_pair()); or bearer=True
)
token = result.mandate.token  # give this to the agent — not stored server-side

check = pq.mandate.verify(token, "sign", 1)
if check.result != "granted":
    raise PermissionError(check.reason)

Everything that happens to a mandate is also kept as a signed log: emit(), the change calls and verify(receipt=True)
return a ``receipt``, events()/query_events()/export() read the log, and verify_mandate_receipt() / verify_mandate_export()
(fipsign/mandate_audit.py) check them on your own machine.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union
from urllib.parse import quote, urlencode

from .errors import PQAuthError
from .mandate_audit import (
    _as_list,
    _is_event_shape,
    _is_int,
    _run_export_check,
    _run_receipt_check,
    _run_revocation_check,
)
from .utils import parse_retry_after
from .types import (
    Mandate as MandateState,
    MandateAmount,
    MandateEmitMandate,
    MandateEmitResult,
    MandateEmitUsage,
    MandateEvent,
    MandateEventsQueryResult,
    MandateEventsResult,
    MandateExportCheck,
    MandateExportHead,
    MandateExportPage,
    MandateGetResult,
    MandateListResult,
    MandateLimits,
    MandateLogHead,
    MandatePatchResult,
    MandateProjectEvent,
    MandatePublicKey,
    MandatePublicKeysResult,
    MandateReceipt,
    MandateReceiptCheck,
    MandateRevocationCheck,
    MandateRevocationReceipt,
    MandateRevokeAllResult,
    MandateVerifyFailure,
    MandateVerifyResult,
    MandateVoidResult,
    PQToken,
    _parse_mandate,
    MandateStatus,
)

if TYPE_CHECKING:
    from .client import PQAuth


# ─── Helpers shared with the async client (AsyncMandate) ─────────────────────
# Everything that does not touch the network lives here, so the sync and async
# clients cannot drift apart.

def _mandate_path(mandate_id: str) -> str:
    """
    ``/mandate/<id>`` with the id escaped so it can only ever be ONE path segment.
    Without it an id like ``../usage`` would call a different endpoint.

    ``.`` and ``..`` survive escaping (they are not special characters) and HTTP
    clients and servers resolve them as "this folder" / "the parent folder", so
    they are refused here, together with an empty id. No mandate id looks like that.
    """
    if not isinstance(mandate_id, str) or mandate_id.strip() in ("", ".", ".."):
        raise PQAuthError('"mandate_id" must be the id of a mandate (mdt_...)', "INVALID_ARGUMENT")
    return "/mandate/" + quote(mandate_id, safe="")


def _list_path(
    limit: Optional[int], cursor: Optional[str], agent_id: Optional[str] = None, issued_by: Optional[str] = None,
    status: Optional[MandateStatus] = None,
) -> str:
    params: List[Tuple[str, str]] = []
    if agent_id is not None:
        params.append(("agentId", agent_id))
    if issued_by is not None:
        params.append(("issuedBy", issued_by))
    if status is not None:
        params.append(("status", status))
    if limit is not None:
        params.append(("limit", str(limit)))
    if cursor is not None:
        params.append(("cursor", cursor))
    return "/mandate" + ("?" + urlencode(params) if params else "")


def _parse_usage(u: Any) -> Optional[MandateEmitUsage]:
    """Reads the known fields of a ``usage`` object; ignores any extra one."""
    if not isinstance(u, dict):
        return None
    try:
        return MandateEmitUsage(
            freeRemaining=u["freeRemaining"],
            packRemaining=u["packRemaining"],
            totalRemaining=u["totalRemaining"],
            month=u["month"],
        )
    except KeyError:
        return None


def _emit_body(
    agent_id: str,
    issued_by: str,
    scope: List[str],
    budget_total: Optional[MandateAmount],
    expires_in_seconds: int,
    agent_public_key: Optional[str],
    correlation_id: Optional[str] = None,
    unit: Optional[str] = None,
    decimals: Optional[int] = None,
    limits: Optional[MandateLimits] = None,
    bearer: bool = False,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "agentId": agent_id,
        "issuedBy": issued_by,
        "scope": scope,
        "budgetTotal": budget_total,  # None is sent as null: no limit
        "expiresInSeconds": expires_in_seconds,
    }
    if unit is not None:
        body["unit"] = unit
    if decimals is not None:
        body["decimals"] = decimals
    if limits is not None:
        body["limits"] = limits
    if agent_public_key is not None:
        body["agentPublicKey"] = agent_public_key
    if bearer:
        body["bearer"] = bearer
    if correlation_id is not None:
        body["correlationId"] = correlation_id
    return body


def _parse_emit_result(data: Dict[str, Any]) -> MandateEmitResult:
    m = data["mandate"]
    u = data["usage"]
    t = m["token"]
    return MandateEmitResult(
        mandate=MandateEmitMandate(
            id=m["id"],
            agentId=m["agentId"],
            issuedBy=m["issuedBy"],
            scope=m["scope"],
            budgetTotal=m["budgetTotal"],
            expiresAt=m["expiresAt"],
            status=m["status"],
            token=PQToken(
                payload=t["payload"],
                signature=t["signature"],
                algorithm=t["algorithm"],
                issuedAt=t["issuedAt"],
            ),
            requiresAgentSignature=bool(m.get("requiresAgentSignature", False)),
            unit=m.get("unit"),
            decimals=m.get("decimals"),
            limits=m.get("limits"),
        ),
        usage=MandateEmitUsage(
            freeRemaining=u["freeRemaining"],
            packRemaining=u["packRemaining"],
            totalRemaining=u["totalRemaining"],
            month=u["month"],
        ),
        receipt=_parse_receipt(data.get("receipt")),
    )


def _token_dict(value: Any) -> Optional[Dict[str, Any]]:
    """A PQToken (or an already-plain dict) as the dict the API expects; None if it is neither."""
    if isinstance(value, PQToken):
        return value.to_dict()
    if isinstance(value, dict):
        return value
    return None


def _verify_body(
    token: PQToken,
    action: str,
    cost: MandateAmount,
    agent_signature: Optional[PQToken],
    receipt: bool = False,
    correlation_id: Optional[str] = None,
    resource: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    require_agent_signature: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    The body of POST /mandate/verify, or (None, reason) when ``token``,
    ``agent_signature`` or a value is not something that could be sent — verify()
    never raises, so the caller turns that reason into a denied result.
    """
    token_d = _token_dict(token)
    if token_d is None:
        return None, '"token" must be the PQToken returned by mandate.emit()'
    body: Dict[str, Any] = {"token": token_d, "action": action, "cost": cost}
    if resource is not None:
        body["resource"] = resource
    if idempotency_key is not None:
        body["idempotencyKey"] = idempotency_key
    if agent_signature is not None:
        sig_d = _token_dict(agent_signature)
        if sig_d is None:
            return None, '"agent_signature" must be the PQToken returned by sign_agent_call()'
        body["agentSignature"] = sig_d
    # Anything but False goes as it is: a value that is not a bool is refused, never taken as "not required".
    if require_agent_signature is not None and require_agent_signature is not False:
        body["requireAgentSignature"] = require_agent_signature
    if receipt is True:
        body["receipt"] = True
    if correlation_id is not None:
        body["correlationId"] = correlation_id
    # A value that cannot be written as JSON (a Decimal, a NaN) means no call is made, which is a refusal and never an
    # unknown outcome: without this check the HTTP client would fail and it would read as a network error.
    try:
        json.dumps(body, allow_nan=False)
    except (TypeError, ValueError):
        return None, 'the call cannot be written as JSON: an amount is an int, or a decimal string such as "12.5"'
    return body, None


def _failure_of(
    status_code: int, data: Any, retry_after: Optional[int]
) -> Tuple[MandateVerifyFailure, Optional[int]]:
    """
    What a POST /mandate/verify answer that is not "granted" or "denied" means.

    FIPSign consumes nothing on a denial (403), a malformed request (400), an invalid API key
    (401), an unsupported content type (415) or a 429, so any other 4xx is the same. Anything
    else (a 5xx, or a status that should not happen) may have come after the call was applied:
    "outcome_unknown". Returns (failure, retry_after).
    """
    body = data if isinstance(data, dict) else {}
    if status_code == 429:
        if body.get("code") == "token_quota_exhausted":
            return "quota_exhausted", None
        return "rate_limited", retry_after
    if status_code == 400 or (400 <= status_code < 500 and body.get("code") == "idempotency_key_reused"):
        return "rejected", None
    if 400 <= status_code < 500:
        return "unavailable", None
    return "outcome_unknown", None


def _parse_verify_response(
    status_code: int, data: Any, retry_after: Optional[int] = None
) -> MandateVerifyResult:
    if isinstance(data, dict) and data.get("result") in ("granted", "denied"):
        return MandateVerifyResult(
            result=data["result"],
            reason=data.get("reason"),
            actionMatched=data.get("actionMatched"),
            budgetRemaining=data.get("budgetRemaining"),
            expiresInSeconds=data.get("expiresInSeconds"),
            authorizedScope=data.get("authorizedScope"),
            budgetConsumedUnits=data.get("budgetConsumedUnits"),
            budgetTotalUnits=data.get("budgetTotalUnits"),
            usage=_parse_usage(data.get("usage")),
            failure="rejected" if data["result"] == "denied" else None,
            receipt=_parse_receipt(data.get("receipt")),
            receiptOmitted=data.get("receiptOmitted"),
            authorizationSeq=data.get("authorizationSeq"),
            replayed=data.get("replayed") is True,
            actionBudgetRemaining=data.get("actionBudgetRemaining"),
            actionCallsRemaining=data.get("actionCallsRemaining"),
            requiredCost=data.get("requiredCost"),
            maxPerCall=data.get("maxPerCall"),
            actionConsumedUnits=data.get("actionConsumedUnits"),
            actionMaxTotalUnits=data.get("actionMaxTotalUnits"),
            actionCalls=data.get("actionCalls"),
            actionMaxCalls=data.get("actionMaxCalls"),
            agentSignatureVerified=data.get("agentSignatureVerified"),
            mandateId=data.get("mandateId"),
            agentId=data.get("agentId"),
            issuedBy=data.get("issuedBy"),
        )

    # Failures that never reach mandate-specific logic (invalid/missing
    # API key, rate limit, malformed body) come back through the generic
    # errorResponse() shape — {"success": False, "error": ...} — with no
    # "result" field at all. Normalize those into the same denied shape
    # instead of silently dropping the real error message.
    error = data.get("error") if isinstance(data, dict) else None
    code = data.get("code") if isinstance(data, dict) else None
    failure, wait = _failure_of(status_code, data, retry_after)
    return MandateVerifyResult(
        result="denied",
        reason=error or f"Request failed with status {status_code}",
        code=code if isinstance(code, str) else None,
        failure=failure,
        retry_after=wait,
    )


def _confirmed(result: MandateVerifyResult, require_agent_signature: bool) -> MandateVerifyResult:
    """A grant that had to check the agent's signature is only acted on when it says it did."""
    if require_agent_signature and result.result == "granted" and result.agentSignatureVerified is not True:
        return MandateVerifyResult(
            result="denied",
            reason="Granted without saying that the agent signature was checked: do not act on it. Check base_url",
            failure="outcome_unknown",
        )
    return result


def _parse_list_result(data: Dict[str, Any]) -> MandateListResult:
    mandates = [_parse_mandate(m) for m in data["mandates"]]
    count = data.get("count")
    return MandateListResult(
        mandates=mandates,
        count=count if isinstance(count, int) else len(mandates),
        nextCursor=data.get("nextCursor"),
    )


def _change_body(action: str, correlation_id: Optional[str], **extra: Any) -> Dict[str, Any]:
    """The body of a PATCH /mandate/<id>: the action, what it needs, and ``correlationId`` only when it was given."""
    body: Dict[str, Any] = {"action": action, **extra}
    if correlation_id is not None:
        body["correlationId"] = correlation_id
    return body


def _parse_patch_result(data: Dict[str, Any], with_message: bool = False) -> MandatePatchResult:
    """Shared by narrow(), suspend(), resume() and revoke(). Only suspend() reads ``message``."""
    return MandatePatchResult(
        id=data["id"],
        status=data["status"],
        scope=data.get("scope"),
        updatedAt=data.get("updatedAt"),
        message=data.get("message") if with_message else None,
        receipt=_parse_receipt(data.get("receipt")),
        budgetTotal=data.get("budgetTotal"),
        limits=data.get("limits"),
    )


def _narrow_body(
    scope: Optional[List[str]],
    budget_total: Optional[MandateAmount],
    limits: Optional[MandateLimits],
    correlation_id: Optional[str],
) -> Dict[str, Any]:
    """Only what was given: narrow() never sends a field the caller did not ask to lower."""
    extra: Dict[str, Any] = {}
    if scope is not None:
        extra["scope"] = scope
    if budget_total is not None:
        extra["budgetTotal"] = budget_total
    if limits is not None:
        extra["limits"] = limits
    return _change_body("narrow", correlation_id, **extra)


def _void_body(
    mandate_id: str, authorization_seq: Optional[int], idempotency_key: Optional[str], correlation_id: Optional[str]
) -> Dict[str, Any]:
    body: Dict[str, Any] = {"mandateId": mandate_id}
    if authorization_seq is not None:
        body["authorizationSeq"] = authorization_seq
    if idempotency_key is not None:
        body["idempotencyKey"] = idempotency_key
    if correlation_id is not None:
        body["correlationId"] = correlation_id
    return body


def _parse_void_result(data: Any) -> MandateVoidResult:
    if not (isinstance(data, dict) and isinstance(data.get("mandateId"), str) and _is_int(data.get("authorizationSeq"))):
        raise _malformed("void")
    return MandateVoidResult(
        mandateId=data["mandateId"],
        authorizationSeq=data["authorizationSeq"],
        action=data.get("action"),
        cost=data.get("cost"),
        budgetRemaining=data.get("budgetRemaining"),
        actionBudgetRemaining=data.get("actionBudgetRemaining"),
        actionCallsRemaining=data.get("actionCallsRemaining"),
        alreadyVoided=data.get("alreadyVoided") is True,
        receipt=_parse_receipt(data.get("receipt")),
    )


def _revoke_all_body(
    agent_id: Optional[str], issued_by: Optional[str], reason: Optional[str], correlation_id: Optional[str]
) -> Dict[str, Any]:
    fields = (("agentId", agent_id), ("issuedBy", issued_by), ("reason", reason), ("correlationId", correlation_id))
    return {name: value for name, value in fields if value is not None}


def _parse_revoke_all_result(data: Any) -> MandateRevokeAllResult:
    if not (isinstance(data, dict) and _is_int(data.get("revokedAt"))):
        raise _malformed("revoke-all")
    r = data.get("receipt")
    receipt = None
    if isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ("signed", "signature", "algorithm", "keyFingerprint")):
        receipt = MandateRevocationReceipt(
            signed=r["signed"], signature=r["signature"], algorithm=r["algorithm"], keyFingerprint=r["keyFingerprint"],
        )
    return MandateRevokeAllResult(
        message=data.get("message") or "",
        revokedAt=data["revokedAt"],
        agentId=data.get("agentId"),
        issuedBy=data.get("issuedBy"),
        note=data.get("note"),
        receipt=receipt,
    )


# ─── Audit: paths and answers ────────────────────────────────────────────────

def _malformed(what: str) -> PQAuthError:
    return PQAuthError(f"The API answered with something this SDK cannot read ({what})", "API_ERROR")


def _query_string(pairs: List[Tuple[str, Any]]) -> str:
    """``?a=1&b=2`` of the pairs whose value is not None; empty when none is."""
    given = [(name, str(value)) for name, value in pairs if value is not None]
    return "?" + urlencode(given) if given else ""


def _events_path(mandate_id: str, after: Optional[int], limit: Optional[int]) -> str:
    return _mandate_path(mandate_id) + "/events" + _query_string([("after", after), ("limit", limit)])


def _export_path(mandate_id: str, after: Optional[int], limit: Optional[int]) -> str:
    return _mandate_path(mandate_id) + "/export" + _query_string([("after", after), ("limit", limit)])


def _query_events_path(
    mandate_id: Optional[str],
    type: Optional[str],
    action: Optional[str],
    key_id: Optional[str],
    correlation_id: Optional[str],
    trace_id: Optional[str],
    from_: Optional[int],
    to: Optional[int],
    limit: Optional[int],
    cursor: Optional[str],
    resource: Optional[str] = None,
) -> str:
    return "/mandate/events" + _query_string([
        ("mandateId", mandate_id), ("type", type), ("action", action), ("keyId", key_id),
        ("correlationId", correlation_id), ("resource", resource), ("traceId", trace_id), ("from", from_), ("to", to),
        ("limit", limit), ("cursor", cursor),
    ])


def _parse_event(e: Any) -> MandateEvent:
    if not _is_event_shape(e):
        raise _malformed("event")
    return MandateEvent(seq=e["seq"], type=e["type"], at=e["at"], prevHash=e["prevHash"], hash=e["hash"], body=e["body"])


def _parse_project_event(e: Any) -> MandateProjectEvent:
    if not _is_event_shape(e) or not isinstance(e.get("mandateId"), str):
        raise _malformed("event")
    return MandateProjectEvent(
        seq=e["seq"], type=e["type"], at=e["at"], prevHash=e["prevHash"], hash=e["hash"], body=e["body"],
        mandateId=e["mandateId"],
    )


def _parse_receipt(r: Any) -> Optional[MandateReceipt]:
    """
    The receipt of an answer, or None if there is none. It never raises: the call the receipt came with has already
    happened (and may have been charged), so an answer whose receipt cannot be read is still an answer.
    """
    if not isinstance(r, dict) or not _is_event_shape(r.get("event")):
        return None
    signed, signature, algorithm, fingerprint = r.get("signed"), r.get("signature"), r.get("algorithm"), r.get("keyFingerprint")
    if not (isinstance(signed, str) and isinstance(signature, str) and isinstance(algorithm, str) and isinstance(fingerprint, str)):
        return None
    return MandateReceipt(
        signed=signed, signature=signature, algorithm=algorithm, keyFingerprint=fingerprint, event=_parse_event(r["event"]),
    )


def _parse_public_key(k: Any) -> MandatePublicKey:
    if not (
        isinstance(k, dict) and isinstance(k.get("fingerprint"), str) and isinstance(k.get("algorithm"), str)
        and isinstance(k.get("publicKey"), str) and isinstance(k.get("status"), str) and _is_int(k.get("recordedAt"))
        and (k.get("retiredAt") is None or _is_int(k.get("retiredAt")))
        and (k.get("revokedAt") is None or _is_int(k.get("revokedAt")))
    ):
        raise _malformed("public key")
    return MandatePublicKey(
        fingerprint=k["fingerprint"], algorithm=k["algorithm"], publicKey=k["publicKey"], status=k["status"],
        recordedAt=k["recordedAt"], retiredAt=k.get("retiredAt"), revokedAt=k.get("revokedAt"),
    )


def _parse_public_keys_result(data: Any) -> MandatePublicKeysResult:
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise _malformed("public keys")
    keys = [_parse_public_key(k) for k in data["keys"]]
    count = data.get("count")
    return MandatePublicKeysResult(
        projectId=data["projectId"] if isinstance(data.get("projectId"), str) else "",
        keys=keys,
        count=count if _is_int(count) else len(keys),
    )


def _next_position(data: Dict[str, Any], name: str, kind: str) -> Any:
    """``nextAfter`` / ``nextCursor``: required (a loop is driven by it), either a position or None."""
    if name not in data:
        raise _malformed(name)
    value = data[name]
    if value is not None and not (_is_int(value) if kind == "int" else isinstance(value, str)):
        raise _malformed(name)
    return value


def _parse_events_result(data: Any, mandate_id: str) -> MandateEventsResult:
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        raise _malformed("events")
    events = [_parse_event(e) for e in data["events"]]
    h = data.get("head")
    head = (
        MandateLogHead(seq=h["seq"], hash=h["hash"], lastCheckpointSeq=h["lastCheckpointSeq"])
        if isinstance(h, dict) and _is_int(h.get("seq")) and isinstance(h.get("hash"), str) and _is_int(h.get("lastCheckpointSeq"))
        else None
    )
    count = data.get("count")
    return MandateEventsResult(
        mandateId=data["mandateId"] if isinstance(data.get("mandateId"), str) else mandate_id,
        events=events,
        count=count if _is_int(count) else len(events),
        nextAfter=_next_position(data, "nextAfter", "int"),
        head=head,
    )


def _parse_events_query_result(data: Any) -> MandateEventsQueryResult:
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        raise _malformed("events")
    events = [_parse_project_event(e) for e in data["events"]]
    count = data.get("count")
    return MandateEventsQueryResult(
        events=events,
        count=count if _is_int(count) else len(events),
        nextCursor=_next_position(data, "nextCursor", "str"),
        from_=data["from"] if _is_int(data.get("from")) else None,
        to=data["to"] if _is_int(data.get("to")) else None,
    )


def _parse_export_head(h: Any) -> Optional[MandateExportHead]:
    if h is None:
        return None
    if not (
        isinstance(h, dict) and _is_int(h.get("seq")) and isinstance(h.get("hash"), str) and _is_int(h.get("at"))
        and isinstance(h.get("signed"), str) and isinstance(h.get("signature"), str)
        and isinstance(h.get("algorithm"), str) and isinstance(h.get("keyFingerprint"), str)
    ):
        raise _malformed("head")
    return MandateExportHead(
        seq=h["seq"], hash=h["hash"], at=h["at"],
        source=h["source"] if isinstance(h.get("source"), str) else "live",
        lastCheckpointSeq=h["lastCheckpointSeq"] if _is_int(h.get("lastCheckpointSeq")) else 0,
        signed=h["signed"], signature=h["signature"], algorithm=h["algorithm"], keyFingerprint=h["keyFingerprint"],
    )


def _parse_export_page(data: Any) -> MandateExportPage:
    if not (
        isinstance(data, dict) and isinstance(data.get("projectId"), str) and isinstance(data.get("mandateId"), str)
        and isinstance(data.get("events"), list)
    ):
        raise _malformed("export")
    events = [_parse_event(e) for e in data["events"]]
    keys = data.get("publicKeys")
    count = data.get("count")
    return MandateExportPage(
        format=data["format"] if isinstance(data.get("format"), str) else "",
        projectId=data["projectId"],
        mandateId=data["mandateId"],
        generatedAt=data["generatedAt"] if _is_int(data.get("generatedAt")) else 0,
        events=events,
        count=count if _is_int(count) else len(events),
        nextAfter=_next_position(data, "nextAfter", "int"),
        head=_parse_export_head(data.get("head")),
        publicKeys=[_parse_public_key(k) for k in keys] if isinstance(keys, list) else [],
    )


# ─── MandateClient ───────────────────────────────────────────────────────────

class MandateClient:
    """
    Mandate sub-client. See module docstring for the full explanation.

    Named MandateClient (not Mandate) to avoid colliding with the
    ``Mandate`` entity dataclass in types.py — the same naming situation
    doesn't arise for ``ca``/``zes`` since neither has a same-named entity
    type. Accessed as ``pq.mandate``, never instantiated directly.
    """

    def __init__(self, client: "PQAuth") -> None:
        self._client = client

    # ── emit() ───────────────────────────────────────────────────────────────

    def emit(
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
        bearer: bool = False,
    ) -> MandateEmitResult:
        """
        Issue a new mandate. Token cost: see https://fipsign.dev/guide#cost02

        Parameters
        ----------
        agent_id : str
            Identifier for the agent, device, or service. Max 128 chars.
            Covered by the ML-DSA signature — immutable after emission.
        issued_by : str
            Who authorized this mandate (email, user ID, system name).
            Max 256 chars. Covered by the signature — immutable.
        scope : list[str]
            Actions the agent is authorized to perform. 1-20 items, each
            max 64 chars. Duplicates are removed automatically. Covered
            by the signature as the original scope — immutable; narrow it
            later with narrow(), which is monotonic (cannot re-widen).
        budget_total : int | str | None
            The most the mandate may spend, in your own unit (dollars, e-mails,
            records...). ``None`` means no limit; ``0`` is a budget of nothing.
            With ``decimals`` it is a string (``"500"``). Covered by the
            signature — narrow() can only lower it.
        expires_in_seconds : int
            Mandate lifetime. Min 60 (1 minute), max 2_592_000 (30 days).
        agent_public_key : str, optional
            The agent's public key (``publicKey`` from
            generate_agent_key_pair(), base64). The mandate is bound to it: every
            verify() must carry an ``agent_signature`` made with the matching
            private key, which never leaves the agent. It cannot be added to a
            mandate later. Give this or ``bearer=True``.
        bearer : bool, optional
            ``True`` asks for a bearer mandate: anyone holding the token and an API
            key of the project can use it. Without it, ``agent_public_key`` is
            required. Since 0.30.0.
        correlation_id : str, optional
            Your own id for this call (a ticket, a request id): 1 to 128 characters, no control characters. It is
            written inside the audit event, so the receipt covers it, and you can find the event with it
            (query_events(correlation_id=...)).
        unit : str, optional
            The name of your unit ("USDC", "emails"), at most 32 characters. Information only.
        decimals : int, optional
            0 to 18. With it, amounts have up to that many decimal places (crypto, cents) and EVERY amount (budget, costs,
            maximums) is a decimal string such as "12.5". Without it, amounts are ints.
        limits : dict, optional
            Rules per action of the scope (see MandateActionLimit): a fixed ``cost``, ``maxPerCall``, ``maxTotal``,
            ``maxCalls``.

        Returns
        -------
        MandateEmitResult
            .mandate — id, agentId, issuedBy, scope, budgetTotal,
                       expiresAt, status, token, requiresAgentSignature
            .usage   — token balance after the operation
            .receipt — FIPSign's signature over the event "emitted" (MandateReceipt): keep it

        Raises
        ------
        PQAuthError(code="API_ERROR", status=400)
            If any field violates its limits, ``agent_public_key`` is not the
            base64 of an ML-DSA public key (1312, 1952 or 2592 bytes), or neither
            it nor ``bearer=True`` is given, or both are.

        Examples
        --------
        >>> result = pq.mandate.emit(
        ...     agent_id="agent-reporting-v2",
        ...     issued_by="user@empresa.com",
        ...     scope=["sign", "verify", "read:crm"],
        ...     budget_total=1000,
        ...     expires_in_seconds=28800,
        ...     agent_public_key=kp.publicKey,      # from generate_agent_key_pair(), where the agent lives
        ... )
        >>> mandate_id = result.mandate.id
        >>> token = result.mandate.token  # give this to the agent

        A payments agent in USDC:

        >>> result = pq.mandate.emit(
        ...     agent_id="payer", issued_by="finance@acme.com", scope=["pay"], budget_total="500",
        ...     expires_in_seconds=3600, unit="USDC", decimals=6,
        ...     limits={"pay": {"maxPerCall": "100", "maxCalls": 20}},
        ...     bearer=True,                        # no agent key: whoever holds the token can use it
        ... )
        >>> pq.mandate.verify(result.mandate.token, "pay", "12.5", resource="invoice-4821", idempotency_key="invoice-4821")

        With proof of possession:

        >>> kp = generate_agent_key_pair()           # where the agent lives
        >>> result = pq.mandate.emit(..., agent_public_key=kp.publicKey)
        >>> result.mandate.requiresAgentSignature
        True
        """
        body = _emit_body(
            agent_id, issued_by, scope, budget_total, expires_in_seconds, agent_public_key, correlation_id,
            unit, decimals, limits, bearer,
        )
        data = self._client._request("POST", "/mandate", json=body, carries=("mandate",))
        return _parse_emit_result(data)

    # ── verify() ─────────────────────────────────────────────────────────────

    def verify(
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
        require_agent_signature: bool = False,
    ) -> MandateVerifyResult:
        """
        Check whether ``action`` is authorized right now — signature,
        expiry, status, scope, and remaining budget, all in one atomic
        server-side check.

        **Never raises.** Every failure — including a denied check and an
        invalid API key — comes back as a MandateVerifyResult with
        result="denied", never an exception.

        ``failure`` tells a denial FIPSign decided ("rejected", "rate_limited",
        "quota_exhausted", "unavailable": nothing was consumed, repeating the
        call is safe) from "outcome_unknown" (timeout, network failure, an
        answer that could not be read, a server error: the call MAY have been
        granted and charged without you hearing about it; see
        MandateVerifyFailure for what to do). Decide on ``failure``, not on the
        text of ``reason``. A call that is not granted is always
        result="denied", so code that only checks ``result != "granted"``
        never acts on a call that may not have been granted. The SDK never
        repeats a call by itself. To make repeating it safe, pass
        ``idempotency_key``: the same call with the same key returns the same
        authorization (``replayed``) and spends nothing. If the action
        authorized did not happen, void() gives it back.

        There is no local/offline mode for mandate verification, unlike
        pq.verify(): budget and scope are live, mutable state that can
        only be checked against the server, not the signature alone.

        Parameters
        ----------
        token : PQToken
            The token from mandate.emit().
        action : str
            The action to check against the mandate's current scope.
        cost : int | str
            Budget units this action would consume if granted: an int, or a
            decimal string such as "12.5" for a mandate with decimals. Only
            billed (2 API tokens) when the result is "granted" — a
            denied check is always free.
        agent_signature : PQToken, optional
            Required when the mandate was emitted with an ``agent_public_key``
            (``Mandate.requiresAgentSignature`` is True): the agent's signature
            from sign_agent_call(), made for this exact mandate, action, cost and resource.
            It is single-use — a granted call uses it up — so sign again for
            every call. Without it such a mandate is denied with
            ``agent_signature_required``.
        require_agent_signature : bool, optional
            ``True`` grants only if the agent proved that it holds the mandate's key. A mandate emitted without
            ``agent_public_key`` asks for no signature, so nothing sent with it is checked: with this it is denied
            (``mandate_has_no_agent_key``) and nothing is spent. For the service that runs the action. A granted
            result also says ``agentSignatureVerified``.
        receipt : bool, optional
            ``True`` asks FIPSign for its signature over the event this call produced (``receipt`` of the result),
            granted or denied. Signing takes a little time, so it is off by default: ask for it on the calls you may
            have to prove later.
        correlation_id : str, optional
            Your own id for this call: written inside the audit event, so the receipt covers it, and usable as a filter
            (query_events(correlation_id=...)).
        resource : str, optional
            What this call acts on (an invoice, a file, a recipient), at most 256 characters: kept in the log, covered by the
            receipt and searchable with query_events(resource=...).
        idempotency_key : str, optional
            Your own name for this operation, at most 128 characters. Sending it again with the same action, cost and resource
            answers the same authorization without spending anything; with others it is refused
            (``code="idempotency_key_reused"``).

        Returns
        -------
        MandateVerifyResult
            .result — "granted" | "denied"
            .reason — set when denied: "scope_not_authorized" |
                      "budget_exhausted" | "cost_mismatch" |
                      "cost_over_limit" | "action_calls_exhausted" |
                      "action_budget_exhausted" | "authorization_voided" |
                      "mandate_suspended" |
                      "mandate_revoked" | "mandate_expired" |
                      "invalid_signature" | "agent_signature_required" |
                      "agent_signature_invalid" | "agent_signature_mismatch" |
                      "agent_signature_replayed", or the real backend error
                      message (e.g. invalid API key)
            .budgetRemaining, .expiresInSeconds — set when granted
            .authorizedScope — set when denied for scope_not_authorized
            .budgetConsumedUnits, .budgetTotalUnits — set when denied
                      for budget_exhausted
            .failure — set when denied: "rejected" | "rate_limited" |
                      "quota_exhausted" | "unavailable" | "outcome_unknown"
            .retry_after — seconds to wait, only with failure="rate_limited"
            .receipt — only with ``receipt=True``, and only when FIPSign recorded the call
                      (granted, or denied by a mandate check): a MandateReceipt

        Examples
        --------
        >>> check = pq.mandate.verify(token, "send_reply", 1)
        >>> if check.result != "granted":
        ...     raise PermissionError(check.reason)

        With proof of possession:

        >>> sig = sign_agent_call(token, "send_reply", 1, kp.secretKey)
        >>> check = pq.mandate.verify(token, "send_reply", 1, agent_signature=sig)
        """
        body, problem = _verify_body(
            token, action, cost, agent_signature, receipt, correlation_id, resource, idempotency_key,
            require_agent_signature,
        )
        if body is None:
            return MandateVerifyResult(result="denied", reason=problem, failure="rejected")

        try:
            resp = self._client._session.request(
                "POST",
                f"{self._client._base_url}/mandate/verify",
                json=body,
                timeout=self._client._timeout,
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

        # Deliberately NOT using self._client._request() here: a "denied"
        # result is a normal, expected outcome carrying real data (reason,
        # authorizedScope, budgetConsumedUnits, budgetTotalUnits) in a 403
        # response — not an error to raise. _request() only forwards a
        # generic `error` field on failure, which this endpoint doesn't
        # use, so those fields would be lost if we let it raise.
        return _confirmed(_parse_verify_response(
            resp.status_code, data, parse_retry_after(resp.headers.get("Retry-After"))
        ), require_agent_signature)

    # ── narrow() / suspend() / resume() / revoke() ──────────────────────────

    def narrow(
        self,
        mandate_id: str,
        scope: Optional[List[str]] = None,
        *,
        correlation_id: Optional[str] = None,
        budget_total: Optional[MandateAmount] = None,
        limits: Optional[MandateLimits] = None,
    ) -> MandatePatchResult:
        """
        Permanently shrink a mandate: fewer actions (``scope``), a lower
        ``budget_total``, lower ``limits`` or a limit where there was none.
        Never the other way round; to widen it, emit a new mandate. Give only
        what you want to lower.

        Costs tokens. ``correlation_id`` (your own id for this call, 1 to 128
        characters) is written inside the audit event; the result carries a ``receipt``.

        Raises
        ------
        PQAuthError(code="API_ERROR", status=400)
            If nothing is given, or something would widen the mandate.
        PQAuthError(code="API_ERROR", status=409)
            If the mandate has been revoked.

        Examples
        --------
        >>> pq.mandate.narrow(mandate_id, ["read:crm"])
        >>> pq.mandate.narrow(mandate_id, budget_total=100, limits={"pay": {"maxPerCall": 10}})
        """
        data = self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_narrow_body(scope, budget_total, limits, correlation_id),
            carries=("status",)
        )
        return _parse_patch_result(data)

    def void(
        self,
        mandate_id: str,
        *,
        authorization_seq: Optional[int] = None,
        idempotency_key: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> MandateVoidResult:
        """
        The action a verify() authorized did not happen (the payment was
        rejected, the job failed): give back the budget it took and the call it
        counted. Name it with ``authorization_seq`` or with its
        ``idempotency_key``, one of the two. Once: asking again answers
        ``alreadyVoided=True`` and returns nothing more.

        Needs a key with the "Executor" permissions or with full access, never the
        agent's. Free; the platform tokens of the verify stay charged.

        Raises
        ------
        PQAuthError(code="API_ERROR", status=404)
            If there is no such mandate or authorization
            (``server_code="authorization_not_found"``).

        Examples
        --------
        >>> check = pq.mandate.verify(token, "pay", 30, idempotency_key="invoice-4821")
        >>> pq.mandate.void(mandate_id, idempotency_key="invoice-4821")   # the payment failed
        """
        data = self._client._request(
            "POST", "/mandate/void", json=_void_body(mandate_id, authorization_seq, idempotency_key, correlation_id),
            carries=("authorizationSeq",)
        )
        return _parse_void_result(data)

    def revoke_all(
        self,
        *,
        agent_id: Optional[str] = None,
        issued_by: Optional[str] = None,
        reason: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> MandateRevokeAllResult:
        """
        Revoke every mandate of an agent (``agent_id``), or emitted by one
        issuer (``issued_by``), up to now: for an agent that was compromised, or
        a person who left. One of the two. It holds from the moment it answers,
        however many mandates there are; the ones emitted afterwards are not
        affected. Needs a full-access API key. Free. The receipt is that of the
        last revoke-all of this target that ended a mandate: asking again, for
        instance because the answer was lost, gives it again.

        Examples
        --------
        >>> result = pq.mandate.revoke_all(agent_id="payer", reason="key leaked")
        >>> pq.mandate.verify_revocation(result.receipt).valid
        """
        data = self._client._request(
            "POST", "/mandate/revoke-all", json=_revoke_all_body(agent_id, issued_by, reason, correlation_id),
            carries=("revokedAt",)
        )
        return _parse_revoke_all_result(data)

    def suspend(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """
        Temporarily pause a mandate. verify() will deny with
        reason="mandate_suspended" while suspended — checked before
        budget on the backend, so a suspended mandate is always denied
        for suspension even if it also happens to be out of budget.

        Free — no token cost. Idempotent — calling suspend() on an
        already-suspended mandate returns success with
        message="Already suspended" instead of raising (and with no receipt:
        nothing changed). ``correlation_id`` is your own id for this call.

        Examples
        --------
        >>> pq.mandate.suspend(mandate_id)
        """
        data = self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("suspend", correlation_id),
            carries=("status",)
        )
        return _parse_patch_result(data, with_message=True)

    def resume(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """
        Reactivate a suspended mandate. Costs tokens.
        ``correlation_id`` is your own id for this call.

        Raises
        ------
        PQAuthError(code="API_ERROR", status=409)
            If the mandate is not currently suspended.

        Examples
        --------
        >>> pq.mandate.resume(mandate_id)
        """
        data = self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("resume", correlation_id),
            carries=("status",)
        )
        return _parse_patch_result(data)

    def revoke(self, mandate_id: str, *, correlation_id: Optional[str] = None) -> MandatePatchResult:
        """
        Permanently terminate a mandate. Irreversible — no narrow(),
        suspend(), or resume() will succeed after this.

        Free — no token cost. ``correlation_id`` is your own id for this call.

        Examples
        --------
        >>> pq.mandate.revoke(mandate_id)
        """
        data = self._client._request(
            "PATCH", _mandate_path(mandate_id), json=_change_body("revoke", correlation_id),
            carries=("status",)
        )
        return _parse_patch_result(data)

    # ── get() / list() / list_all() ──────────────────────────────────────────

    def get(self, mandate_id: str) -> MandateGetResult:
        """
        Get a mandate's current state by id. Free — no token cost.

        Examples
        --------
        >>> result = pq.mandate.get(mandate_id)
        >>> print(result.mandate.budgetConsumed, result.mandate.status)
        """
        data = self._client._request("GET", _mandate_path(mandate_id))
        return MandateGetResult(mandate=_parse_mandate(data["mandate"]))

    def list(
        self,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        *,
        agent_id: Optional[str] = None,
        issued_by: Optional[str] = None,
        status: Optional[MandateStatus] = None,
    ) -> MandateListResult:
        """
        One page of this project's mandates, most recent first. Free — no
        token cost.

        Without arguments it returns the first page (the 50 most recent). To
        read further, pass the ``nextCursor`` of the page you just got as
        ``cursor`` until it is None — or use list_all(), which does that for you.

        Parameters
        ----------
        limit : int, optional
            Mandates per page, 1 to 100. Default 50.
        cursor : str, optional
            The ``nextCursor`` of the previous page, exactly as received.
        agent_id, issued_by : str, optional
            Only the mandates of this agent, or emitted by this issuer. Keep the
            same filters when you pass a ``cursor``.
        status : str, optional
            Only the mandates that are in this status now, as each one reports
            it: "active", "suspended", "revoked" (also by revoke_all() or an
            emergency key rotation) or "expired".

        Returns
        -------
        MandateListResult
            .mandates   — the mandates of this page
            .count      — how many this page holds
            .nextCursor — pass it as ``cursor`` for the next page; None on the last

        Raises
        ------
        PQAuthError(code="API_ERROR", status=400)
            If ``limit`` is out of range or ``cursor`` is not a value the API gave you.

        Examples
        --------
        >>> page = pq.mandate.list(limit=20)
        >>> for m in page.mandates:
        ...     print(m.id, m.status)
        >>> if page.nextCursor:
        ...     page = pq.mandate.list(limit=20, cursor=page.nextCursor)
        """
        data = self._client._request("GET", _list_path(limit, cursor, agent_id, issued_by, status))
        return _parse_list_result(data)

    def list_all(
        self, limit: Optional[int] = None, *, agent_id: Optional[str] = None, issued_by: Optional[str] = None,
        status: Optional[MandateStatus] = None,
    ) -> Iterator[MandateState]:
        """
        Every mandate of this project, most recent first, following the pages
        for you. Free — no token cost. It makes one request per page (50 mandates
        by default), so stop iterating as soon as you have what you need.

        Parameters
        ----------
        limit : int, optional
            Mandates per page (1 to 100, default 50) — not a cap on the total.

        Examples
        --------
        >>> for m in pq.mandate.list_all():
        ...     print(m.id, m.status)
        >>> for m in pq.mandate.list_all(status="active"):
        ...     print(m.id)
        """
        cursor: Optional[str] = None
        while True:
            page = self.list(limit=limit, cursor=cursor, agent_id=agent_id, issued_by=issued_by, status=status)
            yield from page.mandates
            if page.nextCursor is None:
                return
            if page.nextCursor == cursor:
                raise PQAuthError(
                    "The API returned the same cursor twice; stopping to avoid an endless loop",
                    "API_ERROR",
                )
            cursor = page.nextCursor

    # ── audit: events, export, receipts ──────────────────────────────────────
    # Everything FIPSign records about a mandate (who emitted it, every call it granted or denied, every change) is kept as
    # a chain of events, and FIPSign signs what it records. These calls read that log; they need the API key of the
    # project (an agent key cannot read it), cost no platform tokens and count against the read rate limit of list().

    def events(
        self, mandate_id: str, *, after: Optional[int] = None, limit: Optional[int] = None
    ) -> MandateEventsResult:
        """
        One page of the audit log of a mandate, oldest event first. Free — no token cost.

        Events are numbered from 1 (``seq``) and chained: each one carries the hash of the one before it. Page with
        ``after`` (the ``nextAfter`` of the previous page) or use events_all(). An event shows up here a few seconds
        after it happened.

        Parameters
        ----------
        after : int, optional
            Return the events after this seq (0 or more). Default 0.
        limit : int, optional
            Page size, 1 to 500. Default 100.

        Returns
        -------
        MandateEventsResult
            .events    — list of MandateEvent
            .nextAfter — pass it as ``after`` for the next page; None on the last
            .head      — the end of the chain as it is right now, or None when the mandate has no log yet

        Examples
        --------
        >>> page = pq.mandate.events(mandate_id)
        >>> for e in page.events:
        ...     print(e.seq, e.type, json.loads(e.body))
        """
        data = self._client._request("GET", _events_path(mandate_id, after, limit))
        return _parse_events_result(data, mandate_id)

    def events_all(self, mandate_id: str, *, limit: Optional[int] = None) -> Iterator[MandateEvent]:
        """
        Every event of a mandate, oldest first, following ``nextAfter`` page by page. Free — no token cost. It makes
        one request per page, so stop iterating as soon as you have what you need. ``limit`` is the page size, not a cap.

        Examples
        --------
        >>> for e in pq.mandate.events_all(mandate_id):
        ...     print(e.seq, e.type)
        """
        after = 0
        while True:
            page = self.events(mandate_id, after=after, limit=limit)
            yield from page.events
            if page.nextAfter is None:
                return
            if page.nextAfter <= after:
                raise PQAuthError("Pagination did not advance: the API returned a nextAfter that is not after the last one", "API_ERROR")
            after = page.nextAfter

    def query_events(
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
        """
        Search the events of ALL the mandates of the project, newest first: by mandate, type, action, API key,
        ``correlation_id``, ``resource``, the trace id of a W3C ``traceparent`` header, and period. Free — no token cost.

        Every filter is an exact match, except the period (``from_`` <= at <= ``to``, Unix seconds). Without
        ``mandate_id``, ``resource``, ``correlation_id`` or ``trace_id`` the period is the last 7 days unless you give ``from_``, and
        it may span at most 90 days. Page with ``cursor`` (the ``nextCursor`` of the previous page, as received) or use
        query_events_all().

        Parameters
        ----------
        type : str, optional
            One of MandateEventType: "emitted", "verify_granted", "verify_denied", "verify_released", "narrowed",
            "suspended", "resumed", "revoked", ...
        key_id : str, optional
            The id of an API key: the first 16 characters of its hash, as the dashboard lists it.
        trace_id : str, optional
            The trace id of the W3C ``traceparent`` header of the call (32 lowercase hex characters).
        limit : int, optional
            Page size, 1 to 200. Default 50.

        Examples
        --------
        Everything that happened under one of your own ids:

        >>> page = pq.mandate.query_events(correlation_id="ticket-4821")

        Every denied call of the last day:

        >>> page = pq.mandate.query_events(type="verify_denied", from_=int(time.time()) - 86_400)
        """
        data = self._client._request(
            "GET",
            _query_events_path(
                mandate_id, type, action, key_id, correlation_id, trace_id, from_, to, limit, cursor, resource
            ),
        )
        return _parse_events_query_result(data)

    def query_events_all(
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
    ) -> Iterator[MandateProjectEvent]:
        """
        Every event that matches the filters of query_events(), newest first, following ``nextCursor`` page by page.
        Free — no token cost. ``limit`` is the page size, not a cap; stop iterating as soon as you have what you need.

        Examples
        --------
        >>> for e in pq.mandate.query_events_all(type="verify_denied"):
        ...     print(e.mandateId, e.at)
        """
        while True:
            page = self.query_events(
                mandate_id=mandate_id, type=type, action=action, key_id=key_id, correlation_id=correlation_id,
                trace_id=trace_id, from_=from_, to=to, limit=limit, cursor=cursor, resource=resource,
            )
            yield from page.events
            if page.nextCursor is None:
                return
            if page.nextCursor == cursor:
                raise PQAuthError("Pagination did not advance: the API returned the same cursor twice", "API_ERROR")
            cursor = page.nextCursor

    def export(
        self, mandate_id: str, *, after: Optional[int] = None, limit: Optional[int] = None
    ) -> MandateExportPage:
        """
        One page of the export of a mandate: its events plus FIPSign's signature over the end of the chain at this
        moment (``head``) and the public keys of the project (``publicKeys``, the retired ones too). A signed export costs tokens, once
        however many pages it has. Once the mandate has been deleted the head is the one signed when its log was
        closed, and it is free.

        Use export_all() to get every page, and verify_mandate_export() (or mandate.verify_export()) to check them.

        Parameters
        ----------
        after : int, optional
            Return the events after this seq (0 or more). Default 0.
        limit : int, optional
            Page size, 1 to 1000. Default 500.
        """
        data = self._client._request("GET", _export_path(mandate_id, after, limit))
        return _parse_export_page(data)

    def export_all(self, mandate_id: str, *, limit: Optional[int] = None) -> List[MandateExportPage]:
        """
        Every page of the export of a mandate, in order, ready for verify_mandate_export(). It costs what one export() does.

        Examples
        --------
        Keep the export and check it on your own machine:

        >>> pages = pq.mandate.export_all(mandate_id)
        >>> check = verify_mandate_export(pages, pin_fingerprint=SAVED_FINGERPRINT)
        >>> if not check.valid:
        ...     print(check.problems)
        """
        pages: List[MandateExportPage] = []
        after = 0
        while True:
            page = self.export(mandate_id, after=after, limit=limit)
            pages.append(page)
            if page.nextAfter is None:
                return pages
            if page.nextAfter <= after:
                raise PQAuthError("Pagination did not advance: the API returned a nextAfter that is not after the last one", "API_ERROR")
            after = page.nextAfter

    def public_keys(self) -> MandatePublicKeysResult:
        """
        Every public key this project has signed with: the current one first, then the retired ones. A receipt is checked
        with the key that made it, so after a key rotation the old key is still needed. Free — no token cost.

        The list comes from FIPSign: to be sure a key is yours, compare its fingerprint with the one you saved
        (public_key_fingerprint()), or pass ``pin_fingerprint`` to verify_mandate_receipt() / verify_mandate_export().
        """
        data = self._client._request("GET", "/public-keys")
        return _parse_public_keys_result(data)

    def verify_receipt(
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
        Check a receipt (see MandateReceipt) on your own machine. Same as verify_mandate_receipt(), with one difference:
        when you give neither ``public_key`` nor ``pin_fingerprint``, it checks with the keys FIPSign lists (``keys`` if
        you pass them, otherwise mandate.public_keys()) and says ``keyTrust="fipsign"``. That detects a receipt or a log
        that was altered; it cannot tell a key that FIPSign itself replaced. Give ``public_key`` or ``pin_fingerprint``
        and the answer says ``keyTrust="pinned"``.

        Raises a PQAuthError only if it has to fetch the keys and cannot. Whatever is wrong with the receipt is in ``problems``.

        Examples
        --------
        >>> result = pq.mandate.revoke(mandate_id, correlation_id="ticket-4821")
        >>> check = pq.mandate.verify_receipt(result.receipt, pin_fingerprint=SAVED_FINGERPRINT)
        >>> if not check.valid:
        ...     print(check.problems)
        """
        only_public_key = len(_as_list(public_key)) > 0 and len(_as_list(pin_fingerprint)) == 0
        listed = self.public_keys().keys if keys is None and not only_public_key else []
        return _run_receipt_check(
            receipt, public_key, pin_fingerprint, keys, expect_project_id, expect_mandate_id, listed, "fipsign"
        )

    def verify_revocation(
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
        """
        Check the receipt of a revoke_all() on your own machine. Same as verify_mandate_revocation(), with the difference of
        verify_receipt(): when you give neither ``public_key`` nor ``pin_fingerprint``, it checks with the keys FIPSign lists.
        """
        only_public_key = len(_as_list(public_key)) > 0 and len(_as_list(pin_fingerprint)) == 0
        listed = self.public_keys().keys if keys is None and not only_public_key else []
        return _run_revocation_check(
            receipt, public_key, pin_fingerprint, keys, expect_project_id, expect_agent_id, expect_issued_by,
            listed, "fipsign",
        )

    def verify_export(
        self,
        pages: Any,
        *,
        public_key: Union[str, Sequence[Any], None] = None,
        pin_fingerprint: Union[str, Sequence[Any], None] = None,
        keys: Any = None,
        receipts: Any = None,
    ) -> MandateExportCheck:
        """
        Check the pages of an export (see export_all()) on your own machine. Same as verify_mandate_export(), with one
        difference: when you give neither ``public_key`` nor ``pin_fingerprint``, it checks with the keys the export
        itself carries and says ``keyTrust="fipsign"`` (see verify_receipt()). Makes no request.
        """
        return _run_export_check(pages, public_key, pin_fingerprint, keys, "fipsign", receipts)
