"""
Webhooks: checking what FIPSign sends to your server.

Addresses are added and managed in the dashboard (https://app.fipsign.dev), which shows each one's secret once.
Deliveries are signed as the Standard Webhooks specification says (https://www.standardwebhooks.com): HMAC-SHA256
over "<webhook-id>.<webhook-timestamp>.<body>", with the bytes of the secret after "whsec_".

    from fipsign import verify_webhook, PQAuthError

    # Flask
    @app.post("/webhooks/fipsign")
    def webhook():
        try:
            event = verify_webhook(request.get_data(), request.headers, WEBHOOK_SECRET)
        except PQAuthError:
            return "", 400                      # not sent by FIPSign, altered, or too old
        if event.type == "mandate.budget_low":
            warn_owner(event.data["mandateId"])
        return "", 200                          # any 2xx; anything else is retried

    # FastAPI
    @app.post("/webhooks/fipsign")
    async def webhook(request: Request):
        try:
            event = verify_webhook(await request.body(), request.headers, WEBHOOK_SECRET)
        except PQAuthError:
            raise HTTPException(400)
        ...

The same event can arrive more than once: use event.id to ignore repeats.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, Mapping, Union

from .errors import PQAuthError
from .types import PQToken, WebhookEvent

_SECRET_PREFIX = "whsec_"


def _refused(why: str) -> PQAuthError:
    return PQAuthError(f"Webhook refused — {why}", "INVALID_WEBHOOK")


def verify_webhook(
    body: Union[bytes, str],
    headers: Mapping[str, str],
    secret: str,
    tolerance_seconds: int = 300,
) -> WebhookEvent:
    """
    Check that a request to your webhook address was sent by FIPSign, and return the event it carries.

    Parameters
    ----------
    body : bytes | str
        The request body exactly as received, before any JSON parsing.
    headers : mapping
        The request headers (``request.headers`` of Flask, FastAPI, Django…).
    secret : str
        The ``whsec_…`` value shown when the address was added.
    tolerance_seconds : int
        How far from now, either way, the signed time of the request may be.

    Raises
    ------
    PQAuthError
        With code ``INVALID_WEBHOOK`` when the request is not one to trust: answer it with 400 and do nothing with it.
        With code ``INVALID_ARGUMENT`` when the call itself is wrong.
    """
    if not isinstance(secret, str) or not secret.startswith(_SECRET_PREFIX):
        raise PQAuthError('The webhook secret is the "whsec_…" value shown when the address was added', "INVALID_ARGUMENT")
    if isinstance(body, str):
        raw = body.encode("utf-8")
    elif isinstance(body, (bytes, bytearray, memoryview)):
        raw = bytes(body)
    else:
        raise PQAuthError("Pass the raw request body (bytes or str), not a parsed object", "INVALID_ARGUMENT")
    try:
        key = base64.b64decode(secret[len(_SECRET_PREFIX):], validate=True)
    except (binascii.Error, ValueError):
        raise PQAuthError("The webhook secret is not complete: copy it whole", "INVALID_ARGUMENT") from None

    found = {name.lower(): value for name, value in headers.items()}
    event_id   = found.get("webhook-id", "")
    timestamp  = found.get("webhook-timestamp", "")
    signatures = found.get("webhook-signature", "")
    if not event_id or not timestamp or not signatures:
        raise _refused("the webhook-id, webhook-timestamp or webhook-signature header is missing")
    if not re.fullmatch(r"[0-9]+", timestamp) or abs(time.time() - int(timestamp)) > tolerance_seconds:
        raise _refused("its timestamp is too far from the time of this machine")

    content  = f"{event_id}.{timestamp}.".encode("utf-8") + raw
    expected = hmac.new(key, content, hashlib.sha256).digest()
    # Several signatures while a secret is being rotated: one has to match.
    for part in signatures.split(" "):
        version, _, value = part.partition(",")
        if version != "v1" or not value:
            continue
        try:
            given = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            continue
        if hmac.compare_digest(given, expected):
            event = json.loads(raw.decode("utf-8"))
            return WebhookEvent(id=event["id"], type=event["type"], timestamp=event["timestamp"], data=event["data"])
    raise _refused("no signature matches this secret")


def token_hash(token: Union[PQToken, Dict[str, Any], str]) -> str:
    """
    The ``tokenHash`` of a token, as the ``token.revoked`` webhook names it. A server that verifies tokens on its own
    keeps the hashes it is told about and refuses a token whose hash is among them.

    Accepts the PQToken that sign() returned, its dict, or a JWT string.
    """
    if isinstance(token, str):
        parts = token.split(".")
        signature = parts[2] if len(parts) == 3 else ""
    elif isinstance(token, PQToken):
        signature = token.signature
    elif isinstance(token, dict):
        signature = token.get("signature", "")
    else:
        signature = ""
    if not isinstance(signature, str) or not signature:
        raise PQAuthError("Pass the token that sign() returned, or the JWT string", "INVALID_TOKEN")
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()
