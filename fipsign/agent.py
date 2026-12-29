"""
Proof of possession for Mandate — the agent's side.

A mandate is bound to its agent: emit it with the agent's PUBLIC key
(``pq.mandate.emit(..., agent_public_key=...)``) and every
``pq.mandate.verify()`` must carry a signature made with the agent's PRIVATE
key, which never leaves the agent. A bearer mandate, one that whoever holds the
token and an API key of your project can use, has to be asked for
(``bearer=True``).

Who runs what
-------------
  Agent (holds the private key; needs no API key)
      generate_agent_key_pair()  once, then keep ``secretKey`` and ``algorithm``
      sign_agent_call()          before every action it wants to perform

  Your service (holds the API key)
      pq.mandate.emit(..., agent_public_key=kp.publicKey)
      pq.mandate.verify(token, action, cost, agent_signature=sig)

Each signature covers ONE call: this mandate, this action and this cost. It lives
30 seconds by default (60 at most) and a granted call uses it up, so the agent
must sign again for every call.

Key format
----------
``secretKey`` is the 32-byte ML-DSA seed (base64), the same in this SDK and in the
JS SDK: a key made with either one signs with either one. The public key and the
signature are identical in both SDKs.

A seed does not say which ML-DSA variant it belongs to (all three are 32 bytes).
The mandate token does: it names the variant of the key of its agent, and
``sign_agent_call()`` reads it there. ``algorithm`` is only needed when you give it
the mandate id instead of the token.

Requires ``cryptography >= 48.0.0`` (already a dependency of this package).
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
from typing import Any, Optional, Union

from .errors import PQAuthError
from .types import AgentKeyPairResult, PQToken

_AGENT_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

# Name of the pyca/cryptography class for each variant.
_PRIVATE_KEY_CLASS = {
    "ML-DSA-44": "MLDSA44PrivateKey",
    "ML-DSA-65": "MLDSA65PrivateKey",
    "ML-DSA-87": "MLDSA87PrivateKey",
}

# Size of the whole private key each variant has, the form the JS SDK returned until
# 0.38.0 — only used to give a useful hint when someone passes one here.
_EXPANDED_KEY_VARIANT = {2560: "ML-DSA-44", 4032: "ML-DSA-65", 4896: "ML-DSA-87"}

# The backend trims the action with JavaScript's String.prototype.trim() before it
# compares it with the signed one. Python's str.strip() is not the same set of
# characters (it also removes \x1c-\x1f and \x85 but not U+FEFF), so the exact set
# is spelled out: what the agent signs must be what the backend ends up comparing.
_JS_WHITESPACE = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _js_trim(text: str) -> str:
    return text.strip(_JS_WHITESPACE)


# An amount with decimals, as FIPSign reads it. [0-9] and fullmatch(): \d takes other scripts' digits, $ a final newline.
_DECIMAL_AMOUNT = re.compile(r"(0|[1-9][0-9]*)(\.[0-9]+)?")

_DEFAULT_SIGNATURE_LIFETIME_SECONDS = 30
_MAX_SIGNATURE_LIFETIME_SECONDS = 60  # the backend denies anything that lives longer


def _private_key_class(algorithm: Any) -> Any:
    if algorithm not in _AGENT_ALGORITHMS:
        raise PQAuthError(
            f'Unsupported algorithm: {algorithm!r}. Use "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87"',
            "UNSUPPORTED_ALGORITHM",
        )
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        raise ImportError(
            "Proof of possession requires cryptography >= 48.0.0. "
            "Install with: pip install 'cryptography>=48.0.0'"
        )
    return getattr(mldsa, _PRIVATE_KEY_CLASS[algorithm])


def generate_agent_key_pair(algorithm: str = "ML-DSA-65") -> AgentKeyPairResult:
    """
    Generate the key pair for an agent that must prove possession of its mandate.

    Run it where the agent lives and keep ``secretKey`` there — it is the agent's
    proof of identity and must never reach your service. Send only ``publicKey``
    to the code that emits the mandate.

    Parameters
    ----------
    algorithm : str
        ``"ML-DSA-44"``, ``"ML-DSA-65"`` (default) or ``"ML-DSA-87"``. The agent's
        key does not have to match the algorithm of your project.

    Returns
    -------
    AgentKeyPairResult
        .publicKey — base64 of the raw public key (1312 / 1952 / 2592 bytes).
                     Pass it to ``pq.mandate.emit(agent_public_key=...)``.
        .secretKey — base64 of the 32-byte seed. Keep it on the agent.
        .algorithm — the variant. ``sign_agent_call()`` reads it from the mandate
                     token; you only pass it when you sign with the mandate id.

    Examples
    --------
    >>> kp = generate_agent_key_pair()                 # or "ML-DSA-87"
    >>> result = pq.mandate.emit(..., agent_public_key=kp.publicKey)
    """
    key = _private_key_class(algorithm).generate()
    return AgentKeyPairResult(
        publicKey=base64.b64encode(key.public_key().public_bytes_raw()).decode(),
        secretKey=base64.b64encode(key.private_bytes_raw()).decode(),
        algorithm=algorithm,
    )


def sign_agent_call(
    mandate: Union[PQToken, str],
    action: str,
    cost: Union[int, str],
    secret_key: str,
    *,
    algorithm: Optional[str] = None,
    expires_in_seconds: int = _DEFAULT_SIGNATURE_LIFETIME_SECONDS,
    resource: Optional[str] = None,
) -> PQToken:
    """
    Sign ONE call of a mandate with the agent's private key. Runs locally: no API
    key, no network, no token cost.

    Pass the result to ``pq.mandate.verify(..., agent_signature=...)``. The
    signature covers this exact mandate, action, cost and resource, so a verify()
    with a different one is denied with ``agent_signature_mismatch``. A granted
    call uses the signature up (a second one is denied with
    ``agent_signature_replayed``): sign again for every call. The one exception
    is repeating a call with its ``idempotency_key``, which takes the same
    signature while it has not expired.

    Parameters
    ----------
    mandate : PQToken | str
        The mandate token (recommended: the id and the variant of the agent's key are
        read from it), or just the mandate id (``mdt_...``), which needs ``algorithm``.
    action : str
        Exactly the action you will send to verify().
    cost : int | str
        Exactly the cost you will send to verify(), written the same way: an int,
        or a decimal string such as "12.5" for a mandate with decimals.
    secret_key : str
        ``secretKey`` from generate_agent_key_pair() (base64 of the 32-byte seed).
    algorithm : str, optional
        The variant of the key. Not needed when ``mandate`` is the token. With only
        the mandate id, pass the ``algorithm`` that generate_agent_key_pair()
        returned. One that does not match the token fails with INVALID_ARGUMENT.
    expires_in_seconds : int
        How long the signature can be presented. Default 30, between 1 and 60.
        Keep it short: it is a one-call credential.
    resource : str, optional
        The ``resource`` you will send to verify(), when the call names one.

    Returns
    -------
    PQToken
        The signed call — pass it as ``agent_signature`` to mandate.verify().

    Raises
    ------
    PQAuthError(code="INVALID_ARGUMENT")
        Bad mandate, action, cost or lifetime.
    PQAuthError(code="INVALID_SECRET_KEY")
        ``secret_key`` is not a base64 32-byte seed (a key from the JS SDK 0.38.0 or
        earlier gets a specific hint).
    PQAuthError(code="UNSUPPORTED_ALGORITHM")
        ``algorithm`` is not one of the three ML-DSA variants.

    Examples
    --------
    >>> sig = sign_agent_call(mandate_token, "send_reply", 1, kp.secretKey)
    >>> check = pq.mandate.verify(mandate_token, "send_reply", 1, agent_signature=sig)
    """
    # mandate id ------------------------------------------------------------
    recorded = None  # the variant of the agent's key, when the token says it
    if isinstance(mandate, PQToken):
        try:
            decoded = json.loads(base64.b64decode(mandate.payload, validate=True).decode("utf-8"))
            mandate_id = decoded["sub"]
            recorded = decoded.get("agentKeyAlgorithm")
        except Exception:
            raise PQAuthError('"mandate" is not a valid Mandate token', "INVALID_ARGUMENT")
    else:
        mandate_id = mandate
    if not isinstance(mandate_id, str) or _js_trim(mandate_id) == "":
        raise PQAuthError('"mandate" must be the mandate id or the mandate token', "INVALID_ARGUMENT")

    # the rest of the call --------------------------------------------------
    if not isinstance(action, str) or _js_trim(action) == "":
        raise PQAuthError('"action" must be a non-empty string', "INVALID_ARGUMENT")
    if isinstance(cost, str):
        cost_fits = _DECIMAL_AMOUNT.fullmatch(cost) is not None
    else:
        cost_fits = isinstance(cost, int) and not isinstance(cost, bool) and cost >= 0
    if not cost_fits:
        raise PQAuthError(
            '"cost" must be a non-negative integer, or a decimal string such as "12.5" for a mandate with decimals',
            "INVALID_ARGUMENT",
        )
    if resource is not None and (not isinstance(resource, str) or _js_trim(resource) == ""):
        raise PQAuthError('"resource" must be a non-empty string', "INVALID_ARGUMENT")
    if (
        isinstance(expires_in_seconds, bool)
        or not isinstance(expires_in_seconds, int)
        or not 1 <= expires_in_seconds <= _MAX_SIGNATURE_LIFETIME_SECONDS
    ):
        raise PQAuthError(
            f'"expires_in_seconds" must be an integer between 1 and {_MAX_SIGNATURE_LIFETIME_SECONDS}',
            "INVALID_ARGUMENT",
        )

    # key -------------------------------------------------------------------
    if algorithm is not None:
        _private_key_class(algorithm)  # an unknown name fails with UNSUPPORTED_ALGORITHM
    if recorded is not None and algorithm is not None and algorithm != recorded:
        raise PQAuthError(
            f'"algorithm" is {algorithm} but this mandate was issued for an {recorded} agent key. Leave "algorithm" out',
            "INVALID_ARGUMENT",
        )
    if algorithm is None:
        algorithm = recorded
    if algorithm is None:
        raise PQAuthError(
            '"algorithm" is required here: pass the mandate token instead of its id, or the algorithm that '
            "generate_agent_key_pair() returned with the key",
            "INVALID_ARGUMENT",
        )
    key_class = _private_key_class(algorithm)
    if not isinstance(secret_key, str) or secret_key == "":
        raise PQAuthError('"secret_key" is required', "INVALID_SECRET_KEY")
    try:
        seed = base64.b64decode(secret_key, validate=True)
    except (binascii.Error, ValueError):
        raise PQAuthError('"secret_key" is not valid base64', "INVALID_SECRET_KEY")
    if len(seed) != 32:
        hint = ""
        if len(seed) in _EXPANDED_KEY_VARIANT:
            hint = (
                f" This looks like an {_EXPANDED_KEY_VARIANT[len(seed)]} key made by the JS SDK 0.38.0 or earlier, "
                "which Python cannot load: make a new key pair with generate_agent_key_pair()."
            )
        raise PQAuthError(
            f'"secret_key" must be the base64 of a 32-byte seed (got {len(seed)} bytes).{hint}',
            "INVALID_SECRET_KEY",
        )

    # payload + signature ---------------------------------------------------
    now = int(time.time())
    try:
        payload = base64.b64encode(
            json.dumps(
                {
                    "sub": _js_trim(mandate_id),
                    "action": _js_trim(action),
                    "cost": cost,
                    # FIPSign compares it with the resource of the call, without the spaces around it.
                    **({"resource": _js_trim(resource)} if resource is not None else {}),
                    "iat": now,
                    "exp": now + expires_in_seconds,
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).decode()
    except UnicodeEncodeError:
        raise PQAuthError('"action" or "resource" is not valid text', "INVALID_ARGUMENT")

    # Any 32 bytes is a valid seed, so nothing here can be the caller's fault: if this
    # raises (for example cryptography.exceptions.UnsupportedAlgorithm on a build
    # without ML-DSA), it is an environment problem and is left to propagate as is.
    signature = key_class.from_seed_bytes(seed).sign(payload.encode("utf-8"))

    return PQToken(
        payload=payload,
        signature=base64.b64encode(signature).decode(),
        algorithm=algorithm,
        issuedAt=now,
    )
