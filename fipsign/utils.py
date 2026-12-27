"""
Internal utility functions for fipsign-sdk.
Not part of the public API.
"""

from __future__ import annotations
import hashlib
import secrets
import hmac
import json
import math
import re
from typing import Any, Dict, Optional, Tuple, Union

from .errors import PQAuthError
from .types import PQToken, SignMeta, SignUsage, VerifyResult


def sign_body(sub: str, expires_in_seconds: Optional[int], fields: Dict[str, Any]) -> Dict[str, Any]:
    """The body of POST /sign: every field given is a claim of the token."""
    if not sub:
        raise PQAuthError('"sub" is required', "MISSING_SUB")
    body: Dict[str, Any] = {"sub": sub, **fields}
    if expires_in_seconds is not None:
        body["expiresInSeconds"] = expires_in_seconds
    return body


def sign_meta(m: Dict[str, Any]) -> SignMeta:
    return SignMeta(
        algorithm=m["algorithm"],
        standard=m["standard"],
        quantumResistant=m["quantumResistant"],
        expiresIn=m["expiresIn"],
        issuedFor=m["issuedFor"],
        projectId=m["projectId"],
        tokenCost=m["tokenCost"],
        source=m["source"],
        format=m.get("format"),
        issuer=m.get("issuer"),
    )


def sign_usage(u: Dict[str, Any]) -> SignUsage:
    return SignUsage(
        freeRemaining=u["freeRemaining"],
        packRemaining=u["packRemaining"],
        totalRemaining=u["totalRemaining"],
        month=u["month"],
    )


def token_value(token: Union[PQToken, Dict[str, Any], str]) -> Union[Dict[str, Any], str]:
    """A token as POST /verify and POST /revoke take it: the object of sign() (or its dict) or the string of sign_jwt()."""
    if isinstance(token, PQToken):
        return token.to_dict()
    if isinstance(token, (dict, str)):
        return token
    raise PQAuthError(
        '"token" must be the PQToken returned by sign(), its dict, or the JWT string of sign_jwt()', "INVALID_ARGUMENT",
    )


_NEEDS_ESCAPE = re.compile('[\x00-\x1f"\\\\\ud800-\udfff]')
_SHORT_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _js_quote(s: str) -> str:
    """A string the way JSON.stringify writes it: only ", \\, control characters and lone surrogates are escaped."""
    def escape(m: "re.Match[str]") -> str:
        c = m.group(0)
        return _SHORT_ESCAPES.get(c) or "\\u%04x" % ord(c)
    return '"' + _NEEDS_ESCAPE.sub(escape, s) + '"'


def _js_number(x: Any) -> str:
    """A number the way JSON.stringify writes it (ECMAScript Number::toString): 10.0 -> 10, 0.00001 -> 0.00001, 1e21 -> 1e+21."""
    if isinstance(x, int):
        if -(2 ** 53) <= x <= 2 ** 53:
            return str(x)
        try:
            x = float(x)          # JS reads every number as a double
        except OverflowError:
            return "null"
    if x != x or x in (math.inf, -math.inf):
        return "null"             # what JSON.stringify writes for NaN and Infinity
    if x == 0:
        return "0"                # also for -0.0
    sign = "-" if x < 0 else ""
    mantissa, _, exponent = repr(abs(x)).partition("e")      # repr() gives the shortest digits that read back the same, as JS does
    int_part, _, frac_part = mantissa.partition(".")
    raw = int_part + frac_part
    digits = raw.strip("0")
    n = len(int_part) + (int(exponent) if exponent else 0) - (len(raw) - len(raw.lstrip("0")))   # the value is 0.DIGITS x 10^n
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        tail = "e" + ("+" if e >= 0 else "-") + str(abs(e))
        body = digits + tail if k == 1 else digits[0] + "." + digits[1:] + tail
    return sign + body


def _js_key_order(keys: Any) -> list:
    """The order in which JS lists the keys of an object whose keys were added in sorted order: the keys that are
    array indexes ("0", "1", "10", up to 4294967294) first, in numeric order, then the others by UTF-16 code unit."""
    def is_index(k: str) -> bool:
        return k.isascii() and k.isdigit() and (k == "0" or k[0] != "0") and int(k) <= 4294967294
    index_keys = sorted((k for k in keys if is_index(k)), key=int)
    other_keys = sorted((k for k in keys if not is_index(k)), key=lambda k: k.encode("utf-16-be", "surrogatepass"))
    return index_keys + other_keys


def _js_canonical(o: Any) -> str:
    if o is None:
        return "null"
    if o is True:
        return "true"
    if o is False:
        return "false"
    if isinstance(o, str):
        return _js_quote(o)
    if isinstance(o, (int, float)):
        return _js_number(o)
    if isinstance(o, (list, tuple)):
        return "[" + ",".join(_js_canonical(v) for v in o) + "]"
    if isinstance(o, dict):
        items = {(k if isinstance(k, str) else json.dumps(k)): v for k, v in o.items()}
        if len(items) != len(o):
            # For example 1 and "1": one of the two values would be left out of what gets signed.
            raise TypeError("Two keys of this dict are the same key in JSON")
        return "{" + ",".join(_js_quote(k) + ":" + _js_canonical(items[k]) for k in _js_key_order(items)) + "}"
    raise TypeError("Object of type %s is not JSON serializable" % type(o).__name__)


def canonicalize_for_signing(obj: Any) -> str:
    r"""
    Canonicalize an object for ML-DSA-65 signature verification and for the ZES hash.

    The text is exactly what the backend (canonicalizeJson() in utils.ts) and the JS SDK produce: the keys of every
    object sorted recursively, then JSON.stringify. That is not what json.dumps writes, so this does not use it:

    - non-ASCII characters are written as they are, not as \uXXXX escapes;
    - numbers are written as JavaScript writes them (10.0 is 10, 0.00001 is 0.00001, 1e21 is 1e+21);
    - keys that look like array indexes ("2", "10") come first, in numeric order, as JS lists them; the other keys follow
      in UTF-16 code unit order;
    - NaN and Infinity are written as null, and lone surrogates are escaped.

    Used internally by CA.verify_cert(), AsyncCA.verify_cert() and zes_hash().
    """
    return _js_canonical(obj)


# The "zesAlg" claim of a salted zes token. A zes token without it is unsalted (SHA-256 of the data).
ZES_SALTED_ALGORITHM = "HMAC-SHA256"
_ZES_SALT = re.compile(r"[0-9a-f]{64}")


def zes_new_salt() -> str:
    """A random salt for one zes signature: 32 bytes, in hex."""
    return secrets.token_hex(32)


def zes_hash(data: Any, salt: Optional[str] = None) -> str:
    """
    What a zes token signs, in hex: the canonicalized form of ``data``, as
    HMAC-SHA256 keyed with ``salt``, or as plain SHA-256 without one.

    Used by Zes and AsyncZes (Zero-Exposure Signing). Byte-identical to the
    JS SDK, since both use the same recursive key-sort as
    canonicalize_for_signing().
    """
    message = canonicalize_for_signing(data).encode("utf-8")
    if salt is None:
        return hashlib.sha256(message).hexdigest()
    return hmac.new(bytes.fromhex(salt), message, hashlib.sha256).hexdigest()


def is_zes_payload(payload: Dict[str, Any]) -> bool:
    """
    Whether a token is a zes token, a proof about a piece of data. For the server it is a normal token, so what
    tells it apart is what zes.sign() puts in it: ``zes: true``, and ``sub`` = 'zes:<hash>' (the only mark when
    signing by hand).
    """
    sub = payload.get("sub")
    return payload.get("zes") is True or (isinstance(sub, str) and sub.startswith("zes:"))


def zes_match(payload: Dict[str, Any], data: Any, salt: Optional[str]) -> Tuple[bool, Optional[str]]:
    """
    Whether ``data`` is what the verified zes token ``payload`` was signed over, and the error when that
    cannot be told. Raises PQAuthError MISSING_SALT for a salted token without its salt.
    """
    algorithm = payload.get("zesAlg")
    if algorithm is None:
        return payload.get("sub") == "zes:" + zes_hash(data), None
    if algorithm != ZES_SALTED_ALGORITHM:
        return False, 'Unknown zes algorithm "%s" — update fipsign-sdk' % algorithm
    if not salt:
        raise PQAuthError(
            "This zes token is salted: pass the salt that zes.sign() returned, as zes.verify(token, data, salt)",
            "MISSING_SALT",
        )
    if not isinstance(salt, str) or not _ZES_SALT.fullmatch(salt):
        return False, None
    return payload.get("sub") == "zes:" + zes_hash(data, salt), None


def parse_retry_after(value: Optional[str]) -> Optional[int]:
    """Retry-After as a whole number of seconds (the only form FIPSign sends); anything else is ignored."""
    if value is None:
        return None
    text = value.strip()
    return int(text) if re.fullmatch(r"[0-9]+", text) else None


def api_error(status: int, data: Any, retry_after: Optional[int]) -> PQAuthError:
    """The error for an answer that is not a success: keeps the server's ``code`` and Retry-After."""
    body = data if isinstance(data, dict) else {}
    server_code = body.get("code")
    return PQAuthError(
        body.get("error") or f"Request failed with status {status}",
        "API_ERROR",
        status,
        server_code=server_code if isinstance(server_code, str) else None,
        retry_after=retry_after,
    )


def incomplete_answer(field: str) -> str:
    return f'The answer says success but has no "{field}": it did not come from FIPSign. Check base_url'


def checked_answer(
    status: int, ok: bool, data: Any, retry_after: Optional[int], carries: Tuple[str, ...]
) -> Dict[str, Any]:
    """
    The answer of a call, or the error it is. ``carries`` names what the caller is going to use from it: an
    answer that says success without it did not come from FIPSign (a wrong base_url, something in between).
    """
    if not ok or not isinstance(data, dict) or not data.get("success", False):
        raise api_error(status, data, retry_after)
    for field in carries:
        if data.get(field) is None:
            raise PQAuthError(incomplete_answer(field), "API_ERROR", status)
    return data


def verify_success_result(status: int, data: Dict[str, Any]) -> VerifyResult:
    """A POST /verify answer that says success is only "valid" when it says so and brings the token's data."""
    if data.get("valid") is True and isinstance(data.get("payload"), dict):
        return VerifyResult(valid=True, payload=data["payload"])
    message = data.get("error") or incomplete_answer("payload")
    return VerifyResult(valid=False, error=message, failure="unavailable")


def verify_failure_result(status: int, data: Any, retry_after: Optional[int]) -> VerifyResult:
    """
    What a failed POST /verify answer means: the token was refused, or FIPSign could not decide.

    401 with ``"valid": false`` is a token that was looked at and refused (the other 401, an invalid
    API key, has no ``valid`` field); 400 is a token object that is not well formed; 429 is a rate
    limit or an exhausted quota; anything else means FIPSign could not answer.
    """
    body = data if isinstance(data, dict) else {}
    message = body.get("error") or f"Request failed with status {status}"
    if status == 429:
        if body.get("code") == "token_quota_exhausted":
            return VerifyResult(valid=False, error=message, failure="quota_exhausted")
        return VerifyResult(valid=False, error=message, failure="rate_limited", retry_after=retry_after)
    if (status == 401 and body.get("valid") is False) or status == 400:
        return VerifyResult(valid=False, error=message, failure="rejected")
    return VerifyResult(valid=False, error=message, failure="unavailable")
