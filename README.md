# fipsign-sdk

[![PyPI](https://img.shields.io/pypi/v/fipsign-sdk)](https://pypi.org/project/fipsign-sdk/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204-blue)](https://csrc.nist.gov/pubs/fips/204/final)

Post-quantum signing for Python. Sign users, orders, documents, devices and AI agent actions with **ML-DSA** (NIST FIPS 204): ML-DSA-44, 65 (the default) or 87, chosen per project.

📖 **[Developer guide: complete examples and full reference →](https://fipsign.dev/guide)**

## Install

```bash
pip install fipsign-sdk
```

Needs Python 3.9 or newer. For async code (`AsyncPQAuth`, built on httpx):

```bash
pip install "fipsign-sdk[async]"
```

## Quick start

1. Create a free account at [app.fipsign.dev](https://app.fipsign.dev).
2. Create a project and an API key inside it. Save the key: it is shown only once.
3. Sign and verify:

```python
from fipsign import PQAuth

pq = PQAuth("pqa_your_api_key")

token = pq.sign("user_123", role="admin").token   # valid for 1 hour by default

verified = pq.verify(token)
if not verified.valid:
    raise PermissionError("invalid token")

print(verified.payload["sub"])  # "user_123"
```

## When verify() says no

`verify()` never raises. When `valid` is `False`, `failure` says why:

| `failure` | Meaning | What to do |
|---|---|---|
| `"rejected"` | The token is not acceptable (bad signature, expired, revoked, ...) | Answer 401 |
| `"rate_limited"` | Too many requests this minute. The token was not checked | Wait `retry_after` seconds and try again |
| `"quota_exhausted"` | Free tokens and packs used up. The token was not checked | Buy a pack in the dashboard |
| `"unavailable"` | FIPSign could not answer. The token was not checked | Try again; answer 503 |

`flask_middleware()` and `fastapi_middleware()` handle this for you.

## What else you can do

| To | Use | Guide |
|---|---|---|
| Verify on your own server, with no API call per token | `local_verify=True` | [Local verification](https://fipsign.dev/guide#py03b) |
| Get the token as a JWT | `sign_jwt()` | [JWTs](https://fipsign.dev/guide#py02b) |
| Revoke a token, or everything signed for one user | `revoke()`, `revoke_subject()` | [Revocation](https://fipsign.dev/guide#py04) |
| Protect your Flask or FastAPI routes | `flask_middleware()`, `fastapi_middleware()` | [Middleware](https://fipsign.dev/guide#py05) |
| Use it from async code | `AsyncPQAuth` | [Async client](https://fipsign.dev/guide#py06) |
| Give an AI agent limited, revocable permissions with a budget | `mandate.*` | [Mandate](https://fipsign.dev/guide#py13) |
| Run your own CA and recognize devices by their certificate | `ca.*` | [Certificates](https://fipsign.dev/guide#py11) |
| Sign data without sending it | `zes.*` | [ZES](https://fipsign.dev/guide#py12) |
| Seal documents, batches of records and software updates | `seal.*`, `verify_seal()` | [Seals](https://fipsign.dev/guide#py14) |
| Be told of refusals, revocations and a low balance | `verify_webhook()` | [Webhooks](https://fipsign.dev/guide#py08) |

Also: [error handling](https://fipsign.dev/guide#py09) and [client options](https://fipsign.dev/guide#py10).

Looking for a whole use case (login, service to service, device commands, spending limits for an agent)? [Pick your task](https://fipsign.dev/guide#start-pick).

## Good to know

- With `local_verify=True`, add `check_revocations=True` so that revoked tokens stop passing; without it they pass until they expire.
- If `mandate.verify()` answers `failure == "outcome_unknown"`, do not act: repeat the call with the same `idempotency_key`.
- A `zes` token is proof about data, not a login. The middlewares refuse it; if you check logins with `verify()` yourself, refuse payloads with `zes: True` or a `sub` starting with `zes:`. Keep the `salt`: you need it to verify.
- `verify()` does not check `aud`. If you use it, compare `payload["aud"]` yourself.

## Links

- [Developer guide](https://fipsign.dev/guide)
- [Dashboard](https://app.fipsign.dev)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
