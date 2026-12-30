# fipsign-sdk

[![PyPI](https://img.shields.io/pypi/v/fipsign-sdk)](https://pypi.org/project/fipsign-sdk/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204-blue)](https://csrc.nist.gov/pubs/fips/204/final)

Post-quantum signing SDK for Python. Signs and verifies any payload with **ML-DSA** (NIST FIPS 204) — ML-DSA-44, 65 (the default) or 87, chosen per project — resistant to Shor's algorithm, standardized by NIST in August 2024.

**Not just for auth.** Sign users, orders, documents, devices, AI agents, events — any entity that needs a tamper-proof, quantum-resistant signature.

📖 **[Full documentation, API reference, and guides →](https://fipsign.dev/guide)**

---

## Install

```bash
pip install fipsign-sdk
```

For async support (httpx-based):

```bash
pip install fipsign-sdk[async]
```

---

## Quick start

1. Create a free account at [app.fipsign.dev](https://app.fipsign.dev).
2. In the dashboard, create a project, then create an API key inside it. Save the key — it won't be shown again.
3. Use it:

```python
from fipsign import PQAuth

pq = PQAuth("pqa_your_api_key")

result = pq.sign("user_123", role="admin")
token  = result.token

verified = pq.verify(token)
if not verified.valid:
    raise PermissionError("invalid token")

print(verified.payload["sub"])  # "user_123"
```

That's signing and verifying. The SDK also covers async usage (`AsyncPQAuth`), Flask/FastAPI middleware, offline (in-memory) verification, revocation, webhooks, and a full Certificate Authority module (PQCert + X.509) for issuing post-quantum certificates to devices and services — all in the [developer guide](https://fipsign.dev/guide).

---

## Mandate — authorization for AI agents

Give an agent a bounded, revocable credential: which actions it may perform, how much it may spend, and until when. Check every action with one call, and suspend or revoke the mandate at any time.

```python
result = pq.mandate.emit(
    agent_id="agent-reporting-v2",
    issued_by="user@empresa.com",
    scope=["read:crm", "send_reply"],
    budget_total=1000,
    expires_in_seconds=28800,
    bearer=True,            # no agent key: whoever holds the token can use it
)

check = pq.mandate.verify(result.mandate.token, "send_reply", 1)
if check.result != "granted":
    raise PermissionError(check.reason)
```

`emit()` takes either the agent's public key (`agent_public_key=`) or `bearer=True`. With the key, the agent signs every call with its private key (`generate_agent_key_pair()` and `sign_agent_call()`), so a copied token is useless on its own. Details in the [Mandate section of the guide](https://fipsign.dev/guide#py13).

### What a mandate can spend

The budget is in your own unit: money, e-mails, records.

```python
m = pq.mandate.emit(
    agent_id="payer", issued_by="finance@acme.com", scope=["pay", "email"], expires_in_seconds=3600,
    unit="USDC", decimals=6,            # with decimals, every amount is a string (never a float)
    budget_total="500",                 # None: no limit · "0": nothing
    limits={
        "pay":   {"maxPerCall": "100", "maxTotal": "400", "maxCalls": 20},
        "email": {"cost": "0", "maxCalls": 50},   # fixed cost: the caller cannot choose it
    },
    bearer=True,
).mandate

check = pq.mandate.verify(
    m.token, "pay", "12.5",
    resource="invoice-4821",            # what it acts on: kept in the log and searchable
    idempotency_key="invoice-4821",     # sending it again spends nothing more
)
check.budgetRemaining        # '487.5'
check.actionCallsRemaining   # 19
check.authorizationSeq       # what void() takes
check.mandateId              # which mandate this was; also check.agentId and check.issuedBy (0.31.0)

# The payment failed: give the budget and the call back (an "Executor" or full-access key, never the agent's).
pq.mandate.void(check.mandateId, idempotency_key="invoice-4821")

# An agent was compromised, or somebody left: end all their mandates at once.
pq.mandate.revoke_all(agent_id="payer", reason="key leaked")    # or issued_by=
```

Three keys of the same project, one per job (the permissions are chosen in the dashboard when the key is created): **Full access** for the backend that issues and manages mandates, **Executor** for the service that does what the agent asks (`mandate.verify()`, `mandate.void()`, and the public keys that check receipts), and **Agent** for the agent itself (`mandate.verify()` only).

Without `decimals` amounts are ints (`budget_total=100`, cost `1`). `narrow()` only ever lowers: `narrow(m.id, ["pay"])` or `narrow(m.id, budget_total="100", limits={"pay": {"maxPerCall": "10"}})`. `list()` and `list_all()` take `agent_id`, `issued_by` and `status` (`"active"`, `"suspended"`, `"revoked"` or `"expired"`): `list_all(status="active")` is what your agents can do right now. A mandate whose time is over reads as `status == "expired"`.

**Changed in 0.22.0.** `budget_total=0` is now a budget of nothing (use `None` for no limit), and `budgetRemaining` is `None` when there is no limit.

### When mandate.verify() says no

`mandate.verify()` never raises either. When `result` is `"denied"`, `failure` says whether FIPSign decided or the answer never arrived:

| `failure` | Meaning | Anything consumed? | What to do |
|---|---|---|---|
| `"rejected"` | FIPSign refused the call; `reason` says why (scope, budget, expired, revoked, suspended, agent signature, ...) | No | Do not act |
| `"rate_limited"` | Too many requests in the current minute, for the API key or for this mandate | No | Wait `retry_after` seconds and try again |
| `"quota_exhausted"` | Free tokens and packs used up | No | Buy a pack from the dashboard |
| `"unavailable"` | FIPSign answered but could not check the call (an invalid API key, or `code == "idempotency_in_progress"`) | No | Do not act; fix the cause, or try again in a moment |
| `"outcome_unknown"` | No usable answer (timeout, network, server error). The call may have been granted and charged | Maybe | Do not act on it; repeat it with the same `idempotency_key` (below) |

```python
def call():
    return pq.mandate.verify(token, "send_email", 1, idempotency_key=f"email-{message_id}")

check = call()
if check.failure == "outcome_unknown":
    check = call()          # same key: applied once, whatever happened before
if check.result == "granted":
    send_email()
```

With `agent_signature`, repeat it with the same signature while it has not expired, or sign the same call again: the key is what identifies the operation. The SDK never repeats a call by itself.

---

### Who can use a mandate

`emit()` takes either `agent_public_key` or `bearer=True`; with neither, or both, it is refused and nothing is charged.

With `agent_public_key` the mandate is only granted to whoever holds the agent's private key. With `bearer=True` it is granted to anyone who holds the token and an API key of your project, and a signature sent along is not checked. A service that must only act for an agent that proved who it is says so, whoever issued the mandate:

```python
check = pq.mandate.verify(token, "pay", "12.5",
                          agent_signature=signature,     # from sign_agent_call(), made by the agent
                          require_agent_signature=True)
```

A bearer mandate is then denied with `mandate_has_no_agent_key` and nothing is spent, and a granted answer carries `agentSignatureVerified`. Set it in the service that runs the action, never from what the caller sends.

**Changed with 0.30.0.** A mandate without `agent_public_key` has to say `bearer=True`. FIPSign itself requires it and earlier versions of this SDK cannot send it, so upgrade to issue a bearer mandate.

## When verify() says no

`verify()` never raises. When `valid` is `False`, `failure` says why:

| `failure` | Meaning | What to do |
|---|---|---|
| `"rejected"` | The token is not acceptable (bad signature, expired, revoked, ...) | Answer 401 |
| `"rate_limited"` | Too many requests in the current minute. The token was not checked | Wait `retry_after` seconds and try again |
| `"quota_exhausted"` | Free tokens and packs used up. The token was not checked | Buy a pack from the dashboard |
| `"unavailable"` | FIPSign could not answer (timeout, network, server error, invalid API key). The token was not checked | Try again; answer 503 |

```python
verified = pq.verify(token)
if not verified.valid and verified.failure == "rejected":
    raise PermissionError("invalid token")                    # the token is bad
if not verified.valid:
    raise RuntimeError("could not check the token, try again")  # not the token's fault
```

`flask_middleware()` and `fastapi_middleware()` do this for you: 401 for a refused token, 503 (with `Retry-After` when known) for the rest.

## Verify on your own server

By default `verify()` is a call to FIPSign, which costs a token. With `local_verify=True` the token is checked on your machine with the project's public keys: no call and no cost per token. The answer is the same `VerifyResult`, and `flask_middleware()` / `fastapi_middleware()` work unchanged.

```python
pq = PQAuth(
    "pqa_your_api_key",            # a "Verify only" key is enough for a server that only checks tokens
    local_verify=True,
    project_id="proj_your_project_id",
    check_revocations=True,        # refuse what was revoked with revoke() and revoke_subject()
)
pq.preload_public_key()            # optional: load keys and list at start-up
```

- The public keys are renewed every 5 minutes and are never used more than 1 hour after the last successful fetch.
- With `check_revocations=True` the SDK keeps your project's revocation list and renews it every minute (free): a revocation takes effect within about a minute, and at once for what this client revokes. **Without it, a revoked token keeps passing until it expires.**
- If the list cannot be renewed, the one you have is used for up to 1 hour (`max_revocation_age_seconds`); after that `verify()` answers `failure="unavailable"`.
- Keep one client for the whole process: the keys and the list live in it. A program that starts for each request loads them every time.
- Mandates are never checked this way: `mandate.verify()` always asks FIPSign.
- Available since 0.30.0, also in `AsyncPQAuth`.

## Tokens as JWTs

`sign_jwt()` is `sign()` with the token written as a JWT (RFC 7515, with the ML-DSA names of RFC 9964), for software that expects one. It costs the same.

```python
result = pq.sign_jwt("user_123", aud="billing-api")   # result.token is a str

pq.verify(result.token)
pq.revoke(result.token, "logged out")
# flask_middleware() and fastapi_middleware() read "Authorization: Bearer <token>"
```

- FIPSign sets `iss`, `jti`, `iat` and `exp`; sending one of them, or `nbf`, is refused.
- `verify()` does not check `aud`. If you use it, compare `payload["aud"]` yourself.
- Mandates are never JWTs.

**Verifying without this SDK.** Publish the project's public keys from the dashboard; anyone can then check its JWTs with a JOSE library that knows ML-DSA (`jwcrypto`; `PyJWT` does not yet):

```python
import json, requests
from jwcrypto import jwk, jwt

issuer = "https://api.fipsign.dev/projects/proj_your_project_id"
keys = jwk.JWKSet.from_json(requests.get(f"{issuer}/.well-known/jwks.json", timeout=10).text)
checked = jwt.JWT(jwt=token, key=keys, algs=["ML-DSA-65"],
                  check_claims={"iss": issuer, "aud": "billing-api", "exp": None})
claims = json.loads(checked.claims)
```

Use your project's algorithm in `algs`. Whoever verifies this way does not learn about revoked tokens (the SDK does, with `check_revocations=True`), and after an emergency rotation accepts the old ones until it refreshes its copy of the keys.

---

## Prove what an agent was allowed to do

FIPSign keeps a log of everything that happens to a mandate (emitted, each call it granted, denied or gave back, narrowed, suspended, resumed, revoked) and signs it. Pass your own id as `correlation_id` (a ticket, a request id) to find an event later, and ask for a **receipt** on the calls you may have to prove:

```python
result = pq.mandate.emit(..., correlation_id="ticket-4821")                                   # result.receipt
check  = pq.mandate.verify(token, "send_reply", 1, receipt=True, correlation_id="req-77")     # check.receipt
done   = pq.mandate.revoke(result.mandate.id, correlation_id="ticket-4822")                   # done.receipt
```

`emit()` and the changes (`narrow`, `suspend`, `resume`, `revoke`) always return a receipt; `verify()` returns one when you pass `receipt=True`, granted or denied. Keep it next to your own record (`json.dumps(result.receipt.to_dict())`). It is FIPSign's signature over that event and over everything the log held before it, so the history cannot be rewritten later without the receipt showing it. Check it on your own machine, with no network:

```python
from fipsign import public_key_fingerprint, verify_mandate_receipt

# Once, the day you integrate. `public_key` is the answer of:  curl -H "X-API-Key: pqa_your_api_key" https://api.fipsign.dev/public-key
# Save it (or just its fingerprint):
fingerprint = public_key_fingerprint(public_key)

# Any day later:
check = verify_mandate_receipt(receipt, public_key=public_key)
if not check.valid:
    print(check.problems)
```

A project that rotated its keys has more than one: a receipt is checked with the key that made it. Pin the fingerprint you saved and let `mandate.public_keys()` (every key the project has had, the retired ones too) supply the keys; a key is accepted only if its own fingerprint is the one you pinned:

```python
keys = pq.mandate.public_keys().keys
check = verify_mandate_receipt(receipt, pin_fingerprint=fingerprint, keys=keys)
```

An emergency rotation (dashboard, for a leaked API key) is different from a routine one. A mandate it cut reads as `status == "revoked"` with `keyRevoked == True`, and the key it stopped accepting has `revokedAt` set in `public_keys()`.

Read the log, one mandate or the whole project:

```python
for e in pq.mandate.events_all(mandate_id):
    print(e.seq, e.type, json.loads(e.body))
page = pq.mandate.query_events(correlation_id="ticket-4821")      # also: type, action, resource, key_id, trace_id, from_, to
for e in pq.mandate.query_events_all(type="verify_denied"):
    print(e.mandateId, e.at)
```

Export the whole log of a mandate and check it, with no network:

```python
from fipsign import verify_mandate_export

pages = pq.mandate.export_all(mandate_id)
check = verify_mandate_export(pages, pin_fingerprint=fingerprint)   # or public_key=public_key
print(check.valid, check.complete, check.problems)
```

**Pass the receipts you kept.** An export is checked against itself and FIPSign's signatures, so a history rewritten and signed again would pass. Your receipts are what shows it: each one is checked and compared with the log (version 0.28.0 or later).

```python
check = verify_mandate_export(pages, pin_fingerprint=fingerprint, receipts=saved_receipts)
print(check.valid, check.receiptsMatched, check.problems)
```

| Field | Meaning |
|---|---|
| `valid` | Every event follows the one before it and is what it says it is, and every signature that is in the export verifies. `problems` lists what does not |
| `receiptsMatched` | How many of the `receipts` you passed are good and are in the log as they say. A receipt the log does not hold makes `valid` false; one that is older than the export, or later than the pages you passed, is listed in `notes` as not compared |
| `complete` | The log starts at event 1 and ends in a checkpoint that seals everything before it. A log that is `valid` but not `complete` has events at its end that only the signed head (or a receipt you hold) protects |
| `keyTrust` | `"pinned"`: the key was fixed by you (`public_key` or `pin_fingerprint`). `"fipsign"`: you gave neither, so the keys came from FIPSign (`mandate.verify_receipt()` and `mandate.verify_export()` only): that detects a log that was altered, but not a key that FIPSign itself replaced |

The receipt of `revoke_all()` is checked the same way, with `verify_mandate_revocation()` or `mandate.verify_revocation()`.

`verify_mandate_receipt()` and `verify_mandate_export()` never raise and need no API key. `AsyncPQAuth` has the same calls (`await` them; use `async for` with `events_all()`, `query_events_all()`). A signature proves what FIPSign recorded and when; it does not prove that your service made the request. Events are kept for 365 days.

## Recognize a device by its certificate

Your CA issues each device a certificate. When the device connects, `ca.authenticate()` answers in one call whether it is who it says: the certificate is from your CA and in date, whoever sends it holds its private key, and it has not been revoked.

```python
from fipsign import PQAuth, create_challenge, sign_challenge, generate_key_pair

# Once, when the device is set up. The private key stays on the device.
keys = generate_key_pair()                            # generate_key_pair("ML-DSA-87") for an ML-DSA-87 CA
issued = pq.ca.issue(subject="door-17", public_key=keys.publicKey, expires_in_seconds=365 * 24 * 3600)
roots = pq.ca.get_root().acceptedRoots                # keep them with your service

# Each time the device connects.
challenge = create_challenge()                        # service: send it to the device, accept it once
signature = sign_challenge(certificate=issued.certificate, secret_key=keys.secretKey,
                           challenge=challenge, audience="doors.example.com")    # device

who = pq.ca.authenticate(certificate=issued.certificate, signature=signature, challenge=challenge,
                         audience="doors.example.com", root_certificate=roots)   # service
if not who.valid:
    raise PermissionError(who.code)                   # INVALID_CERT, CERT_REVOKED, INVALID_SIGNATURE...
print(who.subject, who.certId)                        # door-17
```

- **The roots** are what you trust: keep them in the configuration of your service instead of asking for them on each connection. `root_certificate` takes one root or a list.
- **`challenge`** is yours to keep: make a new one for each attempt, expire it after a short time and never accept it twice. Without that, a copied answer works again.
- **`audience`** is the name of your service. It stops another service from passing on to you the answer a device gave to it.
- **Revocation** is checked against the signed list of the CA that issued the certificate. The SDK downloads it and keeps it for 5 minutes, so a revocation takes effect within that time. If the list cannot be obtained, or is older than `max_crl_age_seconds` (one hour by default), the answer is a refusal. Without a connection, pass the list you downloaded as `crl`.
- `sign_challenge()` and the certificate check work offline, with PQCert and X.509 certificates, ML-DSA-65 and ML-DSA-87, and between the Python and JavaScript SDKs. `sign_challenge()` signs with the 32-byte seed that `generate_key_pair()` returns, the same form the JavaScript SDK returns.
- With `AsyncPQAuth`, `await pq.ca.authenticate(...)` and `await pq.ca.get_root()`.

`ca.verify_cert()` and `ca.verify_x509_cert()` check the certificate only: they also say who it belongs to (`subject`, `certId`), but a certificate is public, so it does not prove who is sending it.

## Replace your CA

You replace a CA from the dashboard, and choose what becomes of the one before:

- **Retired** (a normal change): its certificates stay valid and can still be revoked. Add the new root to your service and keep the old one while devices get new certificates: `root_certificate=[new_root, old_root]`.
- **Compromised** (its private key may be in other hands): none of its certificates are accepted. `ca.authenticate()` answers `CA_COMPROMISED` for them, within 5 minutes. Remove that root from your service.

The verifying side needs version 0.26.0 or later for this: earlier ones only look at the list of the CA that issues today.

## Check the revocation list of your CA

`ca.get_crl()` returns the certificates your CA has revoked, and the list is signed by the CA. For a CA that was replaced, ask for its own list with `ca.get_crl(key_id=...)` (the `keyId`s are in `ca.get_root().cas`). `ca.verify_crl()` checks that signature offline, so a list that was altered on the way, or that belongs to another CA, is not taken as good:

```python
revocations = pq.ca.get_crl()
check = pq.ca.verify_crl(revocations, root_cert)  # the root of your CA, from ca.get_root() (a PEM string for an X.509 CA)
if not check.valid:
    raise RuntimeError(check.error)
if pq.ca.is_cert_revoked(cert, revocations.crl):     # the certificate (PQCert or PEM) or its certId
    raise PermissionError("revoked")
```

The signature covers `generatedAt`, so an old list cannot pass as a new one, but a correctly signed old list is still valid: `check.generatedAt` tells you when it was made, and how old a list you accept is up to you. `verify_crl()` is offline, so it is a plain call with `AsyncPQAuth` too. Details: the CA chapter of the [guide](https://fipsign.dev/guide).

---

## Sign a user out everywhere

`revoke()` needs the token. `revoke_subject()` only needs the `sub`: everything signed for it until now stops passing `verify()`, and what you sign afterwards works.

```python
pq.revoke_subject("user_123", "password changed")
```

- Since 0.21.0. The key needs full access or the "Tokens" permissions.
- `verify()` against the API knows, and so does `local_verify=True` with `check_revocations=True`. Without it, and whoever checks a JWT with the published keys, keeps accepting those tokens until they expire.
- It revokes by the exact `sub`. zes proofs have their own (`zes:…`) and Mandates their own `mandate.revoke()`, so neither is touched.
- Tokens now carry `_iatms`, the instant they were issued in milliseconds, set by FIPSign.

## Sign data without sending it (zes)

`zes.sign()` hashes your data on your machine and signs only the hash. The data never reaches the API.

```python
order = {"id": "ord_881", "account": "000123456789", "amount": "1500"}

result = pq.zes.sign(order)
# Send result.token and result.salt with the order to whoever has to check it.

check = pq.zes.verify(result.token, order, result.salt)
if not check.valid or not check.dataMatches:
    raise PermissionError("invalid or altered")
```

- **The salt.** The hash is HMAC-SHA256 of the data, keyed with a random salt that is not in the token and is never sent to the API. Without it, whoever sees the token cannot find the data by trying guesses. Keep it as you keep the data: whoever needs to check the data needs the salt.
- **What is hashed.** The data as JSON, keys sorted, with the same result as the JavaScript SDK. Values JSON cannot carry (`bytes`, `set`, `datetime`) raise `TypeError`. For a file, pass a hash of the file as a string.
- **Lifetime.** A zes token is a normal token: it expires (1 hour by default, 24 hours at most) and can be revoked. To prove later that a document has not changed, seal it with `seal.create()`.
- **Not a login token.** Since 0.19.0, `flask_middleware()` and `fastapi_middleware()` answer 401 to a zes token: it is a proof about data, and whoever receives it to check that data must not get into your app with it. `verify()` does accept it, so if you check logins with `verify()` yourself, refuse a payload with `zes: True` or a `sub` starting with `zes:`.

**Upgrading from 0.16.0 or older**

- `zes.sign()` now salts by default: store the `salt` it returns and pass it to `zes.verify()`, which raises `MISSING_SALT` without it. Tokens you already have need no salt.
- Older versions cannot verify salted tokens. If one service signs and another verifies, upgrade the one that verifies first.
- `zes.sign(data, salted=False)` keeps the old plain SHA-256. Use it only for data nobody can guess.

## Seal a document (prove years later that it has not changed)

A seal says "this document, exactly so, was sealed by this project at this time". It does not expire and signs nobody in.
The document never leaves your machine: only its SHA-512 is sent. Sealing costs tokens; checking is free and needs no
account.

```python
import json, os
from pathlib import Path
from fipsign import PQAuth

pq = PQAuth(os.environ["FIPSIGN_API_KEY"])   # a full-access key, or a "Seal" key

made = pq.seal.create(Path("contract.pdf"), reference="Contract 2027-14")
Path("contract.pdf.seal.json").write_text(json.dumps(made.seal), "utf-8")   # keep the two together
```

Whoever receives the two files checks them:

```python
import json
from pathlib import Path
from fipsign import verify_seal

check = verify_seal(json.loads(Path("contract.pdf.seal.json").read_text("utf-8")), Path("contract.pdf"))
if check.valid:
    print("Sealed at", check.sealedAt, "by project", check.projectId)
elif check.failure == "rejected":
    print("Not good:", check.reason)   # document_changed, annulled, not_on_record…
else:
    print("Could not be checked:", check.error)
```

- A document is its bytes, a `pathlib.Path`, or `sha512=`. A text is not taken: it could be a file name.
- `pq.seal.list(document)`, `pq.seal.get(seal_id)` and `pq.seal.annul(seal_id)` need a full-access key. Annulling cannot be undone.
- Rotating your keys does not change seals already made.
- `verify_seal_offline(seal, document, pin_fingerprint=…)` checks without FIPSign, if you know the fingerprint of the
  project's key (`public_key_fingerprint()`). It cannot see that a seal was annulled, or that it was made with a stolen
  signing key: ask FIPSign whenever you can.
- A seal proves that the document existed, unchanged, on that date and which project sealed it. It does not say which
  person signed it, and the date comes from FIPSign's clock: it is not a qualified electronic signature or timestamp.
- With `AsyncPQAuth` the same calls are awaited: `await pq.seal.create(…)`.

## Seal many records with one seal

For data that comes in quantity, such as meter readings or log lines: one seal covers the whole batch, at the price of one
seal, and any single record can still be proved on its own, without showing the others.

```python
import json
import os
from pathlib import Path
from fipsign import PQAuth, batch_proof

pq = PQAuth(os.environ["FIPSIGN_API_KEY"])

# Each record is a str or bytes. Keep them exactly as they are: a single changed character is another record.
records = [line for line in Path("readings-10h.jsonl").read_text("utf-8").split("\n") if line]
made = pq.seal.create_batch(records, reference="Readings, 28 December 2026, 10:00")
Path("readings-10h.batch.json").write_text(json.dumps(made.batch), "utf-8")   # keep it next to the records

# Months later, somebody disputes one reading
proof = batch_proof(made.batch, records, 41)
Path("reading-41.proof.json").write_text(json.dumps(proof), "utf-8")
```

Whoever receives the proof file drops it on [fipsign.dev/seal](https://fipsign.dev/seal), or checks it in code:

```python
from fipsign import verify_proof

check = verify_proof(json.loads(Path("reading-41.proof.json").read_text("utf-8")))
if check.valid:
    print(check.record, "was sealed at", check.sealedAt, "by project", check.projectId)
```

- The `batch` carries a secret number that keeps the other records from being guessed. Hand out proofs, not the batch.
- The proof carries the record, so there is no second file to send.
- Annulling the seal of a batch annuls all its records.
- `verify_proof_offline(proof, pin_fingerprint=…)` checks without FIPSign, with the same limits as `verify_seal_offline()`.
- `AsyncPQAuth` has `await pq.seal.create_batch()` and `await pq.seal.verify_proof()`.
- A proof stays under 10 KB, also in a batch of 100,000 records.

## Check an update before installing it

A seal also tells a device that a file it downloaded, such as new firmware, is the one you released. Create a project only
for your releases, so that no key that lives on your servers or devices can seal software, and seal each version:

```python
pq.seal.create(Path("gateway-2.4.0.bin"), reference="gateway 2.4.0")   # the product, then the version
```

The device knows the ID of your release project, which product it is and when its installed version was sealed, and
installs only if all of this holds:

```python
from fipsign import verify_seal

check = verify_seal(seal, downloaded_bytes)
install = (
    check.valid                                            # unchanged, and not annulled
    and check.projectId == RELEASE_PROJECT_ID              # sealed by you, not by another FIPSign account
    and (check.reference or "").startswith("gateway ")     # made for this product, not for another of yours
    and check.sealedAt > installed_sealed_at               # never back to an older version
)
```

Annul the seal of a version you withdraw. A device that cannot reach FIPSign can use `verify_seal_offline()` with the
fingerprint of the release project's key, but then it cannot see that a version was annulled.

## Webhooks

FIPSign can tell your server what your own calls don't: an agent was refused, a mandate is running out of budget, a token or an API key was revoked, your balance is low. Add the address of your server in the [dashboard](https://app.fipsign.dev) and verify what arrives with the secret it shows:

```python
from fipsign import verify_webhook, PQAuthError

@app.post("/webhooks/fipsign")                      # Flask
def webhook():
    try:
        event = verify_webhook(request.get_data(), request.headers, WEBHOOK_SECRET)
    except PQAuthError:
        return "", 400                              # not sent by FIPSign, altered, or too old
    if event.type == "mandate.budget_low":
        warn_owner(event.data["mandateId"])
    return "", 200                                  # any 2xx; anything else is retried
```

- Pass `verify_webhook()` the body **as received**, before any JSON parsing.
- The same event can arrive more than once: use `event.id` to ignore repeats.
- `token.revoked` names a token by `tokenHash`; `token_hash(token)` computes it for a token you hold. For `kind: "subject"`, refuse every token of `data["sub"]` whose `_iatms` is not later than `data["revokedBeforeMs"]`.
- The signature follows [Standard Webhooks](https://www.standardwebhooks.com), so its libraries verify it too.
- **Upgrading from 0.23.0 or older:** `verify_webhook_signature()` is gone, and so are the `token.signed`, `token.rejected` and `limit.*` events.

## Why ML-DSA?

JWT with RS256/ES256 and standard OAuth tokens rely on ECDSA or RSA — both breakable by Shor's algorithm on a sufficiently powerful quantum computer. ML-DSA is based on lattice problems (Module-LWE / Module-SIS) with no known quantum speedup. Standardized by NIST in August 2024 as FIPS 204. Each project chooses its level — ML-DSA-44, 65 (the default) or 87 — trading signature size for security margin.

---

## Links

- 📖 [Developer guide — full API reference, error codes, webhooks, CA/X.509](https://fipsign.dev/guide)
- Dashboard: [app.fipsign.dev](https://app.fipsign.dev)
- API status: [status.fipsign.dev](https://status.fipsign.dev)
- NIST FIPS 204: [csrc.nist.gov/pubs/fips/204/final](https://csrc.nist.gov/pubs/fips/204/final)
