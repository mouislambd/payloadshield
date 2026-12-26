# PayloadShield

A production-style FastAPI backend that verifies webhook signatures, sanitizes
PII/secrets before persistence, and supports idempotent, replayable events.
Object creation is decoupled from the routes via the **Factory Method** pattern.

## Features

- Three sources through one registry: `github`, `bkash`, `stripe`.
- HMAC-SHA256 verification per source: `sha256=<hex>` (GitHub), plain hex
  (bKash) and Stripe's timestamped `t=<ts>,v1=<hex>` scheme with a tolerance.
- Recursive PII/secret masking: emails, MSISDN/phone/card numbers (last 4 kept),
  tokens/passwords/API keys fully redacted.
- SQLite persistence with primary-key idempotency — a duplicate `X-Event-Id` is
  reported as `duplicate_ignored` and never overwrites the original row.
- Structured JSON logs plus a persistent request/event audit trail. Only
  identifiers and fixed outcome codes are recorded; bodies, signatures and
  secrets are never logged.

## Project layout

```
payloadshield/
├── app/
│   ├── __init__.py
│   ├── main.py            # FastAPI routes + audit middleware
│   ├── config.py          # env-based settings with dev defaults
│   ├── models.py          # Pydantic v2 models
│   ├── storage.py         # SQLite EventStore + audit trail
│   ├── audit.py           # structured JSON logging + audit codes
│   └── handlers/
│       ├── __init__.py
│       ├── base.py        # declarative BaseWebhookHandler (ABC)
│       ├── creators.py    # WebhookHandlerCreator + concrete creators
│       ├── factory.py     # source -> creator registry facade
│       ├── github.py
│       ├── bkash.py
│       └── stripe.py
├── scripts/verify.ps1     # end-to-end PowerShell check
├── tests/test_webhooks.py
├── .env.example
├── requirements.txt
└── README.md
```

### Factory Method design

Routes never import a concrete handler: they call
`WebhookHandlerFactory.create(source)`, which looks the source up in a registry
of creators and delegates to `WebhookHandlerCreator.create_handler()` — the GoF
Factory Method. `BaseWebhookHandler` is the product hierarchy: it owns the
template methods (`verify_signature`, `sanitize`, `build_replay_envelope`) and
the single shared HMAC helper. Concrete handlers declare `source`,
`secret_default`, optional `signature_prefix`, `mask_rules` and replay fields;
each has a matching creator in `app/handlers/creators.py`. Only Stripe overrides
verification because its signed message includes a timestamp.

| Source | Creator | Handler | Signature in `X-Signature` |
| --- | --- | --- | --- |
| `github` | `GitHubHandlerCreator` | `GitHubWebhookHandler` | `sha256=<HMAC-SHA256 hex>` |
| `bkash` | `BkashHandlerCreator` | `BkashWebhookHandler` | plain HMAC-SHA256 hex |
| `stripe` | `StripeHandlerCreator` | `StripeWebhookHandler` | `t=<ts>,v1=<hex>` (+ tolerance) |

Adding a fourth source needs a handler, a creator and one `register_creator`
call — no routes or factory branches change:

```python
from app.handlers.base import BaseWebhookHandler
from app.handlers.creators import WebhookHandlerCreator
from app.handlers.factory import WebhookHandlerFactory

class PayPalHandler(BaseWebhookHandler):
    source = "paypal"
    secret_default = "a-strong-secret"
    replay_fields = ("id",)

class PayPalCreator(WebhookHandlerCreator):
    source = "paypal"

    def create_handler(self) -> BaseWebhookHandler:
        return PayPalHandler(self.secret)

WebhookHandlerFactory.register_creator(PayPalCreator)
```

## Setup

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # Windows: copy .env.example .env
```

Configuration (all optional during development):

| Variable | Default | Purpose |
| --- | --- | --- |
| `GITHUB_WEBHOOK_SECRET` | `dev-github-secret` | GitHub HMAC secret |
| `BKASH_WEBHOOK_SECRET` | `dev-bkash-secret` | bKash HMAC secret |
| `STRIPE_WEBHOOK_SECRET` | `dev-stripe-secret` | Stripe HMAC secret |
| `PAYLOADSHIELD_STRIPE_TOLERANCE_SECONDS` | `300` | Max Stripe signature age (0 disables) |
| `PAYLOADSHIELD_DB_PATH` | `payloadshield.db` | SQLite database path |
| `PAYLOADSHIELD_ENV` | `development` | Environment label |
| `PAYLOADSHIELD_LOG_LEVEL` | `INFO` | Structured log level |

## Run

```bash
uvicorn app.main:app --reload
```

Interactive docs: <http://127.0.0.1:8000/docs>.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Liveness check |
| `POST` | `/webhooks/{source}` | Verify, sanitize and store an event |
| `GET` | `/webhooks/{source}/{event_id}` | Fetch a stored sanitized event |
| `POST` | `/webhooks/{source}/{event_id}/replay` | Build a replay envelope |

Supported sources: `github`, `bkash`, `stripe`. Headers: `X-Signature`
(required), `X-Event-Id` (optional; falls back to `sha256(raw_body)`).
Every response carries `X-Request-Id` for correlating structured log and audit
rows.

## Audit trail & structured logging

Every request is correlated by `X-Request-Id` and recorded twice: as a JSON log
line from the `payloadshield` logger and as a row in the `webhook_audit` SQLite
table. Its columns are `request_id`, `event_id`, `source`, `action`, `status`,
`detail` and `created_at`. The `detail` column and log extras hold only fixed
outcome codes and identifiers — never raw bodies, signatures, tokens or PII.
Sanitized events themselves live in `webhook_events`, keyed by `event_id` for
idempotency.

Example log line:

```json
{"timestamp":"...","level":"INFO","logger":"payloadshield","event":"webhook.event_stored","request_id":"...","source":"github","event_id":"evt-1","status":"success","detail":"event persisted"}
```

## curl verification

```bash
# 1. health -> {"status":"ok","service":"PayloadShield"}
curl http://127.0.0.1:8000/health

BODY='{"action":"push","sender":{"email":"octocat@example.com"},"token":"ghp_secret"}'
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac dev-github-secret -hex | cut -d' ' -f2)"

# 2. valid ingest -> {"status":"processed"}
curl -X POST http://127.0.0.1:8000/webhooks/github \
  -H 'Content-Type: application/json' \
  -H "X-Signature: $SIG" \
  -H 'X-Event-Id: evt-1' \
  -d "$BODY"

# 3. same event again -> {"status":"duplicate_ignored"}, no second DB row
curl -X POST http://127.0.0.1:8000/webhooks/github \
  -H 'Content-Type: application/json' \
  -H "X-Signature: $SIG" \
  -H 'X-Event-Id: evt-1' \
  -d "$BODY"

# 4. read sanitized record, then build the replay envelope
curl http://127.0.0.1:8000/webhooks/github/evt-1
curl -X POST http://127.0.0.1:8000/webhooks/github/evt-1/replay
```

## PowerShell verification

Run the bundled helper while the server is running:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\verify.ps1
# or with overrides:
powershell -ExecutionPolicy Bypass -File .\scripts\verify.ps1 -BaseUrl http://127.0.0.1:8000 -Secret dev-github-secret
```

The equivalent inline snippet:

```powershell
$body = '{"action":"push","sender":{"email":"octocat@example.com"},"token":"ghp_secret"}'
$key = [Text.Encoding]::UTF8.GetBytes("dev-github-secret")
$hmac = [Security.Cryptography.HMACSHA256]::new($key)
$digest = -join ($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($body)) | ForEach-Object { $_.ToString("x2") })
$headers = @{ "Content-Type" = "application/json"; "X-Signature" = "sha256=$digest"; "X-Event-Id" = "evt-ps-1" }

Invoke-RestMethod http://127.0.0.1:8000/health                                            # health
Invoke-RestMethod -Method Post http://127.0.0.1:8000/webhooks/github -Headers $headers -Body $body   # processed
Invoke-RestMethod -Method Post http://127.0.0.1:8000/webhooks/github -Headers $headers -Body $body   # duplicate_ignored
Invoke-RestMethod http://127.0.0.1:8000/webhooks/github/evt-ps-1                            # sanitized record
Invoke-RestMethod -Method Post http://127.0.0.1:8000/webhooks/github/evt-ps-1/replay        # replay envelope
```

## Python example

```python
import hashlib
import hmac
import json
from fastapi.testclient import TestClient

from app.main import app

body = json.dumps(
    {"action": "push", "sender": {"email": "octocat@example.com"}},
    separators=(",", ":"),
).encode()
digest = hmac.new(b"dev-github-secret", body, hashlib.sha256).hexdigest()

with TestClient(app) as client:
    print(client.get("/health").json())
    created = client.post(
        "/webhooks/github",
        content=body,
        headers={"X-Signature": f"sha256={digest}", "X-Event-Id": "evt-1"},
    ).json()
    print(created["status"])
    print(client.get(f"/webhooks/github/{created['event_id']}").json())
```

## Tests

```bash
python -m pytest -q
```

## Threat Model and Residual Risks

### Protected by this service

- **Ingestion order (fail-closed):** the request body is size-checked (413) before the rate-limit check (429), which runs before signature/timestamp verification (401). Duplicate `(source, event_id)` is ignored, and payment callbacks (`bkash`/`nagad`-style payloads) are validated (non-empty `trx_id`, positive `amount`) and duplicates are rejected via a dedicated `transactions` table keyed by `trx_id` (primary key), so duplicate transactions cannot race past the check.
- **Signature verification:** HMAC verification is timing-safe (`hmac.compare_digest`) and per source/protocol (GitHub `sha256=`, bKash plain hex, Stripe `t=..,v1=..` with tolerance). A spoofed signature is rejected with 401 and is recorded as a failure (rate limiting).
- **Timestamp tolerance (replay window):** stale timestamps are rejected with 401.
- **Idempotency / replay protection:** duplicate `(source, event_id)` is ignored (`duplicate_ignored`), backed by an atomic `replay_nonces` ledger scoped to the timestamp tolerance window (`SecurityGuard.max_age_seconds`). Payment callbacks (`bkash`/`nagad`-style payloads) are validated (non-empty `trx_id`, positive `amount`) and duplicates are rejected via a dedicated `transactions` table keyed by `trx_id` (primary key), so duplicate transactions cannot race past the check.
- **PII/secret redaction:** every audit `detail` and every HTTP error detail passes through `app/security/redactor.py`; unhandled exceptions produce a redacted `500 {"detail":"Internal server error"}` with no stack traces. Structured log lines contain only SHA-256 hashed correlation identifiers, source names and fixed outcome codes. The private SQLite audit table retains raw correlation ids for operator lookup, never payloads, secrets or stack traces.

### Residual risks (out of scope)

- No authentication/authorization on the webhook endpoints; they are intended for internal, network-reachable callers.
- No cryptographic verification of the transport (no TLS upstream/downstream guarantees in this repo).
- Payload validation is schema-light: unknown fields are kept; only `tx_id`-style payment fields are enforced.
- SQLite is file-based with default concurrency settings; it is not a hardened production database (no WAL tuning, connection pooling limits, encryption at rest).
- Replay protection is idempotency/nonce-based within the configured tolerance window; an attacker who fully controls both the signature and a fresh `event_id`/`trx_id` can still submit a distinct new event.
- The audit trail logs identifiers (request/event ids, source) but not payloads or signatures.
