# Public API and webhooks (CE)

The public contract is `/v1/public/*`. It is read only and bound to the organization and default entity of the admin who created the key. Existing `/v1/*` browser endpoints retain session authentication. Machine keys cannot call them. The OpenAPI 3.1 description is in [`openapi.json`](openapi.json).

## API keys

An admin creates a key with the existing signed in session:

```bash
curl -X POST http://localhost:3000/v1/api-keys \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${SESSION_JWT}" \
  -d '{"name":"reporting","scopes":["controls:read","findings:read"],"expires_at":"2027-06-01T00:00:00Z"}'
```

The response contains `key` once. Store it outside source control. Subsequent list calls return only its ID, name, scopes, expiry, revocation time and creation time. Revoke it with `DELETE /v1/api-keys/{id}`. Revocation applies to the next request authorization check; an already authorized request can finish. Key creation, revocation and successful scoped use enter the immutable audit log. Invalid guesses do not create audit records.

Send the credential in `X-Sampati-Api-Key`. For example:

```bash
curl 'http://localhost:3000/v1/public/findings?status=fail&limit=50&offset=0' \
  -H "X-Sampati-Api-Key: ${SAMPATI_API_KEY}"
```

The four scopes are `controls:read`, `findings:read`, `evidence:read` and `posture:read`. Each public route requires its matching scope. List filters run in SQL before pagination. Lists use deterministic ordering, default to 50 rows, cap at 100, and accept an offset from 0 through 100000. Control lookup uses the stable row `id`, since a human readable control ID can recur across framework versions. Findings do not embed evidence records. Public evidence contains metadata and hashes, without raw plugin output or uploaded document bytes. `GET /v1/public/posture` uses the engine's current posture calculation; `/history` reads daily snapshots with a maximum 366 day window.

The complete key has 256 random secret bits. Only a keyed digest is stored. Set a stable, independent `SAMPATI_API_KEY_DIGEST_SECRET` (at least 32 characters) on every instance that shares the database. It is required in staging and production. Development generates an ephemeral value when it is unset, so keys issued in that mode will not survive a restart. Rotating `SAMPATI_JWT_SECRET` does not affect API keys; changing the digest secret invalidates them. API keys are absent from the demo workspace and cannot administer users, plugins, keys or webhooks.

## Subscriptions and delivery

Create a subscription as an admin:

```bash
curl -X POST http://localhost:3000/v1/webhooks \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${SESSION_JWT}" \
  -d '{"destination_url":"https://receiver.example.net/sampati","events":["finding.created","evidence.collected","posture.changed","collection.failed"]}'
```

The signing secret is returned once and stored in Sampati's existing encrypted secret table. A subscription's destination and event selection cannot be edited. Create a replacement and disable the old subscription with `DELETE /v1/webhooks/{id}`. This prevents queued historical events from moving to a different endpoint. An already running request may finish after disablement.

An event is recorded only when an enabled subscription wants that event type; with no matching subscriber nothing is stored. `collection.failed` fires when a background collection still fails after its retries (payload: job ID, instance ID, attempts and a truncated error), so a broken connector alerts instead of vanishing. An event is created only when its domain row commits. `finding.created` includes any newly inserted finding status, including pass and unknown; reevaluation of an existing finding does not create it again. `evidence.collected` describes a persisted collected record, including its collection status. Manual evidence submissions do not claim to be automated collection. `posture.changed` describes framework counts and score after a changed snapshot, or `removed: 1` when a framework leaves the current catalog. The payload excludes raw evidence, documents, secrets and plugin output.

Each delivery uses the same event ID and historical payload on retries. The receiver should deduplicate by `id`. Delivery is **at least once**: a crash after the receiver processes a request and before Sampati saves the response can cause a repeat. The worker tries at most five times, with delays of 10, 20, 40 and 80 seconds by default. Numeric or HTTP date `Retry-After` hints are accepted up to 3600 for temporary HTTP failures. Transport failures, 408, 409, 425, 429 and 5xx retry; other non-2xx statuses end delivery. Redirects are never followed. Leases recover abandoned work after 30 seconds, including work interrupted by process shutdown. Terminal delivery records and attempts are retained for 30 days; pending work remains. Inspect the latest 100 deliveries at `GET /v1/webhooks/{id}/deliveries` and each attempt at `GET /v1/webhook-deliveries/{id}/attempts`.

HTTPS is required by default. Registration and each delivery resolve DNS and reject disallowed addresses. Delivery connects to the validated address with TLS hostname verification, no proxy and no redirects. An operator may explicitly set `SAMPATI_WEBHOOK_ALLOW_PRIVATE=true` for private network HTTPS destinations. Link local, unspecified and multicast addresses remain blocked. `SAMPATI_WEBHOOK_ALLOW_LOCAL_HTTP=true` permits loopback HTTP only for local development. Keep these variables unset on an internet facing installation. Requests have a 3 second connection and 10 second total timeout; response bodies are not stored.

## Verify the signature

Headers are `X-Sampati-Event-Id`, `X-Sampati-Timestamp` (Unix seconds) and `X-Sampati-Signature` (`v1=` followed by lowercase hex). The HMAC SHA256 input is the exact byte sequence `v1.<timestamp>.<event-id>.` followed by the raw request body. Verify before JSON parsing, compare in constant time, reject timestamps outside a five minute window, then deduplicate the event ID.

```python
import hashlib
import hmac
import time

def verify(secret: str, headers: dict[str, str], body: bytes) -> bool:
    try:
        event_id = headers["x-sampati-event-id"]
        timestamp = int(headers["x-sampati-timestamp"])
        supplied = headers["x-sampati-signature"]
    except (KeyError, ValueError):
        return False
    if abs(time.time() - timestamp) > 300:
        return False
    prefix = f"v1.{timestamp}.{event_id}.".encode("ascii")
    expected = "v1=" + hmac.new(secret.encode(), prefix + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, supplied)
```

Deterministic vector: secret `test-secret`, event ID `evt-1`, timestamp `1700000000`, body bytes below. The expected signature is `v1=5caebab082b004f287abd58f67f1ccf25ec6a533c47c97effddc86ce082187d0`. Use the HMAC calculation separately when testing this historical timestamp, since the live verifier rejects it as expired.

```json
{"id":"evt-1","type":"finding.created","created_at":"2023-11-14T22:13:20Z","data":{"finding_id":"f1"}}
```

Sampati supplies evidence and readiness information. These API responses and notifications do not assert legal compliance or certification.
