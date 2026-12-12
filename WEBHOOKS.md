# Tymeline webhooks

Webhooks are the event mechanism: the server pushes signed event notifications to subscriber URLs
instead of clients polling. Polling surfaces remain available. This document is the implementer's contract for both
sides: managing subscriptions and receiving deliveries.

## Subscriptions

Create, inspect and delete subscriptions over REST (or the SDK
helpers, which mirror it):

```
POST  /v1/webhooks                  create (201, secret shown once)
GET  /v1/webhooks?project_id=&active=        list visible subscriptions
GET  /v1/webhooks/{id}                fetch one
PATCH /v1/webhooks/{id}                update url/events/active/…
DELETE /v1/webhooks/{id}                delete
POST  /v1/webhooks/{id}/rotate-secret         rotate secret (shown once)
GET  /v1/webhooks/{id}/deliveries?status=&cursor=  delivery log
POST  /v1/webhooks/{id}/deliveries/{delivery_id}/redeliver
GET  /v1/webhooks/event-types            event catalogue + aliases
```

- **Who may create**: human principals with `write` scope on the
 subscription's project; vault-wide subscriptions (no
 `project_id`) require a human admin (`promote` scope). Agents
 cannot create subscriptions. Reads require `read` scope on the
 project; update/delete/rotate/redeliver require the creator or a
 human admin.
- **Secret**: generated server-side (`whsec_…`), returned exactly
 once in the create/rotate response. Store it in your secret
 manager immediately — it cannot be retrieved again. It is stored
 only as AES-256-GCM ciphertext in the derived store, never in
 vault Markdown, and never logged.
- **Rotation**: `rotate-secret` issues a new secret and keeps the
 old one verifying for a grace window (default 24 h, the
 key-overlap pattern). During the window, deliveries carry two
 `v1` signature values; accept a delivery when any `v1` matches.
 Rotate your stored secret within the window.
- **URL rules (SSRF guard)**: `http`/`https` only, no embedded
 credentials or fragments. The host must resolve exclusively to
 public addresses — private, loopback, link-local, multicast,
 reserved and shared-address-space targets are rejected at
 creation and re-checked before every delivery attempt. The
 `allow_private: true` flag exists for local development only and
 is refused on hosted vaults. Redirects are never followed: point
 the subscription at the final URL.

## Events

| Event | Fires when |
|---|---|
| `record.created` | A record is acknowledged through any door (REST, MCP, SDK, local). |
| `promotion.proposed` | A promotion enters the approval queue. |
| `promotion.approved` | A human approves a promotion. |
| `promotion.rejected` | A human rejects a promotion. |
| `verification.failed` | Verification finds a mismatch or a broken audit chain. |
| `session.ended` | A session ends cleanly, or is closed as orphaned with a partial handover (`data.orphaned: true`). |
| `record.superseded` | A new record supersedes existing records (additive). |
| `handover.created` | A session handover record is written (additive). |
| `session.orphaned` | A session is marked orphaned; the partial handover and `session.ended` follow (additive). |
| `graph.edge_promoted` | An inferred graph edge is promoted into Markdown by human approval (additive). |

Aliases accepted at subscription creation and canonicalised:
`approval.pending` → `promotion.proposed`; `approval.decided` →
`promotion.approved` + `promotion.rejected`; `vault.verify_failed`
→ `verification.failed`.

Project-scoped subscriptions receive events for their project
(promotion events match on any source project). Vault-wide
subscriptions receive everything. Events are recorded only when a
subscription matches at emission time — there is no historical
replay for subscriptions created later.

## Delivery format

Each attempt is an HTTP POST with a JSON body:

```json
{
 "event_id": "EVT-01J…",
 "type": "record.created",
 "timestamp": "2026-12-07T16:00:00Z",
 "project_id": "demo",
 "data": {"tymeline_id": "TYM-01J…", "path": "Projects/demo/Timeline/…",
      "project_id": "demo", "type": "timeline_event", "…": "…"}
}
```

Payloads carry ids and minimal routing fields — never record
bodies. Fetch the record through the API when you need its
content. Headers:

| Header | Value |
|---|---|
| `X-Tymeline-Event` | Event type (e.g. `record.created`). |
| `X-Tymeline-Event-Id` | The stable event id (also in the body). |
| `X-Tymeline-Delivery` | Per-delivery id (`DLV-…`); retries of one delivery share it, a redelivery gets a new one. |
| `X-Tymeline-Signature` | `t=<unix>,v1=<hex>` (see below). |
| `Content-Type` | `application/json`. |

## Verifying deliveries (receiver guidance)

1. Read the **raw request body bytes** before any JSON parsing or
  re-serialisation — the signature covers the exact bytes.
2. Parse `t` and every `v1` from `X-Tymeline-Signature`.
3. Reject when `|now − t| > 300` seconds (the 5-minute replay
  window). Keep your clock synchronised (NTP).
4. Compute `HMAC-SHA256(secret, "<t>.<body>")` and compare against
  each `v1` with a **constant-time** comparison; accept on any
  match (rotation grace sends two `v1` values).
5. Deduplicate on `event_id`: delivery is at-least-once, and the
  same event may arrive more than once (retries, redeliveries).
  Process each `event_id` at most once; acknowledge duplicates
  with 2xx.
6. Respond 2xx quickly once the event is durably accepted on your
  side; do slow work asynchronously. Non-2xx responses trigger
  the retry schedule below. Return **410 Gone** to have the
  subscription deactivated (endpoint permanently retired).

Both SDKs implement steps 2–4:
`verify_webhook_signature` (Python) / `verifyWebhookSignature`
(TypeScript), plus typed payload parsing (`parse_webhook_event` /
`parseWebhookEvent`).

## Retries, dead-lettering, ordering

- Attempts: the initial attempt plus retries after **1 m, 5 m,
 30 m, 2 h, 6 h** (±20% jitter) — 6 attempts maximum, then the
 delivery is dead-lettered. The schedule stays within the documented
 "minutes to hours, capped at 24 hours".
- Retryable: network errors, timeouts (10 s per attempt), DNS
 failures, 408, 429, 5xx. Immediate dead-letter: other 4xx,
 redirects (never followed), SSRF blocks. 410 also deactivates
 the subscription.
- Every attempt is recorded in the delivery log
 (`GET /v1/webhooks/{id}/deliveries`: attempt number, time,
 status code, latency, error) and appended to the vault audit
 log, so missing deliveries are diagnosable.
- Dead (or delivered) deliveries can be replayed with
 `POST /v1/webhooks/{id}/deliveries/{delivery_id}/redeliver`:
 a fresh delivery of the same `event_id`, attempt count reset.
- Ordering is best-effort per subscription: attempts are made in
 event order, but a retrying delivery does not block later
 events. Receivers must not assume ordering — use `event_id`
 deduplication and the record timestamps in payloads.

## Configuration

Server operators may tune delivery via `tymeline.yaml`:

```yaml
webhooks:
 retry_delays_seconds: [60, 300, 1800, 7200, 21600]
 max_attempts: 6
 timeout_seconds: 10
 jitter: 0.2
```

Defaults are as documented above. Response bodies are read up to
64 KB and discarded; they are never stored or logged.
