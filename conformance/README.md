# Tymeline conformance suite

Black-box scenarios any Tymeline client implementation — an official SDK, a
community SDK, or an agent integration — can run against a Tymeline server
to check that it behaves correctly: authentication and scope enforcement,
agent-identity binding, write/recall round-trips, idempotency, search
provenance, the human-only approval gate, handover continuity, briefing
shape, timeline pagination, vault verification, the `{code, message,
request_id}` error model, rate limiting, (for SDK adapters) secret
redaction and offline-spool replay, the identity contract (scope matrix,
key lifecycle, per-project scopes, OAuth 2.0 PKCE, session issuance), the
continuity contract (structured handovers, orphan partial handovers, the
continuity briefing), the context/briefing contract (token budgets, recall
debug), the graph contract (provenance, rebuild stability, the
inferred-edge promotion gate), the embeddings contract (hybrid search and
model reporting), and the webhook contract (signed at-least-once delivery,
backoff retries with stable event ids, dead-lettering and redelivery, the
SSRF guard, and secret hygiene).

## Certification status — read this first

This suite is public, and passing it confers **no** "Tymeline-compatible"
certification mark. A green run is evidence that a client behaves
correctly against the scenarios below; it is not a certification, an
endorsement, or a licence to use Tymeline branding.

## Running it

Requirements: Python 3.11+ with `httpx`; for the Python adapter,
`pip install tymeline-sdk`; for the TypeScript adapter, Node with
`npm install @tymeline/sdk` in this repository's root.

### Primary path: against a running server

Start a Tymeline server on a throwaway vault, provision an agent key, a
second agent key, a read-only key and a human key for a project, then:

```bash
python conformance/run_conformance.py \
 --base-url http://127.0.0.1:8765 \
 --agent-key tym_… --agent-b-key tym_… \
 --readonly-key tym_… --human-key tym_… --project conformance
```

Some scenarios need spawn-mode control and are skipped with the reason
stated: C13 (needs a low-rate-limit server), C16/C19/C20/C21 (hosted
vault, second project, OAuth provisioning), C24 (orphan threshold), and
C34–C36 unless the server accepts `allow_private` webhook subscriptions
and can reach the runner host.

### Spawn mode: full suite from a server checkout

With an explicit Tymeline server checkout, the runner provisions
throwaway local and hosted vaults, registers the conformance principals
plus an OAuth client and human user, and spawns the servers itself
(including a rate-limited instance for C13 and an MCP HTTP instance for
the credential probes):

```bash
python conformance/run_conformance.py --server-checkout /path/to/tymeline-server
```

Spawn mode is never assumed: with neither `--base-url` nor
`--server-checkout`, the runner exits with an explanation.

Adapters: `raw` (plain REST, the reference behaviour), `python`
(installed `tymeline-sdk`), `typescript` (installed `@tymeline/sdk`).
Select with `--adapters raw,python,typescript`. The runner writes a
dated JSON report (default `conformance/conformance-report.json`,
including `generated_at` and the run `mode`) and exits non-zero if any
scenario fails.

## Scenarios

| ID | Scenario |
|---|---|
| C01 | Missing/forged API key → 401 with the error model (negative control) |
| C02 | Read-only key cannot write (403) |
| C03 | `agent_id` must match the key principal — no spoofed authorship (403) |
| C04 | Write/recall round-trip: sections identical, `content_sha256` + path provenance |
| C05 | Idempotency: same key twice → one record, second ack marked duplicate |
| C06 | Search hits carry path + provenance |
| C07 | Approval gate: agent approve → 403; human approve → 200 |
| C08 | Handover continuity: agent B's briefing contains agent A's outstanding action |
| C09 | Briefing shape: decisions, outstanding, blockers, staleness, recommendation |
| C10 | `POST /v1/verify` reports ok |
| C11 | Validation failures → 422 with the error model |
| C12 | Timeline cursor pagination: pages disjoint, cursor advances |
| C13 | Rate limiting: 429 with `RateLimit-*` headers + error model |
| C14 | SDK redaction: secret-shaped content never reaches the vault |
| C15 | SDK offline spool: spooled write replays exactly once on reconnect |
| C16 | Scope matrix: registry/key admin is human-only; promote issuance to an agent → 403; local write keys propose by default, hosted write keys need an explicit promote-propose grant |
| C17 | Key rotation: old key works during the grace window, → 401 after; new key works throughout |
| C18 | Revocation immediacy: deleted key → 401 within 1s on REST and MCP HTTP |
| C19 | Per-project scopes: a project-A key cannot read, write, recall or search project B (incl. the `project_scopes` per-project-levels variant) |
| C20 | OAuth 2.0 PKCE: login form, wrong password/verifier rejected, code single-use, refresh rotation, refresh-token reuse revokes the token family; bearer accepted on REST + MCP HTTP |
| C21 | OAuth promote: human OAuth token with `promote` approves a promotion end-to-end; agent keys and non-promote tokens → 403 |
| C22 | Sessions: create → write with `session_id` → end; read-only/out-of-scope session creation → 403; disabled agent → 401/403 |
| C23 | Structured handover: incomplete payload → 422 naming the missing fields (raw wire: every absent field); unknown record id → 422 `unknown_ids`; complete handover lands once, a repeat returns it with `duplicate: true`; the next session's handover `continues` the first |
| C24 | Orphan partial handover (spawn mode): threshold 0 + human sweep closes the stale session `closed-partial`; the partial handover is labelled `partial` + `derived`/`generated_by: server-orphan-detection` with inferred outstanding and in-progress work; briefing/resume flag the partial and list the orphan; a late write ack carries `correction_id`; a full handover supersedes the partial; verify clean after the threshold is restored |
| C25 | Continuity briefing: agent A hands over an outstanding item; agent B's briefing `continuity.latest_handover` and resume data carry it (not flagged partial); B completes the task and hands back; B's handover `continues` A's and becomes the latest |
| C26 | Context: hard token budget with whole blocks, complete provenance, debug on/off ranking identical , tiny budget packs nothing |
| C27 | Briefing: full §8 sections; an outstanding item evidenced complete drops out and appears in `closed_outstanding` citing the evidencing record |
| C28 | Context filters (type/status/tags) honoured with `filtered` exclusion reasons; budget accounting consistent |
| C29 | Graph neighbours/path on the §9 worked example, every edge carrying source path + line provenance |
| C30 | Graph query stability across rebuild/lazy sync |
| C31 | Inferred-edge promotion gate: ≥0.75 surfacing, below-threshold only under the admin flag, no auto-promote, human approval writes Markdown |
| C32 | Embeddings: hybrid search finds a paraphrase record that keyword search misses, with vector component ≥ 0.5 (requires a real embedding provider; skips on the hashing stub) |
| C33 | Embeddings: hybrid-search contract — mode validation (422), no cursor pagination, active model + weights version reported, score components present, vector component in context debug |
| C34 | Webhooks: subscription created by a human principal (secret shown once, `whsec_…`); a record write delivers `record.created` to a real receiver; the HMAC-SHA256 signature verifies independently and a tampered body fails; the payload carries ids + minimal fields (no record body); the delivery log shows one 200 attempt; deleting the subscription stops further deliveries |
| C35 | Webhooks: receiver 500s are retried with backoff (attempt recorded as `retry` with a future `next_attempt_at`; in spawn mode the full 500/500/200 sequence is observed with one stable `event_id` and valid signatures); a 400 dead-letters immediately; redelivery queues a fresh delivery of the same `event_id` that then succeeds |
| C36 | Webhooks: private/loopback URL without `allow_private` → 422 (SSRF guard); non-http(s) scheme and unknown event types → 422; agent-key creation → 403; the secret never reappears in GET/list responses; a key scoped to another project cannot read the subscription or list its project (403); rotation issues a new secret shown once; the event catalogue is discoverable |

C14/C15 are SDK-only (redaction and spooling are client-side guarantees);
the raw adapter reports them as skipped. C16–C22 exercise the server
identity contract over raw REST/OAuth identically in every adapter.
C23–C25 exercise the continuity contract through each adapter's own
surface — SDK structured-handover/resume methods where the adapter has
them (including the typed 422 error), raw REST otherwise.

## Writing a new adapter

An adapter drives the scenarios through the client under test and reports
`{id, name, status: pass|fail|skipped, detail}` per scenario. The
TypeScript adapter (`adapters/typescript_adapter.mjs`) is the worked
example: it reads a JSON config (base URL, keys, project), runs the
scenarios through the SDK, and prints the result array as JSON.

The adapter contract, as implemented by `RawAdapter` and
`PythonSdkAdapter` in `run_conformance.py`:

- **Attributes**: `name` (reported in the JSON output) and
 `sdk_features` (True only when the client implements the
 client-side guarantees — capture redaction and the offline spool —
 that gate the SDK-only scenarios C14/C15).
- **HTTP surface**: an `http` client (or `raw.http` facade) the
 black-box scenarios can drive directly, plus `req(method, path,
 key=…, body=…, headers=…, params=…)` returning a response with
 `status_code`, `json()` and `text`.
- **Client operations** the scenarios call through the adapter so the
 client under test is what actually runs: `write(title, …)` (with
 idempotency key, agent binding and session support), `recall(id)`,
 `search(q)`, `briefing()`, `timeline(limit, cursor)`,
 `handover(session_id)`, and the continuity surface
 (`create_session`, `structured_handover`, `session_handover`,
 `latest_handover`, `list_sessions`, `sweep`, `resume_view`).
 SDK adapters additionally expose whatever the SDK-only scenarios
 need (session capture with redaction, spool replay).
- **Semantics**: adapter methods return the server's response shape
 (status + JSON) rather than raising on HTTP errors, so scenarios
 can assert error behaviour; transport failures surface as
 exceptions and fail the scenario with the exception text.

Scenarios that exercise server contracts (identity, context, graph,
embeddings, webhooks) run over raw REST identically in every
adapter; scenarios that exercise client guarantees run through the
adapter. New scenario groups live in their own module
(`conformance/<group>_scenarios.py`) exposing
`register_<group>_scenarios(scenario, H)`, where `H` carries `cfg`,
`http`, `check`, `jreq`, `json`, `SECTIONS`, `TOKEN` and
`SkipScenario`; the runner registers each group in `run_scenarios`.
Scenarios must be rerun-safe on a shared vault: scope assertions to
ids/tokens minted in the scenario, and clean up subscriptions or
other state they create.

## What a pass means

A green run means the client (or server) behaved as the scenarios
assert, on that day, against that server. It is published as
evidence, with the JSON report, so regressions are visible. Per
Q7 it is **not** a certification: no "Tymeline-compatible" mark,
badge or claim may be based on this suite in this release. The mark, its
criteria and its governance are future work; until then, describe
results factually ("passes the Tymeline conformance suite, C01–C36,
on <date>") and no further.
