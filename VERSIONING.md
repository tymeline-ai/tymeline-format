# Tymeline compatibility and versioning policy

This document states the compatibility commitments implementers and
users can rely on. `FORMAT.md` specifies the vault format.

## The four versioned surfaces

Tymeline versions four surfaces independently:

1. **REST API** — `/v1` (URL-major versioning).
2. **Vault format** — `schema_version` in record frontmatter and
  `tymeline.yaml`.
3. **SDKs** — semantic versioning per SDK (Python, TypeScript).
4. **MCP server** — tool schemas versioned with the server release.

A change is *additive* when existing clients keep working without
modification: new optional fields, new endpoints, new event types,
new record types, new relationship verbs, new tools, new optional
tool inputs. Anything else is *breaking*.

## REST API (`/v1`)

- `/v1` is the only major version and remains fully
 functional throughout any deprecation window.
- Additive changes ship in `/v1` without a version bump. Clients
 must ignore unknown response fields (the official SDKs preserve
 them); servers reject unknown request fields where the schema
 says so, so client bugs surface early.
- Breaking changes require `/v2` and a deprecation window of **at
 least 6 months or two minor releases, whichever is longer**, with
 the old version fully functional throughout.
- The error model (`{code, message, request_id}` plus documented
 extensions such as handover `missing_fields`) is part of the
 `/v1` contract: status codes and field names do not change
 meaning within `/v1`.
- Published ranking weights (context assembly, hybrid search) are
 fixed per API version. A weight change is a minor API version
 event with a changelog entry — never a silent change.
- Webhook event types and payload fields follow the same rule: new
 event types and new payload fields are additive; renaming or
 removing an event type or field is breaking. The signing scheme
 (`t=<unix>,v1=<hex>` HMAC-SHA256) is versioned by the `v1` label;
 a future scheme would add a new label rather than change `v1`.

## Vault format (`schema_version`)

- `schema_version` changes are **additive by default**: new
 optional frontmatter fields, new relationship verbs, new record
 types. A reader must tolerate fields it does not know.
- A breaking schema change requires an explicit file-rewriting
 migration tool, a Timeline/audit record of the migration, and
 readability by the previous version until migration completes.
- Reserved fields (`supersedes`, `valid_from`, `authored_by`) are
 activated, never redefined.
- Derived data (indexes, embeddings, graph projections, webhook
 subscriptions and delivery logs) is never part of the vault
 format: it is rebuildable or operational state, and its storage
 layout may change in any release.

## SDKs (semantic versioning)

- SDKs follow semver: breaking client-API changes bump the major
 version; additive features bump the minor; fixes bump the patch.
- An SDK major version supports the matching API major (`/v1`) and
 the previous API major for its deprecation window.
- SDKs never depend on a `schema_version` newer than they declare;
 reading a newer additive field must not break an older SDK.
- Each release publishes a compatibility matrix (SDK version × API
 version × MCP server version) with tested combinations marked.
 Untested combinations are stated as such, not implied.
- Two official SDKs exist (Python and TypeScript). Other languages are served by the public
 conformance suite (`conformance/README.md`).

## MCP server

- Tool names and required inputs are stable within a server major
 version; new tools and new optional inputs are additive.
- Tool input schemas are published as JSON Schema, versioned with
 the server; hosts may pin a server version.
- MCP behaviour mirrors REST (same records, scopes, audit entries
 and error codes under the MCP error mapping). A behavioural
 undocumented behavioural difference is a bug, in either door.

## Deprecation process

1. **Announcement**: the deprecation is published in the changelog
  at announcement, with the removal date (≥ the window above).
2. **Warning**: deprecated surfaces emit a documented warning
  signal from announcement — for REST, `Deprecation: true` plus a
  `Link: <successor>; rel="successor-version"` header (as the
  legacy `POST /v1/projects/{id}/handover` endpoint already does);
  for SDKs, a runtime deprecation warning naming the replacement.
3. **Window**: the deprecated surface remains fully functional —
  same semantics, same tests — until the removal date.
4. **Removal**: only in the next major version of that surface,
  with migration guidance in the changelog.

## Certification

The conformance suite is public; the
"Tymeline-compatible" certification mark is deferred
and **may not be claimed on this suite alone**. Passing the
suite is evidence of correct behaviour against its scenarios, not
certification. See `conformance/README.md`.

## Changelog discipline

Every release that changes any versioned surface records, per
surface: additive changes, deprecations announced, deprecations
removed, ranking-weight changes, and schema activations. A change
that cannot be classified as additive under the rules above is
treated as breaking until an ADR says otherwise.
