# Tymeline memory format — schema version 1

**Tymeline · Portable Persistent memory, the source of truth**

This document specifies the on-disk Tymeline vault format: plain Markdown
files a user owns, readable by any tool, shared across models and agents.
It describes what implementations must enforce to read and write a
compatible vault. The conformance suite in `conformance/` checks client
behaviour against a server; this document is the format those records
follow on disk.

Licence: Creative Commons Attribution 4.0 International (CC-BY 4.0).
Copyright 2026 Mr Palmer. See `LICENSE-DOCS.md`. "Tymeline" and
"Tymeline-compatible" are reserved trademarks; this licence grants no
right to use them, and passing the conformance suite confers no
certification mark.

## 1. Vault layout

A vault is a directory:

```
<vault>/
 tymeline.yaml      vault configuration (see §2)
 manifest.json      file inventory with hashes (see §6)
 manifest.journal.jsonl  append-only manifest journal (local tier)
 Projects/
  <project-id>/
   Timeline/      timeline_event records
   Decisions/      decision records
   Tasks/        task records
   Dependencies/    dependency records
   References/     reference records
   Summaries/      derived summaries
   Assets/       project assets
   PROJECT_STATE.md   derived state (see §7)
   PROJECT_INDEX.md   derived index (see §7)
 Global_Memory/
  USER_PREFERENCES.md
  SYSTEM_INSTRUCTIONS.md
  CROSS_PROJECT_MEMORY.md
 Agent_Registry/
  AGENTS.md
  MODEL_REGISTRY.md
 System/
  MEMORY_SCHEMA.md    human-readable schema summary
  API_DOCUMENTATION.md  API surface summary
  AUDIT_LOG.md      hash-chained audit log (see §6)
 .tymeline/        derived local store (indexes, queues);
              rebuildable, never the source of truth
```

Records live under `Projects/<project-id>/` in the folder matching their
type (`timeline_event` → `Timeline/`, `decision` → `Decisions/`,
`task` → `Tasks/`, `dependency` → `Dependencies/`,
`reference` → `References/`; other types default to `Timeline/`).
Record filenames are `<YYYYMMDDTHHMMSSZ>_<id-tail>_<agent-id>.md`,
where `<id-tail>` is the last eight characters of the record id,
lower-cased. Paths inside a vault are relative, use `/` separators, and
must not be absolute or contain empty, `.` or `..` segments.

The Markdown files are the source of truth. Anything under `.tymeline/`
(indexes, embedding stores, queues) is derived and must be rebuildable
from the files.

## 2. Vault configuration — `tymeline.yaml`

YAML mapping at the vault root. Required keys written at initialisation:

```yaml
schema_version: 1
vault_id: <ULID>
created_at: 2026-01-01T00:00:00Z
embeddings_enabled: true
embeddings: { ... }    # provider configuration block
hosted: false
session_orphan_threshold_seconds: 7200
```

`schema_version: 1` is the format version this document specifies.
Unknown keys must be tolerated by readers. Writers must not drop keys
they do not understand when updating the file.

## 3. Records

A record is a Markdown file: YAML frontmatter, then a body with a title
and seven sections. Line endings may be LF or CRLF on disk; parsers
normalise to LF before parsing and hashing.

### 3.1 Frontmatter

Required fields:

| Field | Rule |
|---|---|
| `tymeline_id` | `TYM-` followed by a valid ULID |
| `schema_version` | exactly `1` |
| `type` | one of the types in §4 |
| `timestamp` | UTC ISO-8601 with `Z`, e.g. `2026-01-01T12:00:00Z` |
| `agent_id` | authoring agent identifier |
| `session_id` | session identifier |
| `status` | one of the statuses in §4 |
| `sensitivity` | `normal` or `sensitive` |
| `idempotency_key` | caller-supplied deduplication key |
| `content_sha256` | SHA-256 of the body (see §3.3) |

`project_id` is required for every type except `preference` (global
records). Optional fields include `relationships` (§5) and `tags`
(lower-case `[a-z0-9-]` strings, at most 50). Additional fields are
permitted; readers must ignore fields they do not understand, and a
writer must not reuse a required field name for another meaning.

Size limits: a record is at most 1,000,000 bytes, its frontmatter at
most 65,536 bytes, each body section at most 100,000 characters, and a
relationship verb lists at most 100 ids.

### 3.2 Body — seven sections

The body starts with a `# <title>` heading, then exactly these
`## ` sections, in this order:

1. `Action`
2. `Reason`
3. `Execution`
4. `Outcome`
5. `Decisions`
6. `Outstanding actions`
7. `Next agent instructions`

Every section must be present and non-empty; a section with nothing to
report states `None`. A missing or empty section makes the record
invalid.

### 3.3 Integrity

`content_sha256` is the hex SHA-256 of the body exactly as it follows
the closing frontmatter delimiter, after line-ending normalisation to
LF. A checksum mismatch is a verification failure: the record must not
be served as healthy.

### 3.4 Example (fictional)

```markdown
---
tymeline_id: TYM-01ARZ3NDEKTSV4RRFFQ69G5FAV
schema_version: 1
project_id: harbour-bakery
type: decision
timestamp: '2026-01-01T12:00:00Z'
agent_id: example-agent
session_id: SES-01ARZ3NDEKTSV4RRFFQ69G5FAV
status: completed
relationships: {}
tags: []
sensitivity: normal
idempotency_key: example-1
content_sha256: <sha256 of the body below>
---
# Example decision

## Action

Chose the fictional example supplier.

## Reason

Recorded so a future session does not re-decide it.

## Execution

None

## Outcome

Decision in force.

## Decisions

Supplier choice recorded.

## Outstanding actions

None

## Next agent instructions

Read this record before ordering.
```

## 4. Types and statuses

Record types: `timeline_event`, `decision`, `task`, `dependency`,
`reference`, `summary`, `state`, `preference`.

Statuses: `planned`, `started`, `completed`, `failed`, `blocked`,
`verified`.

## 5. Relationships

`relationships` is a mapping from verb to a list of `TYM-` record ids.
Verbs: `references`, `depends_on`, `supersedes`, `continues`, `blocks`,
`implements`, `created_by`. Unknown verbs are invalid in schema
version 1. Superseded records are never deleted by virtue of being
superseded; the relationship records the succession.

## 6. Manifest and audit log

`manifest.json` inventories the vault's files:

```json
{
 "schema_version": 1,
 "vault_id": "<ULID>",
 "files": [
  {"path": "Projects/example/Tasks/…_example-agent.md",
   "sha256": "<hex>", "bytes": 1234,
   "updated_at": "2026-01-01T12:00:00Z", "schema_version": 1}
 ],
 "tombstones": [
  {"path": "Projects/example/Tasks/…", "deleted_at": "2026-01-01T12:00:00Z"}
 ]
}
```

- `files` is sorted by `path`; each entry's `sha256`/`bytes` describe
 the file's current bytes, so out-of-band edits are detectable.
- Deleted files leave a `tombstones` entry (`path`, `deleted_at`);
 re-creating the path removes its tombstone.
- `manifest.json`, `manifest.journal.jsonl` and `System/AUDIT_LOG.md`
 are never manifest entries. The local tier may journal manifest
 updates append-only in `manifest.journal.jsonl` instead of rewriting
 `manifest.json` on every write; the effective manifest is the same.
- Verification compares every manifest entry against the bytes on disk
 and reports mismatches; it never silently rewrites records to match.

`System/AUDIT_LOG.md` is an append-only, hash-chained log. Each entry
carries `timestamp`, `actor`, `action`, `target`, `request_id`,
`prev_hash` and `entry_hash`, where `entry_hash` is the SHA-256 of the
canonical JSON (sorted keys, compact separators) of the other fields,
and the first entry's `prev_hash` is `GENESIS`. The chain is the audit
log's own integrity proof, which is why it is excluded from the
manifest.

## 7. Derived state

`Projects/<project-id>/PROJECT_STATE.md` and `PROJECT_INDEX.md` are
derived from the project's records and may be regenerated at any time;
hand edits are overwritten. Their frontmatter marks them derived:

```yaml
derived: true
generated_from: <hash of derivation inputs>
manifest_sha256: <hash of the manifest file list>
generated_at: 2026-01-01T12:00:00Z
project_id: example
type: state
schema_version: 1
```

`generated_from` identifies the exact record set the derivation was
made from; `manifest_sha256` identifies the whole-vault manifest at
derivation time. A reader that finds these hashes stale should treat
the derived file as out of date, not as wrong records.

## 8. Versioning

The vault format versions independently of the REST API, the SDKs and
the MCP tool schemas; see `VERSIONING.md` for the compatibility
commitments. Additive changes (new optional fields, new record types,
new relationship verbs) do not bump `schema_version`; anything that
would make a version-1 reader misread a vault does.
