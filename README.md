# Tymeline format

**Tymeline · Portable Persistent memory, the source of truth**

Every model forgets. Yours won't.

This repository is the open standard for Tymeline memory: the Markdown
vault format any implementation can read and write, plus the conformance
suite that checks a client behaves correctly against a Tymeline server.
Your memory lives in plain Markdown files you own — not in any one
model's silo.

## Contents

- [`FORMAT.md`](FORMAT.md) — the vault format, schema version 1:
 layout, record frontmatter, the seven body sections, statuses,
 relationship verbs, manifest and audit derivation.
- [`VERSIONING.md`](VERSIONING.md) — compatibility and versioning policy
 for the format, REST API, SDKs and MCP tool schemas.
- [`WEBHOOKS.md`](WEBHOOKS.md) — the signed webhook event contract.
- [`conformance/`](conformance/) — black-box conformance scenarios
 (C01–C36) for SDKs and agent integrations. See
 [`conformance/README.md`](conformance/README.md) to run them against a
 server.

## Licensing

Format and specification documents: Creative Commons Attribution 4.0
International (CC-BY 4.0) — see [`LICENSE-DOCS.md`](LICENSE-DOCS.md).
Conformance suite code: Apache License 2.0 — see
[`conformance/LICENSE`](conformance/LICENSE). "Tymeline" and
"Tymeline-compatible" are reserved trademarks of Mr Palmer; passing the
conformance suite confers no certification mark or endorsement.
