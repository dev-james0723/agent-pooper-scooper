# Visual session receipts — product and engineering specification

## Outcome

Produce a concise visual record of registered session artifacts, verified cleanup
results, retained files and unresolved outcomes. Keep source receipts available
and separate logical file sizes from observed disk capacity. Generate locally
without a model or network call.

## Requirements and acceptance

| ID | Requirement | Verification |
| --- | --- | --- |
| VR01 | SVG light/dark, PNG fallback and offline HTML inspector from one source JSON | Renderer/export tests and native PNG inspection |
| VR02 | Recognisable file names, relative paths, roles, recorded sizes and reasons; bounded preview and explicit omitted count | Unicode, long-path and large-input tests |
| VR03 | Unknown observations remain unknown; current-operation removal and registry removal totals have different labels | Null, empty and inventory fixtures |
| VR04 | Registration never becomes an invented creation event; current registry is not a lifetime ledger | Service and renderer tests |
| VR05 | Paused state is explicit even for an empty session; reporting does not resume GC or drain queued events | Paused metadata-only integration tests |
| VR06 | Causal reclamation, logical/allocated removed bytes and observed capacity change remain independent | Positive capacity / zero deletion fixture |
| VR07 | Freeze metadata in original cleanup receipt transaction; render outside collector and queue locks | Source review and service integration |
| VR08 | Current session inventory is a read-only snapshot, not a synthetic cleanup success | Database unchanged tests |
| VR09 | Same receipt/content reuses its output; collisions, hostile paths and symlinks cannot overwrite another file | Export adversarial tests |
| VR10 | Output admission is bounded; no automatic report deletion while a collector hold applies | Quota tests; no pruning code |
| VR11 | Background closeout creates reports when configured; hook delivery uses a prepared report or existing raw fallback | Native hook canary and outbox tests |
| VR12 | Existing cleanup policies, service holds, credentials and source edits remain intact | Before/after policy and runtime readback |

## Architecture

`receipt_service` reads existing JUALM metadata with a SQLite read-only transaction.
Its `artifact_snapshot` helper also captures a maximum of 1,000 rows inside the
existing receipt transaction; full SQL aggregates and omitted counts describe
the bounded detail. It does not stat artifact paths. Existing receipt schema is
extended additively with `artifact_snapshot` and `collection_state`.

`jualm.session-inventory.v1` identifies a distinct read-only view. Its digest-based
identity is stable for the same source state. It explicitly reports that no
cleanup ran, leaves current-operation deletion counts and disk measurements null,
and displays current registered rows. Unprocessed hook events may exist during a
pause. Registration timestamps do not prove file creation.

`receipt_visual` turns supported source objects into escaped SVG and offline HTML.
The inspector filters by status, searches names/paths/reasons, and supports dark
and light appearance without network dependencies. Colour is accompanied by text.

`receipt_export` owns a dedicated report directory. It validates inputs, creates a
private atomic bundle, records file hashes and optionally calls a bounded native
PNG converter with literal arguments. Failure to produce PNG leaves SVG/HTML/JSON
usable. Foreign files, symlinks and changed same-ID content are refused. Admission
is bounded to 256 bundles / 128 MiB; capacity exhaustion is reported without deletion.

## Integration and delivery

The new `aps jualm visual-report` command accepts exactly one of `--session-id`,
`--receipt-id`, `--input-json`, an optional explicit `--output-dir`, and `--no-png`.
It is handled before broker initialization. The JSON result lists actual files
and conversion status. A private `visual-receipts.json` in the existing state
directory can enable a dedicated output directory. Missing external parent means
unavailable output, never an internal-disk fallback.

CLI sweep and queue drain prepare reports only after broker methods return.
Native closeout hooks pass their session to the background drain. Regular hook
delivery only looks up already-generated visual references; it does not run a
converter. Keep existing raw receipt ID/idempotency key and delivery ledger.
If visual preparation races delivery, raw fallback wins once; do not repost.
SessionEnd is post-termination, so the agent finishing a task must explicitly call
`visual-report` before its final response to show the image immediately.

## Decisions and boundaries

- No new collector, scheduler, database schema migration or deletion authority.
- No platform efficiency ranking from unverified denominators.
- Historical JSON without snapshots stays visibly incomplete; never enrich a past
  receipt with present-day file states and label it contemporaneous evidence.
- Report retention uses admission bounds; actual cleanup stays with existing
  policy-authorized lifecycle machinery. Reports do not silently delete themselves.
- Each actual native provider rollout is verified separately. Skill discovery
  links do not prove active sessions reloaded instructions.
- Rollback restores only the changed runtime entrypoints/configuration to the
  exact previous compatible release, preserving database and policies.

## Release evidence

Run targeted renderer, writer, service and lifecycle tests, the existing local
CI/publication gate, independent review, native conversion and real report-only
readback. Keep machine-specific evidence outside the public repository. A local
installation, a public source branch and an AC fleet rollout are distinct outcomes.
