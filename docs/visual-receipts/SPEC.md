# Disposable visual session receipts

## Outcome

Show a concise illustration of registered session artifacts, verified cleanup,
retained files and unresolved outcomes without accumulating local preview files.
The default image is rendered in memory and returned as bytes. A client may
present those bytes through a supported image transport. Only an explicit request
to save an export creates a permanent report bundle.

Registration is not proof of file creation or use. Current-operation deletion,
registry totals, logical sizes and causal disk reclamation retain separate labels.

## Requirements and acceptance

| ID | Requirement | Verification |
| --- | --- | --- |
| VR01 | Default SVG preview stays in memory; no SVG, PNG, HTML or duplicate source JSON is written | No-write and repeated-preview tests |
| VR02 | Names, relative paths, roles, recorded sizes and reasons remain readable; bounded detail states its omitted count | Renderer tests |
| VR03 | Unknown remains unknown; current-operation removal differs from registry totals | Null and inventory fixtures |
| VR04 | Registration never becomes an invented creation or read event | Service and renderer tests |
| VR05 | Paused state remains visible; preview does not initialize state, drain queues or resume GC | Read-only integration tests |
| VR06 | Logical/allocated removed bytes, observed capacity change and causal reclamation are independent | Renderer fixtures |
| VR07 | Cleanup metadata is frozen in its original transaction; rendering is outside collector locks | Source review |
| VR08 | A session inventory is a current read-only view with an explicit scope | Database and source preservation tests |
| VR09 | Saved exports require explicit --keep before output access; legacy output-dir alone is rejected | CLI/service tests |
| VR10 | A stale enabled:true configuration cannot restart automatic archiving or advertise old paths | Legacy configuration tests |
| VR11 | Returning bytes means rendered, not displayed or viewed; unsupported delivery retains a concise raw receipt | Transport contract review |
| VR12 | Existing GC policies, service holds, credentials and protected files remain intact | Before/after readback |

## Architecture

`receipt_service` reads existing JUALM metadata in a SQLite read-only transaction.
The existing snapshot captures at most 1,000 detail rows with full SQL aggregates
and an omitted count. It never probes the registered artifact paths.
A session inventory states that no cleanup ran and that queued events may still
be unprocessed. Missing creation/read observations stay unknown.

`receipt_visual` produces escaped SVG. Preview mode has no companion HTML link.
`receipt_preview` validates the source and returns one bounded, hashed image as
base64 in a `jualm.visual-preview.v1` response. Source identity is included, but
neither a local path nor a duplicate source archive is produced. Unsupported PNG
rendering returns an explicit error; it never silently writes converter scratch.

This is a memory-only lifecycle. No human-view detector, preview expiry, cleanup
daemon, new artifact lease or deletion grant is needed. Process termination may
discard memory; there are no local preview image files to recover. Operating
system memory/swap behavior and the receiving client's own transcript/attachment
retention are outside this renderer's control.

## Commands and delivery

`aps jualm visual-preview` accepts exactly one of `--session-id`,
`--receipt-id`, `--input-json`, plus `--format svg|png` and
`--theme light|dark`. SVG is the default. Dispatch occurs before broker
initialization. No visual output configuration is needed.

The agent should call it before the final response only when the client has a
supported image-bytes transport. The complete image bytes and hash can be passed
to that transport in memory. JSON on stdout is not itself an inline image.
Neither CLI success nor a successful upload proves that a person viewed it.
A path-only client or a blocked image transport uses the concise raw receipt.
It must not save a temporary image, recreate an archive, or switch transports to
bypass a prior access-control denial.

The legacy `visual-report` command without `--keep` delegates to a memory SVG
preview. Supplying `--output-dir` without `--keep` fails before source or
destination access. Explicit `visual-report --keep --output-dir ...` retains
the existing bounded SVG/PNG/HTML/JSON exporter for a requested saved report.
That archive is intentionally persistent; it is not the default preview.

Legacy `prepare_reports` now returns an empty result and
`prepared_reference` returns no path, regardless of old enabled configurations.
Existing outbox IDs, raw receipt delivery and GC behavior are preserved.
Background hooks do not materialize previews.

## Evidence and existing reports

The broker remains the canonical source for cleanup receipts. A legacy session
inventory JSON may be the only exact historical snapshot; preserve it during a
separately authorized retirement of old visual derivatives. Do not infer that an
old file is safe to delete from its name, extension, age or SessionEnd alone.

Retiring existing generated images is a bounded migration distinct from the
memory-only preview path. It requires exact provenance, content/identity checks,
closed consumers and independent review. Unknown, modified or active files stay.
Do not recursively delete a report directory or alter paused collection policy.

## Release evidence

Run targeted renderer/service tests, the existing local CI and publication gate,
independent review, and actual installed report-only canaries. Keep private device
evidence outside the public repository. Installed runtime, source publication and
native client image presentation are separate verification claims.
