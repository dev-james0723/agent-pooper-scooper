# Visual Session Receipts Implementation Plan

> **For agentic workers:** Implement bounded independent modules in parallel; retain one integration writer and independent review of the complete change.

**Goal:** Generate readable local visual receipts from real JUALM evidence.

**Architecture:** Add pure rendering, guarded output and a read-only report service.
Integrate reporting after existing collection transactions. Preserve cleanup
authority, pause behaviour and the original outbox protocol.

**Tech Stack:** Python standard library, SVG, offline HTML, native macOS PNG conversion.

**Spec:** `docs/visual-receipts/SPEC.md`

## Global Constraints

- No policy changes, new watcher, whole-machine scan or automatic report pruning.
- Unknown values remain null; registration does not prove creation.
- Existing sessions, foreign files, worktrees and evidence cannot be deleted.
- No network or model invocation from the renderer.
- Machine-specific receipts and paths stay outside the public repository.

## Review Focus

1. A paused empty session must be visibly paused and must preserve queued work.
2. An edited pre-existing file must not become a proven session creation.
3. Re-registering a path must not turn the registry total into a lifetime counter.
4. A symlink/foreign output or simultaneous renderer must not overwrite evidence.
5. A renderer/converter failure must leave raw receipt delivery available.

### Task 1: Pure renderer and guarded export

**Files:** `receipt_visual.py`, `receipt_export.py`, corresponding unit tests.

**Interfaces:** `render_svg(receipt, theme='light')`, `render_html(receipt)`,
`export_visual_receipt(receipt, output_dir, png=True)`.

- [ ] Implement bounded schema validation, accessible Traditional Chinese SVG,
  offline searchable/filterable inspector, and unknown/pause states.
- [ ] Implement private atomic bundles, content identity, quota admission and PNG fallback.
- [ ] Run hostile-input, collision, source-preservation and native conversion checks.

### Task 2: Metadata and automatic integration

**Files:** `receipt_service.py`, `jualm.py`, `jualm_cli.py`, `agent_hook.py`, service tests.

**Interfaces:** `artifact_snapshot(conn, session_id)`, `session_inventory(state_dir,
session_id)`, `generate_report(...)`, `prepare_reports(...)`, `prepared_reference(...)`.

- [ ] Freeze additive snapshot and collection-state fields during receipt creation.
- [ ] Add read-only visual-report CLI before broker initialization.
- [ ] Prepare visuals after sweep/drain returns; pass closeout session to background drain.
- [ ] Attach prepared visual references at hook delivery with original raw fallback.
- [ ] Verify paused/unknown sessions, no root probes, stable identities and unchanged outbox.

### Task 3: Delivery and installed guidance

**Files:** Existing canonical inflight-artifact-gc skill source and runtime deployment records.

- [ ] Update visual-first closeout guidance, accurate inventory labels and final-command timing.
- [ ] Independently review exact changes and run required local CI/publication checks.
- [ ] Install a versioned compatible runtime and update verified provider entrypoints.
- [ ] Configure bounded output on the existing designated storage and read back policy invariants.
- [ ] Verify SVG/PNG/HTML from actual source records and a two-producer isolated canary.
- [ ] Report local runtime, source publication and individual provider adoption separately.

## Rulings

- Current owner explicitly requested implementation and completion; no additional
  design-approval round is required for the approved report scope.
- The installed runtime contains safety fixes ahead of main. Build on that exact
  runtime baseline; do not regress to an older main release to simplify integration.
- Missing creation-specific evidence is displayed as unrecorded rather than
  extending cleanup authority or fabricating historical creation events.
