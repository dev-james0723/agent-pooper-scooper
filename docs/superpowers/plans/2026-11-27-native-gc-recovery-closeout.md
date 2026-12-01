# Native GC Recovery Closeout Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans with test-first checks.

**Goal:** Close the exact native adapter failures, distinguish device-only registry changes from uncertain state, and prepare a safe empty-registry recovery without adopting previous data.

**Architecture:** Keep the existing owner broker and strict state identity checks. The new diagnostic reads only validated private policy metadata under the existing lock. Recovery preparation creates a separate disabled registry; no authority, marker, or old data is transferred.

**Tech Stack:** Existing Python APS, native MCP, macOS/APFS, existing AC Bun local CI.

**Spec:** Existing Storage-Guardian-Release-Handoff-20261121/NATIVE-ADAPTER-AC-CODEX-CLAUDE.md and previous candidate receipts.

## Global constraints

- No live registry modification, no broad file deletion, no permission expansion, no automatic reenabling after identity mismatch.
- Preserve original worktree and existing provider configuration.
- Exact candidate tests and independent review before release.
- AC PR #92 protected merge and legitimate full CI remain prerequisites.
- Provider login and real native task enrollment must be independently verified.

## Tasks

- [x] T1: Fix exact existing adapter failures in native_adapter.py; 8/8 native tests verified.
- [ ] T2: Add read-only diagnose and create-only disabled replacement preparation; test empty identity change, existing data, unknown entries, symlink and busy refusal.
- [ ] T3: Run native provider canary and relevant APS regression suites at current hashes.
- [ ] T4: Check protected AC release and native provider authorization; obtain independent source review. No bypass.
- [ ] T5: Only after all release gates: supervised exact-artifact installation and real agent lifecycle acceptance on both Macs. Existing user data stays protected.
