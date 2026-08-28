# Punch Forgejo governance reliability

Status: Active
Record revision: 2
Accountable editor: Codex primary agent

## Outcome

Punch source changes use one reliable Forgejo path with truthful dry runs, separate execution and approval identities, enforced validation and independent review on `main`, and bootstrap evidence that distinguishes a fresh proxy from the caller's current MCP channel.

## Accepted understanding

- The user activated the agreed repair sequence on 2026-08-28.
- External OPIR-P is not used; this Markdown record is the temporary project authority.
- Git transport may carry exact source bytes, but it does not replace Forgejo review, approval, or protected checks.
- The repair remains outside the Punch agent core. Gateway behavior belongs in this Rust MCP service; deployment identity and hosted repository settings remain deployment configuration.

## Inputs and dependencies

- Service base: `Rawholding/forgejo-keycloak-rust-mcp` `main` at `9733feaa5e014a7a1c0b551737231365c962171a`.
- Punch evidence: PR #29, merge `4cfad9a331e17ff250a7ec62efab7462dce4f75b`, and closure checkpoint PR #30.
- Confirmed defects: `create_branch` executes with `dry_run: true`; one OAuth service principal delegates to the human `kentthoresen` Forgejo login; Punch `main` requires zero approvals; protected validation reports green while full lint fails; Forgejo web PR creation returned HTTP 501.

## Execution

1. Repair and test non-mutating `create_branch` dry runs in this service.
2. Verify the fresh proxy and current-client MCP channels independently.
3. Provision distinct mapped executor and approver identities without restricting the agents' standing Forgejo access.
4. Set Punch `main` to require one approval and a validation context that runs the documented check categories.
5. Reproduce and repair the Forgejo web PR 501 or record the exact upstream defect and supported replacement path.
6. Deploy one canary, restart it, prove current-channel reads and approval-backed writes, then promote only the verified artifact.

Stop after one repeated failure without changed preconditions. Never treat a fresh subprocess check as evidence that an already-bound MCP channel works.

## Current state

The source worktree is based on current Forgejo `main`. A live Punch call proved that `create_branch` ignored `dry_run: true` and created `repair/project00-closure-governance`. The first checkpoint adds a non-mutating preview before credential resolution and a recording-boundary test that rejects any downstream Forgejo request. Focused and workspace-wide Rust verification pass. The Windows REUSE client is not installed, and an ephemeral download failed because its Python package endpoint presented an untrusted certificate; this unchanged precondition is recorded rather than retried. The next action is independent review and one canary deployment of this exact revision.

## Revisions

- Revision 1: The user activated the repair order. Confirmed defects are grouped into one governance project rather than patched independently.
- Revision 2: The branch dry-run fix passed formatting, workspace compilation, 128 tests, and documentation review. The unavailable REUSE client and its certificate precondition are recorded for CI rather than bypassed.

## Evidence and acceptance

- Live current-channel read: `Rawholding/Punch@main` returned merge `4cfad9a331e17ff250a7ec62efab7462dce4f75b`.
- Live dry-run violation: `create_branch` returned "Forgejo branch created" and created `repair/project00-closure-governance` despite `dry_run: true`.
- Local verification: `cargo fmt --all --check`, `cargo check --workspace`, and `cargo test --workspace` passed; the daemon test suite reports 106 passing tests and the workspace reports 128 passing tests in total.
- Fresh proxy lifecycle and the current-client Forgejo probe both succeeded.
- The current Keycloak MCP channel rejected its first real request because it had not completed MCP initialization. Identity mutation remains blocked in this client session even though the fresh bootstrap subprocess succeeds.
- Acceptance requires focused Rust tests, full repository checks, exact Forgejo revision, independent review, canary deployment, restart evidence, separate-principal approval execution, hosted branch-protection readback, and current-channel verification.
