# Atomic repository PR queue admission

Status: Implementation and verification in progress

## Authority and outcome

The user declined a one-off exception to the Punch five-open-PR limit and explicitly required repairing queue reservation first on 2026-10-18. This focused change follows the temporary Markdown project-authority arrangement recorded in `../punch-governance-reliability/OPIR.md`. It does not authorize a new Punch PR, a Forgejo UI bypass, self-review or an upstream-import deployment.

## Requirements

Enforce deployment-configured admission at the shared Forgejo MCP create/reopen executor, not through a client-local count. Serialize cooperating gateway processes, include drafts and every list page, preserve uncertain reservations across cancellation/restart, and retain existing identity, scopes, ACL and review controls. No production-specific repository or infrastructure coordinates belong in service source.

## Acceptance

Require configured-executor concurrency, pagination, draft, sparse/invalid-page, reopen, dry-run, scope, rejection and cancellation/restart tests; cross-process locking tests; workspace Rust checks; independent exact-head review; governed source publication, service-repository PR/check/review/merge; and coordinated gateway installation with shared-store configuration and actual-client MCP readback. Do not claim a global Forgejo cap over independent direct API/UI writers. Do not create a real sixth PR to test rejection.

## Verification checkpoint

Independent review identified three test-evidence gaps: subprocess helper execution, changing declared pagination totals, and an actual request timeout after upstream creation. Helpers require explicit invocation and nonce-bound acknowledgements; enumeration rejects changing totals before POST; the timeout test reconstructs the queue and verifies the uncertain reservation survives. Existing approval ordering and scopes remain unchanged. Local Windows checks and Linux instrumented tests pass, including the configured domain-coverage thresholds. Actual-client MCP diagnostics identify the published candidate's CI failure as nine RustSec findings in the locked `rustls 0.23.45` and `quinn-proto 0.11.15`. Updating those dependencies to `0.23.46` and `0.11.18` respectively produces a local audit with zero vulnerabilities and no ignored advisories. Hosted CI, independent exact-head approval and coordinated installation remain required; local success does not authorize merge or deployment.

## Protected work

The pending Punch upstream-import and integration branches remain unchanged. No new Punch PR is permitted before verified admission is operational. No raw Forgejo Git publication, token search or UI operation is permitted.
