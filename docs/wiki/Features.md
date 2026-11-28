# Features

The completed `1.x` line is the compatibility line for Forgejo versions before
`16.0.0`. Release `4.10.0` supports stable Forgejo `16.0.x` and `17.0.x` from `17.0.1`, with final MCP
`2026-07-28`; the historical `2.x` line introduced one reviewed semantic
operation per minor release. See the
[Forgejo 16 Release Plan](Forgejo-16-Release-Plan.md).

When a Forgejo URL is configured, `2.1.0` verifies `/api/v1/version` before
listening and exposes the required and verified versions in `/health`.

## MCP Protocol

- Stateless final MCP `2026-07-28` with per-request metadata.
- Authenticated `server/discover` and private cache-aware `tools/list`.
- Streamable HTTP routing-header, Accept, and Origin validation.
- Bounded `2025-03-26` initialization compatibility without session IDs.
- JSON Schema 2020-12 tool input declarations.

## Identity And Policy

- Keycloak bearer-token validation.
- OAuth protected-resource metadata.
- `--tls` and `--ssl` setup guards for HTTPS public Forgejo and MCP URLs.
- Unauthenticated `/capabilities` operation discovery.
- Explicit operation registry with required scope, risk class, and approval policy.
- Token-free audit events, each naming the call path (`wrapper` or `direct`) it arrived on, resolved from an explicit header or the authenticated wrapper OAuth client; attribution only, never an allow/deny input.
- Trusted-header spoof rejection.
- Bounded per-agent token buckets with `429` retry guidance and denied audit records.

## Forgejo Principal Mapping

- Explicit Keycloak `(issuer, subject)` to Forgejo account mapping.
- Bounded required-check, pull-request-check, repository-file, action-run, and action-artifact
  reads with credential-safe artifact streaming and mapped-identity PR, reviewer, repository-content, feature-branch,
  repository lifecycle, and milestone lifecycle writes.
- Disabled, unknown, duplicate, and malformed mapping rejection.
- Runtime-only Forgejo token environment variables.
- Optional trusted-header delegation derived from the server-side mapping.

## MCP Tools

- `gateway_probe`
- `list_repository_metadata`
- `get_branch_status`
- `list_repository_branches`
- `create_branch`
- `list_repository_issues`
- `list_repository_milestones`
- `get_repository_milestone`
- `create_issue_comment`
- `update_issue_milestone`
- `create_repository_milestone`
- `update_repository_milestone`
- `delete_repository_milestone`
- `list_pull_requests`
- `create_pull_request`
- `list_pull_request_reviews`
- `submit_pull_request_review`
- `get_pull_request_diff`
- `list_releases`
- `list_notifications`
- `forgejo_api_coverage`
- `create_approval`
- `create_release`
- `upload_release_asset`
- `merge_pull_request`
- `update_pull_request_branch`

Pull-request reviewers use `forgejo:pr:review` for `COMMENT`,
`REQUEST_CHANGES`, and `APPROVED`. The deprecated `forgejo:pr:write` and
`forgejo:approval:grant` scopes remain accepted for compatibility. The caller
must pass the exact 40-character head `commit_id`; the gateway sends `event`
and `commit_id` in one create call and verifies state and commit id on
readback. Review submission is not routed through `create_approval`.

## Approval Gates

Approval records are file-backed, short-lived, exact-payload-bound, single-use,
and require different mapped principals for approval and execution.
An omitted or empty body is the canonical empty JSON object `{}`; every non-empty body remains byte-exact.

One issue-state exemption exists: a mapped principal may close an issue it
authored with exactly `{"state":"closed"}` and no `approval_id`. The gateway
reads the author from Forgejo and fails closed to the approval gate when the
author is unreadable. Reopen, retitle, relabel, another author's issue, and
`merge_pull_request` keep independent exact-payload approval.

Executable high-risk tools in `1.2.1`:

- `create_pull_request`
- `merge_pull_request`
- `create_release`
- `create_wiki_page`
- `update_wiki_page`

`create_pull_request` returns a normalized PR directly at `result.pull_request`
and a richer `result.readback`. If Forgejo returns a sparse create response,
the gateway reads by base/head and then by open PR list before returning
success. Merge reads back the PR by number, reports exact failing check
contexts, and closes open no-diff PRs as stale with a comment.

Admin and destructive execution remains disabled.

## Generated API Coverage

The gateway pins the public Forgejo `17.0.1` Swagger document and classifies all 512
operations, preserving the historical `16.0.0` pin. The reviewed same-event run and failed-PR job rerun overlays are exposed;
the other four added endpoints remain disabled metadata.

`get_branch_status` accepts `owner/repository@branch` or
`forgejo://branch/owner/repository/branch`, requires `forgejo:repo:read`, and
needs no approval. It returns at most 50 required contexts and 50 statuses with
fixed 64 KiB and 256 KiB downstream document limits.

`create_branch` creates one validated branch from an existing source branch
through the mapped Forgejo identity without returning its token. Dry-run
requests validate and preview the operation without calling Forgejo.

`update_branch_protection` sets required reviews, optional paired CI settings and administrator enforcement, paired push and merge whitelists, stale-approval dismissal and rejected-review blocking, preserving other existing settings. Governing the push whitelist requires `enable_push: true` in the same payload, because Forgejo applies the whitelist flag only inside its direct-push branch. Explicit `create_if_missing` creates only an exact `main` rule with at least one required review, enabled nonempty CI contexts and administrator enforcement. A `dry_run` returns the before/proposed diff without writing. A real update reads the rule before and after the write and fails when the observed state differs from the approved proposal; an update that would leave an enabled merge whitelist with no identity is refused. It requires `forgejo:org:admin`, an independent exact-payload approval, and readback matching all approved settings, and its audit record keeps the consumed approval id and bounded before/after details. It never deletes or recreates an existing rule or bypasses merge checks.

Agents can inspect this safely:

```sh
forgejo-mcpctl api-coverage --filter semantic_overlay --limit 25
forgejo-mcpctl branch-status GetOpir/forgejo-keycloak-rust-mcp@main
forgejo-mcpctl api-coverage --filter destructive --query repo --limit 25
forgejo-mcpctl create-pull-request GetOpir/forgejo-keycloak-rust-mcp --head feature-branch --base main --title "Add feature" --dry-run
```
