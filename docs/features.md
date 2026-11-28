# Features

The completed `1.x` line is the compatibility line for Forgejo versions before
`16.0.0`. Release `4.10.0` supports stable Forgejo `16.0.x` and `17.0.x` from `17.0.1`, with final MCP
`2026-07-28`; the historical `2.x` line introduced one reviewed semantic
operation per minor release. See the
[Forgejo 16 Release Plan](forgejo-16-release-plan.md).

When a Forgejo URL is configured, `2.1.0` verifies `/api/v1/version` before
listening and exposes the required and verified versions in `/health`.

## MCP Protocol

- Stateless final MCP `2026-07-28` requests with per-request version and client
  capabilities.
- Authenticated `server/discover` and private cache-aware tool discovery.
- Streamable HTTP version, method, tool-name, Accept, and Origin validation.
- Bounded `2025-03-26` initialization compatibility without protocol sessions.
- JSON Schema 2020-12 tool inputs and bounded trace-context metadata.

## Identity And Policy

- Validates Keycloak bearer tokens with issuer, audience, expiry, and JWKS checks.
- Publishes OAuth protected-resource metadata for MCP clients.
- Provides `--tls` and `--ssl` setup guards for HTTPS public Forgejo and MCP URLs.
- Uses an explicit policy registry for every exposed MCP operation.
- Exposes unauthenticated `/capabilities` metadata for operation discovery.
- Records audit events without bearer tokens or downstream service credentials.
- Rejects caller-supplied trusted identity headers.

## Forgejo Principal Mapping

- Maps immutable Keycloak `(issuer, subject)` identity to a Forgejo principal.
- Provides bounded required-check, pull-request-check, repository-file,
  action-run, and action-artifact reads plus credential-safe artifact streaming and mapped-identity PR, reviewer, repository-content,
  feature-branch deletion, repository-lifecycle, and milestone-lifecycle writes. Milestone create verifies its readback and
  never replays an uncertain POST; update, delete, and issue-milestone linking use exact-payload approval and verified readback.
- Rejects unknown, disabled, duplicate, or malformed mappings.
- Reads mapped Forgejo API tokens from runtime environment variables only.
- Builds trusted reverse-proxy headers from the server-side mapping when deployments use Forgejo trusted-header auth.

## Per-Agent Admission Control

Enabled mapped agents use bounded in-memory token buckets keyed by normalized Keycloak `(issuer, subject)`. Capacity, refill window, and tracked-agent bounds are configurable; exhausted buckets return HTTP `429` with `Retry-After` and produce a denied audit record. Proxy-level limits remain required for aggregate and non-agent traffic.

## Curated MCP Tools

- `gateway_probe`
- `list_repository_metadata`
- `get_branch_status`
- `list_repository_branches`
- `create_branch`
- `list_repository_issues`
- `list_repository_milestones`
- `get_repository_milestone`
- `create_issue`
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
- `list_wiki_pages`
- `get_wiki_page`
- `create_wiki_page`
- `update_wiki_page`
- `credential_reference_status`
- `forgejo_api_coverage`
- `create_approval`
- `create_release`
- `upload_release_asset`
- `merge_pull_request`
- `update_pull_request_branch`
- `list_action_runners`
- `get_action_runner_registration_token`
- `delete_action_runner`
- `list_webhooks`
- `get_webhook`
- `create_webhook`
- `update_webhook`
- `delete_webhook`
- `test_webhook`
- `get_pull_request_operation_receipt`
- `release_pull_request_operation`

List tools use server-capped `limit` and page-token `cursor` values. Summaries return stable `forgejo://...` resource URIs.

`list_repository_milestones` filters by `state=open|closed|all` (default `open`) and returns one bounded page with stable milestone ids and resource URIs. `get_repository_milestone` reads one milestone by `owner/repository@milestone/<id>`; the `milestone/` marker keeps the id from ever being read as an issue number. Both require `forgejo:issue:read`, leave Forgejo's repository ACLs authoritative, and never treat an empty page as proof that no milestone exists.

Pull-request review submission requires `forgejo:pr:review` for `COMMENT`,
`REQUEST_CHANGES`, and `APPROVED`. The deprecated `forgejo:pr:write` and
`forgejo:approval:grant` scopes remain accepted for compatibility. The caller
must pass the exact 40-character head `commit_id`; the gateway sends `event`
and `commit_id` in one create call and verifies state and commit id on
readback. Review submission is not an approval-gated operation, so it does not
use `create_approval`.

## Approval Gates

High-risk operations use file-backed, single-use approval records:

- approval IDs are UUIDs;
- approvals expire;
- approvals bind operation, target, executable-schema-supported state, body hash, Keycloak identity, OAuth client, and mapped Forgejo principal; unsupported state fields are rejected when the approval is created, an omitted or empty body is the canonical empty JSON object `{}`, and every non-empty body remains byte-exact;
- executor and approver must be different mapped principals;
- approvals are consumed before Forgejo mutation calls.

With `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION`, a merge approval is additionally the pull request's single integration reservation: the ordered open/unmerged, exact-head, independent-approval and required-check answers are recorded on it, a second principal is refused while it is active, an active takeover needs a bounded justification, expiry is explicit, and an already-merged pull request settles without error while revoking the unused record. With `FORGEJO_MCPD_STANDING_MERGE_APPROVAL`, a merge that omits `approval_id` admits that reservation from an official independent `APPROVED` review at the exact head with non-blocking required checks in the same call; the record is attributed to the reviewer (`basis: independent_review`), never to the executor, and a reviewer that is the executor is refused.

Webhook writes are the persistent data-egress surface: `create_webhook`, `update_webhook`, and `delete_webhook` use `forgejo:webhook:write`, `write_mutating`/`destructive` risk, and a different-principal exact-payload approval whose payload is the normalized hook body. `secret_ref` and `authorization_header_ref` are `env:`/`file:` references only; values resolve server-side and never enter a response, audit record, error, or log. The destination must match `FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST` with no default entries, and `test_webhook` revalidates the stored URL before one rate-limited delivery. Create and update verify a redacted readback; delete proves existence and requires a `404` readback.

Every governed record names the call path it arrived on. The gateway records `call_path` on the audit entry and on every MCP response beside `forgejo_login`, resolved from an explicit `X-Punch-Call-Path: wrapper`/`direct` header, then from the authenticated OAuth client configured as the model-facing wrapper (`FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS`, exact IDs or one trailing `*` prefix), and otherwise `direct`. The authenticated-client step keeps the existing wrapper traffic correctly attributed, because the same mapped identity already arrives through a wrapper service-account client and through its own direct client. It is attribution only: identity, scope, approval, rate-limit and Forgejo ACL enforcement are identical on both paths, no request is refused for naming, omitting or misstating the path, and a `call_path` body field or tool argument never sets it.

The maintained governance layer injects an `X-Punch-Operation-Lease` HTTP header with a stable `operation_id`, an optional broker payload digest, and the exact broker lease, fence, host and instance after real admission; it is not a model argument and the gateway records it as opaque context. With `FORGEJO_MCPD_OPERATION_RECEIPT_DIR` configured, the gateway persists a durable intent before dispatch, records `dispatched` immediately before the upstream call, and writes `succeeded` only when its own upstream call returned success for the exact operation and head. A post-restart readback is stored as `authoritative_readback` evidence and never turns `unknown` into success, because another actor may have merged the pull request. `release_pull_request_operation` refuses every dispatched or unknown operation. A receipt-bearing call without a configured store fails closed.

Protected-branch merge and destructive repository administration retain approval. Ordinary file, branch, pull-request, release, release-asset, and wiki work relies on mapped identity, scopes, Forgejo ACLs, and audit records without requiring a second principal. `upload_release_asset` consumes an at-most-8-MiB hash-bound staged payload only after Forgejo accepts the multipart upload. Successful `create_pull_request` responses return a normalized PR directly at `result.pull_request` and a richer `result.readback`; sparse Forgejo create responses trigger authoritative base/head or open-PR readback. Merge reads back the PR by number, reports exact failing check contexts, and closes open no-diff PRs as stale with a comment.

## Generated API Coverage

The gateway pins the public Forgejo `17.0.1` Swagger document and classifies all 512 operations. The `16.0.0` pin is retained. Six endpoints are added, none removed; the reviewed runner operations, `rerun_action_run`, `rerun_failed_action_job`, and `create_organization_team` overlays are executable, and the remaining additions stay disabled.

`get_branch_status` accepts `owner/repository@branch` or a stable
`forgejo://branch/owner/repository/branch` URI. It returns one branch, at most
50 required contexts, and at most 50 commit statuses. Downstream branch and
status documents are capped at 64 KiB and 256 KiB respectively and use the
configured Forgejo request timeout.

`create_branch` creates one validated branch from a named existing branch
through the mapped Forgejo identity with `forgejo:pr:write`. Dry-run requests
validate and preview the target and options without calling Forgejo.

Generated coverage is metadata-only unless an endpoint has a reviewed semantic MCP operation; the generated coverage report lists the reviewed endpoints. `update_branch_protection` sets the required review count, optional paired CI settings and administrator enforcement, paired push and merge whitelists, stale-approval dismissal and rejected-review blocking. Governing the push whitelist requires `enable_push: true` in the same payload, because Forgejo applies the whitelist flag only inside its direct-push branch. An explicit `create_if_missing` can create only an exact `main` rule with at least one required approval, enabled nonempty CI contexts and administrator enforcement. Existing unrelated protection fields are preserved. A `dry_run` returns the before/proposed diff without writing; a real update reads the rule before and after the write and fails when the observed state differs from the approved proposal. An update that would leave an enabled merge whitelist with no identity is refused. The operation requires `forgejo:org:admin` plus an independent exact-payload approval, and its audit record keeps the consumed approval id and bounded before/after details.

## CLI

`forgejo-mcpctl` wraps the MCP endpoint for shell-based operators and agents while reading the bearer token from an environment variable.

Examples:

```sh
forgejo-mcpctl repository-metadata GetOpir/forgejo-keycloak-rust-mcp
forgejo-mcpctl branch-status GetOpir/forgejo-keycloak-rust-mcp@main
forgejo-mcpctl repository-issues GetOpir/forgejo-keycloak-rust-mcp --state open --limit 25
forgejo-mcpctl create-issue GetOpir/forgejo-keycloak-rust-mcp --title "Repair MCP adapter coverage"
forgejo-mcpctl api-coverage --filter semantic_overlay --limit 25
forgejo-mcpctl wiki-pages GetOpir/forgejo-keycloak-rust-mcp --limit 25
forgejo-mcpctl create-pull-request GetOpir/forgejo-keycloak-rust-mcp --head feature-branch --base main --title "Add feature" --dry-run
forgejo-mcpctl merge-pull-request GetOpir/forgejo-keycloak-rust-mcp#12 --method squash --dry-run
```
