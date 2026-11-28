# MCP Functions

Release `4.0.0` targets stable Forgejo `16.0.x` and final MCP `2026-07-28`.
When a Forgejo URL is configured,
the daemon verifies `/api/v1/version` before listening. `GET /health` reports
both `required_forgejo_version` and `verified_forgejo_version`.

The current release exposes:

`get_pr_checks` resolves each check's browser run number to the API `run_id` and sets `log_unavailable` when the repository no longer retains that run. Elsewhere, CI diagnostic targets use `list_action_runs.id`, which differs from the browser's `index_in_repo` and the PR number. The [diagnostic reference](../mcp-functions.md#exact-attempt-ci-diagnostics) describes the run-to-job lookup before reading a log.

The gateway also provides exact-head `list_action_run_jobs` and terminal-attempt `get_action_job_logs` under `forgejo:repo:read`. Their typed JSON bodies require `expected_head_sha`; log reads also require the real `job_id` and `attempt`. The gateway verifies run/repository/job identity before and after transfer, rejects partial/redirect/error responses, redacts before bounding text, and reports completeness and redacted-byte digests. It never forwards upstream credentials or error bodies. Use the [full diagnostic reference](../mcp-functions.md#exact-attempt-ci-diagnostics) for fields and limits. Review summaries include upstream `commit_id`, full body, login-string `user`, and dismissal/staleness flags; no state is converted into a PASS verdict.

- `GET /health`
- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`
- `GET /capabilities`
- `POST /mcp`

`POST /mcp` uses stateless MCP `2026-07-28` and supports `server/discover`,
`ping`, `tools/list`, and `tools/call`. Each request carries protocol version
and client capabilities in `params._meta`, plus matching
`MCP-Protocol-Version`, `Mcp-Method`, and conditional `Mcp-Name` headers.
Modern clients must accept both JSON and SSE responses. Discovery is
scope-filtered, private, and cache-aware. Supplied browser origins must match
the configured MCP resource origin.

Modern JSON-RPC requests require a string or number `id`; missing, `null`,
boolean, array, and object IDs are rejected before dispatch. The `Accept`
header uses exact comma-separated media ranges (parameters are allowed), so
prefix lookalikes such as `application/jsonx` do not pass validation.

The bounded `2025-03-26` compatibility profile retains `initialize`,
`notifications/initialized`, `ping`, `tools/list`, and `tools/call` without
server-issued session IDs. Calls in both profiles reuse the existing Keycloak
principal mapping, policy, Forgejo ACL, approval, bounded-response, rate-limit,
and audit path. The legacy typed `{"operation":"..."}` request remains
supported for existing scripts.

`tools/list` publishes an operation-specific schema for every advertised tool,
including required targets and structured mutation bodies. The gateway
canonicalizes JSON object and array bodies before approval hashing, so key
order and whitespace do not change approval identity. Comment and review text
remains literal.

The endpoint validates the token and evaluates policy for these registered operations:

- `gateway_probe`
- `list_repository_metadata`
- `get_branch_status`
- `list_repository_branches`
- `get_required_checks`
- `get_repository_file`
- `stage_repository_file_content`
- `create_branch`
- `create_repository_file`
- `update_repository_file`
- `commit_repository_files`
- `delete_branch`
- `update_branch_protection` (required reviews, paired CI/admin enforcement, push/merge whitelists, stale-approval dismissal and rejected-review blocking; preflight refusal of unknown or non-writer identities and of unmanaged team/deploy-key whitelists; dry-run diff with projection-gap identities; apply refused before PATCH for a known projection gap or an unmanaged team/deploy-key surface; other post-write readback mismatches reported as not sufficiently verified; explicitly approved safe exact-`main` creation)
- `update_repository`
- `create_organization_team`
- `list_repository_issues`
- `list_repository_assignees`
- `list_repository_milestones`
- `get_repository_milestone`
- `list_issue_comments`
- `create_issue`
- `create_issue_comment`
- `update_issue_milestone`
- `create_repository_milestone`
- `update_repository_milestone`
- `delete_repository_milestone`
- `list_pull_requests`
- `create_pull_request`
- `update_pull_request`
- `request_reviewers`
- `list_pull_request_reviews`
- `submit_pull_request_review`
- `get_pull_request_diff`
- `get_pr_checks`
- `list_action_runs`
- `list_action_run_artifacts`
- `list_releases`
- `list_notifications`
- `list_wiki_pages`
- `list_webhooks`
- `get_webhook`
- `create_webhook`
- `update_webhook`
- `delete_webhook`
- `test_webhook`
- `get_wiki_page`
- `create_wiki_page`
- `update_wiki_page`
- `credential_reference_status`
- `forgejo_api_coverage`
- `create_approval`
- `create_release`
- `upload_release_asset`
- `merge_pull_request`
- `get_pull_request_operation_receipt`
- `release_pull_request_operation`
- `update_pull_request_branch`
- `delete_repository`

Every governed record also names its call path. The gateway records `call_path` on the audit entry and on every MCP response beside `forgejo_login`, resolved from an explicit `X-Punch-Call-Path` header, then from the authenticated OAuth client configured as the model-facing wrapper (`FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS`, exact IDs or one trailing `*` prefix), and otherwise `direct`. Classifying the authenticated wrapper client keeps today's wrapper traffic correctly attributed, because it already arrives with its own service-account client. The header remains an explicit override. It is attribution only: no allow or deny decision reads it, no path is refused, and a `call_path` body field or tool argument never sets it.

The maintained governance layer injects an `X-Punch-Operation-Lease` HTTP header with a stable `operation_id`, an optional broker payload digest, and the broker lease, fence, host and instance after real admission; it is not a JSON body field or tool argument. With `FORGEJO_MCPD_OPERATION_RECEIPT_DIR`, the gateway persists a durable record before dispatch, marks it `dispatched` immediately before the upstream call, and writes `succeeded` only when its own upstream call returned success for the exact operation and head. A post-restart readback is stored as resolution evidence and keeps the outcome `unknown`; it never attributes another actor's merge. `release_pull_request_operation` refuses any dispatched or unknown operation. The receipt store is one shared directory with exclusive file locking and atomic replacement; a corrupt record fails closed.

`gateway_probe` returns identity and policy metadata. `list_repository_metadata` executes a read-only Forgejo API lookup when principal mapping and Forgejo URL settings are configured.

`get_branch_status` accepts `owner/repository@branch` or
`forgejo://branch/owner/repository/branch` with `forgejo:repo:read`. It requires
no approval and returns at most 50 required contexts and 50 commit statuses.
Branch and status documents are capped at 64 KiB and 256 KiB respectively.

`create_branch` accepts an `owner/repository` target and a JSON body with
required `new_branch_name` and optional `old_branch_name` (default `main`).
It uses the mapped Forgejo identity and never returns its token. Pass
`dry_run=true` to validate and preview the request without calling Forgejo.

Repository file targets use `owner/repository:path` or
`forgejo://file/owner/repository/path`. `get_repository_file` returns file
content by default; pass `state=metadata` for path/ref/blob SHA/size without
decoded content. Approval-backed create/update bodies use base64
`content`, optional `branch`, `new_branch`, `message`, and `signoff`; updates
also require the current file `sha`. Large updates may stage bytes once with
`stage_repository_file_content`, which returns `staging_id` and
`content_sha256`, then approve and execute `update_repository_file` with a
compact manifest containing `staging_id`, `content_sha256`, `branch`, `sha`,
and `message` instead of inline `content`. Successful writes stream and discard
any large file-content echo from Forgejo while retaining only compact commit
metadata, so the response echo does not impose a publication-size ceiling.
Multi-file publication stages each
path with `stage_repository_file_content`, then approves and executes
`commit_repository_files` with one manifest binding `branch`, base `sha`,
`message`, and every `files[]` entry. Creates require staged content, updates
require staged content plus the existing blob `sha`, and deletes require the
existing blob `sha` without staged content. The gateway rehashes staged bytes,
commits atomically through Forgejo `POST /repos/{owner}/{repo}/contents`,
consumes each staging record once, and purges staged blobs after success. It
validates the complete manifest before recording all consumption rows through
one locked ledger pass, keeping post-commit bookkeeping bounded as the file
count grows. These
calls create commits directly on Forgejo, so there is no separate REST `push`
step.


When a publication supplies `new_branch`, ambiguous transport results are
reconciled against that candidate branch, never the base `branch`. The gateway
never replays an ambiguous write. The whole write plus reconciliation lifecycle
is bounded by the configured Forgejo request timeout plus a fixed 10-second
reconciliation allowance; individual requests keep the configured timeout. A
confirmed reconciliation returns the exact commit and `commit.reconciliation`
with `outcome`, `phase`, `candidate_branch`, `upstream_status` and a bounded
upstream `request_id`. An absent candidate branch, an unchanged candidate head, or an
incomplete readback returns HTTP 504 with `outcome: "pending"`,
`retry_safe: false` and the same safe diagnostics; branch absence never proves
rejection, and a commit that completes later remains visible through an ordinary
branch read. Diagnostic fields never include credentials, staged content,
request bodies or upstream error bodies.

Mode-aware publication adds `mode` and `expected_prior_mode` to structured file entries; accepted modes are `100644`, `100755`, and `120000`. Annotate every entry in a mode-aware batch: creates require `mode`, updates require both modes, and deletes require `expected_prior_mode`. Symlinks stage their relative target bytes, never the target file. Targets escaping the repository, link chains, writes through symlink ancestors, and submodules are refused. Legacy manifests retain the existing `/contents` path.

Mode-aware batches require `FORGEJO_MCPD_STRICT_DIFFPATCH_CAS=true` and a fresh `X-Forgejo-Diffpatch-CAS: commit-sha-v1` response from `/api/v1/version`, including a second check immediately before writing. Enable this only after a durable deployment canary verifies exact-head and atomic-ref CAS, binary bytes, and Git modes, binding its receipt to the backend image and gateway revision. A Forgejo update without the capability disables modes automatically while ordinary operations remain available. `/capabilities` reports `structured_commit_modes: "commit-sha-v1"` only when available; `tools/list` otherwise omits the mode fields. The caller cannot supply patch text: the gateway constructs Git binary literals from hash-bound staging, uses the reviewed CAS-only `/diffpatch-cas` adapter (ordinary `/diffpatch` is never used for mode writes), and checks the exact single parent, affected paths, blob IDs, and modes before returning `commit.commit_sha` and `commit.tree_sha`. Ambiguous outcomes are inspected without reposting. `FORGEJO_MCPD_MODE_PATCH_BYTES` bounds generated patch and tree-inventory memory (default 100663296 bytes, accepted range 1024 through 536870912); the configured Forgejo request timeout plus a fixed reconciliation allowance bounds the complete operation.

The staging body may set `content_encoding` to `gzip`; in that case `content` is the base64 form of gzip bytes, while `content_sha256` and the returned byte length describe the decompressed file. Identity and gzip staging both enforce an 8 MiB decoded limit.

Phase 2 baseline tools:

- `list_repository_issues`: bounded issue summaries for `owner/repository`.
- `list_repository_assignees`: bounded list of logins assignable to issues in `owner/repository` (max 50).
- `list_repository_milestones`: one bounded page of repository milestones; `state=open|closed|all` defaults to `open`, and each item carries a stable `forgejo://milestone/{owner}/{repo}/{id}` URI.
- `get_repository_milestone`: one milestone by `owner/repository@milestone/<id>` (or `forgejo://milestone/owner/repository/<id>`); the `milestone/` marker keeps the id distinct from an issue number. `404`/`403` stay honest, a Forgejo name-fallback result is refused as not found so `id` and URI agree, and an empty list is never guessed into a milestone.
- `list_issue_comments`: one bounded conversation page for an issue or pull request (`owner/repository#number`), returning author, body, `created_at`, `updated_at`, and an explicit body-truncation marker; `next_cursor` means more comments remain.
- `create_issue`: additive issue creation for `owner/repository`.
- `create_issue_comment`: additive issue or pull-request comment for `owner/repository#number` or `owner/repository#pull/<number>`; an issue and a pull request share one index, so both spellings post to the same comment endpoint.
- `list_pull_requests`: bounded pull-request summaries; each item includes the author login as `author` when Forgejo returns it, and `null` otherwise.
- `create_pull_request`: PR creation from a pushed branch through mapped identity, with optional assignee and reviewer request inputs. The body must close or explicitly reference every open issue it names (`Closes #N` or `Part of #N` / `Related to #N`); a URL or markdown link is only a cross-reference and never a close. A title's `(#N)` completion claim must be closed by the body, including when the body is omitted; closed issues, pull requests and absent issues need no marker. A refusal names both remedies and writes no pull request; at most 32 issues per body may need a state read. Successful responses return the normalized PR at `result.pull_request`, including `author` when Forgejo returns it. Configured repository queues reserve capacity atomically across shared-store writers and return `result.queue_admission`; reopen through `update_pull_request` uses the same gate. When unresolved attempts block capacity, the gateway runs one deterministic reconciliation pass over the complete pull-request history in 20-record pages under a dedicated 2 MiB page bound. It settles only a uniquely bound `completed` attempt whose pull request was created no earlier than the reservation minus a documented one-minute clock-skew allowance, or a `not_applied` attempt with a recorded complete 500 reply and no match; a page over the bound during the pass is a named `page_over_limit` refusal, and every other attempt is retained with durable `.reconciliation.json` and `.reconciliations.jsonl` evidence instead of an expiry. Dry runs explicitly do not reserve capacity. Reviewer selection that Forgejo refuses (`422 NotValidReviewRequest`, reason `Doer can't choose reviewer`) is reported as a message naming the missing grant rule, never as the raw upstream body.
- `update_pull_request`: updates supported PR fields. `draft` sets draft state through the configured work-in-progress title prefix and is verified on readback; pass `draft_prefix` when the instance overrides the default `WIP:` / `[WIP]` pair.
- `list_pull_request_reviews`: bounded review summaries for `owner/repository#number`.
- `submit_pull_request_review`: submit an evidence-backed `COMMENT`, `REQUEST_CHANGES`, or `APPROVED` review as the mapped reviewer identity; pass the review text in `body`, the verdict in `state`, and the exact 40-character head in `commit_id`. `forgejo:pr:review` covers all three states; the deprecated `forgejo:pr:write` and `forgejo:approval:grant` remain accepted for compatibility. The gateway sends `event` and `commit_id` in one create call and verifies state and commit id on readback. Missing `state` defaults to `COMMENT`. `dry_run=true` returns a non-executing preview.
- `get_pull_request_diff`: bounded pull-request metadata, changed-file summaries, and diff text for `owner/repository#number`.
- `list_action_runners`: bounded runner registrations for a repository, organization, or, with `forgejo:runner:admin`, the instance (`forgejo://admin`). Returns `id`, `uuid`, `name`, labels, Forgejo status, and a derived `busy` flag.
- `get_action_runner_registration_token`: stages one short-lived registration token for a bounded host step and returns only a reference, consume path, and expiry. The token value never enters MCP or audit output.
- `delete_action_runner`: deletes one exact `runner_id`/`expected_uuid` registration after different-principal exact-payload approval. An absent registration is idempotent success and a uuid mismatch is refused.
- `list_releases`: bounded release summaries.
- `list_notifications`: bounded notification summaries for the mapped Forgejo principal.
- `list_webhooks` / `get_webhook`: repository (`owner/repository`) or organization (bare name) hook reads under the dedicated `forgejo:webhook:read` scope. Every item is rebuilt from the closed allowlist (`id`, `resource_uri`, `type`, `url`, `content_type`, `events`, `active`, `branch_filter`, timestamps); `config`, secrets, authorization headers, metadata, and unknown keys never leave the gateway.
- `create_webhook` / `update_webhook` / `delete_webhook`: the reviewed write surface under `forgejo:webhook:write`. Create and update are `write_mutating`; delete is `destructive`; each needs a single-use exact-payload approval from a different mapped principal. Secrets are `env:`/`file:` references only, the destination must match `FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST` with default deny, and every mutation verifies a redacted readback. Update requires `url`, `events`, `branch_filter`, and `active`; it rejects `secret_ref` rotation and preserves an omitted authorization header.
- `test_webhook`: one bounded, per-hook rate-limited Forgejo test delivery for an existing repository hook under `forgejo:webhook:write`. The stored URL is revalidated; no caller payload, URL, events, or organization target is accepted.
- `list_wiki_pages`: bounded wiki page metadata for `owner/repository`.
- `get_wiki_page`: bounded wiki page metadata for `owner/repository`; pass the page name in `query`.
- `create_wiki_page`: mapped-identity wiki page creation with `title`, `content_base64`, and optional `message`.
- `update_wiki_page`: mapped-identity wiki page update with `title`, `content_base64`, and optional `message`.
- `credential_reference_status`: mapped identity and downstream token environment-variable presence without secret values.

Phase 3 generated coverage tool:

- `forgejo_api_coverage`: bounded metadata from the pinned Forgejo `16.0.0` Swagger document. It classifies all 506 operations by target type, risk, approval requirement, and exposure. It does not execute arbitrary Forgejo endpoints.

Capability discovery:

- `GET /capabilities` lists registered operation names, required scopes, risk classes, and approval requirements.

List operations accept `limit` and `cursor`. The server caps `limit` with `FORGEJO_MCPD_MAX_PAGE_LIMIT` and returns `next_cursor` when another page may exist.

`list_action_run_artifacts` uses `owner/repository#run_id` and returns metadata plus a gateway download URL. A download applies the separate `download_action_artifact` policy to an audit target containing the repository, run ID, and artifact ID, then repeats Keycloak authentication, `forgejo:repo:read`, principal mapping, Forgejo repository authorization, run ownership, expiry, and configured byte-limit checks. Artifact bytes travel over a private, non-cacheable authenticated HTTP response rather than through MCP or model context. Success is audited only after upstream EOF; incomplete and failed streams produce one downstream-failure record.

Runner targets are explicit: `owner/repository` (or `forgejo://repository/...`) is repository scope, a bare organization name (or `forgejo://organization/...`) is organization scope, and `forgejo://admin` is instance scope. `list_action_runners` returns bounded labels and the authoritative `id`/`uuid`; repository and organization reads use only directly owned registrations, while the admin read includes all visible runners and requires `forgejo:runner:admin`. `get_action_runner_registration_token` writes the token to a mode-0600 host-readable file under `FORGEJO_MCPD_RUNNER_TOKEN_DIR` (default `runner-tokens` beside the approval store) and returns only `registration_token_reference`, `consume_path`, and `expires_at_epoch`; the bounded host step consumes the file and removes it. Expired files are purged on later requests; the TTL defaults to `900` seconds and is bounded to 60–3600. `delete_action_runner` requires an approval for the exact target and `{runner_id, expected_uuid}` body, re-reads the runner before deleting, refuses an id that now carries another uuid, and treats an absent registration as idempotent success. These operations enable independent, reproducible CI runner registration without a human-supplied one-off token.

Resource summaries include stable `forgejo://...` resource URIs. Examples:

- `forgejo://repository/GetOpir/forgejo-keycloak-rust-mcp`
- `forgejo://branch/GetOpir/forgejo-keycloak-rust-mcp/main`
- `forgejo://issue/GetOpir/forgejo-keycloak-rust-mcp/1`
- `forgejo://pull/GetOpir/forgejo-keycloak-rust-mcp/1`
- `forgejo://release/GetOpir/forgejo-keycloak-rust-mcp/v0.10.0`
- `forgejo://notification/123`
- `forgejo://wiki-page/GetOpir/forgejo-keycloak-rust-mcp/Home`

High-risk mutations such as repository deletion require explicit reviewed policy
and approval; unrelated administrator operations remain disabled. Release
`4.0.0` supports stateless MCP `2026-07-28`, bounded branch-status readback,
per-agent admission control, pull-request diff inspection, evidence-backed
review submission, additive issue creation, atomic approval consumption,
normalized PR readback, merge status reporting, stale no-diff PR closure,
release creation, mapped-identity wiki publication, bounded outbound Forgejo
requests, safe credential-reference status, generated API classification,
Forgejo 16 startup verification, and HTTPS setup guards while keeping
non-reviewed generated endpoints disabled.

For pull-request merge readiness, the gateway enforces only contexts configured as required on the pull request's base branch. Within that required set, `skipped` Forgejo contexts are terminal and non-blocking; pending, missing, error, and failure contexts remain blocking. Advisory checks do not become an additional merge policy.

With `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION`, a `merge_pull_request` approval is the pull request's single integration reservation: `create_approval` collects the ordered open/unmerged, exact-head, official independent-approval and required-check observations on the record before it acquires the reservation; `skipped` required contexts are non-blocking, a truncated status list is refused, and the reservation is keyed on the parsed pull-request identity so every spelling shares it. A second principal is refused with the holder and expiry; an active reservation needs a bounded `takeover_reason` to take over, and an expired one is revoked and replaced. `merge_pull_request` must present the active reservation's `approval_id`; a moved head or retargeted base is refused, and an already-merged pull request ends with `already_merged: true` and revokes the unused record. Without the flag, no reservation is created or required: each approval record stays independently usable, and a duplicate confirmation does not supersede an earlier record. With `FORGEJO_MCPD_STANDING_MERGE_APPROVAL` (requires the reservation and an approval store), a merge that omits `approval_id` admits that reservation from the existing independent approval in the same call; the record is attributed to the reviewer (`basis: independent_review`), the reviewer must be neither author nor executor, and the approver/executor separation still refuses a reviewer that is the executor.

`create_approval` creates a short-lived record for one exact approval-gated operation payload. The gateway binds that record to the requested operation, target, supported state, SHA-256 body hash, and approving principal. A supplied `state` must also exist in the requested operation's executable MCP schema; merge approvals omit `state` and bind the expected head through `head_commit_id` in the exact body. Execution requires a different mapped principal. For operations other than a merge, the approval is consumed before the Forgejo call and replay is denied. A merge claims the record before dispatch and consumes it only after Forgejo confirms the merge; a refusal or an already-merged pull request releases the same record for a retry, an empty Forgejo error body is resolved by reading the pull-request state, and an unresolved outcome allows one retry before a new record is required. Protected-branch merge and destructive repository administration retain this gate. Ordinary feature-branch, pull-request, wiki, and release operations do not. `upload_release_asset` accepts `owner/repository#release-id` plus a filename, staging ID, SHA-256 hash, and optional content type; it consumes staged content after a successful multipart upload.

`submit_pull_request_review` is review-scoped but not approval-gated.
`create_approval` therefore correctly rejects it as a requested operation.
Reviewers use `forgejo:pr:review`, which authorizes only
`submit_pull_request_review`; it does not authorize approval-record creation,
merge, branch, PR-write, or repository administration. The deprecated
`forgejo:pr:write` and `forgejo:approval:grant` scopes remain accepted for
compatibility. The exact 40-character head `commit_id` is required.

PR creation body fields:

- Required: `head`, `base`, `title`.
- Optional: `body`, `draft`, `assignee`, `assignees`, `reviewers`.

Reviewer requests are attempted after PR creation and reported separately as `reviewer_request_status` and `reviewer_request_error`.

After execution, `result.pull_request` always contains a normalized PR object with `number`, `state`, `title`, and `url` or `html_url`. Head/base `ref`, `sha`, `label`, `mergeable`, `merged`, and `merge_commit_sha` are included when Forgejo returns them. `result.readback` persists the PR number, head SHA, state, merged state, merge commit SHA, combined check state, branch-ref existence, and stale classification. Sparse create responses trigger base/head readback before list-based matching. No successful response is returned without a PR number.

Before merge, the gateway reads the PR back by number and checks the head SHA status. Non-green check failures include exact context, status, and URLs. Open PRs with no commits and no changed files ahead of base are commented and closed as stale instead of reported as unfinished work.

The optional `forgejo-mcpctl` binary wraps these operations from a shell while reading the bearer token from an environment variable rather than a command-line argument.

Coverage examples:

```sh
forgejo-mcpctl api-coverage --filter semantic_overlay --limit 25
forgejo-mcpctl branch-status GetOpir/forgejo-keycloak-rust-mcp@main
forgejo-mcpctl api-coverage --filter destructive --query repo --limit 25
forgejo-mcpctl create-pull-request GetOpir/forgejo-keycloak-rust-mcp --head feature-branch --base main --title "Add feature" --dry-run
forgejo-mcpctl create-issue GetOpir/forgejo-keycloak-rust-mcp --title "Repair MCP adapter coverage"
forgejo-mcpctl wiki-pages GetOpir/forgejo-keycloak-rust-mcp --limit 25
forgejo-mcpctl create-wiki-page GetOpir/forgejo-keycloak-rust-mcp --title Agent-Runbook --content-base64 IyBBZ2VudCBSdW5ib29rCg== --dry-run
forgejo-mcpctl credential-reference-status
```

## Workflow dispatch

`dispatch_workflow` starts one named workflow on a full expected commit under the existing `forgejo:repo:write` role and Forgejo ACLs. No extra approval is required. Its bounded body carries `workflow`, `ref`, `expected_head_sha` and optional string `inputs`; the result identifies the returned run when available. Source movement is refused before dispatch. Unknown POST outcomes require exact-run reconciliation before another dispatch, and input values never appear in gateway receipts or audit records. See the [dispatch reference](../mcp-functions.md#exact-revision-workflow-dispatch) for limits, timeout behavior and acceptance semantics.

## Same-event CI rerun

`rerun_action_run` reruns the same API run and original event through mapped
Forgejo repository-write authority, with no additional approval. It requires
the reviewed stable Forgejo 17.0.1 API and is hidden on Forgejo 16. Its target is
`owner/repository#<list_action_runs.id>`, never a PR number or UI run index.

The required body contains the full `expected_head_sha`, `expected_attempt`
(maximum real job attempt from `list_action_run_jobs`) and observed terminal
`expected_status` (`success`, `failure`, `cancelled` or `skipped`). Fresh bounded
run/job observations verify exact identity and reject drift before one POST.
HTTP 204 means accepted, not green CI. Receipts retain the same run and prior
attempt; they do not invent a new run or attempt number.

Unknown submissions return `outcome=unknown` and `retry_safe=false`. Reconcile
actual run/job progress before another invocation; an unchanged immediate read
does not prove enqueue failure. The API has no atomic CAS or idempotency key,
so serialize submissions under one repair owner. Preserve user Stops and
supersession; never automatically rerun every old cancelled job. Existing
Actions bounds and credential-safe transport apply. See the
[complete reference](../mcp-functions.md#same-event-action-run-rerun).

Commit staging has configurable preflight budgets: `FORGEJO_MCPD_COMMIT_FILES` defaults to 20000 files (maximum 100000), and `FORGEJO_MCPD_COMMIT_SOURCE_BYTES` defaults to 268435456 decoded source bytes (maximum 1073741824). Every staged record is checked before file contents are loaded; gzip does not reduce the charged decoded size. Budget failures return HTTP 413 without an upstream mutation. Tree reads validate complete paginated inventories and cache them per immutable tree; final deletion checks require proven absence and never treat request failures as deletion success.

## Failed-PR job rerun

`rerun_failed_action_job` retries a selected failed API job only after the complete run has failed and all jobs are terminal, with no cancelled jobs. Its normal same-repository PR must remain open and unmerged at the exact expected head. Both run event fields, PR number and complete job identity must remain stable across two preflight observations.

The target is `owner/repository#<API run id>`. Its required body fields are `expected_head_sha`, `expected_attempt` (the selected job's actual attempt), `job_id` and `allow_run_artifact_reset:true`. Forgejo invalidates **ALL parent-run artifacts** and reruns dependent jobs, including successful or skipped dependents. It cannot promise that only the selected job executes. Existing repository-write authority and Forgejo ACLs apply without a new approval.

Stable Forgejo 17.0.x from 17.0.1 is required. Both rerun entrypoints serialize per run within one process under the whole deadline. Assign one owner across processes; there is no upstream CAS or idempotency key. Acceptance is not green CI, and unknown POST outcomes must be reconciled without automatic retry. Dry run checks local fields and mapping only. See the [full reference](../mcp-functions.md#failed-pr-job-rerun) for effects, bounds and audit evidence.

```sh
forgejo-mcpctl rerun-failed-action-job example/project#733 --expected-head-sha 0123456789abcdef0123456789abcdef01234567 --expected-attempt 2 --job-id 91 --allow-run-artifact-reset --dry-run
```

## Governed pull-request branch update

`update_pull_request_branch` rebases or merges the current base into one
same-repository open pull-request head through the mapped Forgejo identity. It
requires `forgejo:pr:merge` and a single-use approval from a different mapped
principal, bound to the exact operation, target and body.

Its target is `owner/repository#number`. The required body is `style`
(`rebase` or `merge`), the full `head_commit_id`, and the full
`base_commit_id` that the approver reviewed. The gateway refuses a closed or
merged pull request, a fork or otherwise cross-repository head, a head that is
the repository default branch, and head or base commits that moved after
approval. It never rewrites `main` and never uses a credential outside the
mapped identity.

Forgejo computes the rebased or merge commit; the caller cannot supply an
arbitrary target commit because Forgejo exposes no ref-update endpoint. A
`409` conflict or stale-base response is returned after the approval is
consumed, so a fresh approval and review are required for the new revisions.
On success the receipt reports whether the head moved, whether the update was
already up to date, the pre-update head/base, and the post-update readback.
`dry_run=true` previews without an approval or Forgejo call. Agents must use
this operation rather than pushing a reviewed head with their own credential;
the gateway cannot block an out-of-band `git push` at the network layer. See
the [full reference](../mcp-functions.md#governed-pull-request-branch-update).

## Governed repository collaborator access

`grant_repository_collaborator_access` accepts a typed `owner/repository` target and `body: {"username":"worker","permission":"read"}` (or `write`). It requires `forgejo:org:admin`, a mapped Forgejo repository administrator, and a single-use exact-target/body approval from another mapped principal. It cannot grant admin, remove access, manage teams or forward arbitrary endpoints. Usernames are bounded ASCII logins; extra body fields are refused.

A dry run validates inputs and performs bounded mapped repository administrator, username and current permission reads without consuming an approval or sending PUT. It returns before_permission, would_change and already_satisfied for reconciliation. Execution verifies the repository administrator ACL and existing username, then reads effective permissions. A verified equal or stronger permission returns `already_satisfied:true` without PUT. Missing, unreadable or unknown permission data fails closed; HTTP 404 is not treated as no access. A weaker verified permission permits one PUT and bounded fresh permission readback. Results contain only username, requested/before/after permissions and change flags; normal audit records bind the principal, operation, target, decision and downstream status.

The complete operation, including gateway-local serialization, has the configured Forgejo request deadline; individual JSON responses are capped at 16KiB. Requests using the same shared client are serialized, including differently cased repository/user aliases. Forgejo collaborator PUT has no compare-and-swap: a simultaneous external administrator can race the permission read and write. Coordinate external permission writers; this operation preserves observed stronger access but does not promise globally monotonic permissions. No mutation is automatically replayed after a timeout, refusal or failed readback. Inspect current access before obtaining a new exact approval.

## Repository milestone lifecycle

`create_repository_milestone` accepts a typed `owner/repository` target and a
body with `title`, optional `description`, optional `state` (`open`/`closed`,
default `open`), and optional RFC3339 `due_on`. It requires
`forgejo:issue:write`, sends exactly one POST, and verifies the returned id,
title, state, and requested deadline instant. A timeout or 5xx after the POST
is reported as `outcome: "uncertain"` with a reconciliation receipt; the
gateway never retries the create.

`update_repository_milestone` and `delete_repository_milestone` use
`owner/repository@milestone/<id>` or
`forgejo://milestone/owner/repository/<id>` and require a single-use exact
approval from a different mapped principal. Update PATCHes only supplied
`title`, `description`, `state`, or `due_on`, optionally checks
`expected_updated_at` before writing, and verifies every field after the write.
Forgejo 17.0.1 cannot clear a deadline, so `due_on: null` and
`clear_due_on: true`, or a zero-valued `due_on` are refused as `unsupported`
instead of silently keeping the old value. Before update or delete the gateway
lists milestones under a bounded cap and refuses with `409` when a different
milestone's exact title equals the requested numeric id, so Forgejo's
name-fallback cannot reach another milestone after a concurrent id
disappearance. Delete re-reads the milestone immediately before `DELETE`,
refuses a milestone that still has linked issues unless `force: true`, reports
the latest observed detached count, and requires a `404` readback.

`update_issue_milestone` accepts `owner/repository#number` and exactly one of
`{"milestone": <positive id>}` or `{"clear_milestone": true}`. It requires
approval, confirms the milestone resolves in the same repository, sends a
milestone-only PATCH, and verifies that state, title, labels, and assignees
are unchanged. See the
[full reference](../mcp-functions.md#repository-milestone-lifecycle).
