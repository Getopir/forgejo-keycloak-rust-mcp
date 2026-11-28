# MCP Functions

`4.0.0` exposes a hardened, curated MCP endpoint for stable Forgejo `16.0.x`
using final MCP `2026-07-28`. It includes bounded source/check/action reads and
approval-backed source, PR, branch, and repository lifecycle writes.

Merge readiness treats Forgejo `skipped` contexts as terminal and non-blocking. This permits event-specific workflows where, for example, a push-only job is intentionally skipped on a pull-request run, while pending, error, and failure contexts continue to block the merge.

`submit_pull_request_review` records an evidence-backed `COMMENT`,
`REQUEST_CHANGES`, or `APPROVED` review as the mapped reviewer identity. All
three states require the dedicated `forgejo:pr:review` scope. The deprecated
`forgejo:pr:write` scope is still accepted for `COMMENT` and
`REQUEST_CHANGES`, and `forgejo:approval:grant` is still accepted for
`APPROVED`. The caller must pass the exact 40-character head `commit_id`; the
gateway sends `event` and `commit_id` in one create call and verifies both the
stored state and the commit id on readback. The operation never accepts a
caller-supplied Forgejo token and returns a bounded review summary for
authoritative readback. It is not approval-gated, so `create_approval` is
neither required nor applicable. `dry_run=true` returns a non-executing
preview and never submits a Forgejo review.

## HTTP Surface

### `GET /health`

Returns service health and the running build identity:

```json
{"service":"forgejo-mcpd","status":"ok","version":"4.14.0","build_commit":"<40-hex>","build_tree":"<40-hex>","operation_receipts":"configured","shutdown_drain_timeout_seconds":75,"required_forgejo_version":"16.0.0","verified_forgejo_version":"16.0.0+gitea-1.22.0"}
```

`verified_forgejo_version` is `null` only when the daemon runs without a
configured Forgejo URL, in which case Forgejo-backed tools are unavailable.
`status` is `draining` after a shutdown signal. `operation_receipts` is
`configured` or `disabled`. Release builds embed `build_commit` and
`build_tree`; a source build that does not set the build environment leaves
those fields `null`.

### `GET /.well-known/oauth-protected-resource`

Returns OAuth protected-resource metadata for clients:

```json
{
  "resource": "https://mcp.example.org/mcp",
  "authorization_servers": ["https://keycloak.example.org/realms/forgejo-agents"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["forgejo:repo:read"],
  "resource_signing_alg_values_supported": ["RS256"]
}
```

### `GET /capabilities`

Returns unauthenticated operation metadata for operators and agents:

```json
{
  "operations": [
    {
      "name": "create_pull_request",
      "scope": "forgejo:pr:write",
      "risk": "write_mutating",
      "approval_required": false,
      "description": "Create a pull request and optional review requests through mapped Forgejo identity."
    }
  ],
  "disabled_but_planned": [
    {
      "name": "get_pr_checks",
      "scope": "forgejo:pr:read",
      "risk": "read_private",
      "approval_required": false,
      "reason": "planned read operation for PR readiness"
    }
  ]
}
```

This endpoint does not expose secrets and does not prove access to Forgejo data. It is for discovery of operation names, required scopes, risk classes, approval policy, and planned disabled operations.

### `POST /mcp`

The primary protocol is stateless MCP `2026-07-28` JSON-RPC. The protected
endpoint supports:

- `server/discover`
- `ping`
- `tools/list`
- `tools/call`

Every modern request is a self-contained HTTP POST and must include:

- `Accept: application/json, text/event-stream`
- `MCP-Protocol-Version: 2026-07-28`
- `Mcp-Method` matching the JSON-RPC `method`
- `Mcp-Name` matching `params.name` for `tools/call`
- `params._meta.io.modelcontextprotocol/protocolVersion`
- `params._meta.io.modelcontextprotocol/clientCapabilities`

The JSON-RPC `id` is mandatory for modern requests and must be a string or
number. The gateway rejects missing, `null`, boolean, array, and object IDs
before tool dispatch. `Accept` is parsed as comma-separated media ranges:
parameters are permitted, but lookalike prefixes such as `application/jsonx`
and `text/event-streaming` do not satisfy the contract.

The gateway returns `-32020` for missing or mismatched routing headers,
`-32022` for unsupported versions, and `-32602` for malformed per-request
metadata. Unknown modern methods return HTTP `404` with `-32601`. A supplied
`Origin` must match the configured public MCP resource origin.

Every request is authenticated. `tools/list` returns only operations allowed by
the validated Keycloak token's scopes. Tool arguments never accept an
`operation` override: the selected MCP tool name determines the operation.
`tools/call` reuses the same principal mapping, scope policy, Forgejo ACL,
approval, rate-limit, response-bound, and audit implementation as the typed
operation API.

Each request is also attributed to the path it arrived on. The gateway records
`call_path` on the audit entry and on every MCP response beside `forgejo_login`,
resolved in this order:

1. an explicit `X-Punch-Call-Path: wrapper` or `X-Punch-Call-Path: direct`
   header, when it is present and readable;
2. the authenticated OAuth client (`azp` or `client_id`) when it matches a
   configured wrapper client, because the model-facing wrapper today arrives
   with its own service-account client while the agent's direct client keeps the
   same mapped identity;
3. otherwise `direct`.

Configure wrapper clients with `--wrapper-oauth-clients` /
`FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS`. Entries are exact Keycloak client IDs or
one prefix followed by a trailing `*`; there is no default entry, and a bare `*`
is rejected because it would label every caller as the wrapper. Classification
reads the authenticated token, so it holds before the wrapper starts sending the
header, and the header stays available as an explicit override for future
clients. The result is attribution, not authorization: it never changes
authentication, scope, approval, rate-limit or Forgejo ACL enforcement, no
request is refused for naming, omitting or misstating it, and a `call_path` JSON
body field or tool argument is never read as attribution.

Each tool descriptor is generated from its operation contract and identifies
the required target, paging, review state, approval, dry-run, and structured
body fields that operation accepts. JSON object and array bodies are
canonicalized before approval hashing; equivalent key order and whitespace do
not create different approvals. Plain text comment and review bodies retain
their literal text semantics.

Example server discovery request:

```http
POST /mcp HTTP/1.1
Authorization: Bearer <keycloak-access-token>
Accept: application/json, text/event-stream
Content-Type: application/json
MCP-Protocol-Version: 2026-07-28
Mcp-Method: server/discover
```

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "server/discover",
  "params": {
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": {
        "name": "example-client",
        "version": "1.0.0"
      },
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}
```

Example tool call:

```http
POST /mcp HTTP/1.1
Authorization: Bearer <keycloak-access-token>
Accept: application/json, text/event-stream
Content-Type: application/json
MCP-Protocol-Version: 2026-07-28
Mcp-Method: tools/call
Mcp-Name: list_repository_metadata
```

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "list_repository_metadata",
    "arguments": {
      "target": "owner/repository"
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}
```

`server/discover` reports support for `2026-07-28` and the bounded legacy
`2025-03-26` compatibility profile. Discovery and scope-filtered `tools/list`
return a finite `ttlMs` and `cacheScope: "private"`. Modern results include
`resultType: "complete"` and
`_meta.io.modelcontextprotocol/serverInfo`. Tool input schemas declare JSON
Schema 2020-12 and never dereference external `$ref` URIs.

For existing clients, `initialize`, `notifications/initialized`, `ping`,
`tools/list`, and `tools/call` remain available under the `2025-03-26`
compatibility profile when the request does not select modern metadata/header
semantics. This profile does not issue or require `Mcp-Session-Id`.

Successful and denied operation responses are returned in standard MCP
`content`, `structuredContent`, and `isError` fields. Authentication failures
remain HTTP `401` so OAuth-aware clients can renew their bearer token.

For compatibility with existing scripts, the endpoint also accepts the
original typed operation request:

```json
{
  "operation": "gateway_probe",
  "requested_operation": "merge_pull_request",
  "target": "owner/repository",
  "query": "repo",
  "limit": 25,
  "cursor": "2",
  "state": "open",
  "body": "Evidence-backed review result",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a",
  "dry_run": true
}
```

Compatibility response fields:

- `request_id`: unique audit correlation ID.
- `subject`: Keycloak subject from the validated token.
- `oauth_client`: OAuth client ID when present.
- `preferred_username`: optional Keycloak username.
- `call_path`: `wrapper` when the request came through the model-facing wrapper
  (explicit `X-Punch-Call-Path`, or the authenticated wrapper OAuth client),
  otherwise `direct`; attribution only.
- `operation`: requested operation.
- `requested_operation`: operation to approve when `operation` is `create_approval`.
- `allowed`: policy decision.
- `reason`: allow or deny reason.
- `required_scope`: scope needed for the operation.
- `approval_required`: whether the operation is high-risk.
- `target`: caller-supplied target string for audit context.
- `query`: optional search query for metadata operations such as `forgejo_api_coverage`.
- `result`: operation-specific bounded output for Phase 2 tools.
- `limit`: effective server-capped page limit for list operations.
- `next_cursor`: page token for the next list call, when Forgejo returned a full page.

Resource summaries include `resource_uri` values. Current forms are:

- `forgejo://repository/{owner}/{repo}`
- `forgejo://branch/{owner}/{repo}/{branch}`
- `forgejo://issue/{owner}/{repo}/{number}`
- `forgejo://pull/{owner}/{repo}/{number}`
- `forgejo://pull-review/{owner}/{repo}/{pull_number}/{review_id}`
- `forgejo://release/{owner}/{repo}/{tag}`
- `forgejo://milestone/{owner}/{repo}/{id}`
- `forgejo://notification/{id}`
- `forgejo://issue-comment/{owner}/{repo}/{issue_number}/{comment_id}`
- `forgejo://wiki-page/{owner}/{repo}/{title}`

## Registered Operations

| Operation | Scope | Risk | Approval | Current behavior |
| --- | --- | --- | --- | --- |
| `gateway_probe` | `forgejo:repo:read` | Read private | No | Authenticates caller and returns policy decision metadata. |
| `list_repository_metadata` | `forgejo:repo:read` | Read private | No | Maps the Keycloak principal to a Forgejo account and fetches bounded repository metadata through Forgejo API when Phase 1 config is present. |
| `get_branch_status` | `forgejo:repo:read` | Read private | No | Returns one typed branch target, protection metadata, at most 50 required contexts, and at most 50 combined commit-status summaries. |
| `list_repository_branches` | `forgejo:repo:read` | Read private | No | Returns one server-capped page of branch names, commit ids, protection state, and caller push/merge permissions. |
| `get_required_checks` | `forgejo:repo:read` | Read private | No | Returns at most 50 required status-check contexts for one branch. |
| `get_repository_file` | `forgejo:repo:read` | Read private | No | Reads one file; `query` selects an optional ref; `state=metadata` returns path/ref/blob SHA/size without decoded content. |
| `stage_repository_file_content` | `forgejo:repo:write` | Write additive | No | Stages one repository file payload server-side and returns a hash-bound staging reference for approval. |
| `create_branch` | `forgejo:pr:write` | Write additive | No | Creates one validated branch from `old_branch_name` (default `main`) and returns authoritative branch metadata. `dry_run=true` validates and previews without calling Forgejo. |
| `create_repository_file` | `forgejo:repo:write` | Write mutating | No | Creates one file and server-side commit from bounded base64 content. |
| `update_repository_file` | `forgejo:repo:write` | Write mutating | No | Updates one file using its current blob SHA and creates a server-side commit from inline base64 content or a hash-bound staged manifest. |
| `commit_repository_files` | `forgejo:repo:write` | Write mutating | No | Atomically commits multiple hash-bound staged files through one manifest and Forgejo `POST /repos/{owner}/{repo}/contents`. |
| `delete_branch` | `forgejo:pr:write` | Destructive | No | Deletes one non-default feature branch through mapped identity and Forgejo ACLs. |
| `update_branch_protection` | `forgejo:org:admin` | Write mutating | Yes | Sets required reviews, paired CI/admin protection, push and merge whitelists, stale-approval dismissal and rejected-review blocking; explicit safe `main` creation is supported. `dry_run=true` returns the before/proposed diff without writing. Every managed setting is read back from Forgejo. |
| `update_repository` | `forgejo:org:admin` | Write mutating | Yes | Updates only the documented bounded repository fields. |
| `create_organization_team` | `forgejo:org:admin` | Write mutating | Yes | Creates one organization team with explicit unit permissions after independent exact-payload approval. |
| `list_repository_issues` | `forgejo:issue:read` | Read private | No | Lists bounded issue summaries for `owner/repository`. |
| `list_repository_assignees` | `forgejo:issue:read` | Read private | No | Lists at most 50 Forgejo logins that can be assigned to issues in `owner/repository`. |
| `list_repository_milestones` | `forgejo:issue:read` | Read private | No | Lists one server-capped page of repository milestone summaries. `state` accepts `open`, `closed`, or `all` and defaults to `open`; an empty list is a real empty page. |
| `get_repository_milestone` | `forgejo:issue:read` | Read private | No | Reads one repository milestone by its positive Forgejo milestone id from `owner/repository@milestone/<id>`. A missing or foreign milestone keeps Forgejo's `404`/`403`; an issue number is rejected before any request. |
| `list_issue_comments` | `forgejo:issue:read` | Read private | No | Lists one bounded conversation page for an issue or pull request, with author, timestamps, and an explicit body-truncation marker. |
| `create_issue` | `forgejo:issue:write` | Write additive | No | Creates a bounded Forgejo issue for `owner/repository`. |
| `create_issue_comment` | `forgejo:issue:write` | Write additive | No | Creates an issue or pull-request conversation comment for `owner/repository#number` or `owner/repository#pull/<number>`. A pull request shares the issue index, so both spellings resolve to the same comment endpoint. |
| `update_issue_state` | `forgejo:issue:write` | Write mutating | Yes | Opens or closes one issue for `owner/repository#number` with optional `title`/`labels`/`assignees` after single-use, different-principal approval. Closing an issue authored by the caller with exactly `{"state":"closed"}` is the one exemption. `dry_run=true` previews without an approval. |
| `update_issue_milestone` | `forgejo:issue:write` | Write mutating | Yes | Sets or clears the milestone on one existing issue with a PATCH that carries only `milestone` (a positive id) or `clear_milestone: true`, after single-use exact-payload approval. The issue is read before and after; a change to state, title, labels, or assignees is a visible failure. `dry_run=true` previews. |
| `create_repository_milestone` | `forgejo:issue:write` | Write additive | No | Creates one milestone from `title`, optional `description`, `state` (`open`/`closed`, default `open`), and optional RFC3339 `due_on`, and verifies the returned document. A transport or 5xx outcome is an explicit `uncertain` result with a reconciliation receipt; the gateway never replays the POST. |
| `update_repository_milestone` | `forgejo:issue:write` | Write mutating | Yes | PATCHes only supplied `title`, `description`, `state`, or `due_on` after exact-payload approval and verifies each field by readback. Optional `expected_updated_at` is a `409` precondition and is not CAS; without it the response names last-writer-wins. A null, zero-valued, or `clear_due_on` deadline request is refused as `unsupported`. |
| `delete_repository_milestone` | `forgejo:issue:write` | Destructive | Yes | Deletes one milestone after exact-payload approval and confirms it no longer reads back. Refuses with `409` and the linked-issue count unless `force: true`; Forgejo detaches linked issues on delete. |
| `list_pull_requests` | `forgejo:pr:read` | Read private | No | Lists bounded pull-request summaries for `owner/repository`. Each item carries the author login as `author` when Forgejo returns it, and `null` when it does not, so review independence can be checked before dispatch. |
| `create_pull_request` | `forgejo:pr:write` | Write mutating | No | Creates a pull request for `owner/repository`. The body must make every issue it names explicit: a native closing keyword (`Closes #N`, `Fixes #N`, `Resolves #N`) or a reference marker (`Part of #N`, `Related to #N`, …). A URL or markdown link is only a cross-reference and never a close. A title's `(#N)` completion claim must be closed by the body, including when the body is omitted. Closed issues, pull requests and absent issues need no marker. A refusal names both remedies and writes nothing; at most 32 issues per body may need a state read. Configured repository queues require atomic admission and return a receipt, including a deterministic reconciliation pass when unresolved attempts block capacity. Optional reviewer requests run after PR creation and are reported separately. |
| `update_pull_request` | `forgejo:pr:write` | Write mutating | No | Updates supported PR fields through mapped identity and Forgejo ACLs. `draft` sets draft state through the configured work-in-progress title prefix and is verified on readback. |
| `update_pull_request_branch` | `forgejo:pr:merge` | Write mutating | Yes | Rebases or merges the current base into one same-repository open PR head after exact-payload, different-principal approval binding `style`, `head_commit_id`, and `base_commit_id`. Refuses default-branch heads, cross-repository/fork heads, and revisions that moved after approval. |
| `request_reviewers` | `forgejo:pr:write` | Write mutating | No | Requests at most 50 user/team reviewers. Reads the live pull-request author first and fails closed when it is unavailable; refuses the author as reviewer. The doer must be the PR poster, the repository owner, a collaborator, or a member of an organization team with at least Read on the Pull Requests unit. |
| `list_pull_request_reviews` | `forgejo:pr:read` | Read private | No | Lists bounded review summaries for `owner/repository#number`. |
| `submit_pull_request_review` | `forgejo:pr:review` for `COMMENT`/`REQUEST_CHANGES`/`APPROVED`; legacy `forgejo:pr:write` (comment/request-changes) and `forgejo:approval:grant` (approved) | Write mutating | No | Submits one evidence-backed review as the mapped Forgejo reviewer. Requires an exact 40-character head `commit_id`; missing `state` defaults to `COMMENT`. |
| `get_pull_request_diff` | `forgejo:pr:read` | Read private | No | Reads pull-request metadata (including `author` when Forgejo returns it), bounded changed-file summaries, and diff text for `owner/repository#number`. `limit` caps returned changed files at the server maximum; `FORGEJO_MCPD_MAX_DIFF_BYTES` caps diff text. |
| `get_pr_checks` | `forgejo:pr:read` | Read private | No | Returns at most 50 bounded check summaries for the PR head SHA. Each summary resolves the browser `target_url` run number to the API `run_id` and reports `log_unavailable` when the repository no longer retains that run. |
| `list_action_runs` | `forgejo:repo:read` | Read private | No | Lists at most 50 bounded action-run summaries with pagination and an optional status filter. |
| `list_action_runners` | `forgejo:runner:read` (`forgejo:runner:admin` for `forgejo://admin`) | Read private | No | Lists bounded runner registrations for a repository, organization, or instance. Returns `id`, `uuid`, `name`, `labels`, `status`, and a derived `busy` flag. A bare target is an organization; `forgejo://admin` is required for instance scope. |
| `get_action_runner_registration_token` | `forgejo:runner:admin` | Secret | No | Obtains one short-lived runner registration token and stages it in a mode-0600 host-readable file. Returns only `registration_token_reference`, `consume_path`, and expiry. The token value never appears in the MCP response or audit log. |
| `delete_action_runner` | `forgejo:runner:admin` | Destructive | Yes | Deletes one exact runner by API `runner_id` and `expected_uuid` after different-principal exact-payload approval. An absent registration succeeds idempotently; a uuid mismatch refuses the delete. |
| `list_action_run_artifacts` | `forgejo:repo:read` | Read private | No | Lists bounded metadata for `owner/repository#run_id`; each item contains a gateway download URL, never an upstream URL or credential. |
| `list_action_run_jobs` | `forgejo:repo:read` | Read private | No | Lists jobs for `owner/repository#run_id` after checking `body.expected_head_sha`; returns real attempt numbers and opaque handle digests. |
| `get_action_job_logs` | `forgejo:repo:read` | Read private | No | Reads one exact terminal job attempt, checks the current candidate before and after transfer, and returns bounded redacted text with explicit completeness and SHA-256 metadata. |
| `list_releases` | `forgejo:release:read` | Read private | No | Lists bounded release summaries for `owner/repository`. |
| `list_notifications` | `forgejo:notification:read` | Read private | No | Lists bounded notification summaries for the mapped Forgejo principal. |
| `list_webhooks` | `forgejo:webhook:read` | Secret | No | Lists one bounded page of repository or organization hooks. Each item is rebuilt from the closed redacted allowlist; `config`, secrets, authorization headers, metadata, and unknown keys never leave the gateway. |
| `get_webhook` | `forgejo:webhook:read` | Secret | No | Reads one repository or organization hook by positive `hook_id` with the same closed redacted allowlist. |
| `create_webhook` | `forgejo:webhook:write` | Write mutating | Yes | Creates one repository or organization hook after different-principal exact-payload approval. `secret_ref`/`authorization_header_ref` are `env:`/`file:` references only, the URL must match the deployment allowlist, and the redacted readback is verified before success. |
| `update_webhook` | `forgejo:webhook:write` | Write mutating | Yes | Replaces the named mutable hook fields after different-principal exact-payload approval. Requires `url`, `events`, `branch_filter`, and `active`; preserves an omitted authorization header, rejects `secret_ref` rotation, and verifies the redacted readback. |
| `delete_webhook` | `forgejo:webhook:write` | Destructive | Yes | Deletes one exact repository or organization hook after different-principal exact-payload approval, proving existence first and requiring a `404` readback afterwards. |
| `test_webhook` | `forgejo:webhook:write` | Network egress | No | Requests one Forgejo test delivery for an existing repository hook after revalidating its stored URL. Repository only, per-hook rate-limited, and accepts no caller payload, URL, events, or organization target. |
| `list_wiki_pages` | `forgejo:wiki:read` | Read private | No | Lists bounded wiki page metadata for `owner/repository`. |
| `get_wiki_page` | `forgejo:wiki:read` | Read private | No | Reads bounded wiki page metadata for `owner/repository`; `query` is the page name. |
| `create_wiki_page` | `forgejo:wiki:write` | Write mutating | No | Creates a wiki page. The body contains `title`, `content_base64`, and optional `message`. |
| `update_wiki_page` | `forgejo:wiki:write` | Write mutating | No | Updates a wiki page. The body contains `title`, `content_base64`, and optional `message`. |
| `credential_reference_status` | `forgejo:repo:read` | Read private | No | Reports mapped principal and downstream token environment-variable presence without returning token or secret values. |
| `forgejo_api_coverage` | `forgejo:repo:read` | Read private | No | Returns bounded generated Forgejo API endpoint classification metadata from the pinned Swagger document. |
| `create_approval` | `forgejo:approval:grant` | Write mutating | No | Creates a short-lived approval record for one exact approval-gated operation payload. |
| `create_release` | `forgejo:release:write` | Write mutating | No | Create an ordinary release through mapped identity and Forgejo ACLs. |
| `upload_release_asset` | `forgejo:release:write` | Write additive | No | Upload one at-most-8-MiB hash-bound staged binary asset to an existing release. |
| `merge_pull_request` | `forgejo:pr:merge` | Write mutating | Yes | Dry-run preview without approval, or approval-backed merge execution with single-use approval consumption. |
| `get_pull_request_operation_receipt` | `forgejo:pr:read` | Read private | No | Reads one durable gateway receipt for an exact `operation_id` and reconciles a dispatched operation only from authoritative Forgejo readback. A non-merged readback stays `unknown`. |
| `release_pull_request_operation` | `forgejo:pr:merge` | Write mutating | No | Releases a recorded operation only before dispatch; a dispatched, unknown or terminal operation is refused. |
| `delete_repository` | `forgejo:org:admin` | Destructive | Yes | Deletes one repository after exact-payload, different-principal, single-use approval and Forgejo ACL enforcement. |

Unknown operations return `400`. Missing or invalid tokens return `401`. Missing required scope returns `403`.

## Phase 1 Repository Metadata

`list_repository_metadata` requires:

- `FORGEJO_MCPD_PRINCIPAL_MAP`
- `FORGEJO_MCPD_FORGEJO_URL`
- a mapping entry whose `api_token_env` names an environment variable containing that mapped Forgejo principal's API token

Example request:

```json
{
  "operation": "list_repository_metadata",
  "target": "forgejo://repository/GetOpir/forgejo-keycloak-rust-mcp"
}
```

The response includes the mapped Forgejo login, optional Forgejo user ID, trusted delegation headers derived from the mapping, and bounded repository metadata. It never returns the Forgejo API token.

## Phase 2 Curated Tools

All Phase 2 tools require:

- `FORGEJO_MCPD_PRINCIPAL_MAP`
- `FORGEJO_MCPD_FORGEJO_URL`
- a mapped principal whose `api_token_env` names an environment variable containing that principal's Forgejo API token

List tools accept:

- `limit`: optional item limit, capped by `FORGEJO_MCPD_MAX_PAGE_LIMIT`
- `cursor`: optional page token returned as `next_cursor`
- `state`: optional Forgejo state or notification status filter where the endpoint supports it

`list_action_run_artifacts` accepts `target`, `limit`, and `cursor`. Download the selected artifact from its returned `/artifacts/{owner}/{repo}/{run_id}/{artifact_id}` URL with the caller's Keycloak bearer token. Downloads are not MCP results: the gateway applies the separate `download_action_artifact` policy to the exact run and artifact identity, then streams bytes directly from Forgejo while enforcing repository ACLs and `FORGEJO_MCPD_MAX_ARTIFACT_BYTES` before and during transfer. The HTTP response is private and non-cacheable. Audit records report success only at upstream EOF and report an incomplete or failed stream once as `downstream_failure`.

### Exact-attempt CI diagnostics

`get_pr_checks` resolves the browser `target_url` (`.../actions/runs/<index>/jobs/<n>`) for every check: `run_number` is that browser `index_in_repo`, `run_id` is the API run identifier, and `log_unavailable` is `true` when the repository no longer retains the referenced run. Read `list_action_run_jobs` and `get_action_job_logs` with `run_id` directly. For runs discovered elsewhere, resolve `list_action_runs` first: its `id` is the API run identifier, while `index_in_repo` is the number in the browser URL. Pass `owner/repository#<id>` to `list_action_run_jobs`, `get_action_job_logs`, and `list_action_run_artifacts`; a pull-request number or UI run number does not identify that API run. Obtain each log's `job_id` and `attempt` from `list_action_run_jobs` on that same run and candidate SHA.

`list_action_run_jobs` requires a JSON `body` containing `expected_head_sha` (40 or 64 hexadecimal characters). `get_action_job_logs` additionally requires positive `job_id` and `attempt`, with optional lower text ceiling `max_bytes` and `tail=true`. The configured output bound covers the serialized operation result and mapped-identity envelope, so escaped text and metadata can reduce returned text below `max_bytes`; metadata that cannot fit is rejected before log delivery. Both use the mapped Forgejo client and repository ACLs; neither accepts upstream URLs, tokens, filters, pagination, approvals, or dry-run parameters. The attempt comes from Forgejo's job listing, never a guessed constant. A mismatched repository, run, head, job, attempt, or changed task handle fails closed. Running jobs have no terminal receipt and are rejected.

The input limit applies separately to each upstream response: run metadata and jobs before reading, the complete log, and run metadata and jobs during revalidation. Aggregate transfer time is bounded by one configured operation deadline, not separate per-response allowances.

Log reads require complete HTTP 200 plaintext, valid UTF-8, and configured input/whole-operation bounds. The gateway rechecks run and job identity after transfer, redacts the whole document before head/tail selection, and returns source/redacted/returned byte counts, redacted/returned SHA-256, `truncated`, and `redacted`. SHA-256 identifies redacted diagnostic bytes, not a release artifact or its ZIP wrapper. Authorization, cookies, recognizable credential assignments, JWTs, common API-key formats, the mapped credential, and private-key blocks are removed; pattern redaction cannot identify every arbitrary secret, so CI must not print credentials. Redirects, partial responses, upstream error bodies, invalid content types, and incomplete streams never become log receipts. Audit targets bind repository/run/job/attempt/head without storing text.

```json
{"operation":"list_action_run_jobs","target":"example/project#733","body":"{\"expected_head_sha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"}
{"operation":"get_action_job_logs","target":"example/project#733","body":"{\"expected_head_sha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"job_id\":91,\"attempt\":2,\"max_bytes\":4096,\"tail\":true}"}
```

`list_pull_request_reviews` returns full `body`, login-string `user`, `id`, upstream `state`, exact `commit_id`, and `dismissed`, `stale`, and `official` observations. Missing fields remain null, not invented evidence. `COMMENT` is not a PASS verdict or protected-branch approval; consumers must validate explicit evidence and an independent reviewer for the current revision. Oversized input pages fail, and `next_cursor` means more reviews remain. Review and diff operations share one configured deadline across upstream requests and report safe request-ID phase diagnostics.

### Issue and pull-request conversation comments

`list_issue_comments` and `create_issue_comment` accept one numbered issue or pull-request target. An issue and a pull request share one index in Forgejo, so `owner/repository#number` addresses either; `owner/repository#pull/<number>` is the explicit pull-request spelling, and `forgejo://issue/owner/repository/<number>` and `forgejo://pull/owner/repository/<number>` remain accepted. Every spelling resolves to the same numbered target. Forgejo stores pull-request conversation comments on the issue comment endpoint, so one operation covers both conversations.

`list_issue_comments` returns one bounded conversation page. Each item returns `id`, `author`, `body`, `body_bytes`, `body_truncated`, `created_at`, `updated_at`, and `html_url`; the page returns `limit` and `next_cursor`. A comment body is capped at 16 KiB with an explicit truncation marker, and the complete upstream thread document is capped at 1 MiB, so an oversized thread fails instead of returning a partial document. `next_cursor` means more comments remain in the bounded page window. Inline review bodies remain a separate review observation through `list_pull_request_reviews`.

```json
{"operation":"list_issue_comments","target":"GetOpir/forgejo-keycloak-rust-mcp#1","limit":25}
```

```json
{"operation":"create_issue_comment","target":"GetOpir/forgejo-keycloak-rust-mcp#pull/1","body":"Evidence-backed review result."}
```

`update_pull_request` accepts `draft` and an optional `draft_prefix`. Forgejo 17.0.1 has no draft column; the draft state is computed from a configurable work-in-progress title prefix. The gateway reads the current pull request, adds the prefix to mark a draft or strips it to mark it ready, sends the resulting `title` through the ordinary update, and refuses success unless the returned `draft` value matches the request. Defaults are `WIP:` and `[WIP]`; an instance with a different configured prefix passes it as `draft_prefix`. A draft whose title has no recognized prefix is refused with actionable guidance instead of being reported as cleared. Omitting `draft` leaves the existing title and draft behavior unchanged.

```json
{"operation":"update_pull_request","target":"GetOpir/forgejo-keycloak-rust-mcp#1","body":"{\"draft\":false}"}
```

Examples:

```json
{"operation":"list_repository_issues","target":"GetOpir/forgejo-keycloak-rust-mcp","state":"open","limit":25}
```

```json
{"operation":"get_branch_status","target":"forgejo://branch/GetOpir/forgejo-keycloak-rust-mcp/main"}
```

`get_branch_status` also accepts `GetOpir/forgejo-keycloak-rust-mcp@main`.
Only `operation` and `target` are accepted for this operation. The response
contains fixed branch and commit fields, no more than 50 required contexts and
50 status summaries, and explicit truncation counters. The branch document is
capped at 64 KiB, the combined-status document at 256 KiB, and both calls use
the configured Forgejo connect and request timeouts. The serialized operation
result has a final 320 KiB ceiling. Forgejo remains the final
repository ACL authority for the mapped principal.

Repository file targets use `owner/repository:path` or
`forgejo://file/owner/repository/path`. Approval-backed create/update bodies use
base64 `content`, optional `branch`, `new_branch`, `message`, and `signoff`;
updates also require the current file `sha`. Large updates may stage bytes once
with `stage_repository_file_content`, which returns `staging_id` and
`content_sha256`, then approve and execute `update_repository_file` with a
compact manifest containing `staging_id`, `content_sha256`, `branch`, `sha`, and
`message` instead of inline `content`. Successful writes stream and discard any
large file-content echo from Forgejo while retaining only compact commit
metadata, so the response echo does not impose a publication-size ceiling.

Multi-file publication uses `stage_repository_file_content` once per path, then
approves and executes `commit_repository_files` with a compact manifest binding
`branch`, base `sha`, `message`, and every `files[]` entry. `create` entries
require `operation`, `path`, `staging_id`, and `content_sha256`; `update`
entries additionally require the existing blob `sha`; `delete` entries require
`operation`, `path`, and the existing blob `sha` without staged content.
The gateway rehashes staged bytes before calling Forgejo, commits atomically,
consumes each staging record once, and purges staged blobs after success. The
gateway validates the complete manifest before recording all consumption rows
through one locked ledger pass, so post-commit bookkeeping remains bounded as
the file count grows.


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

`stage_repository_file_content` accepts `content_encoding: "gzip"` when the base64 `content` contains gzip bytes. Hash binding and `byte_length` describe the decompressed file. Identity and gzip requests both reject decoded content above 8 MiB, so large text files can cross bounded MCP client request limits without weakening the staging ceiling.

```json
{"operation":"list_pull_requests","target":"GetOpir/forgejo-keycloak-rust-mcp","state":"open","limit":25}
```

```json
{"operation":"list_pull_request_reviews","target":"forgejo://pull/GetOpir/forgejo-keycloak-rust-mcp/1","limit":25}
```

```json
{"operation":"get_pull_request_diff","target":"forgejo://pull/GetOpir/forgejo-keycloak-rust-mcp/1","limit":25}
```

```json
{"operation":"list_releases","target":"GetOpir/forgejo-keycloak-rust-mcp","limit":25}
```

```json
{"operation":"list_notifications","state":"unread","limit":25}
```

```json
{
  "operation": "create_issue",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"title\":\"Repair MCP adapter coverage\",\"body\":\"Observed through OPIR-P PRJ-SM-018.\"}"
}
```

```json
{
  "operation": "create_issue_comment",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#1",
  "body": "Thanks, I verified this with the mapped agent."
}
```

```json
{
  "operation": "submit_pull_request_review",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#12",
  "state": "REQUEST_CHANGES",
  "commit_id": "0123456789abcdef0123456789abcdef01234567",
  "body": "The review body must name the exact head and carry the evidence."
}
```

```json
{
  "operation": "update_issue_state",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#447",
  "body": "{\"state\":\"closed\"}",
  "dry_run": true
}
```

```json
{"operation":"list_wiki_pages","target":"GetOpir/forgejo-keycloak-rust-mcp","limit":25}
```

```json
{"operation":"get_wiki_page","target":"GetOpir/forgejo-keycloak-rust-mcp","query":"Home"}
```

```json
{
  "operation": "create_wiki_page",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"title\":\"Agent-Runbook\",\"content_base64\":\"IyBBZ2VudCBSdW5ib29rCg==\",\"message\":\"Publish agent runbook\"}",
  "dry_run": true
}
```

```json
{"operation":"credential_reference_status"}
```

Ordinary issue, branch, file, pull-request, release, release-asset, and wiki work relies on scopes and Forgejo ACLs for the mapped user without a second principal. Protected-branch merge and destructive repository administration retain exact-payload approval. `upload_release_asset` accepts `owner/repository#release-id` plus `name`, `staging_id`, `content_sha256`, and optional `content_type`; the staged payload is consumed only after Forgejo accepts it. Successful `create_pull_request` responses return the normalized PR directly at `result.pull_request`.

Create pull-request dry-run preview:

```json
{
  "operation": "create_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"head\":\"feature-branch\",\"base\":\"main\",\"title\":\"Add PR bootstrap\",\"body\":\"Details for reviewers\",\"assignees\":[\"alice\"],\"reviewers\":[\"bob\"]}",
  "dry_run": true
}
```

Create an approval record:

```json
{
  "operation": "create_approval",
  "requested_operation": "create_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"head\":\"feature-branch\",\"base\":\"main\",\"title\":\"Add PR bootstrap\",\"body\":\"Details for reviewers\",\"assignees\":[\"alice\"],\"reviewers\":[\"bob\"]}"
}
```

Execute with the returned `approval_id` and the exact same payload:

```json
{
  "operation": "create_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"head\":\"feature-branch\",\"base\":\"main\",\"title\":\"Add PR bootstrap\",\"body\":\"Details for reviewers\",\"assignees\":[\"alice\"],\"reviewers\":[\"bob\"]}",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a"
}
```

Pull-request body fields:

- Required: `head`, `base`, `title`.
- Optional: `body`, `draft`, `assignee`, `assignees`, `reviewers`.

Reviewer requests are a second Forgejo call after PR creation. If reviewer assignment fails, the response still returns the created pull request with `reviewer_request_status` and `reviewer_request_error`.

With a configured repository queue, `result.queue_admission` reports the request ID, the observed open and unresolved counts, the configured limit, and any reconciliation pass. When unresolved attempts block a create, the gateway first enumerates every pull request in every state in bounded, complete 20-record pages under a dedicated 2 MiB page bound. A lost response is released as `completed` only when exactly one pull request matches the reserved head, base and mapped author, no other unresolved attempt shares that identity, and the pull request was created no earlier than the reservation time minus a documented one-minute clock-skew allowance; a recorded complete `500 Internal Server Error` reply is released as `not_applied` only when the same complete scan finds no match, while other 5xx availability replies stay unknown. A page above the bound during the pass is the named `page_over_limit` fail-closed outcome (`409`), not an upstream error; the earlier open-capacity count keeps returning `502` if its own page is over the bound. Every other attempt stays unresolved and holds capacity. The pass never replays a mutation and never expires an attempt by age; it writes a bounded `.reconciliation.json` report and appends every settling pass to `.reconciliations.jsonl` with one rotated previous generation. See [queue configuration, receipts and uncertain-attempt recovery](pr-queue-admission.md).

After execution, `result.pull_request` always contains a normalized PR object with `number`, `author`, `state`, `title`, and `url` or `html_url`. `author` is the Forgejo login of the pull-request author, or `null` when Forgejo did not return it; it is never inferred from a branch or title. Head/base `ref`, `sha`, `label`, `mergeable`, `merged`, and `merge_commit_sha` are included when Forgejo returns them. `result.readback` persists the authoritative PR number, head SHA, state, merged state, merge commit SHA, combined check state, branch-ref existence, and stale classification. If Forgejo returns a sparse create response, the gateway first reads the PR back by base/head and then falls back to matching open PRs by repo, head, base, and title. No successful response is returned without a PR number.

Reviewer selection reports the class Forgejo actually returned. Forgejo answers a refused reviewer selection with `422 Unprocessable Entity` and the reason `Doer can't choose reviewer` (`ErrNotValidReviewRequest`); a `403` carrying the same reason text is accepted as a bounded compatibility branch. The gateway recognises exactly that status/message pair and returns a message naming the grant rule — and, for `request_reviewers`, the mapped principal — never the raw upstream body. Any other rejection keeps its own status and body. The inline reviewer request after `create_pull_request` uses the same predicate and reports the outcome in `reviewer_request_status` and `reviewer_request_error`; the created pull request is still returned.

### Webhook reads

`list_webhooks` and `get_webhook` are the reviewed read half of the webhook capability in `openspec/changes/forgejo-keycloak-rust-mcp/specs/webhooks/spec.md`. They require the dedicated `forgejo:webhook:read` scope; repository, organization, issue, pull-request, and approval scopes never authorize them. Until the Keycloak client and the agent profile provision that scope, both tools stay hidden from scope-filtered `tools/list` and every call is denied.

Both operations accept a repository target (`owner/repository` or `forgejo://repository/owner/repository`) or an organization target (a bare organization name or `forgejo://organization/<name>`). A bare name is never interpreted as a repository, and user, site-admin, and repository Git-hook routes remain disabled. `get_webhook` takes one positive integer `hook_id` in its body; missing, zero, negative, fractional, or extra body fields return `400` before any Forgejo call.

`list_webhooks` accepts only `limit` and `cursor` in addition to the target. The effective page size is capped by the configured maximum, `limit` below one becomes one, and `next_cursor` is present only when another page may exist. `get_webhook` returns one redacted summary.

Every response item is rebuilt from the closed allowlist: `id`, `resource_uri`, `type`, `url`, `content_type`, `events`, `active`, `branch_filter`, `created_at`, and `updated_at`. The gateway never returns `config`, `config.secret`, `config.authorization_header`, `authorization_header`, `metadata`, an unknown config key, or a masked or presence-revealing variant of any of them. A repository hook has `forgejo://repository-webhook/{owner}/{repository}/{id}` as its resource URI; an organization hook has `forgejo://organization-webhook/{organization}/{id}`. Upstream status classes keep their meaning, but the raw downstream body, hook config, and secret-bearing error text never reach an MCP error, the audit record, or the log.

```json
{"operation":"list_webhooks","target":"Rawholding/example","limit":25}
```

```json
{"operation":"get_webhook","target":"Rawholding","body":{"hook_id":17}}
```

### Webhook writes

`create_webhook`, `update_webhook`, and `delete_webhook` are the reviewed write half of the webhook capability. They require the dedicated `forgejo:webhook:write` scope; `forgejo:webhook:read`, repository, organization, issue, pull-request, and approval scopes never authorize them. Create and update use risk class `write_mutating`, delete uses `destructive`, and each requires a single-use exact-payload approval from a different mapped principal. `test_webhook` uses `network_egress`, requires no approval record, is limited to repository hooks, and is rate-limited per hook.

The approval binds the normalized payload: required defaults such as `type: "forgejo"` and `content_type: "json"` are present even when omitted, `events` are sorted, and JSON key order or whitespace does not change the hash. A `secret_ref` or `authorization_header_ref` contributes only its reference string. `delete_webhook` binds the positive `hook_id`. A missing, expired, consumed, same-principal, or mismatched approval is refused before any Forgejo call.

Secrets are reference-only: `env:NAME` with one to 128 ASCII letters, digits, or underscores, or `file:NAME` naming one entry in `FORGEJO_MCPD_WEBHOOK_SECRET_DIR` with no path separator and no `..` component. Raw `secret` and `authorization_header` values are rejected as unknown fields. The value is resolved after the approval is verified and is sent to Forgejo without ever entering an MCP response, audit record, error, or log. An absent or empty referenced value fails closed without consuming the approval. The resolved authorization header must be non-empty, at most 8192 bytes, and free of CR or LF.

`create_webhook` and `update_webhook` accept only an absolute `http` or `https` URL of at most 2048 bytes whose host and port match `FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST`. The allowlist has no default entries, so webhook create and update stay closed until a deployment configures one. An entry without a port permits only the scheme default port (`443` for `https`, `80` for `http`); a non-default port requires an explicit `host:port` entry. Loopback, private, link-local, and metadata literal addresses, and `localhost` names, additionally require an explicit `host:port` entry. Userinfo, fragments, control characters, credential-named query parameters (`token`, `secret`, `password`, `key`, `signature`, `access_token`), and non-HTTP schemes are rejected. `test_webhook` revalidates the stored URL against the current allowlist before requesting one delivery.

`events` must contain one to fifty unique pinned Forgejo `17.0.1` input selectors. The output-only readback names `pull_request_review_approved`, `pull_request_review_rejected`, and `pull_request_review_comment` are rejected with the selector to use instead. `branch_filter` is bounded to 255 UTF-8 bytes and a balanced glob. `update_webhook` requires `events` and `branch_filter` because the pinned PATCH route resets omitted values; an empty filter clears the stored one. Update also rejects `secret_ref` with the rotation procedure (an approved delete followed by an approved create), preserves an omitted authorization header by resending the current value internally, and exposes a separate `clear_authorization_header` flag.

After a create or update the gateway reads the hook back and verifies the safe named fields under the pinned event expansion. A mismatch returns a bounded error naming the field instead of claiming success. Delete proves existence before the delete call, reports an absent hook as `already_absent` without consuming the approval, and requires a `404` readback after a successful delete. Every response uses the same closed redaction allowlist as the reads. Audit records add the stable `resource_uri` and the canonical validated `url`, and never a secret value, authorization-header value, hook config object, or raw upstream body.


### Repository milestones

`list_repository_milestones` and `get_repository_milestone` expose the two
repository-scoped milestone read endpoints documented by the pinned `17.0.1`
Swagger. Both require `forgejo:issue:read`; no write, lifecycle, or issue-link
operation is added here.

`list_repository_milestones` takes `owner/repository` (or
`forgejo://repository/owner/repository`), an optional `state=open|closed|all`
(default `open`), and the ordinary `limit`/`cursor` page controls. It returns
one server-capped page with `items`, `limit`, and `next_cursor`. Each item
carries `id`, `title`, `description`, `state`, `open_issues`, `closed_issues`,
`due_on`, `created_at`, `updated_at`, `closed_at`, and a stable
`resource_uri` of the form `forgejo://milestone/{owner}/{repo}/{id}`. A `null`
field means Forgejo did not return it (a whitespace-only description is
normalized to `null`); values are never invented. An empty
`items` array is a real empty page, not an error or a missing backend.

`get_repository_milestone` takes
`owner/repository@milestone/<id>` or
`forgejo://milestone/owner/repository/<id>`. The `milestone/` marker is
required, so a milestone id can never be read as an issue number or
pull-request index. The id is the positive Forgejo milestone id returned by
the list operation. Forgejo also falls back to an exact milestone-name lookup
on this route when the numeric id is absent; the gateway verifies the returned
id and refuses a name-fallback result as not found, so `id` and `resource_uri`
always agree with the requested numeric id. A `404` from Forgejo stays a `404`
(missing or invisible milestone); a `403` stays `403`. An invalid or
non-positive id is rejected with `400` before any Forgejo request, and the
gateway never infers a milestone from an empty list.

Both reads use the mapped Forgejo identity and Forgejo repository ACLs, and
the list response body is bounded at 512 KiB before parsing. The numeric
`milestone` field already accepted by `create_issue` and `update_pull_request`
is the same id returned by these tools.

```json
{"operation":"list_repository_milestones","target":"GetOpir/forgejo-keycloak-rust-mcp","state":"open","limit":25}
```

```json
{"operation":"get_repository_milestone","target":"GetOpir/forgejo-keycloak-rust-mcp@milestone/7"}
```

## Phase 3 Generated API Coverage

`forgejo_api_coverage` returns metadata from the pinned Forgejo `16.0.0` Swagger document in `vendor/forgejo-api`.

The response includes:

- `summary`: source version, source SHA-256, total operation count, risk counts, target counts, disabled count, semantic-overlay count, approval-required count, destructive count, and admin count.
- `endpoints`: a bounded page of classified endpoint metadata.
- `limit`: effective server-capped page limit.
- `next_cursor`: next page token when more endpoints match.

Filters:

- `state`: optional filter. Supported values include `semantic_overlay`, `disabled`, `approval_required`, `destructive`, `admin`, `read_private`, `write_additive`, `write_mutating`, `secret`, `site_admin`, and `network_egress`.
- `query`: optional search query matched against method, path, Forgejo `operationId`, or semantic MCP operation name.

Examples:

```json
{"operation":"forgejo_api_coverage","state":"semantic_overlay","limit":25}
```

```json
{"operation":"forgejo_api_coverage","state":"destructive","query":"repo","limit":25}
```

Generated coverage is metadata-only by default. Only endpoints with `semantic_overlay` exposure are reachable through named MCP tools. Disabled endpoints are not generic API forwarding targets.

## Branch Protection

`update_branch_protection` accepts a typed `owner/repository@branch` target. `required_approvals` remains required and accepts 0 through 100 for existing rules. Omitted settings remain unchanged. Optional `enable_status_check: true` and `status_check_contexts` must appear together, with 1 through 50 unique context names of at most 255 UTF-8 bytes each, without surrounding whitespace or control characters. Optional `apply_to_admins: true` enforces the rule for administrators.

The operation also manages `enable_push_whitelist` with `push_whitelist_usernames`, and `enable_merge_whitelist` with `merge_whitelist_usernames`. Each pair must appear together. Because Forgejo applies its push-whitelist flag only inside the direct-push branch, either push-whitelist field requires `enable_push: true` in the same payload; disabling direct pushes is not exposed. An enabled push whitelist may be empty, which removes direct pushes from every identity outside the whitelist, subject to Forgejo ACL evaluation; a disabled push whitelist must be empty. An enabled merge whitelist must name at least one identity, and an update that would leave it enabled with no identity is refused instead of locking the repository. Optional `dismiss_stale_approvals` makes a newer push invalidate an earlier approval, and optional `block_on_rejected_reviews` makes a standing `REQUEST_CHANGES` review block merging. This operation does not expose disabling either new protection or any force-merge field.

Before any Forgejo read or write, every supplied push and merge identity is checked against Forgejo's effective repository permission. An unknown login, or a login without `write`, `admin`, or `owner` permission, is refused with `422` before the rule is read or written. Forgejo's `updateUserWhitelist` silently drops such an entry at write time, so a `200` would otherwise be misleading. The dry-run performs the same preflight, and an ineligible identity fails the preview without consuming an approval.

A supplied identity must also appear in the complete materialized writer projection returned by the generated repository-assignees endpoint. That endpoint returns the active write-access subset of Forgejo's materialized access rows; access rows are materialized from both explicit collaborations and team membership, so a team-only writer is projected and is not a gap. The username response itself projects stored ids through `GetRepoReaders` (materialized access rows with at least read, plus the non-organization owner). Because the writer projection filters inactive users and is capped at 50 entries, an absent identity is treated as a conservative gap and a truncated projection is unverifiable; absence is not proof that the user has no access. The assignees projection also reflects repository/team write access, while Forgejo's write filter is code-unit specific: a repository writer with code-unit read can still be dropped and is reported by the post-write readback as not sufficiently verified. The dry-run exposes absent identities in `projection_gap_identities` and sets `apply_allowed=false`; a real update refuses with `422` before any `PATCH`/`POST` when the list is non-empty, so a known gap never writes first and fails later. No automatic collaborator grant or role change is performed.

The rule's unmanaged whitelist surfaces (`push_whitelist_teams`, `push_whitelist_deploy_keys`, and `merge_whitelist_teams`) are not settable by this operation. If the current rule activates any of them, the update is refused with `422` rather than claiming a verified rule; the branch-protection summary reports them read-only. A post-write readback mismatch for another managed field is reported as "accepted but not sufficiently verified" with expected and observed values and the projection/team caveat; the operation neither rolls back nor retries automatically. A repo-admin read of the stored rule is required before treating such a result as applied.

`dry_run=true` reads the current rule and returns `before`, `proposed`, a per-field `changes` list, `apply_allowed` (false when a supplied identity is a known projection gap), and `projection_gap_identities` for supplied identities that are not explicit repository collaborators, without writing and without consuming an approval. A real update reads the rule before writing, then reads it back and compares the observed state with the approved proposed state; a mismatch, including a possible identity-projection gap, fails the call as not sufficiently verified. The audit record keeps the executor, the consumed `approval_id`, and bounded `before`/`after` change details.

`create_if_missing` defaults to false. When explicitly true, the target must name exactly `main`, the review count must be at least one, CI must be enabled with nonempty contexts, and `apply_to_admins` must be true. The gateway first PATCHes the exact rule and POSTs its creation only after an authoritative 404. Permission failures, other server failures and ambiguous transport failures never trigger creation. A concurrent creation or uncertain response is a visible failure; the approval is already consumed and must not be replayed.

Example operation body for an independently reviewed administrative request:

```json
{"required_approvals":1,"enable_status_check":true,"status_check_contexts":["ci / gates (push)"],"apply_to_admins":true,"create_if_missing":true}
```

Read the repository's actual check names before choosing contexts. An independent mapped principal grants approval for the exact operation, target and complete body, including the creation flag and every CI/admin field. The approver cannot consume its own grant under the same Keycloak principal or Forgejo login. The gateway checks Forgejo's returned exact rule identity, approval count and every requested setting; an ignored field is failure, not successful configuration. Existing rules are never deleted or recreated, and omitted signature, review, whitelist and file-pattern settings are not reset.

## Issue State

`update_issue_state` is the one reviewed operation that changes issue state. It
wraps the generated `issueEditIssue` endpoint
(`PATCH /repos/{owner}/{repo}/issues/{index}`) and requires `forgejo:issue:write`,
a `write_mutating` risk class, and an independent exact-payload approval.

The body accepts only:

- `state` (required): `open` or `closed`.
- `title` (optional): a non-empty replacement title.
- `labels` (optional): replacement label IDs.

Every other generated `EditIssueOption` field stays disabled. `dry_run: true`
returns the parsed target and the normalized state without an approval and
without calling Forgejo.

### Closing an issue you authored

One narrow ownership exemption exists: a mapped principal may close an issue it
authored with exactly `{"state":"closed"}` and no `approval_id`. The gateway
reads the issue author from Forgejo (`GET /repos/{owner}/{repo}/issues/{index}`)
before the approval gate and compares it to the caller's mapped Forgejo login.
The edit is still subject to Forgejo's own repository ACL, and the returned
state is still verified.

The exemption never broadens. A reopen, a title, a label, an issue with a
different author, and an unreadable or failed author read all keep the
single-use, different-principal approval. The author read is bounded and
non-mutating; a failure keeps the gate instead of assuming ownership.
`merge_pull_request` is unchanged. `dry_run: true` does not call Forgejo, so it
reports the static approval flag and not the ownership outcome.

```json
{
  "operation": "create_approval",
  "requested_operation": "update_issue_state",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#447",
  "body": "{\"state\":\"closed\"}"
}
```

```json
{
  "operation": "update_issue_state",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#447",
  "body": "{\"state\":\"closed\"}",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a"
}
```

The approval must be created by a different mapped principal, is consumed
exactly once, and is bound to the operation, target, and canonicalized body. The
gateway sends one issue edit and then requires the returned issue to report the
requested state; a different state is a visible readback failure. Closing a pull
request through this path is rejected by Forgejo, so pull-request state still
changes only through `update_pull_request` or `merge_pull_request`.

## Repository Milestone Lifecycle

The milestone lifecycle uses the reviewed issue-write scope
(`forgejo:issue:write`) and the mapped principal's Forgejo repository ACL on
every request. `create_repository_milestone` is additive and audited.
`update_repository_milestone`, `delete_repository_milestone`, and
`update_issue_milestone` are mutating and require a single-use,
different-principal approval bound to the exact operation, target, and body.

Targets use an explicit milestone marker so a milestone id can never collide
with an issue or pull-request index:

- `create_repository_milestone`: `owner/repository` or `forgejo://repository/owner/repository`.
- `update_repository_milestone` and `delete_repository_milestone`: `owner/repository@milestone/<id>` or `forgejo://milestone/owner/repository/<id>`.
- `update_issue_milestone`: the ordinary issue target, `owner/repository#number` or `forgejo://issue/owner/repository/<number>`.

A successful lifecycle result carries the stable
`forgejo://milestone/<owner>/<repository>/<id>` resource URI. Forgejo's
`GET /milestones/{id}` falls back to an exact milestone-name lookup when the id
is absent. The gateway rejects that fallback with a `404` whenever the returned
id differs from the requested numeric id, so `id`, target, and `resource_uri`
always agree.

### Create and uncertain outcomes

`create_repository_milestone` sends exactly one POST and verifies the returned
id, title, state, and (when requested) `due_on` instant. Forgejo has no create
idempotency key. A timeout, transport failure, or 5xx after the POST may still
have created the milestone, so the gateway returns HTTP `502` with
`"outcome": "uncertain"` and a `receipt` naming the target, the requested
document, and the list read to reconcile. It never retries the POST. A caller
must read the repository's milestones before deciding to submit a new create.

### Deadline clearing is unsupported

Forgejo 17.0.1 updates a milestone deadline only for a non-zero parsed
`due_on`; a null or zero timestamp silently keeps the previous deadline. The
gateway therefore refuses an update with `due_on: null`, `clear_due_on: true`,
or a zero-valued RFC3339 `due_on` with an explicit `unsupported` error (`422`),
and never reports a no-op as success. A create with a zero-valued `due_on` is
rejected as an invalid deadline; omit `due_on` for no deadline.
Replacing the deadline with another RFC3339 instant with any timezone offset is
supported and verified by instant, not by spelling.

### Stale edits and concurrent writers

A milestone PATCH takes an optional `expected_updated_at` copied from a prior
readback. A mismatch is a `409` before any write. The preflight read is not a
compare-and-swap: without `expected_updated_at`, the response still carries the
`before` snapshot, returns `"concurrency": "last-writer-wins"`, and names every
changed field, so a concurrent edit is not silently hidden. Forgejo offers no
native milestone CAS.

### Numeric-title collision guard

Forgejo resolves `GET`/`PATCH`/`DELETE /milestones/{id}` by numeric id and
then by exact milestone name. If the id is absent at write time, a milestone
titled exactly like the requested number could be targeted. Before an update
or delete, the gateway lists milestones under a bounded page cap and refuses
with `409` when a different milestone's exact title equals the requested
numeric id. If the list cannot be exhausted within the cap, the gateway
refuses the write rather than guessing. The target itself may carry the
numeric title. A residual race remains if a colliding milestone is created
after the final list and the target disappears before the write; the update
response id check and the delete confirmation detect the mismatch/absence, but
cannot undo a wrong-target delete.

### Deleting a milestone

Forgejo deletes a milestone even when issues are linked and resets their
`milestone_id` to `0` without a separate prompt. The gateway first reads the
milestone and refuses with `409` and the `open_issues`/`closed_issues` count
unless `force: true`. The gateway re-reads the milestone immediately before
`DELETE` and uses that latest observation for `detached_issues`; an issue
linked after the final read can still be detached because Forgejo has no
delete CAS. A forced delete reports `detached_issues` and is always covered by
the exact-payload approval, which includes the `force` flag. After the delete,
the gateway requires the milestone to read back as `404`.

### Milestone-only issue linking

`update_issue_milestone` never overloads `update_issue_state`. Its PATCH body is
exactly one of:

```json
{"milestone": 12}
```

```json
{"clear_milestone": true}
```

`{"milestone": 0}` is rejected; clearing has one explicit spelling. Before the
write, the gateway confirms that the requested milestone id resolves in the
same repository (so a cross-repository id or an unknown id is refused before
Forgejo's internal `500`). After the write it requires the returned issue to
carry exactly the requested milestone (or `null`) and compares the preflight
and post-write state, title, labels, and assignees. Any unrelated field change
is a visible failure, not a successful link. Forgejo adds its normal milestone
timeline comment; that is the only upstream side effect.

## Action Runner Registrations

Runner inventory targets use one of three explicit scopes:

- `owner/repository` or `forgejo://repository/owner/repository` for repository runners;
- a bare organization name or `forgejo://organization/<name>` for organization runners;
- `forgejo://admin` for instance-wide inventory. A bare name is never treated as admin, and the admin target additionally requires `forgejo:runner:admin`.

`list_action_runners` is a bounded read with `limit`/`cursor`. Repository and organization targets request only directly owned registrations; the admin target requests all visible runners. Each item returns the stable `id` and `uuid` that must be used for later operations, `name`, bounded `labels`, Forgejo `status` (`offline`, `idle`, or `active`), a derived `busy` flag (`status == "active"`), and optional `version`/`ephemeral`.

Example:

```json
{
  "operation": "list_action_runners",
  "target": "Rawholding/Punch",
  "limit": 50
}
```

`get_action_runner_registration_token` obtains a short-lived Forgejo registration token for the same target and requires `forgejo:runner:admin`. The token value is staged in the configured runner-token directory (mode 0600) and is never returned through MCP:

```json
{
  "operation": "get_action_runner_registration_token",
  "target": "Rawholding/Punch"
}
```

The response contains `registration_token_reference`, `consume_path`, `expires_at_epoch`, `scope`, and `scope_kind`. A bounded host step with filesystem access to the gateway's staging directory reads the file, passes its single token value to the reviewed runner registration command, and removes the file. Do not print the token, include it in model context, or copy the file to a shared workspace. Expired files are purged on later token requests; `FORGEJO_MCPD_RUNNER_TOKEN_TTL_SECONDS` defaults to `900` and accepts 60 through 3600 seconds. `FORGEJO_MCPD_RUNNER_TOKEN_DIR` defaults to `runner-tokens` beside the configured approval store.

`delete_action_runner` is approval-gated and destructive. The body binds both the API runner id and the exact uuid:

```json
{
  "operation": "delete_action_runner",
  "target": "Rawholding/Punch",
  "body": "{\"runner_id\":21,\"expected_uuid\":\"a2dcb055-4ba9-44f7-afb1-de531bc124b1\"}"
}
```

Create an approval with `create_approval` for the same operation, target, and body, then execute with a different mapped principal and the returned `approval_id`. The gateway re-reads the runner, refuses the delete when the id now carries a different uuid, and treats an already absent registration as idempotent success (`already_absent: true`). This is the supported way to clean up a registration before re-registering the same slot.

## Approval Store

`0.10.0` and later use persistent single-use approval validation for high-risk gates. Configure it with:

- `FORGEJO_MCPD_APPROVAL_STORE`: path to an append-only JSONL approval file.
- `FORGEJO_MCPD_APPROVAL_TTL_SECONDS`: approval lifetime in seconds. Defaults to `900`.

Create an approval record:

```json
{
  "operation": "create_approval",
  "requested_operation": "merge_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#12",
  "body": "{\"method\":\"squash\"}"
}
```

Use the returned `approval_id` with the exact same operation payload:

```json
{
  "operation": "merge_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#12",
  "body": "{\"method\":\"squash\"}",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a"
}
```

The gateway rejects approval IDs when the record is missing, expired, revoked, already consumed, created by the same mapped principal that tries to execute it, bound to a different operation, target, supported state, or body hash, or left with an unresolved attempt that has already used its one retry. `create_approval` rejects a `state` value when the requested operation's executable MCP schema does not expose `state`; omit it for merges and bind the expected head with `head_commit_id` in the exact merge body.

Preview a merge without mutating Forgejo:

```json
{
  "operation": "merge_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp#12",
  "body": "{\"method\":\"squash\"}",
  "dry_run": true
}
```

Merge options are JSON in the `body` field. Supported `method` values are `merge`, `squash`, `rebase`, and `rebase-merge`. Optional fields are `title`, `message`, `delete_branch_after_merge`, `force_merge`, `head_commit_id`, `status_check_wait_seconds`, and `status_check_poll_seconds`. Before execution, the gateway enforces only the status contexts configured as required on the pull request's base branch. Advisory checks do not become an additional merge policy.

Before merge, the gateway reads back the PR by number and checks the head SHA combined status. If a required status is not green after the optional wait window, the error includes each non-success context with status and target/status URLs. If the PR is open but has no commits and no changed files ahead of base, the gateway comments on the PR, closes it as stale, and returns `result.stale_closed=true` plus the post-close readback instead of treating it as remaining unmerged work.

The merge approval is claimed before dispatch and completed only after Forgejo's merge is authoritative. A refusal that executes no merge, including missing approvals, a failing required check, a readback error, or an already-merged pull request, releases the same record so it can be retried against the identical target and body. An already-merged pull request returns a conflict without consuming the record. An empty Forgejo error body is resolved by reading the pull-request state rather than guessed from the empty message. A transport failure or a 5xx leaves an unknown outcome: the record stays `attempted`, no merge is reported, and exactly one retry is allowed; a second unresolved attempt reports that a new approval record is required. A concurrent executor cannot claim a record that is already in flight.

### Governed merge reservations

With `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION=1`, a merge approval is also the pull request's integration reservation. `create_approval` for `merge_pull_request` checks, in this order, that the pull request is open and unmerged, that the exact head in the body (or the live head when omitted) is current, that an official, non-dismissed, non-stale `APPROVED` review names that exact head and is not authored by the pull-request author, and that every status context required on the base branch is `success` or `skipped` (Forgejo's terminal, non-blocking state) at that head, refusing a truncated status list that cannot prove them. Only then does it acquire the pull request's single reservation, keyed on the parsed pull-request identity so every accepted spelling of the same pull request shares it; every answer is stored on the approval record as an ordered `checks` array.

With `FORGEJO_MCPD_STANDING_MERGE_APPROVAL=1` (which requires the reservation and an approval store), a `merge_pull_request` call that omits `approval_id` performs the same ordered checks and admits the reservation from the existing independent approval in the same request. The approval record names the reviewer as its approver and stores `basis: independent_review`; the reviewer must be neither the pull-request author nor the executor, and a reviewer that is the executor is refused with `approver and executor must be different mapped principals`. A refusal names the failed condition: author-only, executor-only, non-official, a review pinned to an older head, or non-green required contexts. The merge response carries `result.approval.forgejo_login`, `result.approval.basis` and `result.approval.checks`. Supplying `approval_id` keeps the explicit `create_approval` flow unchanged.

Without the flag neither side treats a merge approval as a reservation. `create_approval` keeps minting an ordinary record per request, and `merge_pull_request` claims the presented record without requiring it to be the newest approval for the pull request, so a duplicate confirmation cannot supersede an earlier record and each valid record remains independently usable.

A second principal receives `403` naming the current holder and its expiry epoch; no competing grant is minted. An active reservation may be taken over only by supplying `takeover_reason` (bounded to 500 characters), which is stored on the new record and revokes the previous one. Once a reservation expires, a new record replaces it and the expired one is revoked. The reservation carries its owner login, creation and expiry epochs, exact head and base, and the recorded takeover lineage.

`merge_pull_request` must name the active reservation's `approval_id`, and its body must bind the reserved head; a moved head or a retargeted base branch is refused. If another party merged the pull request first, the merge returns `200` with `already_merged: true` and revokes the unused record instead of returning an error. A successful merge revokes any other unfinished merge record for the same pull request. The reservation lives in the same append-only approval JSONL, so a restart preserves it and an expired reservation is explicitly revoked rather than left uncertain. Direct Forgejo API or UI writers bypass this store; automated merges must use the gateway for the reservation to be authoritative.

### Call-path attribution

Two calls that perform the same operation produce records that differ in one machine-readable attribution field, `call_path`, and in nothing attributable to the path. The value is resolved from an explicit `X-Punch-Call-Path` header, then from the authenticated wrapper OAuth client (`FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS`, exact IDs or one trailing `*` prefix), and otherwise `direct`. The client path matters because the measured traffic already carries the distinction: the same mapped identity arrives as `oauth_client: punch-ceo-agent` for direct calls and through a wrapper service-account client (`service-account-forgejo-mcp-…`) for wrapped ones, so classifying only a header would label every current wrapper call `direct` until the wrapper ships it. Any reverse proxy in front of the gateway must forward `X-Punch-Call-Path` unchanged. The field appears on the audit entry and on every MCP response beside `forgejo_login`, so a ledger reader or reviewer can see whether the sanctioned wrapper was used. It is deliberately not an authorization input: a header is caller-declared evidence, an unrecognized value is ignored in favour of the authenticated client, neither path is refused, and no allow or deny decision reads it. A `call_path` JSON body field or tool argument never sets it. The trade-off is explicit: classifying the wrapper client is as good as that client's usage convention, so a call that presents the wrapper service-account token directly is recorded as `wrapper`; the header override exists for future paths, and operators should keep that client token on the wrapper route. Issuing yet another OAuth client per path was not taken, because it adds a second Keycloak client per deployment without making a direct caller's own credential any less direct.

### Durable operation receipts

The maintained Punch governance layer injects an `X-Punch-Operation-Lease` HTTP header containing a compact JSON object with `operation_id`, an optional `broker_payload_digest`, `lease_id`, `fence`, `host_id`, and `instance_id`. The header is added after real broker admission, below model tool arguments; it is not a JSON body field and is deliberately absent from the model-visible tool schema. The gateway rejects an `operation_lease` body or tool argument. Any reverse proxy in front of the gateway must forward `X-Punch-Operation-Lease` unchanged. It never treats a caller-supplied lease as verified broker ownership. It is recorded as opaque context; none of its fields replaces the authenticated principal, Keycloak scope, approval or Forgejo ACL. The gateway does not verify the broker lease, generation or resource owner. `Engine.attest` remains the authority for those, and the maintained consumer wiring is tracked separately in Punch#1367.

The gateway computes its own `operation_digest`: the SHA-256 of the canonical merge-options body, compact JSON with recursively sorted object keys, so key order and whitespace do not change it. This digest is distinct from the optional broker `broker_payload_digest`, which Engine hashes per endpoint over different bytes; the two are recorded separately, never required to be equal.

With `FORGEJO_MCPD_OPERATION_RECEIPT_DIR` configured, a receipt-bearing merge persists a record before the Forgejo merge call. The record is `recorded` while no upstream call has been made, `dispatched` immediately before dispatch, and terminal only after the gateway observes the authoritative object. `succeeded` is written only when this gateway's own upstream merge call returned a successful status for the exact recorded operation and head; that receipt carries `evidence.gateway_upstream_call` with the upstream status. A definitive pre-mutation refusal is `refused`; a transport failure, 5xx, readback failure, caller disconnect or gateway restart leaves `unknown`. A readback after a restart is recorded as `evidence.authoritative_readback`, including a `merged=true` object, but it never becomes `succeeded`: another actor may have merged the pull request, and a generic readback does not prove this operation terminated. The outcome remains held for the existing authorized resolution path.

The deployment-owned `FORGEJO_MCPD_OPERATION_OBSERVER_ID` is recorded verbatim as `observed_by`; set it to the host identity the resolving authority authorizes as observer, and remember that a caller-supplied observer value is never accepted. The response contains `result.operation_receipt`; a replayed merge with an already succeeded receipt returns that receipt without a second dispatch, and a dispatched or unknown receipt refuses a second dispatch. `get_pull_request_operation_receipt` returns the same record after a caller or gateway restart and performs the authoritative readback for a non-terminal operation, recording it as evidence without changing `unknown` to success. It is bound to the authenticated principal, target, operation digest, broker digest, lease, fence, host and instance: another principal receives `404`, and a changed binding receives `409`. `release_pull_request_operation` releases only a `recorded` operation that never reached dispatch; every `dispatched`, `unknown`, `succeeded` or `refused` operation refuses the release. Only `succeeded`, `refused` and `cancelled` are terminal. A receipt-bearing call without a configured store fails closed with `503` before any Forgejo mutation.

The store keeps one bounded JSON record per operation in a directory shared by every gateway process, uses exclusive OS file locking, and replaces records atomically and durably. Restrict the directory to the gateway service account. Incomplete temporary files are never authoritative, and a corrupt record fails closed rather than returning a receipt. Recovery after an unresolved operation is a read-only reconciliation through `get_pull_request_operation_receipt`; the existing authorized resolution and `Engine.attest` lease/fence/replay controls decide the outcome, and `unknown` stays held until they do. Do not delete or rewrite a record to clear a holding, and do not release an `unknown` operation from a local PID check.

Create a pull-request approval record:

```json
{
  "operation": "create_approval",
  "requested_operation": "create_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"head\":\"feature-branch\",\"base\":\"main\",\"title\":\"Add feature\"}"
}
```

Use the returned `approval_id` with the exact same PR payload:

```json
{
  "operation": "create_pull_request",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"head\":\"feature-branch\",\"base\":\"main\",\"title\":\"Add feature\"}",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a"
}
```

Create a release approval record:

```json
{
  "operation": "create_approval",
  "requested_operation": "create_release",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"tag_name\":\"v0.10.0\",\"name\":\"v0.10.0\",\"body\":\"Release notes\"}"
}
```

Use the returned `approval_id` with the exact same release payload:

```json
{
  "operation": "create_release",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"tag_name\":\"v0.10.0\",\"name\":\"v0.10.0\",\"body\":\"Release notes\"}",
  "approval_id": "019f0c14-9f13-7e80-ae5f-5e3b82f5cc1a"
}
```

Preview release creation without mutating Forgejo:

```json
{
  "operation": "create_release",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "body": "{\"tag_name\":\"v0.10.0\",\"name\":\"v0.10.0\",\"draft\":true}",
  "dry_run": true
}
```

Release options are JSON in the `body` field. Required field is `tag_name`. Optional fields are `target_commitish`, `name`, `body`, `draft`, `prerelease`, and `hide_archive_links`.

## Governed pull-request branch update

`update_pull_request_branch` closes the gap measured in issue #54: a pull
request that is green but no longer mergeable because `main` moved can be
rebased or updated through the governed gateway instead of a raw
`git push --force-with-lease` as the worker's own identity.

The target is `owner/repository#number`. The required JSON body is:

```json
{
  "style": "rebase",
  "head_commit_id": "0123456789abcdef0123456789abcdef01234567",
  "base_commit_id": "89abcdef0123456789abcdef0123456789abcdef"
}
```

`style` is `rebase` (rebase the approved head onto the current base) or
`merge` (create a merge commit on the head that merges the current base into
it). `head_commit_id` and `base_commit_id` are the exact full 40- or 64-hex
commit IDs the approver reviewed. The operation requires
`forgejo:pr:merge` and a single-use approval from a different mapped
principal, bound to the exact operation, target, and body:

```json
{
  "operation": "create_approval",
  "requested_operation": "update_pull_request_branch",
  "target": "example/project#42",
  "body": "{\"style\":\"rebase\",\"head_commit_id\":\"0123456789abcdef0123456789abcdef01234567\",\"base_commit_id\":\"89abcdef0123456789abcdef0123456789abcdef\"}"
}
```

Before any Forgejo mutation the gateway reads the pull request and repository
metadata and fails closed when:

- the pull request is not open and unmerged;
- the head or base repository id differs from the target repository
  (fork/cross-repository heads are refused);
- the head branch is the repository default branch, so this operation can
  never move `main` or another protected default branch;
- the live head or base commit differs from the approved commit, so a head
  that moved after review is never rewritten.

A `409` from Forgejo (rebase/merge conflict, stale base) is returned as-is
after consuming the approval; the caller must re-review and mint a fresh
approval for the new revisions. A `403` from Forgejo means the mapped
principal lacks push permission on the head branch and is returned as-is;
no agent credential outside the mapped identity is used.

On success the gateway returns the pre-update head/base, the `style`, whether
the head moved, whether the update was a no-op because the approved head
already contained the approved base, and the full post-update readback. The
gateway never invents a new commit ID: Forgejo computes the rebased or merge
commit. An arbitrary target commit therefore cannot be supplied, because
Forgejo exposes no ref-update endpoint. Conflicts must still be resolved by
new commits on the head branch; this operation does not bypass review.

`dry_run=true` validates the exact body and returns the preview without
requiring an approval or calling Forgejo.

Agents must use this operation instead of pushing a reviewed head with their
own credential. The gateway cannot block an out-of-band `git push` at the
network layer, so that remains an operational policy rather than a gateway
enforcement guarantee.

## CLI Wrapper

`forgejo-mcpctl` wraps the curated MCP calls for agents and operators. It reads a bearer token from an environment variable and posts to `/mcp`.

Build:

```sh
cargo build --release -p forgejo-keycloak-rust-mcp --bin forgejo-mcpctl
```

Example:

```sh
export FORGEJO_MCPCTL_GATEWAY=http://127.0.0.1:7080/mcp
export FORGEJO_MCPCTL_TOKEN_ENV=ACCESS_JWT
export ACCESS_JWT="<keycloak-access-token-from-your-token-broker>"

forgejo-mcpctl repository-issues forgejo://repository/GetOpir/forgejo-keycloak-rust-mcp --state open --limit 25
forgejo-mcpctl create-issue GetOpir/forgejo-keycloak-rust-mcp --title "Repair MCP adapter coverage" --body "Observed through OPIR-P PRJ-SM-018."
forgejo-mcpctl issue-comment forgejo://issue/GetOpir/forgejo-keycloak-rust-mcp/1 --body "Verified by mapped agent."
forgejo-mcpctl pull-requests GetOpir/forgejo-keycloak-rust-mcp --state open
forgejo-mcpctl create-pull-request GetOpir/forgejo-keycloak-rust-mcp --head feature-branch --base main --title "Add feature" --dry-run
forgejo-mcpctl wiki-pages GetOpir/forgejo-keycloak-rust-mcp --limit 25
forgejo-mcpctl wiki-page GetOpir/forgejo-keycloak-rust-mcp --page Home
forgejo-mcpctl create-wiki-page GetOpir/forgejo-keycloak-rust-mcp --title Agent-Runbook --content-base64 IyBBZ2VudCBSdW5ib29rCg== --dry-run
forgejo-mcpctl credential-reference-status
forgejo-mcpctl notifications --state unread --limit 25
forgejo-mcpctl api-coverage --filter semantic_overlay --limit 25
forgejo-mcpctl api-coverage --filter destructive --query repo --limit 25
forgejo-mcpctl create-release GetOpir/forgejo-keycloak-rust-mcp --tag-name v0.10.0 --name v0.10.0 --dry-run
forgejo-mcpctl merge-pull-request GetOpir/forgejo-keycloak-rust-mcp#12 --method squash --dry-run
forgejo-mcpctl update-pull-request-branch GetOpir/forgejo-keycloak-rust-mcp#12 --style rebase --head-commit-id 0123456789abcdef0123456789abcdef01234567 --base-commit-id 89abcdef0123456789abcdef0123456789abcdef --dry-run
forgejo-mcpctl create-approval merge_pull_request GetOpir/forgejo-keycloak-rust-mcp#12 --body '{"method":"squash"}'
```

## Exact-revision workflow dispatch

`dispatch_workflow` starts one workflow through the mapped Forgejo principal under `forgejo:repo:write`. It does not require a second approval or broaden the principal's Forgejo repository permissions. Protected-branch merge approvals remain unchanged.

The target is `owner/repository` or `forgejo://repository/owner/repository`. The required JSON body fields are `workflow` (one `.yml` or `.yaml` filename), `ref` (a source Git reference), and `expected_head_sha` (the full 40- or 64-hex commit ID). Optional `inputs` contains at most ten string values. Names use ASCII letters, digits, underscores or hyphens and are at most 100 bytes; each value is at most 4096 bytes, without NUL. The complete JSON body is limited to 16 KiB. Inputs are sent only to Forgejo and are omitted from receipts, errors and audit records; do not place credentials in workflow inputs.

```json
{"target":"example/project","body":{"workflow":"ci.yml","ref":"main","expected_head_sha":"0123456789abcdef0123456789abcdef01234567","inputs":{"environment":"test"}}}
```

The gateway resolves `ref` immediately before dispatch and refuses a different commit with HTTP 409 before issuing the POST. Dispatch derives `<expected_head_sha>^{commit}` rather than submitting the mutable source name or a shadowable raw SHA. Git ref names cannot contain that suffix. Successful run-info responses are followed by an exact run-ID, repository and commit readback. The configured Forgejo request timeout covers the entire preflight, dispatch and readback; each upstream response is limited to 64 KiB and redirects are refused.

`result.outcome=accepted` acknowledges enqueueing, not successful CI. When Forgejo returns run information, `run_id`, `run_number` and `run_identity_verified=true` identify the verified run. A legacy HTTP 204 acceptance has no invented run ID and leaves `run_identity_verified=false`. Inspect exact-revision run metadata before treating it as a completed dependency.

A connection failure, timeout, server error, invalid reply or failed run readback after POST issuance produces `result.outcome=unknown`, `retry_safe=false` and an error MCP result. The original request ID and exact workflow/head audit identity remain available. Reconcile current run metadata before another dispatch; the gateway never automatically replays the POST. A definite upstream 401, 403 or 404 remains a technical access or availability result and does not imply a human approval requirement. `dry_run=true` checks local fields and mapped identity but sends no Forgejo requests and cannot establish downstream ACL or source freshness.

The caller must own the repair and distinguish infrastructure cancellation from an explicit user Stop. An old cancelled run does not authorize overriding a Stop or make a newer green revision stale.

## Same-event action-run rerun

`rerun_action_run` uses the existing `forgejo:repo:write` scope, mapped principal
and Forgejo ACLs, without another approval. It reruns the original event through
`POST /repos/{owner}/{repo}/actions/runs/{run_id}/rerun`; it does not dispatch a
replacement workflow, create a commit or change branch protection. The reviewed
endpoint requires stable Forgejo `17.0.x` from `17.0.1`. Discovery omits the tool
on Forgejo 16, and direct calls recheck the upstream version before POST.

Use `owner/repository#<API run id>` from `list_action_runs.id`. A PR number or
`index_in_repo` from a UI URL is not the API run id. Read `list_action_run_jobs`
with the same exact commit, then supply its maximum real job `attempt`;
`RunDTO` has no attempt field. The required JSON body is:

```json
{"expected_head_sha":"0123456789abcdef0123456789abcdef01234567","expected_attempt":2,"expected_status":"failure"}
```

`expected_head_sha` is a full 40- or 64-hex commit ID. `expected_status` is the
observed run status: `success`, `failure`, `cancelled` or `skipped`. The gateway
reads fresh run and complete bounded job metadata twice, verifying repository,
API run identity, SHA, terminal status, positive real job identities and maximum
attempt. Missing, malformed, oversized, nonterminal or changed proof refuses
the operation before POST. The existing Actions limits govern input bytes,
output including the identity envelope, job count and the whole deadline.
Redirects are refused and upstream error bodies remain private.

HTTP 204 yields `outcome=accepted`, the same `run_id` and commit, and
`prior_attempt`/`prior_status`. This confirms enqueueing, not a new attempt
number or successful CI. Inspect the same run and its real jobs until the
required candidate checks finish. No invented new run or attempt is returned.

A timeout, connection loss, redirect, server error or unexpected success status
after POST issuance yields `outcome=unknown`, `retry_safe=false` and an error
MCP result. The gateway issues at most one POST per invocation and never replays
it automatically. Reconcile the original operation with actual run/job progress
before another invocation; an immediately unchanged snapshot is not proof that
an asynchronous enqueue failed. Explicit upstream ACL refusals stay technical
results and do not become requests for human approval. `dry_run=true` validates
local proof fields and mapping without upstream requests or a freshness claim.

Forgejo provides no conditional rerun or idempotency key. Changes after the
last preflight read and concurrent invocations cannot be made atomic by this
gateway. Assign one repair owner and serialize submissions. Recheck current
task authority and supersession before using this capability: preserve explicit
user Stops/cancellations, do not rerun all historical cancelled jobs, and do not
hold a newer green revision behind an old failed run.

```sh
forgejo-mcpctl rerun-action-run example/project#733 --expected-head-sha 0123456789abcdef0123456789abcdef01234567 --expected-attempt 2 --expected-status failure --dry-run
```

Commit staging has configurable preflight budgets: `FORGEJO_MCPD_COMMIT_FILES` defaults to 20000 files (maximum 100000), and `FORGEJO_MCPD_COMMIT_SOURCE_BYTES` defaults to 268435456 decoded source bytes (maximum 1073741824). Every staged record is checked before file contents are loaded; gzip does not reduce the charged decoded size. Budget failures return HTTP 413 without an upstream mutation. Tree reads validate complete paginated inventories and cache them per immutable tree; final deletion checks require proven absence and never treat request failures as deletion success.

## Failed-PR job rerun

`rerun_failed_action_job` uses the existing `forgejo:repo:write` scope, mapped principal and Forgejo Actions ACLs, without another approval. It submits the selected failed API job to `POST /repos/{owner}/{repo}/actions/jobs/{job_id}/rerun`. Forgejo invalidates **ALL artifacts belonging to the parent run** and reruns the selected job and its dependent closure, including successful or skipped dependent jobs. This is not a guarantee that only one job executes or that every successful result remains unchanged. The caller must authorize these effects with `allow_run_artifact_reset:true`.

The target is `owner/repository#<list_action_runs.id>`, not a PR number or UI index. Read `list_action_run_jobs` for that exact commit and use the selected job's API `id` and actual `attempt`, even when another job has a higher attempt. The body has exactly these required fields:

```json
{"expected_head_sha":"0123456789abcdef0123456789abcdef01234567","expected_attempt":2,"job_id":91,"allow_run_artifact_reset":true}
```

The whole run must be `failure`, all jobs must be terminal, no job may be `cancelled`, and the selected job must be `failure`. Both run event fields must identify a normal `pull_request`, and its `prettyref` must identify an open, unmerged PR in the same repository, with a same-repository head equal to the expected full commit ID. Main-branch, release, push, fork-head, closed, superseded, successful and cancelled runs are refused. Two bounded observations must agree on PR number, repository, run, SHA, status and complete job identities/attempts before the POST. Never use retry to override a user Stop or an obsolete candidate.

The reviewed stable Forgejo `17.0.x` line from `17.0.1` is required; discovery hides the tool on Forgejo 16, and execution independently checks the server version. Existing Actions input/output byte, job-count and whole-operation deadline limits apply, including time waiting for another rerun of this run. Cloned clients and both rerun entrypoints share a per-run in-process lock; different runs can proceed independently. Cross-process writers and changes after the last read remain outside this lock because the API provides neither a conditional rerun nor an idempotency key. Assign one repair owner across processes.

HTTP 204 yields `outcome=accepted`, the selected `job_id`, prior attempt/status, `run_artifact_reset_authorized:true` and `dependent_jobs_may_rerun:true`. Acceptance confirms submission, not a completed artifact reset, a new attempt number or green CI. Unknown POST outcomes return an error with `outcome=unknown` and `retry_safe=false`; no automatic retry occurs. Reconcile actual same-run/job progress before another invocation. An immediately unchanged read does not prove that enqueue failed. Audit records retain the exact job/run/head/attempt and authorized effects without upstream error bodies or credentials.

`dry_run=true` validates local fields and mapped identity without upstream requests or a claim about current PR state, downstream ACLs or job freshness.

```sh
forgejo-mcpctl rerun-failed-action-job example/project#733 --expected-head-sha 0123456789abcdef0123456789abcdef01234567 --expected-attempt 2 --job-id 91 --allow-run-artifact-reset --dry-run
```

## Governed repository collaborator access

`grant_repository_collaborator_access` accepts a typed `owner/repository` target and `body: {"username":"worker","permission":"read"}` (or `write`). It requires `forgejo:org:admin`, a mapped Forgejo repository administrator, and a single-use exact-target/body approval from another mapped principal. It cannot grant admin, remove access, manage teams or forward arbitrary endpoints. Usernames are bounded ASCII logins; extra body fields are refused.

A dry run validates inputs and performs bounded mapped repository administrator, username and current permission reads without consuming an approval or sending PUT. It returns before_permission, would_change and already_satisfied for reconciliation. Execution verifies the repository administrator ACL and existing username, then reads effective permissions. A verified equal or stronger permission returns `already_satisfied:true` without PUT. Missing, unreadable or unknown permission data fails closed; HTTP 404 is not treated as no access. A weaker verified permission permits one PUT and bounded fresh permission readback. Results contain only username, requested/before/after permissions and change flags; normal audit records bind the principal, operation, target, decision and downstream status.

The complete operation, including gateway-local serialization, has the configured Forgejo request deadline; individual JSON responses are capped at 16KiB. Requests using the same shared client are serialized, including differently cased repository/user aliases. Forgejo collaborator PUT has no compare-and-swap: a simultaneous external administrator can race the permission read and write. Coordinate external permission writers; this operation preserves observed stronger access but does not promise globally monotonic permissions. No mutation is automatically replayed after a timeout, refusal or failed readback. Inspect current access before obtaining a new exact approval.
