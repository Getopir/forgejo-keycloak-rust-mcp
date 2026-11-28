# Configuration

`FORGEJO_MCPD_STRICT_DIFFPATCH_CAS` defaults to `false`. Enable it only after a durable canary receipt binds the reviewed backend image and gateway revision to exact-parent, atomic-ref-CAS, binary-byte and mode roundtrips. Every mode write also requires a fresh `/api/v1/version` response header `X-Forgejo-Diffpatch-CAS: commit-sha-v1`; a flag alone is insufficient. `FORGEJO_MCPD_MODE_PATCH_BYTES` defaults to 100663296 bytes and accepts 1024 through 536870912, bounding generated binary patches and cached tree metadata. Mode writes share the configured whole-operation Forgejo request timeout. No arbitrary patch, author identity, administrator endpoint, or alternate credential is exposed.

`forgejo-keycloak-rust-mcpd` accepts command-line flags and matching environment variables.

| Flag | Environment | Required | Description |
| --- | --- | --- | --- |
| `--issuer` | `FORGEJO_MCPD_ISSUER` | Yes | Expected JWT issuer. Must match the `iss` claim exactly. |
| `--discovery-url` | `FORGEJO_MCPD_DISCOVERY_URL` | No | OIDC discovery URL. Defaults to `<issuer>/.well-known/openid-configuration`. |
| `--audience` | `FORGEJO_MCPD_AUDIENCE` | Yes | Required JWT audience for this MCP resource. |
| `--resource` | `FORGEJO_MCPD_RESOURCE` | Yes | Public resource URL advertised to MCP clients. |
| `--bind` | `FORGEJO_MCPD_BIND` | No | Socket address to listen on. Defaults to `127.0.0.1:7080`. |
| `--principal-map` | `FORGEJO_MCPD_PRINCIPAL_MAP` | No | Path to the Phase 1 Keycloak-to-Forgejo mapping JSON file. Required for Forgejo-backed tools. |
| `--forgejo-url` | `FORGEJO_MCPD_FORGEJO_URL` | No | Base URL for the Forgejo instance. Required for Forgejo-backed tools. |
| `--forgejo-connect-timeout-seconds` | `FORGEJO_MCPD_FORGEJO_CONNECT_TIMEOUT_SECONDS` | No | Maximum time to establish a Forgejo connection. Defaults to `5`; must be positive. |
| `--forgejo-request-timeout-seconds` | `FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS` | No | Total timeout for each Forgejo HTTP request. Defaults to `30`; must be positive. |
| `--tls`, `--ssl` | `FORGEJO_MCPD_TLS` | No | Require configured public MCP and Forgejo URLs to use `https://`. |
| `--trusted-user-header` | `FORGEJO_MCPD_TRUSTED_USER_HEADER` | No | Trusted reverse-proxy username header generated from the mapped Forgejo login. Defaults to `X-WEBAUTH-USER`. |
| `--trusted-email-header` | `FORGEJO_MCPD_TRUSTED_EMAIL_HEADER` | No | Optional trusted reverse-proxy email header generated from the mapping. |
| `--trusted-full-name-header` | `FORGEJO_MCPD_TRUSTED_FULL_NAME_HEADER` | No | Optional trusted reverse-proxy full-name header generated from the mapping. |
| `--max-page-limit` | `FORGEJO_MCPD_MAX_PAGE_LIMIT` | No | Maximum item count for list-style Phase 2 responses. Defaults to `50`. |
| `--max-diff-bytes` | `FORGEJO_MCPD_MAX_DIFF_BYTES` | No | Maximum UTF-8 bytes returned by `get_pull_request_diff`. Defaults to `65536`. |
| `--max-pr-diagnostic-input-bytes` | `FORGEJO_MCPD_MAX_PR_DIAGNOSTIC_INPUT_BYTES` | No | Maximum upstream bytes per review page or diff metadata/text response. Defaults to `262144`; zero is rejected. Oversized reviews fail rather than return incomplete evidence. |
| `--max-action-log-input-bytes` | `FORGEJO_MCPD_MAX_ACTION_LOG_INPUT_BYTES` | No | Maximum upstream metadata or complete terminal log bytes. Defaults to `8388608`; must be positive. |
| `--max-action-log-output-bytes` | `FORGEJO_MCPD_MAX_ACTION_LOG_OUTPUT_BYTES` | No | Maximum successful serialized diagnostic operation payload, including mapped-identity envelope and result metadata. Defaults to `65536`; must be positive and not exceed the per-response input bound. MCP transport wrapping adds its standard text projection and protocol metadata. |
| `--action-log-timeout-seconds` | `FORGEJO_MCPD_ACTION_LOG_TIMEOUT_SECONDS` | No | Whole-operation deadline including identity reads, log transfer, and revalidation. Defaults to `30`; must be positive. |
| `--max-artifact-bytes` | `FORGEJO_MCPD_MAX_ARTIFACT_BYTES` | No | Maximum declared and streamed bytes for one action artifact download. Defaults to `2147483648`; zero is rejected at startup. |
| `--approval-store` | `FORGEJO_MCPD_APPROVAL_STORE` | No | Path to an append-only JSONL file for short-lived approval records. Required to validate approval IDs for high-risk gates. |
| `--audit-log` | `FORGEJO_MCPD_AUDIT_LOG` | No | Path to an append-only JSONL file that receives structured audit events. |
| `--approval-ttl-seconds` | `FORGEJO_MCPD_APPROVAL_TTL_SECONDS` | No | Approval lifetime in seconds. Defaults to `900`. |
| `--require-merge-reservation` | `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION` | No | Require one atomic per-pull-request merge reservation, admitted by `create_approval` only after the ordered pre-merge checks. Off by default; an unconfigured gateway keeps the pre-reservation approval behavior. |
| `--standing-merge-approval` | `FORGEJO_MCPD_STANDING_MERGE_APPROVAL` | No | Admit a merge from an independent `APPROVED` review at the exact head plus non-blocking required checks in one call, attributing the approval record to the independent reviewer rather than the executor. Requires `--require-merge-reservation` and `--approval-store`. Off by default. |
| `--operation-receipt-dir` | `FORGEJO_MCPD_OPERATION_RECEIPT_DIR` | No | Durable directory for gateway-owned operation receipts. When unset the receipt provider is disabled and any call that supplies `operation_lease` fails closed before dispatch. Use one persistent directory shared by every gateway process. |
| `--operation-observer-id` | `FORGEJO_MCPD_OPERATION_OBSERVER_ID` | No | Identity this gateway records as the authoritative observer on every receipt. Defaults to `forgejo-mcpd-gateway`; it is never a caller argument. |
| `--shutdown-drain-timeout-seconds` | `FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` | No | Maximum seconds after `SIGTERM` to drain accepted handlers and tracked detached operations. Defaults to `75`; accepted range is 1 through 3600. Keep it below the service manager's stop timeout. On expiry the process exits non-zero and leaves dispatched receipts ambiguous for restart reconciliation. |
| `--runner-token-dir` | `FORGEJO_MCPD_RUNNER_TOKEN_DIR` | No | Directory for mode-0600 staged runner registration-token files. Defaults to `runner-tokens` beside the approval store. Required for `get_action_runner_registration_token`; configure it beneath a volume the bounded host step can read. |
| `--runner-token-ttl-seconds` | `FORGEJO_MCPD_RUNNER_TOKEN_TTL_SECONDS` | No | Lifetime of a staged runner registration-token file in seconds. Defaults to `900`; accepted range is 60 through 3600. |
| `--agent-rate-limit-requests` | `FORGEJO_MCPD_AGENT_RATE_LIMIT_REQUESTS` | No | Token-bucket capacity for each enabled mapped agent. Defaults to `600`. |
| `--agent-rate-limit-window-seconds` | `FORGEJO_MCPD_AGENT_RATE_LIMIT_WINDOW_SECONDS` | No | Time in seconds for a full per-agent bucket refill. Defaults to `60`. |
| `--agent-rate-limit-max-agents` | `FORGEJO_MCPD_AGENT_RATE_LIMIT_MAX_AGENTS` | No | Maximum agent identities tracked in memory. Defaults to `10000`; new identities fail closed when the bound is full. |
| `--webhook-url-allowlist` | `FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST` | No | Comma-separated webhook destination allowlist. Entries are `host`, `host:port`, or `[ipv6]:port`; a portless entry permits only the scheme default port. There is no default entry, so `create_webhook` and `update_webhook` reject every destination until an operator configures one. |
| `--webhook-secret-dir` | `FORGEJO_MCPD_WEBHOOK_SECRET_DIR` | No | Directory for `file:` webhook secret and authorization-header references. `env:` references do not need it. Required for `file:` references; contents are never logged or returned. |
| `--webhook-test-limit-requests` | `FORGEJO_MCPD_WEBHOOK_TEST_LIMIT_REQUESTS` | No | Per-hook `test_webhook` delivery allowance. Defaults to `3`; zero is rejected at startup. An exceeded allowance returns `429` with `Retry-After`. |
| `--webhook-test-limit-window-seconds` | `FORGEJO_MCPD_WEBHOOK_TEST_LIMIT_WINDOW_SECONDS` | No | Refill window in seconds for the per-hook `test_webhook` allowance. Defaults to `60`; zero is rejected at startup. |
| `--wrapper-oauth-clients` | `FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS` | No | Comma-separated OAuth client IDs that identify the model-facing wrapper, so its calls are recorded with `call_path: wrapper`. Entries are exact Keycloak `azp`/`client_id` values, or one prefix followed by a trailing `*`. There is no default entry; a bare `*` is rejected. Attribution only: it never changes an allow or deny decision. |

## Forgejo Compatibility Check

Repository queue limits use `FORGEJO_MCPD_PR_QUEUE_LIMITS=example/project=5` and a persistent `FORGEJO_MCPD_PR_QUEUE_DIR`. Create and reopen share atomic admission across gateway processes using that store. Dry runs never reserve capacity. When unresolved attempts block capacity, the gateway runs one deterministic reconciliation pass over the complete pull-request history in 20-record pages under a dedicated 2 MiB page bound and settles only provable `completed` or `not_applied` outcomes; a page over the bound during the pass is a named `page_over_limit` refusal (the earlier open-capacity count keeps `502`), and every other attempt is retained with durable `.reconciliation.json` evidence. See [queue configuration, receipts and uncertain-attempt recovery](pr-queue-admission.md) before enabling multiple writers. Operation-receipt configuration and restart reconciliation are described in [durable operation receipts](mcp-functions.md#durable-operation-receipts).

Review listing and pull-request diff reads use the configured Forgejo request timeout as one whole-operation deadline. Diff metadata and text cannot each consume a separate full timeout. `RUST_LOG=info` enables request-ID and phase-only diagnostic progress; it never logs review bodies, logs, tokens, or upstream error bodies. Configure `FORGEJO_MCPD_AUDIT_LOG` for durable authorization and downstream-failure records. Keep the caller timeout longer than the configured operation deadline and leave time for identity validation and response delivery.

Release `4.10.0` supports stable Forgejo `16.0.x` and stable `17.0.x` from
`17.0.1`, with build metadata accepted. When `--forgejo-url` is set, the daemon
requests `<forgejo-url>/api/v1/version` before opening its listener. The new
`rerun_action_run` and `rerun_failed_action_job` operations are omitted from discovery on Forgejo 16 and
recheck the supported Forgejo 17 version before any POST. Older operations
retain their existing scopes, approvals and Forgejo ACL checks.

An older version, a different major or minor release line, a prerelease,
malformed version, unreachable endpoint, or non-successful response fails
startup. This check uses the configured Forgejo connect and request timeouts
and does not send a mapped user token. A deployment without
`--forgejo-url` can expose policy and metadata endpoints, but Forgejo-backed
operations remain unavailable and `/health` reports a null verified version.

## Keycloak Setup

Use operator-reachable, agent-reachable URLs for both `FORGEJO_MCPD_ISSUER` and `FORGEJO_MCPD_RESOURCE`. A container-only issuer such as `http://keycloak:8080/realms/master` is valid only when every caller and the gateway can resolve that hostname the same way. Prefer one canonical LAN DNS name or HTTPS URL shared by:

- Keycloak issuer and discovery metadata.
- MCP protected-resource metadata.
- OPIR-P project inputs and work-order context.
- Agent setup docs and shell examples.

If Forgejo is served over HTTPS, set `FORGEJO_MCPD_RESOURCE` and
`FORGEJO_MCPD_FORGEJO_URL` to `https://` URLs and enable
`FORGEJO_MCPD_TLS=true` or pass `--tls`. This does not make the daemon terminate
TLS itself; it verifies the public URLs used in metadata and Forgejo API calls
while a reverse proxy can still forward to a local HTTP bind.

Create a dedicated client or audience for the gateway. The access token presented to `/mcp` must contain:

- `iss`: the configured issuer.
- `aud`: the configured audience, either as a string or an array.
- `exp`: a future expiry.
- `sub`: immutable subject for the human or agent.
- `scope`: space-separated scopes used by the policy registry.

For the current release, useful scopes are:

- `forgejo:repo:read`
- `forgejo:repo:write`
- `forgejo:issue:read`
- `forgejo:issue:write`
- `forgejo:pr:read`
- `forgejo:pr:review`
- `forgejo:pr:write`
- `forgejo:pr:merge`
- `forgejo:release:read`
- `forgejo:release:write`
- `forgejo:notification:read`
- `forgejo:webhook:read`
- `forgejo:org:admin`
- `forgejo:runner:read`
- `forgejo:runner:admin`
- `forgejo:approval:grant`

Repository reviewers use `forgejo:pr:review` for `COMMENT`,
`REQUEST_CHANGES`, and `APPROVED`. It authorizes only
`submit_pull_request_review`; it does not authorize `create_approval`, merge,
branch, PR-write, or repository administration. The deprecated
`forgejo:pr:write` and `forgejo:approval:grant` scopes remain accepted for
compatibility, but new reviewer clients should request
`forgejo:pr:review`. The caller must also pass the exact 40-character head
`commit_id`. Do not grant `forgejo:approval:grant` as an ordinary-review
workaround; that scope remains the authority for `create_approval`.

## Principal Mapping

Phase 1 Forgejo-backed tools require an explicit mapping from immutable Keycloak identity to Forgejo account.

Example mapping file:

```json
{
  "mappings": [
    {
      "issuer": "https://keycloak.example.org/realms/forgejo-agents",
      "subject": "00000000-0000-0000-0000-000000000001",
      "forgejo_login": "agent-reader",
      "forgejo_user_id": 42,
      "forgejo_email": "agent-reader@example.org",
      "forgejo_full_name": "Agent Reader",
      "enabled": true,
      "principal_type": "agent",
      "api_token_env": "FORGEJO_AGENT_READER_TOKEN"
    }
  ]
}
```

The mapping file stores the environment variable name, not the token value. Set the token separately in the runtime environment:

```sh
export FORGEJO_AGENT_READER_TOKEN=...
```

Unknown or disabled mappings are denied before any Forgejo call.

## Forgejo HTTP Timeouts

Every outbound Forgejo request has a five-second connect timeout and a 30-second total request timeout by default. Set `FORGEJO_MCPD_FORGEJO_CONNECT_TIMEOUT_SECONDS` and `FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS` to positive integer seconds when the deployment needs different bounds. A timed-out request fails without waiting indefinitely; operators must still confirm the Forgejo-side state before retrying a timed-out mutation.

## Per-Agent Rate Limiting

Requests from enabled mappings whose `principal_type` is `agent` pass through an in-memory token bucket keyed by normalized Keycloak `(issuer, subject)`. The default allows a development burst of 600 requests and refills that capacity over 60 seconds. An exhausted bucket returns HTTP `429 Too Many Requests`, a `Retry-After` header, and `retry_after_seconds` in the JSON response. The denial is included in structured audit output.

Set all three rate-limit values to positive integers. The daemon rejects zero-valued bounds at startup. Tracking is capped by `FORGEJO_MCPD_AGENT_RATE_LIMIT_MAX_AGENTS`; idle buckets are removed when capacity is needed, and the limiter fails closed for a new agent if no idle entry can be removed.

This limiter is local to one daemon process and resets on restart. It does not limit unauthenticated traffic, mapped humans, aggregate traffic across agents, request-body size, concurrent requests, or traffic distributed across multiple gateway instances. Keep reverse-proxy request, body, connection, timeout, and aggregate rate limits in place.

## Call-Path Attribution

Set `FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS` to the OAuth client IDs the model-facing wrapper authenticates with, for example `service-account-forgejo-mcp-*`. A request whose authenticated `azp`/`client_id` matches an entry is recorded as `call_path: wrapper`; everything else is `direct`. Entries are exact IDs or one prefix followed by a trailing `*`; at most 32 entries of at most 128 bytes each, and a bare `*` is rejected at startup because it would classify every caller as the wrapper.

An explicit `X-Punch-Call-Path: wrapper` or `X-Punch-Call-Path: direct` header overrides the client classification. An unreadable or unrecognized header value is ignored and the authenticated client decides. Any reverse proxy must forward the header unchanged.

`call_path` is attribution only. It appears on the audit entry and on every MCP response beside `forgejo_login`; it is never read by an allow, deny, approval, rate-limit or Forgejo ACL decision, and no request is refused for naming, omitting or misstating it. Keep the wrapper's service-account token on the wrapper route: a call that presents that token directly is recorded as `wrapper`.

## Agent Token Acquisition

Agents should obtain short-lived Keycloak access tokens for the MCP audience. Do not give agents long-lived Forgejo personal access tokens as their MCP login.

Recommended deployment pattern:

- OPIR-P or another trusted control plane authenticates the agent/work order.
- A token broker exchanges that authorization for a short-lived Keycloak access token whose `aud` is the MCP resource and whose scopes match the assigned work.
- The agent places the token in memory, for example `ACCESS_JWT`, and calls `/mcp`.
- The gateway maps the Keycloak subject to the Forgejo principal and reads any downstream Forgejo token only from the server runtime environment.

For local operator testing, `forgejo-mcpctl` reads the bearer token from an environment variable named by `FORGEJO_MCPCTL_TOKEN_ENV`, defaulting to `ACCESS_JWT`. The repository intentionally does not document a committed client secret or a universal `get-agent-token` command, because token issuance is deployment-specific.

The gateway validates the mapping file at startup:

- `(issuer, subject)` entries must be unique after issuer normalization.
- `issuer`, `subject`, and `forgejo_login` must not be empty.
- `api_token_env` may contain only ASCII letters, digits, and underscore.
- token values are never read from the mapping file.

## Reverse Proxy

Terminate TLS at a reverse proxy and forward to `127.0.0.1:7080`.

Minimum recommended headers:

```text
Host
X-Forwarded-Proto
X-Forwarded-For
```

Do not trust caller-supplied Forgejo identity headers. Forgejo principal mapping must derive from validated Keycloak identity and the configured principal map. Requests that arrive at `/mcp` with configured trusted identity headers, such as `X-WEBAUTH-USER`, are rejected as spoof attempts.

## Forgejo Delegation

Forgejo-backed tools use the Forgejo API. Forgejo supports `Authorization: token ...` and `Authorization: Bearer ...` API authentication. The gateway uses the mapped principal's token environment variable and does not expose that token in responses or audit records.

Forgejo reverse-proxy authentication can read trusted user, email, and full-name headers. Use it only on a trusted private path where public clients cannot send or spoof those headers. The gateway can derive those header names and values from the mapped principal for deployments that use a reverse proxy in front of Forgejo.

## Pagination

List-style tools accept `limit` and `cursor` request fields. The gateway treats `cursor` as an opaque page token and caps `limit` at `FORGEJO_MCPD_MAX_PAGE_LIMIT`.

Action artifact downloads use the URL returned by `list_action_run_artifacts` and require the same Keycloak bearer token as MCP. The gateway resolves the mapped Forgejo identity internally, authorizes `download_action_artifact`, verifies that the artifact belongs to the requested run, rejects expired or oversized artifacts before streaming, and aborts a stream that crosses `FORGEJO_MCPD_MAX_ARTIFACT_BYTES`. The audit target includes the repository, run ID, and artifact ID. `FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS` is an inactivity timeout between artifact response reads rather than a deadline for the complete archive, so an active large transfer may safely run longer. Success is recorded only after upstream EOF. An upstream read failure, byte-cap termination, or client response-body drop before EOF is recorded once as `downstream_failure`; a client drop therefore means completion was not proven, even when the upstream remained healthy. Responses use `Cache-Control: private, no-store`. The downstream Forgejo credential never appears in the URL, response, or audit record.

Example:

```json
{
  "operation": "list_repository_issues",
  "target": "GetOpir/forgejo-keycloak-rust-mcp",
  "state": "open",
  "limit": 25,
  "cursor": "2"
}
```

## Approval Store

Set `FORGEJO_MCPD_APPROVAL_STORE` on deployments that need approval-gated operations to reject fake approval IDs and validate real ones:

```sh
export FORGEJO_MCPD_APPROVAL_STORE=/var/lib/forgejo-mcpd/approvals.jsonl
export FORGEJO_MCPD_APPROVAL_TTL_SECONDS=900
```

The approval file is append-only JSONL. Store it on a filesystem readable and writable only by the gateway service account. Do not place it inside the public repository, a web root, or a shared workspace.

Approval-backed execution requires a different mapped principal from the one that created the approval. For example, a human maintainer can create an approval and an identified agent can execute it, or one service principal can approve and another service principal can execute. Reusing the same mapped Forgejo login for both roles is denied.

### Governed merge reservations

Set `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION=1` to make one approval record the single integration reservation for its pull request. `create_approval` for `merge_pull_request` then performs these checks in order and records every observed answer on the record:

1. the pull request is open and not merged;
2. the requested `head_commit_id` (or the live head when the body omits it) is the exact current head;
3. an independent `APPROVED` review that does not belong to the pull-request author names that exact head;
4. every status context required on the base branch is `success` or `skipped` (Forgejo's terminal, non-blocking state) at that head, or the branch configures none; a truncated status list is refused because it cannot prove every required context;
5. the caller acquires the pull request's reservation, as the last step.

The reservation is keyed on the parsed pull-request identity (`owner/repository#number`, lowercased), so every accepted spelling of one pull request — `owner/repo#7`, `owner/repo#pull/7`, `forgejo://pull/owner/repo/7` — resolves to the same reservation. While an unexpired reservation exists, a second mapped principal receives `403` naming the holder's Forgejo login and the expiry epoch `create_approval` returns; it cannot mint a competing grant. A caller may take over an active reservation only with a bounded `takeover_reason`, which is stored on the record and revokes the previous one. After the reservation expires, a new record replaces it and the expired record is revoked. A reservation is owned by its issuing principal, carries the creation and expiry timestamps, and is bound to the exact head and base it was admitted for.

`merge_pull_request` must present the `approval_id` of the pull request's active reservation, and the requested body must bind the reserved head; the merge gate also refuses a moved head or a retargeted base branch. If another party merged the pull request first, the merge ends successfully with `already_merged: true` instead of an error, and the unused approval record is revoked. A successful merge revokes any other unfinished merge record for the pull request. The store is the same append-only approval JSONL, so a restart preserves the active reservation; an expired reservation is never reported as unknown. Direct Forgejo API or UI writers do not share this store, so automated merges must go through the gateway for the reservation to be authoritative.

### Standing merge approval

Set `FORGEJO_MCPD_STANDING_MERGE_APPROVAL=1`, together with
`FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION=1` and `FORGEJO_MCPD_APPROVAL_STORE`,
to admit a merge from the independent approval that already exists on the pull
request, without a separate approver session minting one approval ID per merge.
When a `merge_pull_request` call omits `approval_id`, the gateway performs the
same ordered observations as `create_approval`, acquires the pull request's
single reservation and executes the merge in the same request:

1. the pull request is open and not merged;
2. the requested `head_commit_id` (or the live head when the body omits it) is
   the exact current head;
3. an official, non-dismissed, non-stale `APPROVED` review names that exact
   head, and its reviewer is neither the pull-request author nor the executor;
4. every status context required on the base branch is `success` or `skipped`
   at that head, or the branch configures none; a truncated status list is
   refused;
5. the pull request's reservation is acquired as the last step.

The approval record names the independent reviewer as its approver and stores
`basis: independent_review`; its `forgejo_login`, issuer and subject are the
reviewer's. The existing approver/executor rule therefore still applies: a
reviewer that is also the executor is refused with `approver and executor must
be different mapped principals`, and the executor never approves its own merge.
A refusal names the failed condition, including the author-only, executor-only,
non-official, moved-head and non-green required-check cases.

Supplying `approval_id` keeps the explicit flow, and `create_approval` keeps
minting records for deployments that want a separate approver. The merge
response carries the ordered `checks` and the approver under
`result.approval`. The gateway refuses to start with
`--standing-merge-approval` unless the reservation and an approval store are
configured.

`get_action_runner_registration_token` stages short-lived tokens outside model context. Set `FORGEJO_MCPD_RUNNER_TOKEN_DIR` to a directory beneath the gateway service account's filesystem boundary that the bounded host step can read. Files are created with mode 0600, contain only the token value, and are purged when older than `FORGEJO_MCPD_RUNNER_TOKEN_TTL_SECONDS` (default 900; 60–3600). The MCP response returns the reference, consume path, and expiry, never the token. `delete_action_runner` remains an approval-gated destructive operation and requires `forgejo:runner:admin`.

## Durable Audit Export

Set `FORGEJO_MCPD_AUDIT_LOG` to persist the same structured audit events emitted through tracing:

```sh
export FORGEJO_MCPD_AUDIT_LOG=/var/log/forgejo-mcpd/audit.jsonl
```

The daemon opens this append-only file at startup and refuses to start if it cannot be opened. Each event is serialized as one JSON line, flushed, and synchronized to the filesystem before the write completes. Runtime write failures are reported through tracing. Place the file on persistent storage, restrict it to the gateway service account and audit readers, and configure the host's log rotation and retention policy. Do not place it in the repository, a web root, or ephemeral container storage.

The record schema contains identity, policy, target, decision (`allow`, `deny`,
or `downstream_failure`), approval, Forgejo status, and timing metadata. It
intentionally excludes bearer tokens, downstream response bodies, and Forgejo
credentials.

## JWKS Lifecycle

The validator loads the discovery document and JWKS once during startup. It does not implement a TTL, background refresh, stale-key fallback, or refresh-on-unknown-`kid`. See [JWKS Cache Limits And Key Rotation](jwks-cache-and-key-rotation.md) for the deployment procedure and current limits.

Same-event reruns reuse the configured Actions input/output byte limits, maximum
job count and whole-operation timeout. These bounds cover request proof, both
fresh run/job observations and the result envelope. No new limit or approval
setting is introduced. See the [rerun reference](mcp-functions.md#same-event-action-run-rerun).

Commit staging has configurable preflight budgets: `FORGEJO_MCPD_COMMIT_FILES` defaults to 20000 files (maximum 100000), and `FORGEJO_MCPD_COMMIT_SOURCE_BYTES` defaults to 268435456 decoded source bytes (maximum 1073741824). Every staged record is checked before file contents are loaded; gzip does not reduce the charged decoded size. Budget failures return HTTP 413 without an upstream mutation. Tree reads validate complete paginated inventories and cache them per immutable tree; final deletion checks require proven absence and never treat request failures as deletion success.
