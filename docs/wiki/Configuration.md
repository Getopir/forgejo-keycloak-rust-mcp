# Configuration

`FORGEJO_MCPD_STRICT_DIFFPATCH_CAS` defaults to `false`. Enable it only after a durable canary receipt binds the reviewed backend image and gateway revision to exact-parent, atomic-ref-CAS, binary-byte and mode roundtrips. Every mode write also requires a fresh `/api/v1/version` response header `X-Forgejo-Diffpatch-CAS: commit-sha-v1`; a flag alone is insufficient. `FORGEJO_MCPD_MODE_PATCH_BYTES` defaults to 100663296 bytes and accepts 1024 through 536870912, bounding generated binary patches and cached tree metadata. Mode writes share the configured whole-operation Forgejo request timeout. No arbitrary patch, author identity, administrator endpoint, or alternate credential is exposed.

Durable operation receipts are configured with `FORGEJO_MCPD_OPERATION_RECEIPT_DIR` (or `--operation-receipt-dir`) and `FORGEJO_MCPD_OPERATION_OBSERVER_ID` (or `--operation-observer-id`). The directory must be shared by every gateway process and restricted to the gateway service account. With no directory, a call that supplies `operation_lease` fails closed before any Forgejo mutation; unrelated calls are unchanged. The observer id is recorded as the receipt's authoritative observer and is never a caller argument.

`FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` (or `--shutdown-drain-timeout-seconds`, default `75`, range 1 through 3600) bounds how long `SIGTERM` may spend draining accepted HTTP handlers and tracked detached operations. The process refuses new MCP work while draining and exits non-zero on expiry without promoting a dispatched operation receipt. See [Release Artifacts And Restart](Release-Artifacts-And-Restart.md).

Repository PR queue admission is configured with `FORGEJO_MCPD_PR_QUEUE_LIMITS=example/project=5` and `FORGEJO_MCPD_PR_QUEUE_DIR` (or `--pr-queue-limit` and `--pr-queue-dir`). All automated create/reopen writers must use the same guarded version, persistent store and repository limits. Open drafts and unresolved attempts count toward capacity. Busy/full queues return `409`, storage failures and incomplete reconciliation scans fail closed, and dry runs do not reserve a slot. When unresolved attempts block capacity the gateway runs one deterministic pass over every pull request in every state in 20-record pages under a dedicated 2 MiB page bound. It settles only a uniquely bound `completed` attempt whose pull request was created no earlier than the reservation minus a documented one-minute clock-skew allowance, or a `not_applied` attempt with a recorded complete 500 reply and no match; a page over the bound during the pass is a named `page_over_limit` refusal, and everything else is retained with durable `.reconciliation.json` and `.reconciliations.jsonl` evidence. Direct Forgejo API/UI writers are not protected by this gateway lock. The [queue guide](https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp/src/branch/main/docs/pr-queue-admission.md) defines receipts, failure behavior and independently reviewed operator recovery; unresolved attempts never expire automatically.

Configure the daemon with these values:

- Keycloak issuer.
- OIDC discovery URL.
- MCP audience.
- Public MCP resource URL.
- Optional HTTPS guard: `--tls`, `--ssl`, or `FORGEJO_MCPD_TLS=true`.
- Bounded PR review output: `FORGEJO_MCPD_MAX_DIFF_BYTES` caps `get_pull_request_diff` text at 65536 bytes by default.
- Review/diff input: `FORGEJO_MCPD_MAX_PR_DIAGNOSTIC_INPUT_BYTES` defaults to 262144 positive bytes per upstream response. Oversized review pages fail without truncating verdict evidence. The configured Forgejo request timeout bounds the whole review/diff operation.
- Actions diagnostics: positive `FORGEJO_MCPD_MAX_ACTION_LOG_INPUT_BYTES` (8388608), `FORGEJO_MCPD_MAX_ACTION_LOG_OUTPUT_BYTES` (65536, no greater than input), and `FORGEJO_MCPD_ACTION_LOG_TIMEOUT_SECONDS` (30) bound complete terminal-attempt reads and redacted output. `FORGEJO_MCPD_MAX_PAGE_LIMIT` bounds returned job count.
- Diagnostic progress: `RUST_LOG=info` records request ID and operation phase without body content; `FORGEJO_MCPD_AUDIT_LOG` records authorization and failures. Caller timeouts must leave room beyond whole-operation deadlines for identity validation and response delivery.
- Bounded artifact transfer: `FORGEJO_MCPD_MAX_ARTIFACT_BYTES` caps both declared and streamed action artifact bytes at 2147483648 by default and must be positive.
- Artifact stream timeout: `FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS` limits inactivity between response reads, not the total duration of an active artifact download.
- Artifact stream audit: `download_action_artifact` records success only at upstream EOF and records one downstream failure when a read or byte cap fails, or when the client drops the response before EOF. Responses use `Cache-Control: private, no-store`.
- Listen address.
- Forgejo base URL for Forgejo-backed tools.
- Forgejo connect and total request timeouts, defaulting to 5 and 30 seconds.
- Principal map path.
- Maximum page limit for bounded list responses.
- Approval store path for short-lived high-risk operation approvals.
- Approval TTL in seconds.
- Merge reservations: `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION` makes one merge approval the pull request's single reservation, admitted only after the ordered open/unmerged, exact-head, independent-review and required-check observations (a `skipped` required context is terminal and non-blocking, a truncated status list is refused, and every accepted spelling of one pull request shares one reservation). Off by default; an active reservation expires with the approval TTL and may be taken over only with a bounded `takeover_reason`.
- Standing merge approval: `FORGEJO_MCPD_STANDING_MERGE_APPROVAL` admits a merge from an independent official `APPROVED` review at the exact head plus non-blocking required checks in the same call, so no separate approver session is needed per merge. The approval record is attributed to the independent reviewer, never the executor, and the approver/executor separation still refuses a reviewer that is the executor. Requires `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION` and an approval store; off by default.
- Runner registration-token staging: `FORGEJO_MCPD_RUNNER_TOKEN_DIR` (default `runner-tokens` beside the approval store) and `FORGEJO_MCPD_RUNNER_TOKEN_TTL_SECONDS` (default `900`, accepted 60–3600). The MCP response returns only a reference, consume path, and expiry; a bounded host step with filesystem access reads the mode-0600 token file and removes it.
- Durable audit JSONL path through `FORGEJO_MCPD_AUDIT_LOG` or `--audit-log`.
- Per-agent token-bucket capacity, refill window, and maximum tracked-agent count.

Use environment variables or a deployment secret file outside the repository. Never commit tokens, client secrets, or private keys.

## Forgejo Compatibility

Release `4.10.0` supports stable Forgejo `16.0.x` and `17.0.x` from `17.0.1`,
including build metadata. Startup checks `/api/v1/version` without a user token.
Other release lines, prereleases, malformed versions and failed probes prevent
listening. `rerun_action_run` and `rerun_failed_action_job` are hidden on Forgejo 16 and independently check
the reviewed Forgejo 17 version before submitting any POST. Existing operations
retain their previous authorization policies.

`GET /health` reports the required and verified version. A null verified
version means no Forgejo URL was configured and Forgejo-backed tools are not
available.

Use canonical URLs that operators, agents, OPIR-P, Keycloak, and the gateway can all resolve consistently. A container-only issuer such as `http://keycloak:8080/realms/master` is suitable only when every caller runs in the same DNS context. Prefer a stable LAN DNS name or HTTPS URL and reuse it in Keycloak issuer metadata, MCP protected-resource metadata, OPIR-P work-order inputs, and agent setup docs.

When Forgejo or the MCP public route is served over HTTPS, set the public MCP resource URL and Forgejo base URL to `https://` and enable the HTTPS guard. The guard validates URL configuration; TLS termination still belongs in the reverse proxy or TLS layer in front of the local daemon bind.

The principal map binds Keycloak `(issuer, subject)` to a Forgejo login and names the environment variable that contains that mapped user's Forgejo token. The map must not contain token values. Duplicate mappings and malformed token environment names are rejected at startup.

Agents should receive short-lived Keycloak access tokens for the MCP audience from a trusted broker or control plane. Do not give agents long-lived Forgejo personal access tokens as their MCP login.

Repository content commits require the `forgejo:repo:write` client scope in
addition to the read and PR scopes used by source workflow operations.

Repository reviewers use the dedicated `forgejo:pr:review` scope for
`COMMENT`, `REQUEST_CHANGES`, and `APPROVED`. It authorizes only
`submit_pull_request_review`; it does not authorize `create_approval`, merge,
branch, PR-write, or repository administration. The deprecated
`forgejo:pr:write` and `forgejo:approval:grant` scopes remain accepted for
compatibility, but new reviewer clients should request `forgejo:pr:review`.
The caller must pass the exact 40-character head `commit_id`. Do not grant
`forgejo:approval:grant` as an ordinary-review workaround; that scope remains
the authority for `create_approval`.

Configured trusted identity headers, such as `X-WEBAUTH-USER`, are generated by the gateway. Requests that supply those headers directly to `/mcp` are rejected as spoof attempts.

Set `FORGEJO_MCPD_APPROVAL_STORE` to enable persistent approval validation. The approval store is append-only JSONL and must live outside the repository, outside web roots, and under filesystem permissions limited to the gateway service account. Approval consumption is serialized with a process mutex and an OS lock on the adjacent `.lock` file so concurrent gateway processes cannot consume one approval twice.

Durable audit decision values are `allow`, `deny`, and `downstream_failure`.
Records include Forgejo status metadata where available but exclude response
bodies, bearer tokens, and mapped Forgejo credentials.

Approval-backed execution requires a different mapped principal from the approving principal. Do not reuse the same mapped Forgejo login for both roles.

Runner registration reads use `forgejo:runner:read`; token issuance and deletion use `forgejo:runner:admin`. `list_action_runners` treats a bare target as organization scope and requires `forgejo://admin` plus runner-admin authority for instance scope. `delete_action_runner` binds the exact `runner_id` and `expected_uuid` through the approval body and refuses a mismatched id. Keep the runner-token directory outside the repository and web root, limited to the gateway service account and the bounded host step.

Outbound Forgejo calls use `FORGEJO_MCPD_FORGEJO_CONNECT_TIMEOUT_SECONDS=5` and `FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS=30` by default. Both values must be positive. Confirm remote state before retrying a mutation whose response timed out.

Set `FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS` to the OAuth client IDs that identify the model-facing wrapper (exact `azp`/`client_id` values, or one prefix followed by a trailing `*`; no default, bare `*` rejected). Those calls record `call_path: wrapper` on the audit entry and MCP responses, an explicit `X-Punch-Call-Path` header overrides the classification, and everything else records `direct`. It is attribution only and never changes an allow or deny decision; keep the wrapper service-account token on the wrapper route.

Enabled mappings with `principal_type: agent` are limited by an in-memory token bucket keyed by immutable Keycloak `(issuer, subject)`. `FORGEJO_MCPD_AGENT_RATE_LIMIT_REQUESTS` defaults to `600`, `FORGEJO_MCPD_AGENT_RATE_LIMIT_WINDOW_SECONDS` defaults to `60`, and `FORGEJO_MCPD_AGENT_RATE_LIMIT_MAX_AGENTS` defaults to `10000`. All bounds must be positive. Exhausted buckets return `429` with `Retry-After`; new agents fail closed if the tracking bound is full and no idle bucket can be removed.

The bucket is local to one daemon and resets on restart. Continue to enforce unauthenticated, body-size, concurrency, timeout, aggregate, human, and multi-instance limits at the reverse proxy.

Set `FORGEJO_MCPD_AUDIT_LOG=/var/log/forgejo-mcpd/audit.jsonl` to export structured audit events to persistent storage. The daemon refuses to start if the file cannot be opened. Each event is appended as one JSON line, flushed, and synchronized to the filesystem. Restrict access to the service account and audit readers, and configure host-level rotation and retention. Runtime write failures are reported through tracing.

The OIDC discovery document and JWKS are loaded once at startup. There is no TTL or automatic refresh. Follow [JWKS Cache Limits And Key Rotation](JWKS-Cache-Limits-And-Key-Rotation.md) when rotating signing keys.

Same-event reruns reuse the configured Actions input/output byte limits, maximum
job count and whole-operation timeout. These bounds cover request proof, both
fresh run/job observations and the result envelope. No new limit or approval
setting is introduced. See the [rerun reference](../mcp-functions.md#same-event-action-run-rerun).

Commit staging has configurable preflight budgets: `FORGEJO_MCPD_COMMIT_FILES` defaults to 20000 files (maximum 100000), and `FORGEJO_MCPD_COMMIT_SOURCE_BYTES` defaults to 268435456 decoded source bytes (maximum 1073741824). Every staged record is checked before file contents are loaded; gzip does not reduce the charged decoded size. Budget failures return HTTP 413 without an upstream mutation. Tree reads validate complete paginated inventories and cache them per immutable tree; final deletion checks require proven absence and never treat request failures as deletion success.
