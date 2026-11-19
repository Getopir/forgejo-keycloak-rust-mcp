## ADDED Requirements

### Requirement: MCP 2026-07-28 Stateless Protocol

The gateway SHALL implement final MCP protocol version `2026-07-28` as its
primary protocol contract. Every modern request SHALL carry
`io.modelcontextprotocol/protocolVersion` and
`io.modelcontextprotocol/clientCapabilities` in `params._meta`; the gateway
SHALL process each request independently and SHALL NOT infer protocol version,
client capabilities, or client identity from an earlier request.

#### Scenario: Valid modern request

- **WHEN** an authenticated caller sends a supported MCP request with the
  required per-request metadata
- **THEN** the gateway SHALL process it without an initialization handshake
- **AND** the result SHALL identify the server in response `_meta`.

#### Scenario: Missing modern metadata

- **WHEN** a request selects modern HTTP behavior but omits a required
  per-request metadata field
- **THEN** the gateway SHALL return HTTP `400` with JSON-RPC code `-32602`
- **AND** SHALL NOT execute a Forgejo operation.

#### Scenario: Modern request identifier is required

- **WHEN** a modern request omits `id` or supplies `null`, a boolean, an array,
  or an object as its JSON-RPC identifier
- **THEN** the gateway SHALL return HTTP `400` with JSON-RPC code `-32600`
- **AND** SHALL NOT execute a Forgejo operation.
- **WHEN** a modern request supplies a string or number `id`
- **THEN** the identifier SHALL be eligible for normal request dispatch.

#### Scenario: Unsupported protocol version

- **WHEN** a modern request declares an unsupported protocol version
- **THEN** the gateway SHALL return HTTP `400` with JSON-RPC code `-32022`
- **AND** the error data SHALL list `2026-07-28` and the supported legacy
  compatibility version.

### Requirement: MCP Streamable HTTP Metadata Integrity

The gateway SHALL require modern HTTP clients to accept both
`application/json` and `text/event-stream`, and SHALL validate
`MCP-Protocol-Version`, `Mcp-Method`, and the conditionally required
`Mcp-Name` header against the request body before dispatch. Encoded
`Mcp-Name` values SHALL use the MCP Base64 sentinel format.

#### Scenario: Accept media ranges are exact

- **WHEN** `Accept` contains exact `application/json` and
  `text/event-stream` media ranges, optionally with parameters
- **THEN** the gateway SHALL continue modern request validation.
- **WHEN** either media range is absent or only a prefix such as
  `application/jsonx` or `text/event-streaming` is present
- **THEN** the gateway SHALL return HTTP `400` with JSON-RPC code `-32600`
- **AND** SHALL NOT execute a Forgejo operation.

#### Scenario: Header and body agree

- **WHEN** a modern `tools/call` request carries routing headers that match its
  protocol version, method, and tool name
- **THEN** the gateway SHALL continue to authentication and operation policy.

#### Scenario: Header mismatch

- **WHEN** a required routing header is absent, invalid, or differs from the
  corresponding request-body value
- **THEN** the gateway SHALL return HTTP `400` with JSON-RPC code `-32020`
- **AND** SHALL NOT execute a Forgejo operation.

#### Scenario: Unknown modern method

- **WHEN** an otherwise valid modern request names an unsupported method
- **THEN** the gateway SHALL return HTTP `404` with JSON-RPC code `-32601`.

### Requirement: HTTP Origin Protection

The gateway SHALL validate every supplied `Origin` header on `/mcp` against
the configured public MCP resource origin.

#### Scenario: Matching public origin

- **WHEN** the caller supplies an `Origin` with the same scheme, host, and
  effective port as the configured MCP resource
- **THEN** the gateway SHALL continue request processing.

#### Scenario: Untrusted origin

- **WHEN** the supplied `Origin` is malformed, opaque, or differs from the
  configured public MCP resource origin
- **THEN** the gateway SHALL return HTTP `403`
- **AND** SHALL NOT authenticate or execute the request.

### Requirement: MCP Discovery And Private Caching

The gateway SHALL implement `server/discover`. Discovery SHALL report the
modern and supported legacy protocol versions, server identity, tool
capability, instructions, and bounded cache metadata. Because `tools/list` is
filtered by authenticated scopes, its cache scope SHALL be `private`.

#### Scenario: Server discovery

- **WHEN** an authenticated modern client invokes `server/discover`
- **THEN** the gateway SHALL return `2026-07-28` and `2025-03-26` as supported
  versions
- **AND** SHALL advertise the tools capability without advertising unsupported
  Tasks or Apps extensions.

#### Scenario: Cache-aware tool discovery

- **WHEN** an authenticated modern client invokes `tools/list`
- **THEN** the gateway SHALL return only tools allowed by the caller scopes
- **AND** SHALL return a finite `ttlMs` with `cacheScope` set to `private`.

### Requirement: Bounded Legacy Compatibility

The gateway SHALL retain the existing `2025-03-26` `initialize`,
`notifications/initialized`, `ping`, `tools/list`, and `tools/call` behavior
for callers that do not select modern per-request semantics. Legacy support
SHALL NOT create a protocol session or weaken modern validation.

#### Scenario: Legacy initialization

- **WHEN** a legacy authenticated client invokes `initialize` without modern
  per-request metadata
- **THEN** the gateway SHALL return the `2025-03-26` compatibility contract
- **AND** SHALL NOT issue or require an `Mcp-Session-Id`.

#### Scenario: Modern initialization attempt

- **WHEN** a client sends `initialize` using modern metadata and headers
- **THEN** the gateway SHALL reject it as an unsupported modern method
- **AND** SHALL preserve the stateless modern protocol boundary.

### Requirement: MCP Schema And Observability Metadata

Tool schemas SHALL use JSON Schema 2020-12 semantics without automatically
dereferencing external `$ref` URIs. Modern request trace-context metadata SHALL
be accepted only as bounded strings and SHALL remain non-authoritative for
identity and policy decisions.

#### Scenario: Trace metadata is present

- **WHEN** `_meta` includes `traceparent`, `tracestate`, or `baggage`
- **THEN** the gateway SHALL reject non-string or oversized values
- **AND** SHALL NOT use those values to select a principal or authorize an
  operation.

#### Scenario: Tool schema discovery

- **WHEN** a client lists tools
- **THEN** each tool input schema SHALL declare the JSON Schema 2020-12 dialect
- **AND** SHALL retain closed, bounded request properties.

### Requirement: Forgejo Patch Compatibility

The gateway SHALL accept stable Forgejo releases whose semantic version has
major `16`, minor `0`, and a patch component greater than or equal to the
reviewed `16.0.0` API baseline. It SHALL reject older releases, prereleases,
and different major or minor release lines before opening its listener.

#### Scenario: Supported security patch

- **WHEN** Forgejo reports `16.0.2+gitea-1.22.0`
- **THEN** gateway startup SHALL succeed
- **AND** health readback SHALL preserve the full reported version.

#### Scenario: Unreviewed release line

- **WHEN** Forgejo reports `16.1.0`, `17.0.0`, or a prerelease
- **THEN** gateway startup SHALL fail
- **AND** no Forgejo-backed MCP operation SHALL be exposed.

### Requirement: Keycloak Resource-Bound Authentication

The gateway SHALL validate Keycloak access tokens for the configured MCP resource audience before executing any MCP operation.

#### Scenario: Missing token

- **WHEN** a request reaches `/mcp` without an `Authorization: Bearer` token
- **THEN** the gateway SHALL return `401`
- **AND** the response SHALL include a `WWW-Authenticate` challenge pointing to protected-resource metadata.

#### Scenario: Wrong audience

- **WHEN** a Keycloak token is valid for another audience
- **THEN** the gateway SHALL reject it before operation policy or Forgejo delegation.

### Requirement: Immutable Principal Mapping

The gateway SHALL map `(issuer, subject)` to a Forgejo account and SHALL NOT accept a caller-supplied Forgejo username as authority.

#### Scenario: User argument attempts impersonation

- **WHEN** a tool argument includes a Forgejo username that differs from the mapped principal
- **THEN** the gateway SHALL ignore it for identity selection or reject the operation.

#### Scenario: Unknown mapped principal

- **WHEN** a valid token calls a Forgejo-backed operation and no `(issuer, subject)` mapping exists
- **THEN** the gateway SHALL reject the request before any Forgejo call.

#### Scenario: Disabled mapped principal

- **WHEN** a valid token maps to a disabled principal entry
- **THEN** the gateway SHALL reject the request before any Forgejo call.

#### Scenario: Duplicate mapping

- **WHEN** the principal map contains duplicate `(issuer, subject)` entries after issuer normalization
- **THEN** gateway startup SHALL fail
- **AND** no ambiguous Forgejo identity SHALL be selected.

#### Scenario: Malformed token environment name

- **WHEN** a principal map entry uses an `api_token_env` value outside ASCII letters, digits, and underscore
- **THEN** gateway startup SHALL fail
- **AND** no token value SHALL be read from the mapping file.

#### Scenario: Spoofed trusted identity header

- **WHEN** a caller sends a configured trusted Forgejo identity header to `/mcp`
- **THEN** the gateway SHALL reject the request before Forgejo delegation.

### Requirement: Operation Policy Registry

Every exposed operation SHALL have a deterministic policy entry containing scope, risk class, approval requirement, and response limits.

#### Scenario: Missing scope

- **WHEN** the token lacks the operation's required scope
- **THEN** the gateway SHALL deny the operation before any Forgejo call.

### Requirement: Read-Only Repository Metadata

The gateway SHALL provide a read-only repository metadata operation that uses the mapped Forgejo principal and returns bounded repository fields.

#### Scenario: Missing target

- **WHEN** `list_repository_metadata` is called without an `owner/repository` target
- **THEN** the gateway SHALL return `400`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Mapped read-only access

- **WHEN** a mapped principal calls `list_repository_metadata` with `forgejo:repo:read`
- **THEN** the gateway SHALL call Forgejo using the mapped principal's configured token environment variable
- **AND** SHALL return bounded repository metadata.

### Requirement: Curated Phase 2 Forgejo Tools

The gateway SHALL provide a curated set of named Forgejo tools instead of arbitrary endpoint forwarding.

#### Scenario: Bounded branch status readback

- **WHEN** a mapped principal calls `get_branch_status` with a typed `owner/repository@branch` or `forgejo://branch/owner/repository/branch` target and `forgejo:repo:read`
- **THEN** the gateway SHALL retrieve the branch and its combined commit status through the mapped principal
- **AND** SHALL return only bounded branch, protection, required-context, commit, and status summary fields
- **AND** SHALL return no more than 50 required contexts and 50 commit statuses
- **AND** SHALL enforce fixed downstream response-byte and request-timeout limits
- **AND** SHALL require no approval because the operation is read-only

#### Scenario: Bounded required-check readback

- **WHEN** a mapped principal calls `get_required_checks` with a typed `owner/repository@branch` or `forgejo://branch/owner/repository/branch` target and `forgejo:repo:read`
- **THEN** the gateway SHALL retrieve the branch protection status-check configuration through the mapped principal
- **AND** SHALL return only the branch identity, status-check enablement, and at most 50 required context names
- **AND** SHALL enforce fixed downstream response-byte and request-timeout limits
- **AND** SHALL require no approval because the operation is read-only

#### Scenario: Invalid required-check input

- **WHEN** `get_required_checks` receives a missing or malformed branch target or any unsupported request field
- **THEN** the gateway SHALL return `400`
- **AND** SHALL NOT call Forgejo
- **AND** SHALL record a structured denial audit event.

#### Scenario: Bounded pull-request check readback

- **WHEN** a mapped principal calls `get_pr_checks` for `owner/repository#number` with `forgejo:pr:read`
- **THEN** the gateway SHALL resolve the pull request head SHA and retrieve its combined status through the mapped principal
- **AND** SHALL resolve each distinct action-run number named by a check's `target_url` to its API `run_id` through one bounded repository-scoped run read per distinct number
- **AND** SHALL return at most 50 bounded check summaries with truncation metadata, each carrying `run_number`, `run_id` and `log_unavailable`
- **AND** SHALL enforce fixed downstream response-byte and request-timeout limits
- **AND** SHALL require no approval because the operation is read-only

#### Scenario: Retired pull-request check run

- **WHEN** a returned check names an action run that the repository no longer retains
- **THEN** the gateway SHALL set that summary's `log_unavailable` to `true` and return no `run_id`
- **AND** SHALL return the remaining check summaries instead of failing the read

#### Scenario: Invalid pull-request check input

- **WHEN** `get_pr_checks` receives a missing or malformed pull-request target or any unsupported request field
- **THEN** the gateway SHALL return `400`
- **AND** SHALL NOT call Forgejo
- **AND** SHALL record a structured denial audit event.

#### Scenario: Invalid branch status input

- **WHEN** `get_branch_status` receives a missing or malformed branch target or any unsupported request field
- **THEN** the gateway SHALL return `400`
- **AND** SHALL NOT call Forgejo
- **AND** SHALL record a structured denial audit event.

#### Scenario: Branch status downstream failure

- **WHEN** Forgejo rejects or cannot complete either branch-status lookup
- **THEN** the gateway SHALL fail without returning partial or unbounded content
- **AND** SHALL record a structured downstream-failure audit event without credentials or response bodies.

#### Scenario: Bounded issue list

- **WHEN** `list_repository_issues` is called with a mapped principal and required scope
- **THEN** the gateway SHALL call Forgejo using that mapped principal's configured token
- **AND** SHALL return bounded issue summaries
- **AND** each summary SHALL include a stable resource URI
- **AND** SHALL return a next cursor when another page may exist.

#### Scenario: Bounded pull request list

- **WHEN** `list_pull_requests` is called with a mapped principal and required scope
- **THEN** the gateway SHALL return bounded pull-request summaries.

#### Scenario: Bounded pull request review list

- **WHEN** `list_pull_request_reviews` is called for `owner/repository#number`
- **THEN** the gateway SHALL return bounded review summaries for that pull request.

#### Scenario: Bounded release list

- **WHEN** `list_releases` is called with a mapped principal and required scope
- **THEN** the gateway SHALL return bounded release summaries.

#### Scenario: Bounded notification list

- **WHEN** `list_notifications` is called with a mapped principal and required scope
- **THEN** the gateway SHALL return bounded notification summaries for that mapped principal.

#### Scenario: Bounded action-run list

- **WHEN** `list_action_runs` is called for `owner/repository` with `forgejo:repo:read`
- **THEN** the gateway SHALL return a server-capped page of at most 50 action-run summaries through the mapped principal
- **AND** SHALL omit event payloads, embedded repository objects, trigger-user objects, and other unbounded fields
- **AND** SHALL accept only a documented run-status filter, page cursor, and limit
- **AND** SHALL require no approval because the operation is read-only.

#### Scenario: Additive issue comment

- **WHEN** `create_issue_comment` is called for `owner/repository#number` with a non-empty body and required scope
- **THEN** the gateway SHALL create the issue or pull-request conversation comment using the mapped Forgejo principal
- **AND** SHALL audit the operation.

#### Scenario: Dedicated pull-request review verdicts

- **WHEN** a mapped repository reviewer submits `COMMENT`, `REQUEST_CHANGES`, or `APPROVED` with an exact 40-character head `commit_id`
- **THEN** the gateway SHALL require the dedicated `forgejo:pr:review` capability for every state
- **AND** SHALL submit the review through that mapped Forgejo principal without requiring an approval record
- **AND** SHALL send `event` and `commit_id` in one create call
- **AND** SHALL verify the stored `state` and `commit_id` on readback before reporting success.
- **WHEN** the caller has the deprecated `forgejo:pr:write` capability
- **THEN** the gateway SHALL still allow `COMMENT` and `REQUEST_CHANGES` for compatibility
- **AND** SHALL NOT allow `APPROVED` with `forgejo:pr:write` alone.
- **WHEN** the caller has the deprecated `forgejo:approval:grant` capability
- **THEN** the gateway SHALL still allow `APPROVED` for compatibility
- **AND** `create_approval` SHALL continue to require `forgejo:approval:grant`, which `forgejo:pr:review` SHALL NOT grant.
- **WHEN** `state` is omitted
- **THEN** the gateway SHALL default to `COMMENT`, not `APPROVED`.
- **WHEN** `commit_id` is missing, is not 40 hexadecimal characters, or does not match the stored review commit id
- **THEN** the gateway SHALL reject the request without reporting a successful review.

#### Scenario: Pull-request review dry-run is authorized and non-mutating

- **WHEN** a mapped repository reviewer submits any review state with `dry_run: true` and an exact `commit_id`
- **THEN** the gateway SHALL require `forgejo:pr:review` or the state-appropriate legacy capability
- **AND** SHALL return an allowed preview with `would_execute: false`, the canonical review state, and the supplied `commit_id`
- **AND** SHALL NOT send a review request or any other mutation to Forgejo.
- **WHEN** a mapped caller with only `forgejo:pr:write` submits `APPROVED` with `dry_run: true`
- **THEN** the gateway SHALL deny the request because preview mode does not bypass state-specific authorization
- **AND** SHALL NOT send a review request or any other mutation to Forgejo.
- **WHEN** `commit_id` is missing or invalid with `dry_run: true`
- **THEN** the gateway SHALL reject the request before any Forgejo call.

#### Scenario: Approval-required mutation attempt

- **WHEN** a caller requests an approval-required mutation without an approval ID
- **THEN** the gateway SHALL return an approval-required response
- **AND** SHALL NOT execute the Forgejo mutation.

#### Scenario: Branch creation dry-run

- **WHEN** `create_branch` is called with `dry_run: true`
- **THEN** the gateway SHALL return the validated repository target and branch options
- **AND** SHALL report `would_execute: false`
- **AND** SHALL NOT call Forgejo or create a branch.

#### Scenario: Exact approval validation

- **WHEN** a caller requests an approval-required mutation with an approval ID
- **THEN** the gateway SHALL validate that the approval record exists, has not expired, has not been consumed, is not revoked, matches the operation, target, state, and body hash
- **AND** SHALL require the executing mapped principal to differ from the approving mapped principal
- **AND** SHALL deny mismatched or expired approvals before any Forgejo mutation.

#### Scenario: Approval record creation

- **WHEN** a caller invokes `create_approval` with `forgejo:approval:grant` for an operation that is marked approval-required
- **THEN** the gateway SHALL create a short-lived approval record bound to that exact requested operation payload
- **AND** SHALL store the approval outside caller-controlled request data.

#### Scenario: Approval consumption prevents replay

- **WHEN** an approval-backed operation begins execution
- **THEN** the gateway SHALL append a consumed approval record before calling Forgejo
- **AND** SHALL deny later requests that reuse the same approval ID.

#### Scenario: Pull-request merge dry-run

- **WHEN** `merge_pull_request` is called with `dry_run: true`
- **THEN** the gateway SHALL return the parsed merge target and options
- **AND** SHALL NOT call Forgejo's merge endpoint.

#### Scenario: Approval-backed pull-request merge

- **WHEN** `merge_pull_request` is called without `dry_run` and with a valid approval ID
- **THEN** the gateway SHALL consume the approval
- **AND** SHALL call Forgejo's pull-request merge endpoint using the mapped executor principal's Forgejo token
- **AND** SHALL audit before and after execution.

#### Scenario: Approval-backed pull-request update

- **WHEN** `update_pull_request` is called with a non-empty typed update and a valid approval ID
- **THEN** the gateway SHALL consume the exact-payload approval
- **AND** SHALL update only the supported pull-request fields through the mapped Forgejo principal
- **AND** SHALL return bounded normalized pull-request readback.

#### Scenario: Approval-backed reviewer request

- **WHEN** `request_reviewers` is called with at least one bounded user or team reviewer and a valid approval ID
- **THEN** the gateway SHALL consume the exact-payload approval
- **AND** SHALL create the reviewer requests through the mapped Forgejo principal
- **AND** SHALL return only the bounded requested reviewer names and Forgejo status.

#### Scenario: Approval-backed repository content commit

- **WHEN** `create_repository_file` or `update_repository_file` is called with a typed file target, bounded base64 content, and a valid approval ID
- **THEN** the gateway SHALL consume the exact-payload approval
- **AND** SHALL create the commit directly on the selected Forgejo branch through the mapped principal
- **AND** SHALL return bounded file and commit identity metadata.

#### Scenario: Bounded repository file read

- **WHEN** `get_repository_file` is called with a typed file target and optional ref using `forgejo:repo:read`
- **THEN** the gateway SHALL return bounded file metadata and at most 1 MiB of decoded file content represented as Forgejo base64
- **AND** SHALL reject directory responses and oversized downstream bodies
- **AND** SHALL require no approval because the operation is read-only.

#### Scenario: Approval-backed repository lifecycle mutation

- **WHEN** `delete_branch`, `update_repository`, or `delete_repository` is called with a valid exact-payload approval ID
- **THEN** the gateway SHALL consume the approval before the Forgejo call
- **AND** SHALL execute only the named typed mutation through the mapped Forgejo principal
- **AND** SHALL preserve Forgejo ACL enforcement and structured audit evidence.

#### Scenario: Release creation dry-run

- **WHEN** `create_release` is called with `dry_run: true`
- **THEN** the gateway SHALL return the parsed repository target and release options
- **AND** SHALL NOT call Forgejo's release creation endpoint.

#### Scenario: Approval-backed release creation

- **WHEN** `create_release` is called without `dry_run` and with a valid approval ID
- **THEN** the gateway SHALL consume the approval
- **AND** SHALL call Forgejo's release creation endpoint using the mapped executor principal's Forgejo token
- **AND** SHALL audit before and after execution.

### Requirement: Resource URI And CLI Wrapper Support

The gateway SHALL expose stable resource URI identifiers for returned Forgejo resources, and the project SHALL provide a CLI wrapper for curated operations.

#### Scenario: Repository URI target

- **WHEN** a repository target is supplied as `forgejo://repository/{owner}/{repo}`
- **THEN** the gateway SHALL resolve it as the same repository as `owner/repo`.

#### Scenario: Numbered issue or pull URI target

- **WHEN** a numbered target is supplied as `forgejo://issue/{owner}/{repo}/{number}` or `forgejo://pull/{owner}/{repo}/{number}`
- **THEN** the gateway SHALL resolve it as the same numbered target as `owner/repo#number`.

#### Scenario: Explicit pull-request numbered target

- **WHEN** a numbered target is supplied as `owner/repo#pull/{number}`
- **THEN** the gateway SHALL resolve it as the same numbered target as `owner/repo#<number>`, because an issue and a pull request share one index in Forgejo
- **AND** an operation that addresses a conversation SHALL post to or read the same endpoint for both spellings.

#### Scenario: CLI token handling

- **WHEN** `forgejo-mcpctl` invokes a curated MCP operation
- **THEN** it SHALL read the bearer token from a configured environment variable
- **AND** SHALL NOT require the raw token as a command-line argument.

### Requirement: Approval-Backed Issue State Transition

The gateway SHALL expose exactly one reviewed semantic operation,
`update_issue_state`, for the generated `issueEditIssue`
(`PATCH /repos/{owner}/{repo}/issues/{index}`) endpoint so agents can close and
reopen issues without enabling arbitrary generated-endpoint forwarding. The
operation SHALL require `forgejo:issue:write`, a `write_mutating` risk class, and
an independent exact-payload approval; the approver and the executor SHALL be
different mapped principals. The operation body SHALL accept only `state`
(`open` or `closed`) plus optional bounded `title` and `labels`.

#### Scenario: Closing an open issue

- **WHEN** `update_issue_state` is called for `owner/repository#number` with body `{"state": "closed"}` and a valid exact-payload approval
- **THEN** the gateway SHALL consume the approval before the Forgejo call
- **AND** SHALL send one `PATCH /repos/{owner}/{repo}/issues/{index}` body whose only transition is `state: "closed"`
- **AND** SHALL return the readback issue only when Forgejo reports state `closed`
- **AND** SHALL audit the executor principal, target, operation, and outcome without any token or secret value.

#### Scenario: Reopening a closed issue

- **WHEN** `update_issue_state` is called with body `{"state": "open"}` and a valid exact-payload approval
- **THEN** the gateway SHALL send exactly one issue edit request requesting `state: "open"`
- **AND** SHALL fail closed when the readback issue state is not `open`.

#### Scenario: Missing issue write scope

- **WHEN** a caller invokes `update_issue_state` without `forgejo:issue:write`
- **THEN** the gateway SHALL deny the request before any Forgejo call
- **AND** SHALL record a structured denial audit event
- **AND** repository, pull-request, and read-only issue scopes SHALL NOT authorize the operation.

#### Scenario: Same-principal approver

- **WHEN** the approval record was created by the same mapped principal or mapped Forgejo login that executes `update_issue_state`
- **THEN** the gateway SHALL refuse the operation with a visible approval error
- **AND** SHALL NOT consume the approval or call Forgejo.

#### Scenario: Issue state dry-run

- **WHEN** `update_issue_state` is called with `dry_run: true`
- **THEN** the gateway SHALL return the parsed target and normalized requested state
- **AND** SHALL NOT require an approval record and SHALL NOT call Forgejo.

#### Scenario: Unreviewed issue edit fields

- **WHEN** the operation body contains a field outside `state`, `title`, and `labels`
- **THEN** the gateway SHALL reject the request as a bounded bad request
- **AND** SHALL NOT forward the payload to Forgejo.

### Requirement: Generated Forgejo API Coverage

The gateway SHALL pin the Forgejo OpenAPI document used for generated endpoint
classification, SHALL record source provenance and SHA-256, and SHALL classify
every endpoint before any generated coverage is exposed to agents.

#### Scenario: Pinned Swagger provenance

- **WHEN** the generated Forgejo API catalog is built
- **THEN** it SHALL use the pinned `15.0.3+gitea-1.22.0` Swagger document
- **AND** SHALL expose the pinned source SHA-256 in generated coverage output.

#### Scenario: Deny-by-default generated endpoint coverage

- **WHEN** an endpoint exists in the pinned Swagger document but has no reviewed semantic overlay
- **THEN** the gateway SHALL classify it for reporting
- **AND** SHALL keep it disabled as an executable MCP operation.

#### Scenario: Semantic overlay is explicit

- **WHEN** a generated endpoint is exposed through MCP
- **THEN** it SHALL map to a named policy registry operation
- **AND** SHALL use that operation's scope, risk class, approval policy, and audit behavior.

#### Scenario: Bounded coverage readback

- **WHEN** an authenticated caller invokes `forgejo_api_coverage`
- **THEN** the gateway SHALL return bounded endpoint classification metadata
- **AND** SHALL support `limit`, `cursor`, filter, and query parameters
- **AND** SHALL NOT execute arbitrary Forgejo API endpoints.
