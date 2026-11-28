# forgejo-keycloak-rust-mcp

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13642/badge)](https://www.bestpractices.dev/projects/13642)


Clean-room Rust MCP gateway for Forgejo with Keycloak identity and Forgejo ACL enforcement.

> **Canonical repository notice**
>
> This project is maintained and released from its own Forgejo and published to
> [GitHub](https://github.com/Getopir/forgejo-keycloak-rust-mcp). The GitHub
> repository is the canonical public source.
>
> The former [Codeberg repository](https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp)
> is **no longer maintained** and may lag behind or stop updating. Do not use it as the
> reference for current behaviour. Issues and pull requests are handled on GitHub.

## Version Compatibility

| Release line | Supported Forgejo contract |
| --- | --- |
| `1.x` through `1.3.1` | Forgejo versions before `16.0.0` |
| `2.x` starting with `2.0.0` | Forgejo `16.0.0` only |
| `3.x` starting with `3.0.1` | Stable Forgejo `16.0.x` patch releases |
| `4.0.0` through `4.6.x` | Stable Forgejo `16.0.x`; MCP `2026-07-28` with bounded `2025-03-26` compatibility |
| `4.8.0` | Stable Forgejo `16.0.x` and `17.0.x` from `17.0.1`; same-event rerun requires the reviewed `17.0.1` API |
| `4.9.0` | Same compatibility line; adds bounded issue/pull-request conversation reads and draft-state translation into the work-in-progress title prefix |
| `4.10.0` | Stable Forgejo `16.0.x` and `17.0.x` from `17.0.1`; adds the governed pull-request branch update |
| `4.11.0` | Same compatibility line; adds the dedicated `forgejo:pr:review` scope and exact-head review submission |
| `4.12.0` | Same compatibility line; adds governed per-pull-request merge reservations |
| `4.13.0` | Same compatibility line; adds the governed webhook write surface (`create_webhook`, `update_webhook`, `delete_webhook`, `test_webhook`) with exact-payload approval, reference-only secrets, and a URL allowlist |
| `4.14.0` | Same compatibility line; adds gateway-owned durable operation receipts for exact pull-request merges, bound to the authenticated operation id, canonical payload digest, broker lease and fence, with restart reconciliation and pre-dispatch release refusal |
| `4.15.0` | Same compatibility line; adds independently approved read/write repository collaborator grants with mapped administrator ACLs and bounded permission readback |
| `4.16.0` | Same compatibility line; adds governed repository-milestone reads |
| `4.17.0` | Same compatibility line; adds the governed repository-milestone lifecycle: an additive, audited create; exact-payload-approved update, delete, and milestone-only issue linking; in-use guard with explicit force; verified readback; and explicit uncertain-create receipts |

Version `4.3.0` adds bounded action-run artifact metadata and an authenticated gateway download stream that never exposes the mapped Forgejo credential or artifact bytes through MCP. Version `4.0.0` makes final MCP `2026-07-28` the primary stateless protocol,
adds `server/discover` and Streamable HTTP metadata validation, and retains the
existing `2025-03-26` initialization profile for migration compatibility.
Version `3.0.1` accepts stable Forgejo `16.0.x` security and bug-fix patches.
Version `3.0.0` adds bounded source/check/action reads and approval-backed
source, pull-request, branch, and repository lifecycle writes. Version `2.1.0`
verifies the configured Forgejo server through
`/api/v1/version` before listening. Release `4.10.0` retains the reviewed `16.0.x` compatibility line and supports
stable `17.0.x` from `17.0.1`. Build metadata such as
`17.0.1+gitea-1.22.0` is accepted; other release lines and prereleases are refused.

Each new semantic operation receives one `2.x.0` minor release. Compatible
repairs increment the patch component, such as `2.2.1`. See the
[Forgejo 16 Release Plan](docs/forgejo-16-release-plan.md).

The governing rule is:

> Keycloak authenticates. The Rust gateway authorizes the operation class. Forgejo authorizes access to the actual repository or organization.

This project does not copy or translate GPL implementation code from other Forgejo MCP projects. Existing tools may be used as behavior checklists only.

## Project Status

- Shipped: identity and policy probe endpoints for validating agent bearer-token context.
- Shipped: principal mapping with duplicate-map validation, token-env validation, and trusted-header spoof rejection.
- Shipped: curated bounded Forgejo tools, typed resource URIs, and CLI wrappers for common agent/operator calls.
- Shipped: file-backed approval gates with exact payload and principal binding.
- Shipped: ordinary pull-request and release creation plus single-use approval-backed protected-main merges.
- Shipped: bounded per-agent token-bucket rate limiting with `429` retry guidance and denied audit records.
- Shipped: unauthenticated capability discovery for agents and operators.
- Implemented: generated Forgejo API classification coverage pinned to the public Forgejo `17.0.1` Swagger document, with the `16.0.0` pin retained.
- Shipped: bounded `get_branch_status` readback for one typed branch target and at most 50 commit-status summaries.
- Shipped: bounded paginated `list_repository_branches` readback for repository branch cleanup and inventory.
- Shipped: bounded `list_repository_milestones` and `get_repository_milestone` readback by Forgejo milestone id; the `milestone/` target marker keeps ids distinct from issue numbers.
- Shipped: bounded `create_branch` execution from one named existing branch without exposing Forgejo credentials.
- Remaining: arbitrary generated endpoint forwarding, unrelated administrator
  APIs, action-run deletion, release deletion/replacement, and release asset
  upload remain intentionally disabled pending separate policy review.

## Current Scope

The `4.10.0` candidate adds `update_pull_request_branch`: one approval-gated, mapped-identity operation that rebases or merges the current base into a same-repository open pull-request head, after exact-payload approval binds the reviewed `head_commit_id` and `base_commit_id`. It refuses default-branch heads, fork heads, and revisions that moved after approval, so no raw `git push --force-with-lease` is needed to bring a reviewed branch up to date. Forgejo computes the new commit; an arbitrary target commit is not accepted because Forgejo exposes no ref-update endpoint. See the [branch update reference](docs/mcp-functions.md#governed-pull-request-branch-update) and [release notes](docs/release-notes/4.10.0.md).

Structured staged commits can preserve regular, executable, and symlink modes through a separately verified strict-CAS backend. Mode support requires a fresh backend capability check and a deployment canary; unpatched backend updates fail closed for mode writes. Ordinary publication stays compatible. See the [mode-aware publication reference](docs/mcp-functions.md) and [configuration](docs/configuration.md).

The `4.9.0` candidate adds `list_issue_comments` for one bounded conversation page on an issue or pull request, including author, timestamps, and an explicit body-truncation marker. It also adds `draft` and optional `draft_prefix` to `update_pull_request`; Forgejo derives draft state from a configurable work-in-progress title prefix rather than a draft column, so the gateway translates the requested state into the title and verifies the returned `draft` value. See the [conversation and draft reference](docs/mcp-functions.md#issue-and-pull-request-conversation-comments) and [release notes](docs/release-notes/4.9.0.md).

The `4.8.0` candidate adds `rerun_failed_action_job` for a terminal failed same-repository PR run at its current open PR head. The selected failed job and its dependent jobs rerun, and ALL parent-run artifacts are invalidated. Explicit `allow_run_artifact_reset:true` is required under the existing repository-write authority. The gateway serializes both rerun operations per run within one process. See the [job rerun reference](docs/mcp-functions.md#failed-pr-job-rerun) and [release notes](docs/release-notes/4.8.0.md).

A follow-up issue-state repair lets a mapped principal close an issue it authored with exactly `{"state":"closed"}` and no approval, so a helper can close its own delivered task issue. Ownership is read from Forgejo and an unreadable author fails closed. Reopen, retitle, relabel, another author's issue, and `merge_pull_request` keep the existing independent approval. See [issue state](docs/mcp-functions.md#closing-an-issue-you-authored).

`4.8.1` consumes a merge approval only after Forgejo confirms the merge; a refusal or an already-merged pull request releases the same record for a retry, and an unresolved outcome allows one retry before a new record is required. See the [patch details](docs/release-notes/4.8.1.md).

The `4.7.0` candidate adds `rerun_action_run` for one same-event CI rerun under existing repository-write authority. It verifies the exact run, terminal state and real job attempts before one POST, and reports acceptance or an explicit non-replayable uncertain outcome. Forgejo 16 keeps its previous operations; rerun is available only on the reviewed Forgejo 17 line. See the [rerun reference](docs/mcp-functions.md#same-event-action-run-rerun) and [release notes](docs/release-notes/4.7.0.md).

`4.6.1` clarifies CI diagnostic identifiers and returns actionable lookup guidance for missing or mismatched runs. See the [patch details](docs/release-notes/4.6.1.md).

The `4.6.0` workflow-dispatch candidate adds one exact-revision `dispatch_workflow` operation under the existing repository-write role. It verifies source freshness, returns bounded enqueue receipts and preserves uncertain outcomes without replaying a possibly submitted request. See the [dispatch reference](docs/mcp-functions.md#exact-revision-workflow-dispatch).

`4.5.0` adds `update_issue_state`, the one reviewed semantic operation that closes or reopens an issue (optionally retitling or relabelling it) through the generated `issueEditIssue` endpoint. It requires `forgejo:issue:write`, a `write_mutating` risk class, and single-use exact-payload approval from a different mapped principal, and it verifies the returned issue state before reporting success. No other generated endpoint changes exposure. See [release details](docs/release-notes/4.5.0.md).

`4.4.0` extends independently approved branch protection with required CI checks, administrator enforcement and safe creation of an absent exact `main` rule. Existing unrelated protection settings remain unchanged. See [release details](docs/release-notes/4.4.0.md).

`4.3.1` adds deployment-configured atomic PR queue admission for create and reopen across gateway processes sharing one persistent store. Dry runs do not reserve capacity, and uncertain mutations retain their slots across restart. See [configuration and recovery](docs/pr-queue-admission.md), including the requirement that automated writers use the shared gateway.

Exact-candidate CI diagnostics expose real job attempts and bounded, redacted terminal logs under repository-read authorization. Review summaries retain exact commit IDs and complete evidence bodies; review/diff reads have whole-operation deadlines. See [diagnostic inputs and results](docs/mcp-functions.md#exact-attempt-ci-diagnostics) and [deployment limits](docs/configuration.md).

`4.3.0` adds bounded action-run artifact discovery and credential-safe streaming downloads. `4.2.0` adds bounded staged release-asset upload and removes second-principal approval from ordinary feature-branch, pull-request, wiki, and release work while retaining Forgejo ACLs and protected-branch review. `4.1.0` adds bounded repository branch listing. `4.0.0` adds the stateless MCP `2026-07-28` protocol boundary to the governed
end-to-end source workflow. The stable release line
includes:

- Validates Keycloak-issued bearer tokens with issuer, audience, expiry, and JWKS checks.
- Serves OAuth protected-resource metadata for MCP clients.
- Processes modern MCP requests without a handshake using required per-request
  protocol and capability metadata.
- Validates `MCP-Protocol-Version`, `Mcp-Method`, conditional `Mcp-Name`,
  `Accept`, and supplied `Origin` headers before operation dispatch.
- Exposes authenticated `server/discover` and private, cache-aware
  scope-filtered `tools/list` responses.
- Adds `--tls` and `--ssl` HTTPS setup guards for deployments where Forgejo or the MCP public route is served over HTTPS.
- Provides a deterministic operation policy registry.
- Emits structured audit records without tokens or secret values.
- Exposes an authenticated `/mcp` policy probe for agents.
- Maps Keycloak `(issuer, subject)` principals to Forgejo accounts from an explicit local mapping file.
- Executes read-only repository metadata lookup through Forgejo API using the mapped principal's configured token environment variable.
- Reads a typed `owner/repository@branch` target with bounded branch, commit, protection, required-context, and combined-status summaries through the mapped principal.
- Lists bounded branch summaries for one typed repository target with server-capped pagination.
- Creates one validated branch from a named existing branch through the mapped principal.
- Reads bounded required checks, pull-request checks, repository files, and action runs.
- Lists bounded metadata for one action run's artifacts and returns gateway URLs whose downloads repeat Keycloak, scope, principal-map, Forgejo ACL, and byte-limit enforcement.
- Lists bounded action-runner registrations for repository, organization, or instance scope, stages short-lived registration tokens outside model context, and deletes exact `runner_id`/`uuid` registrations after different-principal approval.
- Creates and updates repository files as mapped-identity server-side commits.
- Updates pull requests and requests reviewers through the mapped identity.
- Deletes non-default feature branches through mapped identity; repository updates, repository deletion, and branch-protection changes retain exact-payload approval.
- Builds trusted reverse-proxy identity headers from the mapped principal for deployments that use Forgejo reverse-proxy authentication.
- Rejects duplicate or malformed principal-map entries and caller-supplied trusted identity headers.
- Lists bounded issue, pull-request, pull-request review, release, and notification summaries, and submits evidence-backed PR reviews as the mapped reviewer identity. `forgejo:pr:review` covers `COMMENT`, `REQUEST_CHANGES`, and `APPROVED`; the deprecated `forgejo:pr:write` and `forgejo:approval:grant` remain accepted for compatibility. Reviews require an exact 40-character head `commit_id`.
- Reads bounded pull-request metadata, changed-file summaries, and diff text for independent review without exposing a Forgejo token to the caller.
- Creates additive issue or pull-request comments through the mapped Forgejo principal.
- Creates pull requests through mapped identity and returns a normalized PR directly at `result.pull_request`.
- Persists authoritative PR readback at `result.readback`, including PR number, head SHA, state, merged state, merge commit SHA, branch-ref existence, combined check state, and stale classification.
- Falls back to authoritative base/head or open-PR readback when Forgejo returns a sparse PR creation response.
- Closes open no-diff stale PRs with a comment instead of reporting them as unfinished work.
- Reports exact failing check contexts and URLs before merge when required status checks are not green.
- Creates pull requests through the mapped Forgejo principal, with optional assignee and reviewer request inputs.
- Creates bounded Forgejo issues through the mapped principal with `forgejo:issue:write`.
- Lists, reads, creates, and updates bounded wiki pages through the mapped Forgejo principal.
- Reports mapped credential-reference presence without returning downstream token or secret values.
- Enforces server-capped `limit` and page-token `cursor` handling for list operations.
- Returns stable `forgejo://...` resource URIs in repository, issue, pull-request, review, release, notification, comment, and wiki summaries.
- Adds `forgejo-mcpctl` as a token-env based CLI wrapper for curated MCP calls.
- Adds short-lived, file-backed approval records for high-risk operation gates.
- Rejects forged, expired, mismatched, or wrong-principal approval IDs.
- Consumes approval records before execution so they cannot be replayed.
- Applies bounded in-memory token buckets to enabled mapped agents keyed by immutable Keycloak issuer and subject.
- Requires approver and executor to be different mapped principals.
- Executes `merge_pull_request` only after a valid approval and Forgejo ACL check.
- Executes ordinary `create_release` and `create_pull_request` operations through mapped identity and Forgejo ACL checks.
- Sets branch review and CI requirements, optionally creating an absent exact `main` rule, only after independent exact-payload approval and verified readback. Existing unrelated settings remain unchanged.
- Exposes `GET /capabilities` for operation names, scopes, risk classes, approval requirements, and planned-but-disabled PR workflow operations.
- Provides dry-run merge previews that do not mutate Forgejo.
- Provides dry-run release previews that do not mutate Forgejo.
- Pins the Forgejo `16.0.0` Swagger document under `vendor/forgejo-api` and records the reviewed endpoint delta.
- Classifies all 512 pinned Forgejo API operations by target type, risk, approval requirement, and exposure.
- Exposes `forgejo_api_coverage` as a bounded metadata-only MCP operation.
- Adds `forgejo-mcpctl api-coverage` for operator and agent readback.
- Keeps every non-reviewed generated endpoint disabled until a semantic overlay is reviewed.
- Fails startup before binding when a configured Forgejo server is unavailable
  or does not report the required stable `16.0.x` compatibility line.
- Reports the required and verified Forgejo versions from `GET /health`.

Unrelated Forgejo administrator endpoints remain disabled. Pull-request,
release, wiki, repository-content, branch-lifecycle, and repository-lifecycle
mutations are explicit reviewed operations with exact-payload approval and
Forgejo ACL enforcement.

## Install

Prerequisites:

- Rust `1.95` or newer.
- A reachable Keycloak realm with OIDC discovery enabled.
- A Keycloak client or audience value for this MCP resource.

Build and test:

```sh
cargo test --workspace
cargo build --release -p forgejo-keycloak-rust-mcp
cargo build --release -p forgejo-keycloak-rust-mcp --bin forgejo-mcpctl
```

Hosted production releases publish `forgejo-keycloak-rust-mcpd`,
`forgejo-mcpctl`, `manifest.json` and `SHA256SUMS`; the manifest binds the exact
source commit and tree, platform, artifact sizes and SHA-256 values, and the
required CI checks. The daemon refuses new MCP work on `SIGTERM`, drains
accepted handlers and tracked detached operations to durable receipt outcomes,
and exits only after that drain or a bounded deadline. A separate host
coordinator stages, activates and reconciles the release; the service never
updates itself. See [release binaries, graceful shutdown and host activation](docs/operations/release-artifacts-and-restart.md).

Install from crates.io after publication:

```sh
cargo install forgejo-keycloak-rust-mcp --locked
```

Run:

```sh
forgejo-keycloak-rust-mcpd \
  --issuer https://keycloak.example.org/realms/forgejo-agents \
  --discovery-url https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration \
  --audience forgejo-mcp \
  --resource https://mcp.example.org/mcp \
  --tls \
  --forgejo-url https://forgejo.example.org \
  --approval-store /var/lib/forgejo-mcpd/approvals.jsonl \
  --bind 127.0.0.1:7080
```

Warning: if your public Forgejo or MCP route is HTTPS, configure the public URLs
with `https://` and add `--tls` or `--ssl`. The flag makes the daemon fail fast
if `--resource` or `--forgejo-url` is accidentally left as `http://`. The local
bind address can still be plain HTTP when a trusted reverse proxy terminates TLS.

The same settings can be supplied through environment variables:

```sh
export FORGEJO_MCPD_ISSUER=https://keycloak.example.org/realms/forgejo-agents
export FORGEJO_MCPD_DISCOVERY_URL=https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration
export FORGEJO_MCPD_AUDIENCE=forgejo-mcp
export FORGEJO_MCPD_RESOURCE=https://mcp.example.org/mcp
export FORGEJO_MCPD_TLS=true
export FORGEJO_MCPD_FORGEJO_URL=https://forgejo.example.org
export FORGEJO_MCPD_FORGEJO_CONNECT_TIMEOUT_SECONDS=5
export FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS=30
export FORGEJO_MCPD_MAX_ARTIFACT_BYTES=2147483648
export FORGEJO_MCPD_BIND=127.0.0.1:7080
export FORGEJO_MCPD_APPROVAL_STORE=/var/lib/forgejo-mcpd/approvals.jsonl
forgejo-keycloak-rust-mcpd
```

## Endpoints

- `GET /health`
- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`
- `GET /capabilities`
- `GET /artifacts/{owner}/{repo}/{run_id}/{artifact_id}`
- `POST /mcp`

The artifact endpoint authorizes and audits `download_action_artifact` against an artifact-specific `forgejo://action-artifact/{owner}/{repo}/{run_id}/{artifact_id}` target. It sends `Cache-Control: private, no-store`, records success only after upstream EOF, and records one downstream failure for an upstream read failure, byte-cap termination, or response body dropped before EOF.

`POST /mcp` requires `Authorization: Bearer <keycloak access token>`. Its
primary protocol is stateless MCP `2026-07-28` (`server/discover`, `ping`,
`tools/list`, and `tools/call`). Modern requests carry protocol metadata in
`params._meta` and matching Streamable HTTP headers on every call. The legacy
`2025-03-26` `initialize` and `notifications/initialized` profile remains
available for migration compatibility without server-issued session IDs.
`tools/list` is filtered to the scopes in the validated token, and
`tools/call` executes the same policy, principal mapping, Forgejo ACL,
approval, response-bound, rate-limit, and audit path as the compatibility API.
Each advertised tool publishes its operation-specific JSON schema, including
required target and structured payload fields. JSON object or array bodies are
canonicalized before approval binding, so equivalent key order and whitespace
produce the same approval identity; plain text comment and review bodies retain
their literal text semantics.

The earlier typed operation body remains available for existing automation:

Example:

```sh
curl -sS http://127.0.0.1:7080/health

# Obtain this from your deployment's short-lived Keycloak token broker.
ACCESS_JWT="<keycloak-access-token-for-the-mcp-audience>"

curl -sS \
  -H "Authorization: Bearer ${ACCESS_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"operation":"gateway_probe","target":"owner/repository"}' \
  http://127.0.0.1:7080/mcp
```

## Documentation

- [Contributing](CONTRIBUTING.md)
- [Coding Agent Guide](AGENTS.md)
- [Install Guide](docs/install.md)
- [Configuration](docs/configuration.md)
- [Features](docs/features.md)
- [MCP Functions](docs/mcp-functions.md)
- [Generated Forgejo API Coverage](docs/generated/forgejo-api-coverage.md)
- [Forgejo 16 Release Plan](docs/forgejo-16-release-plan.md)
- [Agent Setup](docs/agent-setup.md)
- [Testing](docs/testing.md)
- [Security Checks](docs/security-checks.md)
- [Threat Model](docs/threat-model.md)
- [JWKS Cache Limits And Key Rotation](docs/jwks-cache-and-key-rotation.md)
- [Release Artifact Verification](docs/release-verification.md)
- [Release Artifacts And Restart](docs/operations/release-artifacts-and-restart.md)
- [Credential Rotation and Incident Response](docs/credential-rotation-and-incident-response.md)
- [Codeberg Publishing](docs/codeberg-publishing.md)
- [Crates.io Publishing](docs/crates-io-publishing.md)
- [Promotion Checklist](docs/promotion/README.md)
- [Release Notes 4.0.0](docs/release-notes/4.0.0.md)
- [Release Notes 4.2.0](docs/release-notes/4.2.0.md)
- [Release Notes 4.4.0](docs/release-notes/4.4.0.md)
- [Release Notes 4.5.0](docs/release-notes/4.5.0.md)
- [Release Notes 4.3.0](docs/release-notes/4.3.0.md)
- [Release Notes 4.1.0](docs/release-notes/4.1.0.md)
- [Release Notes 3.0.0](docs/release-notes/3.0.0.md)
- [Release Notes 2.2.1](docs/release-notes/2.2.1.md)
- [Release Notes 2.1.0](docs/release-notes/2.1.0.md)
- [Release Notes 1.2.11](docs/release-notes/1.2.11.md)
- [Release Notes 1.2.4](docs/release-notes/1.2.4.md)
- [Release Notes 1.2.3](docs/release-notes/1.2.3.md)
- [Release Notes 1.2.2](docs/release-notes/1.2.2.md)
- [Release Notes 1.2.1](docs/release-notes/1.2.1.md)
- [Release Notes 1.1.4](docs/release-notes/1.1.4.md)
- [Release Notes 1.1.3](docs/release-notes/1.1.3.md)
- [Release Notes 1.1.2](docs/release-notes/1.1.2.md)
- [Release Notes 1.1.0](docs/release-notes/1.1.0.md)
- [Release Notes 1.0.2](docs/release-notes/1.0.2.md)
- [Release Notes 1.0.1](docs/release-notes/1.0.1.md)
- [Release Notes 1.0.0](docs/release-notes/1.0.0.md)
- [Release Notes 0.10.0](docs/release-notes/0.10.0.md)
- [Release Notes 0.9.0](docs/release-notes/0.9.0.md)
- [Release Notes 0.8.0](docs/release-notes/0.8.0.md)
- [Release Notes 0.7.0](docs/release-notes/0.7.0.md)
- [Release Notes 0.6.0](docs/release-notes/0.6.0.md)
- [Release Notes 0.5.0](docs/release-notes/0.5.0.md)
- [Release Notes 0.4.2](docs/release-notes/0.4.2.md)
- [Release Notes 0.4.1](docs/release-notes/0.4.1.md)
- [Release Notes 0.4.0](docs/release-notes/0.4.0.md)
- [Lab Deployment](deploy/lab/README.md)
- [Wiki Fallback](docs/wiki/Home.md)

## Repository Layout

- `crates/identity`: Keycloak OIDC discovery, JWKS fetch, JWT claim and audience validation.
- `crates/policy`: operation registry, risk classes, scope checks, approval requirements.
- `crates/audit`: structured audit event schema.
- `crates/forgejo-mcpd`: publishable `forgejo-keycloak-rust-mcp` binary package, HTTP daemon, principal mapping, Forgejo client, curated MCP tools, and MCP probe.
- `vendor/forgejo-api`: pinned Forgejo Swagger document and provenance.
- `tools/generate_forgejo_api_catalog.py`: reproducible generated API coverage report.
- `openspec/changes/forgejo-keycloak-rust-mcp`: intended behavior and acceptance criteria.
- `docs/wiki`: Markdown wiki fallback for public Forgejo and GitHub hosting.

## Security

Do not put Keycloak client secrets, Forgejo tokens, private keys, or bearer tokens in configuration files committed to this repository. Use runtime environment variables, secret managers, or deployment-specific files outside source control.

See [SECURITY.md](SECURITY.md) before reporting vulnerabilities or sharing logs.

## License

This project is licensed under `AGPL-3.0-or-later`. See [LICENSE](LICENSE) and the full text in [LICENSES/AGPL-3.0-or-later.txt](LICENSES/AGPL-3.0-or-later.txt).

[github.com/Getopir/forgejo-keycloak-rust-mcp](https://github.com/Getopir/forgejo-keycloak-rust-mcp)
