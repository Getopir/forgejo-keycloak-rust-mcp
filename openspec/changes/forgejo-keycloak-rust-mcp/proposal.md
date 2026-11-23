# Forgejo Keycloak Rust MCP

## Why

Agents need structured Forgejo access without sharing a process-wide Forgejo token. Keycloak must authenticate humans and agents, the Rust gateway must enforce operation-class policy, and Forgejo must remain the final authority for repository and organization permissions.

## What Changes

- Build a clean-room Rust MCP gateway, not a port of Sqcows or goern.
- Implement Keycloak JWT validation for a dedicated MCP audience.
- Map immutable Keycloak subjects to Forgejo accounts before executing Forgejo operations.
- Add a policy registry for operation scope, risk, approval, output limits, egress limits, and admin separation.
- Use trusted reverse-proxy Forgejo API delegation as the preferred backend, with sudo/PAT fallback interfaces isolated and disabled by default.
- Provide curated MCP tools first, then generated full API coverage after every endpoint is classified.
- Add one reviewed semantic operation, `update_issue_state`, so agents can close and reopen issues through the generated `issueEditIssue` endpoint with independent exact-payload approval.
- Add a contract-first webhook capability for repository and organization hooks (change A): six named operations, dedicated `forgejo:webhook:read`/`write` scopes, guaranteed secret and header redaction, URL egress allowlist, reference-only secrets, and independent exact-payload approval, followed by governed reads (B) and writes (C).
- Record the webhook threat model and the B–D verification strategy in `design-webhooks.md` so implementation and the designated test host's acceptance share one reviewed target.
- Provide deployment packaging for a blank Forgejo VM lab using local Keycloak.
- Adopt the final MCP `2026-07-28` protocol as the primary stateless transport
  contract while retaining bounded `2025-03-26` initialization compatibility.
- Validate modern per-request metadata and Streamable HTTP routing headers
  before dispatch so gateways and the application execute the same operation.
- Expose `server/discover`, cache-aware discovery, and scope-private tool
  discovery without adding optional Tasks or Apps extensions that this service
  does not use.

## Source Inputs

- `docs/original-inputs/recommended-direction.md`
- Sqcows as behavioral API coverage checklist only.
- goern as behavioral MCP surface checklist only.

## Acceptance

- Unauthenticated `/mcp` requests return `401`.
- Valid Keycloak tokens with the wrong audience are rejected.
- Incoming caller-supplied identity headers do not influence the mapped Forgejo user.
- The daemon never falls back to a shared Forgejo token for remote callers.
- Operation policy denies missing scopes before any Forgejo call.
- Every exposed operation has a risk class, required scope, output budget, and approval policy.
- Audit records contain issuer, subject, OAuth client, operation, target, risk, decision, and no tokens or secrets.
- The lab VM proves Keycloak human or agent token to Rust policy to mapped Forgejo ACL to audit event.
- Modern MCP requests prove protocol version, capability, routing-header, and
  origin validation before any Forgejo operation executes.
- Legacy MCP clients can continue to use the existing initialization profile
  without creating server-side protocol session state.
- `server/discover` and `tools/list` return bounded cache metadata and server
  identity; user-scope-filtered tool discovery is marked private.
- Webhook operations are enabled only after this contract is reviewed, and no
  webhook response, audit record, error, or log contains `config.secret` or
  `authorization_header`.
