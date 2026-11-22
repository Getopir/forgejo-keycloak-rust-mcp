# Webhook Contract Design, Threat Model, And Verification Strategy

Status: proposed contract for change A (`Rawholding/forgejo-keycloak-rust-mcp#100`).
This document carries no executable behavior. It exists so B (`#101`) and C
(`#102`) implement one reviewed contract instead of discovering upstream
constraints during the write path, and so D (`#103`) has a nameable acceptance
target.

## Scope

- In scope: repository hooks at `owner/repository` and organization hooks at a
  bare organization name, read and write, plus one bounded test delivery for a
  repository hook.
- Out of scope: user hooks (`/user/hooks`), site-admin hooks (`/admin/hooks`),
  repository Git hooks (`/repos/{owner}/{repo}/hooks/git`), and every
  non-`forgejo` webhook type. Their generated routes stay disabled.
- Out of scope here: the Punch-side receiver, Keycloak client-scope
  provisioning, and the Punch agent-profile change. Those are deployment
  prerequisites, recorded below.

## Operation Contract At A Glance

| Operation | Target | Scope | Risk | Approval | Response |
| --- | --- | --- | --- | --- | --- |
| `list_webhooks` | `owner/repository` or organization | `forgejo:webhook:read` | `secret` | none | bounded page of allowlisted summaries only |
| `get_webhook` | `owner/repository` or organization, plus `hook_id` | `forgejo:webhook:read` | `secret` | none | one allowlisted summary only |
| `create_webhook` | `owner/repository` or organization | `forgejo:webhook:write` | `write_mutating` | different mapped principal, exact payload | allowlisted readback with verification |
| `update_webhook` | `owner/repository` or organization, plus `hook_id` | `forgejo:webhook:write` | `write_mutating` | different mapped principal, exact payload | allowlisted readback with verification |
| `delete_webhook` | `owner/repository` or organization, plus `hook_id` | `forgejo:webhook:write` | `destructive` | different mapped principal, exact payload | `404` readback or `already_absent` |
| `test_webhook` | repository only, plus `hook_id` | `forgejo:webhook:write` | `network_egress` | none, rate-limited | upstream status without a delivery claim |

Every response, error, audit record, and log is restricted to the field
allowlist in the spec: `id`, `resource_uri`, `type`, `url`, `content_type`,
`events`, `active`, `branch_filter`, `created_at`, `updated_at`. `config`,
`config.secret`, `authorization_header`, `metadata`, and unknown keys never
leave the gateway.

## Measured Upstream Contract

Measured against the pinned Forgejo `17.0.1` source archive and the pinned
Swagger `forgejo-17.0.1-swagger.v1.json`
(SHA-256 `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`):

- The generated operations are `repoListHooks`, `repoGetHook`, `repoCreateHook`,
  `repoEditHook`, `repoDeleteHook`, `repoTestHook`, and the `org*` equivalents.
  The pinned generated classification puts every `/hooks` path in risk class
  `secret`, and all of them are `disabled` today.
- `CreateHookOption` requires `type` and `config` (`url`, `content_type`), with
  optional `events`, `branch_filter`, `active`, `authorization_header`. The
  secret travels as `config.secret` and the header as a top-level
  `authorization_header`.
- The list and get documents include `config` (only `url` and `content_type` in
  the pinned conversion, but the field is secret-class and other supported
  builds have exposed `config.secret`), `authorization_header`, and `metadata`.
  The contract therefore treats the whole document as secret-bearing and keeps
  only a closed allowlist.
- `PATCH .../hooks/{id}` resets omitted `events` to `["push"]`, clears an omitted
  `branch_filter`, and clears an omitted `authorization_header`. It ignores
  `config.secret` entirely (only the web UI writes `w.Secret`). These behaviors,
  not caller preference, dictate which fields an update must name explicitly.
- Webhook input and hook-document readback use different event vocabularies.
  `addHook` and `editHook` match exact selector strings; the review selectors
  are `pull_request_review` (which sets the review boolean) and
  `pull_request_comment`. The names `pull_request_review_approved`,
  `pull_request_review_rejected`, and `pull_request_review_comment` are
  `EventsArray` output names only: sending one as input is silently ignored and
  would create a hook whose readback cannot match. The gateway validates the
  selector vocabulary and rejects output-only names before any Forgejo call.
- Readback expansion must be derived from the pinned mapping, not compared to
  the request strings: `issues` yields `issues`, `issue_assign`, `issue_label`,
  `issue_milestone`, and `issue_comment`; `pull_request` yields all ten
  pull-request output names, including the three review outputs;
  `pull_request_review` yields `pull_request_review_approved` and
  `pull_request_review_rejected`; `pull_request_comment` yields
  `pull_request_comment` plus `pull_request_review_comment` because the pinned
  `EventsArray` checker shares the comment predicate; every other selector maps
  to itself. Readback equality is set equality in this expanded space.
- `branch_filter` is validated by Forgejo with its pinned glob engine. Empty is
  the only clear value.
- Only the repository route has a `/tests` endpoint. An organization
  `test_webhook` has no upstream route and must fail before any call.
- A delete first reads the hook to prove existence and obtain the audit URL.
  A missing hook returns `already_absent` without a delete call; a successful
  `204` delete is followed by a `404` readback.

## Data Flow

1. Authenticated MCP caller names a webhook operation, a repository or
   organization target, and typed fields.
2. The gateway validates target, URL, events, branch filter, type, content type,
   hook id, and secret/header reference syntax. Any failure returns `400` before
   Forgejo.
3. For a write, the gateway canonicalizes the exact payload and verifies a
   single-use approval from a different mapped principal. The canonical payload
   binds the reference string, never a resolved secret.
4. The gateway verifies the approval, resolves the reference into process memory
   for this one call, consumes the approval, and calls Forgejo with the mapped
   principal's token.
5. The gateway reads the hook back and rebuilds the response from the allowlist.
   Secret and header values never enter an MCP response, audit record, error, or
   log.
6. Audit records the operation, target, hook id, canonical URL, approval id,
   decision, outcome, and status.

## Threat Model

| Threat | Concrete path | Controls in this contract | Residual risk and owner action |
| --- | --- | --- | --- |
| Data exfiltration through a webhook | A caller with ordinary repository write access creates a hook that sends every push, issue, and pull-request payload to an attacker-controlled URL. | Dedicated `forgejo:webhook:write`; `write_mutating` risk; independent exact-payload approval; URL allowlist with default deny; audit; rate limit; `type: forgejo` only; no caller-supplied test payload. | An approved allowlisted destination can still be hostile or compromised. Approvers must read the exact URL, and operators must keep the allowlist small and review it. |
| SSRF through a hook URL | A caller points the hook at loopback, link-local, metadata, or an internal service and uses delivery, `test_webhook`, or error timing to reach it. | `http`/`https` only; host-plus-port allowlist default deny; reject userinfo, fragments, control characters, and over-long URLs; loopback/link-local/metadata need an explicit exact allowlist entry; update revalidates; no caller-chosen test URL. | Forgejo performs delivery outside the gateway, so DNS pinning and egress filtering remain deployment controls. Redirects should be treated as untrusted; the allowlist is the authority, not the first response. |
| Approval replay or confused deputy | A caller reuses another operation's approval, replays a consumed approval, or presents an approval it granted itself for its own write. | Single-use approval bound to operation, target, hook id, canonical fields, and reference names; different mapped principal; consume-before-execute; dry run needs no approval and executes nothing; mismatched payload fails before Forgejo. | A compromised approval store is outside the application boundary. Protect the store and treat consumption records as security evidence. |
| Secret or authorization-header leakage | Secret values appear in a list/get response, a masked field, an audit line, an error body, a debug log, or a readback. | Closed response allowlist that never includes `config`, `authorization_header`, or `metadata`; no masking and no presence flag; reference-only input; server-side resolution; bounded errors that never include the raw upstream body; audit allowlist; no secret in approval hashing. | A compromised gateway host can read process memory and the backing secret store. Use least-privilege secret injection, restrict diagnostics and core dumps, and rotate. |
| Hook inventory reconnaissance | `list_webhooks` reveals delivery endpoints, event choices, and which repositories have hooks enabled. | `forgejo:webhook:read` separate from ordinary repository read; `secret` risk class; redacted allowlist; audit. | The URL is a capability at the destination. Operators should treat allowlisted URLs themselves as sensitive and protect audit storage. |
| Silent configuration drift | An update clears the authorization header or branch filter, or reports success even though PATCH ignored `config.secret`. | Update requires explicit events and branch filter; omitted header is preserved by internal read and resend; explicit clear flag; `secret_ref` on update is rejected; readback verifies safe fields; mismatch is a failure. | Cross-field Forgejo behavior can change across releases. Keep the pin and re-measure on upgrade. |
| Test-delivery abuse | Repeated `test_webhook` calls flood an approved destination or amplify egress. | `network_egress` risk; repository-only; one delivery per call; per-hook rate limit and `429`; no caller payload, URL, or events; URL revalidated. | A slow or hostile destination still ties up one upstream call. Keep timeouts and per-hook limits configured. |
| Audit or log disclosure | A raw downstream body or config object is written to the log while diagnosing a failure. | Bounded error mapping; no raw body; audit field allowlist; secret and header values never serialized. | Log aggregation and retention are deployment-owned. Export off-host and restrict access. |
| Denial of service | Huge event lists, long URLs, repeated writes, or wide pages consume memory or upstream capacity. | Bounded page limit and cursor; at most 50 events; URL length 2048 bytes; branch filter 255 bytes; write and test rate limits; fixed downstream response cap. | No distributed limiter exists; enforce aggregate limits at the reverse proxy. |

## Why Dedicated Scopes

`forgejo:repo:read` is routinely granted for ordinary repository inspection and
would otherwise reveal hook inventory and delivery endpoints.
`forgejo:repo:write` conflates content edits with a persistent egress channel: a
caller that can push commits would also be able to configure where every future
event is delivered. A dedicated pair lets Keycloak grant webhook authority
deliberately and lets `tools/list` keep the operations invisible to callers that
were never meant to see them. No legacy scope is accepted, because webhooks have
no existing caller contract to preserve.

Deployment prerequisites outside this repository:

- Keycloak client scopes `forgejo:webhook:read` and `forgejo:webhook:write`.
- The Punch agent profile that requests those scopes.
- `FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST` (or the agreed equivalent) with no
  default entries.
- A secret directory and/or environment-variable convention for `env:` and
  `file:` references.
- A configured upstream response cap and per-hook test limit.

## Canonical Approval Payload

The approval binds the operation name, the canonical target, the hook id for
update/delete, and the effective normalized payload after JSON canonicalization.
Effective means required and defaulted values are present even when the caller
omitted them (`type: "forgejo"`, `content_type: "json"`); an optional field the
caller omitted stays absent.

```json
{
  "operation": "update_webhook",
  "target": "Rawholding/example",
  "hook_id": 17,
  "url": "https://hooks.example.net/forgejo",
  "content_type": "json",
  "events": ["issue_comment", "issues", "push"],
  "branch_filter": "main",
  "active": true,
  "authorization_header_ref": "env:FORGEJO_HOOK_HEADER"
}
```

Rules:

- `events` are sorted lexicographically; duplicates are rejected before
  approval, not silently collapsed.
- Field order and whitespace do not change the hash.
- An optional field absent from the approval stays absent from the executed
  request.
- A `secret_ref` (create only) or `authorization_header_ref` contributes only
  its reference string. The resolved value never enters the hash, the audit
  record, or an error.
- On update, `events` and `branch_filter` are required because upstream resets
  them when omitted. `authorization_header_ref` is optional; omission means
  preserve, and a separate clear flag means clear.

## Verification Strategy For B, C, And D

B (`#101`) and C (`#102`) must land these test families before the write path is
enabled:

1. **Parser units**: target (repo, org, invalid, ambiguous), hook id, URL
   (scheme, userinfo, fragment, port, length, private address), selector
   allowlist, output-only event names, readback expansion closure, branch-filter
   glob, reference grammar.
2. **Redaction fixture**: one hook document containing `config.secret`,
   `config.authorization_header`, `authorization_header`, `metadata`, and an
   unknown config key. Assert absence in the list item, the get response, create
   and update readback, every error path, the audit record, and captured logs.
3. **Approval matrix**: missing, wrong operation, wrong target, wrong hook id,
   wrong field, expired, revoked, consumed, same-principal, and correct case.
   Every negative case proves no Forgejo mutation was attempted.
4. **SSRF matrix**: allowlisted external host, non-allowlisted host, loopback
   without and with an explicit entry, link-local, metadata, `file:`, userinfo,
   CR/LF, over-length, and an update that repeats a now-disallowed URL.
5. **Update-field matrix**: omitted header is preserved, explicit clear clears,
   omitted events and branch filter are rejected, `secret_ref` is rejected with
   the rotation message, and only named fields change.
6. **Readback**: event-group expansion equality, mismatch reporting, delete
   `204` followed by `404`, delete `404` as `already_absent`, and no success on
   an upstream failure.
7. **Live read (B)**: against `17.0.1`, read a hook with a configured secret and
   assert no secret in JSON, audit, or logs.
8. **Live write (C)** and **end-to-end (D)**: create with a reference, verify
   readback, list redaction, test delivery, delete `404`, and every negative
   case, all on the exact built head and a scratch repository with a disposable
   receiver.

CI gates remain the repository standard: `cargo fmt --check`,
`cargo check --workspace`, `cargo test --workspace`, `reuse lint`, plus clippy,
coverage, audit, and the generated-coverage refresh that B/C add to the semantic
overlay.

## Explicit Non-Goals

- No caller-selectable webhook type other than `forgejo`.
- No organization test delivery, because the pinned contract has no such route.
- No secret rotation through `update_webhook`; rotation is approved delete plus
  approved create.
- No raw upstream hook document forwarding and no generic `/hooks` endpoint
  exposure.
