## ADDED Requirements

### Requirement: Reviewed Webhook Operation Surface

The gateway SHALL expose exactly six named webhook operations: `list_webhooks`,
`get_webhook`, `create_webhook`, `update_webhook`, `delete_webhook`, and
`test_webhook`. Every other generated hook endpoint, including user, site-admin,
and repository Git-hook routes, SHALL remain disabled.

#### Scenario: Repository hook target

- **WHEN** a webhook operation receives `owner/repository` or
  `forgejo://repository/{owner}/{repository}` as its target
- **THEN** the gateway SHALL address the repository hook routes
  `/repos/{owner}/{repo}/hooks` and `/repos/{owner}/{repo}/hooks/{id}`.

#### Scenario: Organization hook target

- **WHEN** a webhook operation receives a bare organization name or
  `forgejo://organization/{organization}` as its target
- **THEN** the gateway SHALL address the organization hook routes
  `/orgs/{org}/hooks` and `/orgs/{org}/hooks/{id}`
- **AND** a bare target SHALL never be interpreted as a repository.

#### Scenario: Invalid or ambiguous target

- **WHEN** the target is empty, contains more than one path segment where one is
  allowed, contains a scheme other than `forgejo://`, or names an unknown target
  kind
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Hook identifier

- **WHEN** `get_webhook`, `update_webhook`, `delete_webhook`, or `test_webhook`
  receives a missing, zero, negative, or non-integer `hook_id`
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Operations outside the surface

- **WHEN** a caller requests a user hook, site-admin hook, repository Git hook,
  or any other generated hook endpoint
- **THEN** the gateway SHALL report an unknown operation
- **AND** SHALL NOT forward the request to Forgejo.

### Requirement: Bounded Webhook Reads

`list_webhooks` SHALL accept only an optional `limit` and an opaque `cursor`,
cap the effective page size at the configured maximum, and return a
`next_cursor` only when another page may exist. `get_webhook` SHALL return one
hook or an honest error.

#### Scenario: Page limit

- **WHEN** `limit` is absent
- **THEN** the gateway SHALL use the configured maximum
- **WHEN** `limit` is zero or above the configured maximum
- **THEN** the gateway SHALL use a value of at least one and at most the
  configured maximum
- **AND** SHALL NOT forward an unbounded or non-positive limit to Forgejo.

#### Scenario: Cursor paging

- **WHEN** `cursor` is supplied from a previous `next_cursor`
- **THEN** the gateway SHALL continue from that page
- **AND** a malformed or out-of-range cursor SHALL return HTTP `400` before any
  Forgejo call.

#### Scenario: Empty page

- **WHEN** the target has no hooks
- **THEN** the gateway SHALL return HTTP `200` with an empty item list and no
  `next_cursor`
- **AND** SHALL NOT treat an empty list as an error.

#### Scenario: Oversized or failed page

- **WHEN** the upstream response exceeds the configured response bound or the
  Forgejo call fails
- **THEN** the gateway SHALL fail with a bounded error
- **AND** SHALL NOT return a silently truncated page as if it were complete.

### Requirement: Dedicated Webhook Scopes

Webhook reads SHALL require `forgejo:webhook:read`, and webhook writes and test
deliveries SHALL require `forgejo:webhook:write`. Repository, organization,
issue, pull-request, and approval scopes SHALL NOT authorize either class.

#### Scenario: Read scope is insufficient for a write

- **WHEN** a caller holding `forgejo:webhook:read` but not
  `forgejo:webhook:write` invokes `create_webhook`, `update_webhook`,
  `delete_webhook`, or `test_webhook`
- **THEN** the gateway SHALL return HTTP `403`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Write scope is insufficient for a read

- **WHEN** a caller holding `forgejo:webhook:write` but not
  `forgejo:webhook:read` invokes `list_webhooks` or `get_webhook`
- **THEN** the gateway SHALL return HTTP `403`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Repository scopes do not imply webhook authority

- **WHEN** a caller holds `forgejo:repo:read`, `forgejo:repo:write`,
  `forgejo:org:admin`, or `forgejo:approval:grant` without a webhook scope
- **THEN** the gateway SHALL deny the webhook operation before any Forgejo call.

#### Scenario: Scope provisioning is external

- **WHEN** the webhook scopes are not provisioned on the Keycloak client and in
  the Punch agent profile
- **THEN** the webhook tools SHALL remain hidden from scope-filtered
  `tools/list` and every call SHALL be denied
- **AND** the gateway SHALL NOT add an implicit or legacy fallback scope.

### Requirement: Webhook Risk Classes And Exact-Payload Approval

`list_webhooks` and `get_webhook` SHALL use risk class `secret` and require no
approval. `create_webhook` and `update_webhook` SHALL use `write_mutating`;
`delete_webhook` SHALL use `destructive`. Each of those three SHALL require a
single-use exact-payload approval granted by a different mapped principal.
`test_webhook` SHALL use `network_egress` and require no approval record.

#### Scenario: Read risk classification

- **WHEN** either read operation is listed in `/capabilities` or filtered
  generated coverage
- **THEN** it SHALL be classified `secret` with `approval_required: false`
- **AND** the redaction contract SHALL be the control that makes its response
  safe, because the upstream hook document is secret-bearing.

#### Scenario: Missing approval

- **WHEN** a write operation is called without `approval_id`
- **THEN** the gateway SHALL return an approval-required response
- **AND** SHALL NOT call Forgejo.

#### Scenario: Approval binding

- **WHEN** an approval is presented for `create_webhook`, `update_webhook`, or
  `delete_webhook`
- **THEN** the gateway SHALL require it to match the operation, the canonical
  target, the hook id where applicable, and every named payload field after
  canonicalization
- **AND** the binding SHALL use the effective normalized payload, including
  defaults such as `type: "forgejo"` and `content_type: "json"`
- **AND** the binding SHALL include `url`, `events`, `branch_filter`, `active`,
  `content_type`, and any `secret_ref` (create only) or
  `authorization_header_ref` as a reference, never a resolved value.

#### Scenario: Independent approver

- **WHEN** the approval record was created by the same mapped principal or
  mapped Forgejo login that executes the write
- **THEN** the gateway SHALL refuse the operation with a bounded approval error
- **AND** SHALL NOT consume the approval or call Forgejo.

#### Scenario: Approval use is single

- **WHEN** an approval has expired, been revoked, or was already consumed
- **THEN** the gateway SHALL reject the operation before any Forgejo mutation
- **AND** SHALL NOT mint or reuse a substitute approval.

#### Scenario: Canonical payload

- **WHEN** two requests name the same target, hook id, and fields with different
  JSON key order, whitespace, or duplicate-free event order
- **THEN** they SHALL produce the same approval payload hash
- **AND** an optional field absent from the approval payload SHALL NOT be added
  to the executed request.

#### Scenario: Dry run

- **WHEN** `create_webhook`, `update_webhook`, or `delete_webhook` is called
  with `dry_run: true`
- **THEN** the gateway SHALL return the parsed target, normalized payload, and
  `would_execute: false`
- **AND** SHALL NOT require an approval and SHALL NOT call Forgejo.

### Requirement: Guaranteed Webhook Redaction

Every webhook response SHALL be built from a closed allowlist of fields:
`id`, `resource_uri`, `type`, `url`, `content_type`, `events`, `active`,
`branch_filter`, `created_at`, and `updated_at`. The gateway SHALL never return
`config`, `config.secret`, `config.authorization_header`, `authorization_header`,
`metadata`, or any unlisted config key, and SHALL NOT return them masked,
truncated, hashed, or as a presence flag.

#### Scenario: List response with a secret-bearing hook

- **WHEN** Forgejo returns a hook whose document contains a secret, an
  authorization header, metadata, or extra config keys
- **THEN** every list item SHALL contain only the allowlisted fields
- **AND** the response SHALL contain no masked secret, no boolean that reveals
  whether a secret or header exists, and no unknown config key.

#### Scenario: Get response and readback

- **WHEN** `get_webhook`, a create readback, or an update readback returns a
  hook document
- **THEN** the gateway SHALL apply the same allowlist before serializing
- **AND** the resource URI SHALL be
  `forgejo://repository-webhook/{owner}/{repository}/{id}` for a repository hook
  and `forgejo://organization-webhook/{organization}/{id}` for an organization
  hook.

#### Scenario: Errors and logs

- **WHEN** validation, approval, transport, or Forgejo fails during a webhook
  operation
- **THEN** the error message, structured audit record, and application log
  SHALL omit secret values, authorization-header values, hook config objects,
  and the raw downstream body
- **AND** the error SHALL preserve the meaningful status class where safe.

#### Scenario: Unknown upstream fields

- **WHEN** a Forgejo response contains a field that is not in the allowlist
- **THEN** the gateway SHALL drop it instead of forwarding it raw
- **AND** SHALL NOT fail the read solely because of an extra field.

### Requirement: Webhook URL Egress Policy

`create_webhook` and `update_webhook` SHALL accept only `http` and `https` URLs
whose host and port match a deployment-configured allowlist, with default deny.
The gateway SHALL reject URL userinfo, fragments, control characters, and any
URL longer than 2048 bytes.

#### Scenario: Allowlisted destination

- **WHEN** the URL is `https://hooks.example.net/forgejo` and the allowlist
  contains `hooks.example.net` or `hooks.example.net:443`
- **THEN** the gateway SHALL accept the URL for create or update validation
- **AND** an allowlist entry without a port SHALL permit only the scheme default
  port (`443` for `https`, `80` for `http`), so a non-default port requires an
  explicit `host:port` entry.

#### Scenario: Destination not allowlisted

- **WHEN** the URL host or its non-default port is absent from the allowlist
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT call Forgejo and SHALL not consume an approval.

#### Scenario: Hostname resolution

- **WHEN** an allowlisted hostname resolves to a loopback, link-local, private,
  or metadata address and the allowlist entry does not explicitly name that
  address
- **THEN** the gateway SHALL reject the URL
- **AND** the deployment SHALL be responsible for pinning DNS and filtering
  egress, because Forgejo performs the actual delivery after validation.

#### Scenario: Explicitly permitted loopback or link-local destination

- **WHEN** the URL names `127.0.0.1`, `::1`, another loopback address, a
  link-local address, or a metadata address
- **THEN** the gateway SHALL reject it unless the allowlist contains that exact
  host and port as an explicit entry
- **AND** the default allowlist SHALL contain no such entry.

#### Scenario: Credentials and scheme

- **WHEN** the URL contains a `user:password@` component, a fragment, a
  `file:`, `gopher:`, `ftp:`, or other non-HTTP scheme, a credential-named query
  parameter such as `token`, `secret`, `password`, `key`, `signature`, or
  `access_token`, or CR/LF characters
- **THEN** the gateway SHALL return HTTP `400` before any Forgejo call.

#### Scenario: Update revalidates the destination

- **WHEN** `update_webhook` changes or repeats a URL
- **THEN** the gateway SHALL revalidate it against the current allowlist and
  address-class rules
- **AND** SHALL refuse a stored URL that is no longer permitted rather than
  leaving it usable through a write path.

### Requirement: Webhook Event, Type, And Branch Filter Validation

`create_webhook` SHALL accept only `type: "forgejo"`, `content_type` `json` or
`form` (default `json`), an explicit boolean `active`, one to fifty unique
allowlisted selector events, and an optional bounded `branch_filter`. Unknown
fields SHALL be rejected.

#### Scenario: Event selector allowlist

- **WHEN** `events` contains a value other than the pinned Forgejo `17.0.1`
  selector vocabulary (`create`, `delete`, `fork`, `push`, `issues`,
  `issue_assign`, `issue_label`, `issue_milestone`, `issue_comment`,
  `pull_request`, `pull_request_assign`, `pull_request_label`,
  `pull_request_milestone`, `pull_request_comment`, `pull_request_review`,
  `pull_request_sync`, `pull_request_review_request`, `wiki`, `repository`,
  `release`, `package`, `action_run_failure`, `action_run_success`,
  `workflow_run_blocked`, `workflow_run_cancelled`, `workflow_run_failure`,
  `workflow_run_running`, `workflow_run_skipped`, `workflow_run_success`,
  `workflow_run_waiting`, `workflow_job_blocked`, `workflow_job_cancelled`,
  `workflow_job_failure`, `workflow_job_running`, `workflow_job_skipped`,
  `workflow_job_success`, `workflow_job_waiting`)
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT call Forgejo.

#### Scenario: Output-only event names

- **WHEN** `events` contains `pull_request_review_approved`,
  `pull_request_review_rejected`, or `pull_request_review_comment`
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL explain that these are hook-document readback names, not
  Forgejo selectors: use `pull_request_review` for the approved and rejected
  reviews and `pull_request_comment` for the pull-request comment event.

#### Scenario: Event expansion

- **WHEN** the caller selects a group, review, or comment selector
- **THEN** the gateway SHALL compute the expected hook-document event set for
  readback from the pinned `17.0.1` mapping: `issues` also yields
  `issue_assign`, `issue_label`, `issue_milestone`, and `issue_comment`;
  `pull_request` also yields `pull_request_assign`, `pull_request_label`,
  `pull_request_milestone`, `pull_request_comment`,
  `pull_request_review_approved`, `pull_request_review_rejected`,
  `pull_request_review_comment`, `pull_request_sync`, and
  `pull_request_review_request`; `pull_request_review` yields
  `pull_request_review_approved` and `pull_request_review_rejected`;
  `pull_request_comment` also yields `pull_request_review_comment`
- **AND** every other selector maps to its own name.

#### Scenario: Duplicate and unbounded events

- **WHEN** `events` is absent, empty, duplicated, or larger than fifty entries
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT fall back to a Forgejo default such as push-only.

#### Scenario: Type and content type

- **WHEN** `type` is not `forgejo`, or `content_type` is not `json` or `form`
- **THEN** the gateway SHALL return HTTP `400`
- **AND** SHALL NOT create or update the hook.

#### Scenario: Branch filter

- **WHEN** `branch_filter` is longer than 255 UTF-8 bytes, contains NUL or a
  control character, or does not compile with the pinned Forgejo glob engine
- **THEN** the gateway SHALL return HTTP `400`
- **AND** an empty string SHALL be the only way to clear an existing filter.

#### Scenario: Unknown fields

- **WHEN** a create or update payload names a field outside the reviewed
  operation body
- **THEN** the gateway SHALL reject the whole request
- **AND** SHALL NOT forward or ignore the field.

#### Scenario: Update requires the full mutable state

- **WHEN** `update_webhook` omits `events` or `branch_filter`
- **THEN** the gateway SHALL return HTTP `400` because the pinned Forgejo edit
  route resets omitted events to push-only and clears an omitted branch filter
- **AND** SHALL NOT perform a partial update that silently changes either field.

### Requirement: Webhook Secret References

Create SHALL accept `secret_ref` for the hook secret. Create and update SHALL
accept `authorization_header_ref`. A reference SHALL use `env:NAME` with an
ASCII letter, digit, and underscore name, or `file:NAME` naming one entry in the
configured secret directory. Raw values and unknown reference schemes SHALL be
rejected.

#### Scenario: Reference-only input

- **WHEN** `create_webhook` supplies `secret_ref: "env:FORGEJO_HOOK_SECRET"`
- **THEN** the gateway SHALL resolve the value server-side at execution time
- **AND** SHALL bind only the reference string into the approval payload
- **AND** SHALL send the resolved value to Forgejo without returning, logging,
  auditing, or hashing it.

#### Scenario: Reference grammar

- **WHEN** a reference is supplied
- **THEN** `env:` SHALL be followed by one to 128 ASCII letters, digits, or
  underscores
- **AND** `file:` SHALL be followed by one to 128 ASCII letters, digits, dots,
  underscores, or hyphens naming one entry in the configured secret directory,
  with no path separator and no `..` component
- **AND** any other form SHALL return HTTP `400` before any Forgejo call.

#### Scenario: Raw secret rejected

- **WHEN** a payload contains `secret`, `authorization_header`, or a value-like
  field instead of a reference
- **THEN** the gateway SHALL reject the request as an unknown field
- **AND** SHALL NOT call Forgejo.

#### Scenario: Missing or empty referenced value

- **WHEN** the referenced environment variable or file is absent, empty, or
  unreadable
- **THEN** the gateway SHALL verify the approval before resolving the reference,
  so an unapproved caller cannot probe the secret store
- **AND** it SHALL return a bounded error that names neither the value nor the
  secret store contents
- **AND** SHALL NOT call Forgejo and SHALL NOT consume the approval.

#### Scenario: Secret rotation

- **WHEN** `update_webhook` supplies `secret_ref`
- **THEN** the gateway SHALL reject it with HTTP `400` explaining that the
  pinned Forgejo `17.0.1` PATCH route ignores `config.secret`
- **AND** rotation SHALL require a separate approved delete followed by a
  separate approved create.

#### Scenario: Authorization header preservation

- **WHEN** `update_webhook` omits `authorization_header_ref` and does not
  request a clear
- **THEN** the gateway SHALL preserve the existing header by resending the
  current value internally, because the pinned PATCH clears an omitted header
- **AND** SHALL expose a separate explicit clear flag instead of overloading an
  absent reference.

#### Scenario: Authorization header bounds

- **WHEN** the resolved authorization header is empty, longer than 8192 bytes,
  or contains CR or LF
- **THEN** the gateway SHALL reject the operation before any Forgejo call
- **AND** SHALL never include the value in the error.

### Requirement: Webhook Mutation Readback And Failure Honesty

Every webhook mutation SHALL verify its result against Forgejo before reporting
success. A safe-field mismatch SHALL be reported as a bounded mismatch error,
not as success.

#### Scenario: Create readback

- **WHEN** `create_webhook` succeeds upstream
- **THEN** the gateway SHALL read the created hook back by id
- **AND** SHALL verify `type`, `url`, `content_type`, `active`, `branch_filter`,
  and the expanded event set
- **AND** a mismatch SHALL return an error naming the mismatched field without
  claiming creation success.

#### Scenario: Update readback

- **WHEN** `update_webhook` succeeds upstream
- **THEN** the gateway SHALL read the hook back and verify every named mutable
  field under the same expansion rules
- **AND** SHALL NOT treat the absent secret in the redacted readback as a
  mismatch, because the upstream document does not prove the stored value.

#### Scenario: Delete verification

- **WHEN** `delete_webhook` is called for an existing repository or organization
  hook
- **THEN** after verifying the approval, the gateway SHALL read the hook before
  any delete call to prove existence and obtain the canonical URL for audit
- **AND** after a `204` delete it SHALL read the hook again and require a `404`
  before reporting success
- **AND** a `404` from the pre-read SHALL be reported as success with
  `already_absent: true`, with the approval verified but not consumed and no
  delete call made.

#### Scenario: Test delivery

- **WHEN** `test_webhook` is called for a repository hook
- **THEN** the gateway SHALL send exactly one Forgejo test request for the
  stored hook after revalidating its URL against the current allowlist
- **AND** SHALL NOT accept caller payload, URL, events, or an organization target
- **AND** SHALL report the upstream status without claiming delivery success.

#### Scenario: Downstream failure

- **WHEN** Forgejo rejects or cannot complete a webhook call
- **THEN** the gateway SHALL return a bounded error with the useful status class
- **AND** SHALL NOT return partial success, a raw upstream body, or a secret.

### Requirement: Webhook Audit, Rate Limiting, And Test Bounding

Webhook operations SHALL record structured audit events. Writes SHALL include
the operation, canonical target, hook id where applicable, canonical URL,
approval id, decision, and outcome; tests SHALL be rate-limited per hook.

#### Scenario: Successful write audit

- **WHEN** a create, update, or delete completes
- **THEN** the audit record SHALL contain the operation, target kind, canonical
  target, hook id, canonical URL, approval id, decision, outcome, and Forgejo
  status
- **AND** SHALL contain no secret value, authorization-header value, hook config
  object, or raw response body.

#### Scenario: Denied and limited calls

- **WHEN** a webhook call is denied by scope, approval, URL, or rate limit
- **THEN** the gateway SHALL record the denial without a Forgejo mutation
- **AND** a rate-limited call SHALL return `429` with retry guidance.

#### Scenario: Test delivery bounding

- **WHEN** `test_webhook` is called more than the configured per-hook allowance
  within its window
- **THEN** the gateway SHALL return `429`
- **AND** SHALL NOT send another delivery.

#### Scenario: No organization test route

- **WHEN** `test_webhook` receives an organization target
- **THEN** the gateway SHALL return HTTP `400` before any Forgejo call because
  the pinned contract has no organization test endpoint.

### Requirement: Webhook Verification Contract For B Through D

The implementation SHALL carry automated tests that prove the redaction,
approval, egress, secret, and readback contracts before any webhook write is
enabled in a deployment.

#### Scenario: Redaction fixture

- **WHEN** the fixture returns a hook with a secret, an authorization header,
  metadata, and unknown config keys
- **THEN** assertions SHALL prove the values are absent from the response, the
  audit record, the error path, and the application log.

#### Scenario: Negative mutation matrix

- **WHEN** approval, URL, event, branch-filter, secret-reference, and unknown
  field matrices are exercised
- **THEN** every negative case SHALL prove no Forgejo mutation was attempted.

#### Scenario: Live read acceptance

- **WHEN** the candidate reads a `17.0.1` hook that has a configured secret
- **THEN** the returned JSON, audit record, and logs SHALL contain no secret
  value or authorization-header value.

#### Scenario: End-to-end acceptance

- **WHEN** the D acceptance runs against a scratch repository and a disposable
  receiver
- **THEN** a real signed delivery, the `list_webhooks` redaction, `test_webhook`,
  the delete `404`, and all negative cases SHALL be observed on the exact head
  that is built.
