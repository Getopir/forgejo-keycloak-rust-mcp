# Projects API Contract Proposal

Status: review proposal, no implementation. Part of the gateway issue
`forgejo-keycloak-rust-mcp#83` (Projects A). This document records the
verified pinned-backend contract, the semantic model, the still-unmet issue
gates, and two reviewable paths forward. Neither path is assumed available,
approved, or implemented.

## Verified pinned-backend contract

Backend pin: `deploy/forgejo-mode-cas/source.lock.json` locks Forgejo
`17.0.1` (Codeberg `v17.0.1` archive, SHA-256
`1fd4d883b90d3c5ee273943eec4f2484ea6a70dcc53ba0e25e6334d15028c426`).
The `16.0.0` pin is retained. Current main at capture time:
`8b36ad09ccf479470005b18492a183322f03292f`.

| Source | Blob | Size | Paths | project/board/column/card |
| --- | --- | --- | --- | --- |
| `vendor/forgejo-api/forgejo-17.0.1-swagger.v1.json` | `2f468fb36f275c5155a7fe77672eb7da16922258` | 868952 B | 331 | none (case-insensitive) |
| `vendor/forgejo-api/forgejo-16.0.0-swagger.v1.json` | `ef1a4ef1d81ba57698233e787f301d8433410f1e` | 853803 B | 326 | none (case-insensitive) |

Correction to the earlier 331/331 statement: the `16.0.0` swagger has **326**
paths, not 331. Classification is unchanged.

Scope of the conclusion: there is **no documented public v1 project API in
these pinned contracts**. This is not evidence that the web/native feature is
absent (the Forgejo web UI has repository projects), nor that no future
release documents one, nor that a reviewed backend extension could not add
one. No live API probe, authentication probe, or code change was performed
for this document.

## Semantic model

The following distinctions follow the real Forgejo data model as used by its
web UI, not GitHub Projects assumptions:

- **Repository project**: a project board owned by one repository. First
  delivery scope per #83; org/user projects are out of scope.
- **Project**: the board container with title, description and state.
- **Column** (board column): an ordered lane inside one project.
- **Item / card**: a link from a project column to a repository issue (by
  internal issue ID, not display number). First version links only the
  owning repository's own issues.
- Distinct identifiers that must not be conflated: issue display number,
  internal issue ID, project ID, column ID, item ID. Target forms in the
  gateway must be typed so a project ID cannot be read as an issue number
  and vice versa.

## Unmet gates

The `[x]` rows copied into the issue bodies are requirements, not
acceptance proof. Nothing below is claimed complete.

- #83: contract matrix with source/version and classification (this
  document plus the prior bridge matrix); typed read operations;
  path-encoding, cross-repo-ID, ACL/scope/mapping, pagination, empty,
  large-response and unsupported-backend tests; `/capabilities`/MCP-schema
  agreement; documentation updates.
- #84: curated create/update with verified readback, least-privilege
  scope/risk/approval, idempotent create/recovery, stale-write protection.
  Blocked on the same missing backend contract.
- #85: columns, cards, move/remove with readback, idempotent add, batch
  partial outcomes, canary. Blocked on #83 and #84.

## Path A — await and re-pin a verified upstream public API

Wait for a Forgejo release whose public v1 Swagger documents project
endpoints, then run the repository's documented vendored-API generation and
classification flow for a new pin.

- Advantages: zero backend divergence; policy/coverage machinery applies
  unchanged; cleanest audit story.
- Costs: unbounded calendar wait; release contents unverified at this pin
  (explicitly UNVERIFIED, not absent); re-pin review burden later.
- Gates before any write admission: new pin accepted through the documented
  generation flow; contract matrix re-derived; typed reads implemented and
  reviewed per #83.

## Path B — reviewed backend read API in the maintained Go adapter

Feasibility of adding a separately reviewed, documented, versioned,
authenticated public repository-project **read** API to the existing
`deploy/forgejo-mode-cas` overlay workflow, which already:

- patches hash-pinned Forgejo Go source listed in `source.lock.json`
  (`routers/api/v1/api.go` for route registration, `models/db/list.go` and
  `routers/api/v1/utils/page.go` for pagination), gated by `prepare.py`
  digest verification and `verify.py` corruption rejection;
- runs Go regression tests inside the image build before compiling the
  server, with the unprivileged `forgejo-build` identity;
- advertises support through a unique capability header
  (`X-Forgejo-Diffpatch-CAS: commit-sha-v1`) so the gateway fails closed on
  a stock backend;
- records source archive digest, adapter input hashes and image digest for
  every build, and promotes only through isolated acceptance with rollback.

A project-read route would follow the same shape: Forgejo-native
authorization (user token scopes, access reducers, repository unit checks)
and native models/services — no direct database access, no HTML scraping,
no cookies/CSRF, no hidden routes, no generic HTTP forwarder. Unpatched
images must return 404 for the new route. Nothing here asserts that any
specific route exists today; only the overlay mechanism above is observed
fact.

- Advantages: unblocks #83 reads on the maintained backend without waiting
  for upstream; reuses reviewed provenance, build gates and promotion.
- Costs: backend divergence to review and carry; upstream API may later
  supersede it; feature negotiation and rollback must be designed up front.
- Version/feature negotiation: gateway reads the backend-reported build
  version and the capability header; absent header means reads report
  `unsupported`, never fallback to scraping.
- Binding and authorization, server-side: every read validates
  repository→project→column→item binding inside the backend; cross-repo
  project IDs, foreign org/user projects, and missing scopes fail with the
  same not-found/forbidden posture Forgejo uses for private objects.
- Bounds: server-capped limit with normalized pagination (reusing the
  existing `FindAndCount` page guard), stable cursor, bounded bodies with
  explicit truncation markers, honest `unsupported`/`forbidden`/`not_found`.
- Audit: reads logged redaction-safe with mapped principal; negative tests
  cover private repository, wrong repo/project, missing scope/mapping,
  empty result, pagination edge cases, and a stock unpatched backend.
- Rollout/rollback: strict mode off until isolated acceptance passes;
  typed source → build → image digest → running process receipt verified
  before the gateway enables the capability; rollback restores the previous
  reviewed image.
- Future write scope for later admission: none in this proposal. Any
  create/update/delete of projects, columns or cards (#84/#85) requires a
  separate reviewed write design with exact-payload approval gates.

## Recommendation

Path B is the only path with a bounded calendar, but it is heavier to
review and carry. Path A is cleaner but unbounded. Decide by review, not by
default: this proposal requires independent review (SA6) before any API
write admission, and Path B additionally requires a full overlay design
review before implementation starts.

## What this document is not

Not an implementation, not an approval, not a claim that either path is
already available, and not a change to any public behavior. The Research ↔
Plan project setup in `Rawholding/Punch-plugins#137` remains HOLD.
