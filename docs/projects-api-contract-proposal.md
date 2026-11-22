# Projects API Contract Proposal

Status: review proposal, no implementation. Part of the gateway issue
`forgejo-keycloak-rust-mcp#83` (Projects A). This document records the
verified pinned-backend contract, the semantic model, the still-unmet issue
gates, and two reviewable paths forward. Neither path is assumed available,
approved, or implemented. Re-measured 2026-11-21: the project API exists only
on the unreleased Forgejo v18.0.0 line, so no project operation can be
implemented against the current stable pin.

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
for the original capture; the authenticated 404 probes under
"Upstream release gate" were performed 2026-11-21.

## Semantic model

The following distinctions are a **proposed** semantic model for the gateway
contract, following the repository-project concepts used by the Forgejo web
UI rather than GitHub Projects assumptions. They are **proposed to be
verified against the pinned native Forgejo source (web routes and models)
before implementation** and are not asserted as observed fact; the only
observed fact here is the absence of project endpoints in the pinned v1
Swagger documented above.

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
  document plus the prior bridge matrix, `Rawholding/Punch#1173` comment
  26487, unit `mcp-project83-backend-contract-r38`, including the
  CEO-confirmed 326-path correction for the `16.0.0` swagger in comment
  26516); typed read operations;
  path-encoding, cross-repo-ID, ACL/scope/mapping, pagination, empty,
  large-response and unsupported-backend tests; `/capabilities`/MCP-schema
  agreement; documentation updates.
- #84: curated create/update with verified readback, least-privilege
  scope/risk/approval, idempotent create/recovery, stale-write protection.
  Blocked on the same missing backend contract.
- #85: columns, cards, move/remove with readback, idempotent add, batch
  partial outcomes, canary. Blocked on #83 and #84.

## Upstream release gate — measured 2026-11-21

The pinned contract is still the only contract the gateway can implement
against, so the blocking question is whether a **stable** Forgejo release
documents and serves the project API. Measured today:

- Running backend: `17.0.1+punchcas2.gitea-1.22.0`. Authenticated
  `GET /api/v1/repos/Rawholding/forgejo-keycloak-rust-mcp/projects` and
  `GET /api/v1/orgs/Rawholding/projects` both return
  `404 Not Found: 404 page not found`. The build has no project routes; this
  is not an authorization result.
- The pinned `17.0.1` Swagger has 331 paths and **zero** project paths
  (SHA-256
  `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`).
- Upstream `codeberg.org/forgejo/forgejo` pull request 14723 ("Feat: Add
  Endpoints for /projects/{project_id}") merged into the `forgejo` branch on
  2026-11-04 as commit `9ae95908e62f9eb44a0f01dc36dfdfa512114997`, milestone
  **Forgejo v18.0.0**. The upstream `forgejo` branch Swagger now documents six
  project paths: `/repos/{username}/{reponame}/projects`,
  `/repos/{username}/{reponame}/projects/{project_id}`,
  `/orgs/{org}/projects`, `/orgs/{org}/projects/{project_id}`,
  `/users/{username}/projects`, `/users/{username}/projects/{project_id}`.
- The latest stable release is `v17.0.2` (published 2026-11-18). Its
  `templates/swagger/v1_json.tmpl` has 331 paths and **zero** project paths,
  and its release notes contain no project-API entry. The only
  `v18.0.0-dev` tag is a development marker from 2026-09-24 (commit
  `7eea67de`, before the merge) and also has zero project paths.

Command evidence (no credential value is printed):

```sh
# Authenticated probe with the same mapped identity used by the gateway tests
GET /api/v1/version
# {"version":"17.0.1+punchcas2.gitea-1.22.0"}
GET /api/v1/repos/Rawholding/forgejo-keycloak-rust-mcp/projects
# 404 Not Found: 404 page not found
GET /api/v1/orgs/Rawholding/projects
# 404 Not Found: 404 page not found
curl -sL "https://codeberg.org/api/v1/repos/forgejo/forgejo/pulls/14723" \
  | jq '{merged,merged_at,milestone:.milestone.title,merge_commit_sha}'
# {"merged":true,"merged_at":"2026-11-04T16:38:12+01:00",
#  "milestone":"Forgejo v18.0.0",
#  "merge_commit_sha":"9ae95908e62f9eb44a0f01dc36dfdfa512114997"}
```

Consequence: no stable release tag contains `9ae95908` yet. The vendored-pin
refresh rule in `vendor/forgejo-api/README.md` resolves a **release tag**, and
the gateway's generated coverage only reaches endpoints present in that pin.
Implementing project reads before the re-pin would add an executable tool
outside the pinned, reviewed catalog and break the repository's coverage rule.
The remaining work on #83 is therefore gated on the release, not on an open
design question.

## Path A — await and re-pin a verified upstream public API

Wait for a Forgejo release whose public v1 Swagger documents project
endpoints, then run the repository's documented vendored-API generation and
classification flow for a new pin.

- Advantages: zero backend divergence; policy/coverage machinery applies
  unchanged; cleanest audit story.
- Costs: the upstream target is now identifiable (the first stable release
  containing `9ae95908`, milestone v18.0.0) but it is unreleased and has no
  published date; the stale `v18.0.0-dev` tag cannot be used as a pin. Re-pin
  review burden later.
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
- advertises diffpatch-CAS support through a unique capability header
  (`X-Forgejo-Diffpatch-CAS: commit-sha-v1`) so the gateway fails closed on
  a stock backend; this header advertises the CAS overlay only and is
  unrelated to any future project-read capability;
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
- Version/feature negotiation: project-read capability negotiation MUST be
  distinct from `X-Forgejo-Diffpatch-CAS` — that header advertises the CAS
  overlay only, never project support. A separate project-read capability
  contract (a dedicated capability header and/or an explicit project-support
  build-version marker) is to be defined and reviewed before any
  implementation; no such header or route exists today, and none is claimed.
  A backend that is CAS-capable, or a rolled-back CAS image without the
  project-read route, reports `unsupported`: the gateway must never enable
  project reads from the CAS header, and must never interpret a 404 as proof
  of or against project support. Absent project capability means reads
  report `unsupported`, never fallback to scraping.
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

## Implementation plan once the gate clears

Sequence measured against `main` at
`a1808c9386923d5546ba25923b8edfa208911e42` (the PR #89 merge) and the current
source layout. Nothing here is started or approved by this document.

1. **Re-pin the backend contract (#93).** Update
   `deploy/forgejo-mode-cas/source.lock.json`, both `vendor/forgejo-api/`
   copies and `vendor/forgejo-api/README.md` for the chosen release tag;
   render `templates/swagger/v1_json.tmpl`; run
   `python3 tools/generate_forgejo_api_catalog.py`; review the added project
   paths and any unrelated classification churn before merging.
2. **Policy registry.** Add `list_repository_projects` and
   `get_repository_project` to `OperationRegistry::current()` in
   `crates/policy/src/lib.rs` with an explicit least-privilege read scope and
   `RiskClass::ReadPrivate`; map the two GET project paths in
   `classify_endpoint`; update the hardcoded contract test
   `forgejo_17_contract_covers_every_existing_semantic_operation` to the new
   pin. Do not reuse the CAS capability header for project support.
3. **Client.** Add typed response structs and
   `ForgejoClient::list_repository_projects` / `repository_project` in
   `crates/forgejo-mcpd/src/forgejo.rs`. Bound the list with the existing
   `FindAndCount` page guard, keep a stable cursor, and normalize a 404 to an
   explicit `unsupported` result — never to an empty list.
4. **MCP surface.** Register both tools in `mcp_operation_input_schema` and
   the dispatch match in `crates/forgejo-mcpd/src/main.rs`, with typed
   `owner/repo` plus positive project-id targets, stable resource URIs
   (`forgejo://project/{owner}/{repo}/{id}`), bounded bodies and explicit
   truncation. `/capabilities` gains a project marker driven by a real probe,
   separate from `X-Forgejo-Diffpatch-CAS`; a stock 17.x backend reports
   `unsupported`.
5. **Tests.** Target parsing that cannot confuse a project id with an issue
   number, path encoding, empty result, pagination cap, 404 → `unsupported`,
   forbidden/private repository, cross-repo project id, large-response
   truncation, missing scope/mapping, and `/capabilities` plus
   scope-filtered `tools/list` agreement. Regenerate the coverage report.
6. **Docs and gates.** Update `docs/mcp-functions.md`, `docs/features.md`,
   the matching `docs/wiki` pages and any release note; run
   `cargo fmt --check`, `cargo check --workspace`,
   `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace` and `reuse lint`; request independent review at
   the exact head.
7. **#84/#85.** They stay blocked until #83 reads land and the pinned backend
   is promoted; no create/update or column/card code is in scope here.

## Recommendation

Path A is the compliant route and now has a named upstream target: the first
stable release that contains `9ae95908` (milestone v18.0.0). It cannot start
before that release and its reviewed re-pin. Path B is the only route that
could shorten the calendar, but it requires owner authorization for a reviewed
`17.0.x` backport plus a full overlay design review, and it carries permanent
backend divergence. The decision the owner needs to make is therefore: wait for
the v18.0.0 stable release, or authorize the Path B backport. Whichever is
chosen, independent review (SA6) and the documented release gates still apply
before any implementation is admitted.

## What this document is not

Not an implementation, not an approval, not a claim that either path is
already available, and not a change to any public behavior. This proposal
does not authorize, start, or deliver the Research ↔ Plan project setup;
that separate delivery (`Rawholding/Punch-plugins#137`–`#143`) has its own
owner start instruction (`Rawholding/Punch-plugins#144`), its own owners,
and its own acceptance, outside this document.
