# Review-scope canary plan (2026-11-18)

This plan validates the `forgejo:pr:review` release before any SA Keycloak
client or bundle submission path is changed. The CLI helper remains the only
review submission path until every row below passes.

## Preconditions

- Gateway release `4.11.0` is deployed to the canary instance only.
- One test Keycloak client has `forgejo:pr:review` and no
  `forgejo:pr:write`/`forgejo:approval:grant`.
- The mapped Forgejo identity has write access to the sandbox repository.
- One open sandbox pull request has a known exact head SHA.

## Readback

1. `GET /.well-known/oauth-protected-resource` advertises
   `forgejo:pr:review`.
2. `GET /capabilities` reports `submit_pull_request_review` with the new scope.
3. `tools/list` shows the review tool, its input schema requires `commit_id`,
   and `_meta/forgejo/reviewStateScopes` names `forgejo:pr:review` for
   `COMMENT`, `REQUEST_CHANGES`, and `APPROVED`.
4. The minted token's `scope` contains `forgejo:pr:review` and not the two
   legacy review scopes.

## Negative rows

| Request | Expected |
|---|---|
| `submit_pull_request_review` without `commit_id` | `400`, no Forgejo request |
| `submit_pull_request_review` with a 39-hex or non-hex `commit_id` | `400`, no Forgejo request |
| `APPROVED` with only the legacy `forgejo:pr:write` | `403`, `required_scope=forgejo:pr:review` |
| `create_approval` with `forgejo:pr:review` | `403` |
| `create_branch` / `create_pull_request` / `update_pull_request` / `delete_branch` / `request_reviewers` with `forgejo:pr:review` | `403` for each |
| `create_approval` / `merge_pull_request` / `update_branch_protection` / `delete_repository` with `forgejo:pr:review` | `403` for each |

## Positive rows

1. `COMMENT` at the exact head returns `200`, stored state `COMMENT`, exact
   `commit_id`, and a readable review.
2. `REQUEST_CHANGES` at the exact head returns `200`, stored state
   `REQUEST_CHANGES`, exact `commit_id`.
3. `APPROVED` at the exact head returns `200`, stored state `APPROVED`,
   `official=true`, `stale=false`, exact `commit_id`.
4. A response that would store `PENDING` is a failure; the gateway may use the
   submit endpoint once, but it may not report success before the state is
   final.
5. A review whose returned `commit_id` differs from the requested head is a
   failure.
6. The review response and readback expose the request id, mapped Forgejo
   login, stored state, and commit id. The audit record carries the request
   id, mapped login, tool, target, risk, and decision, but not the review
   state or commit id; state and commit id are verified from the review
   response/readback. No token or secret appears in either.

## Evidence and promotion

Record the `request_id`, review id, state, `commit_id`, `official`, and `stale`
for each positive row and paste them in `Rawholding/Punch#983`. Keep the CLI
submission path until every row passes. Only then may a separate change add
`forgejo:pr:review` to the SA Keycloak clients and switch `SA-Agents#21` from
the CLI to the gateway.

## Rollback

Stop the canary gateway or remove the test client's scope. No production SA
client or bundle path is changed by this plan, so the existing CLI submission
path remains available throughout.
