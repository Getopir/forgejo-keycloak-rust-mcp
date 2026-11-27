# Forgejo 17.0.1 API Coverage Review

Source: public Forgejo tag `v17.0.1`, commit
`363f3dc30beef902b187af5a5244ff7af44901e6`, using only the MIT-licensed
`templates/swagger/v1_json.tmpl` metadata. The UTF-8 template is rendered with
version `17.0.1` and an empty application sub-URL. Root and policy-crate pins
have SHA-256 `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`.
The previous 16.0.0 pin is preserved.

The catalog has 512 operations, six more than 16.0.0, with none removed. Every
previous semantic method/path and operation ID is unchanged. Existing semantic
request parameters retain type, format, required flag and schema. The job-log
endpoint adds four optional filters (`step`, `q`, `qi`, `format`); the gateway
does not expose them and retains the existing plaintext attempt request.
The 119 reachable DTO/response references lose no fields or existing field
types. Existing operation authorization remains covered by the policy and
authenticated dispatcher tests. Nine runner endpoints that already existed in
`16.0.0` are now reviewed semantic overlays for `list_action_runners`,
`get_action_runner_registration_token`, and `delete_action_runner`; they add no
new routes.

| Added method | Path | Operation ID | Exposure |
| --- | --- | --- | --- |
| GET | `/repos/{owner}/{repo}/actions/jobs/{job_id}` | `repoGetActionJob` | disabled |
| POST | `/repos/{owner}/{repo}/actions/jobs/{job_id}/rerun` | `repoRerunActionJob` | `rerun_failed_action_job` |
| POST | `/repos/{owner}/{repo}/actions/runs/{run_id}/rerun` | `RerunActionRun` | `rerun_action_run` |
| DELETE | `/repos/{owner}/{repo}/issues/{index}/lock` | `unlockIssue` | disabled |
| PUT | `/repos/{owner}/{repo}/issues/{index}/lock` | `lockIssue` | disabled |
| GET | `/user/actions/secrets` | `userListActionsSecrets` | disabled |

Release 4.10.0 adds a semantic overlay on the existing
`POST /repos/{owner}/{repo}/pulls/{index}/update` endpoint
(`repoUpdatePullRequest`); it is an existing 16.0.0 route, so it is not one of
the added endpoints above. The overlay requires `forgejo:pr:merge` and
exact-payload approval and is limited to same-repository pull-request heads,
never the repository default branch. No new endpoint becomes reachable.

Release 4.15.0 adds a semantic overlay on the existing
`PUT /repos/{owner}/{repo}/collaborators/{collaborator}` endpoint
(`repoAddCollaborator`) under the org-admin scope with exact approval. The
route already exists in `16.0.0`, so no new endpoint becomes reachable. The
overlay was reachable from the operation registry before this review recorded
it; the generated report now lists it, so the report's semantic-overlay count
matches the catalog.

The 4.16.0 repository-milestone read tools add semantic overlays for the
existing `GET /repos/{owner}/{repo}/milestones` and
`GET /repos/{owner}/{repo}/milestones/{id}` routes under
`forgejo:issue:read`. Both routes were already present in `16.0.0` and remain
read-only.

Release 4.17.0 adds semantic overlays on the existing
`POST /repos/{owner}/{repo}/milestones`,
`PATCH /repos/{owner}/{repo}/milestones/{id}`, and
`DELETE /repos/{owner}/{repo}/milestones/{id}` routes under
`forgejo:issue:write`. Create is additive and audited without a second
principal; update and delete require an independent exact-payload approval,
and an in-use delete additionally requires `force: true`. The milestone-only
issue link adds a second reviewed operation, `update_issue_milestone`, to the
existing issue PATCH endpoint already used by `update_issue_state`; the
endpoint row therefore names both reviewed operations. All four routes were
already present in `16.0.0`; no new endpoint becomes reachable, and the
gateway exposes no generic milestone or issue edit.

The same-run and guarded failed-PR job rerun overlays use repository-write with
no additional approval. Failed-job retry requires explicit authorization for ALL
parent-run artifacts to be invalidated and dependent jobs to rerun. The declared API accepts finished runs and acknowledges with HTTP 204.
Version-aware discovery and fresh version preflight restrict this operation to
the reviewed stable 17.0.1 line and later 17.0.x patches. The API has no
conditional-rerun parameter; the gateway does not claim atomic compare-and-set
or cross-invocation idempotency. The other four additions remain metadata-only. See the [failed-job policy](../mcp-functions.md#failed-pr-job-rerun).
