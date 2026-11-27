# Forgejo API Coverage

Generated from the pinned Forgejo Swagger document.

- Source version: `17.0.1`
- Pinned spec: `vendor/forgejo-api/forgejo-17.0.1-swagger.v1.json`
- SHA-256: `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`
- Refresh review: `docs/generated/forgejo-api-coverage-review-17.0.1.md`
- Total operations: `512`
- Semantic overlay operations: `75`
- Disabled metadata-only operations: `437`
- Approval-required operations: `274`
- Destructive operations: `75`
- Admin operations: `51`

## Policy

Generated coverage does not mean generic execution. Only endpoints with
`semantic_overlay` exposure are reachable through named MCP tools. Every other
endpoint remains disabled until it receives a reviewed semantic operation,
scope, risk class, output limit, and approval policy.

## Risk Counts

| Risk | Count |
| --- | ---: |
| `destructive` | 75 |
| `network_egress` | 6 |
| `read_private` | 218 |
| `secret` | 34 |
| `site_admin` | 51 |
| `write_additive` | 8 |
| `write_mutating` | 120 |

## Target Counts

| Target | Count |
| --- | ---: |
| `activity_pub` | 11 |
| `admin` | 51 |
| `issue` | 60 |
| `notification` | 7 |
| `organization` | 56 |
| `pull_request` | 26 |
| `release` | 13 |
| `repository` | 179 |
| `settings` | 5 |
| `unknown` | 28 |
| `user` | 76 |

## Semantic Overlay

| MCP operation | Method | Path | Forgejo operationId | Risk | Approval |
| --- | --- | --- | --- | --- | --- |
| `list_action_runners` | `GET` | `/admin/actions/runners` | `getAdminRunners` | `site_admin` | `no` |
| `get_action_runner_registration_token` | `GET` | `/admin/actions/runners/registration-token` | `adminGetRunnerRegistrationToken` | `site_admin` | `no` |
| `delete_action_runner` | `DELETE` | `/admin/actions/runners/{runner_id}` | `deleteAdminRunner` | `site_admin` | `yes` |
| `list_notifications` | `GET` | `/notifications` | `notifyGetList` | `read_private` | `no` |
| `list_action_runners` | `GET` | `/orgs/{org}/actions/runners` | `getOrgRunners` | `read_private` | `no` |
| `get_action_runner_registration_token` | `GET` | `/orgs/{org}/actions/runners/registration-token` | `orgGetRunnerRegistrationToken` | `secret` | `no` |
| `delete_action_runner` | `DELETE` | `/orgs/{org}/actions/runners/{runner_id}` | `deleteOrgRunner` | `destructive` | `yes` |
| `list_webhooks` | `GET` | `/orgs/{org}/hooks` | `orgListHooks` | `secret` | `no` |
| `create_webhook` | `POST` | `/orgs/{org}/hooks` | `orgCreateHook` | `write_mutating` | `yes` |
| `delete_webhook` | `DELETE` | `/orgs/{org}/hooks/{id}` | `orgDeleteHook` | `destructive` | `yes` |
| `get_webhook` | `GET` | `/orgs/{org}/hooks/{id}` | `orgGetHook` | `secret` | `no` |
| `update_webhook` | `PATCH` | `/orgs/{org}/hooks/{id}` | `orgEditHook` | `write_mutating` | `yes` |
| `create_organization_team` | `POST` | `/orgs/{org}/teams` | `orgCreateTeam` | `write_mutating` | `yes` |
| `delete_repository` | `DELETE` | `/repos/{owner}/{repo}` | `repoDelete` | `destructive` | `yes` |
| `list_repository_metadata` | `GET` | `/repos/{owner}/{repo}` | `repoGet` | `read_private` | `no` |
| `update_repository` | `PATCH` | `/repos/{owner}/{repo}` | `repoEdit` | `write_mutating` | `yes` |
| `download_action_artifact` | `GET` | `/repos/{owner}/{repo}/actions/artifacts/{artifact_id}` | `GetActionArtifact` | `read_private` | `no` |
| `download_action_artifact` | `GET` | `/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip` | `DownloadActionArtifact` | `read_private` | `no` |
| `get_action_job_logs` | `GET` | `/repos/{owner}/{repo}/actions/jobs/{job_id}/logs` | `repoGetActionJobLogs` | `read_private` | `no` |
| `rerun_failed_action_job` | `POST` | `/repos/{owner}/{repo}/actions/jobs/{job_id}/rerun` | `repoRerunActionJob` | `write_mutating` | `no` |
| `list_action_runners` | `GET` | `/repos/{owner}/{repo}/actions/runners` | `getRepoRunners` | `read_private` | `no` |
| `get_action_runner_registration_token` | `GET` | `/repos/{owner}/{repo}/actions/runners/registration-token` | `repoGetRunnerRegistrationToken` | `secret` | `no` |
| `delete_action_runner` | `DELETE` | `/repos/{owner}/{repo}/actions/runners/{runner_id}` | `deleteRepoRunner` | `destructive` | `yes` |
| `list_action_runs` | `GET` | `/repos/{owner}/{repo}/actions/runs` | `ListActionRuns` | `read_private` | `no` |
| `list_action_run_jobs` | `GET` | `/repos/{owner}/{repo}/actions/runs/{run_id}` | `ActionRun` | `read_private` | `no` |
| `list_action_run_artifacts` | `GET` | `/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts` | `ListActionRunArtifacts` | `read_private` | `no` |
| `list_action_run_jobs` | `GET` | `/repos/{owner}/{repo}/actions/runs/{run_id}/jobs` | `ListActionRunJobs` | `read_private` | `no` |
| `rerun_action_run` | `POST` | `/repos/{owner}/{repo}/actions/runs/{run_id}/rerun` | `RerunActionRun` | `write_mutating` | `no` |
| `dispatch_workflow` | `POST` | `/repos/{owner}/{repo}/actions/workflows/{workflowfilename}/dispatches` | `DispatchWorkflow` | `write_mutating` | `no` |
| `list_repository_assignees` | `GET` | `/repos/{owner}/{repo}/assignees` | `repoGetAssignees` | `read_private` | `no` |
| `update_branch_protection` | `POST` | `/repos/{owner}/{repo}/branch_protections` | `repoCreateBranchProtection` | `write_mutating` | `yes` |
| `update_branch_protection` | `PATCH` | `/repos/{owner}/{repo}/branch_protections/{name}` | `repoEditBranchProtection` | `write_mutating` | `yes` |
| `list_repository_branches` | `GET` | `/repos/{owner}/{repo}/branches` | `repoListBranches` | `read_private` | `no` |
| `create_branch` | `POST` | `/repos/{owner}/{repo}/branches` | `repoCreateBranch` | `write_mutating` | `yes` |
| `delete_branch` | `DELETE` | `/repos/{owner}/{repo}/branches/{branch}` | `repoDeleteBranch` | `destructive` | `yes` |
| `get_branch_status` | `GET` | `/repos/{owner}/{repo}/branches/{branch}` | `repoGetBranch` | `read_private` | `no` |
| `grant_repository_collaborator_access` | `PUT` | `/repos/{owner}/{repo}/collaborators/{collaborator}` | `repoAddCollaborator` | `write_mutating` | `yes` |
| `get_branch_status` | `GET` | `/repos/{owner}/{repo}/commits/{ref}/status` | `repoGetCombinedStatusByRef` | `read_private` | `no` |
| `commit_repository_files` | `POST` | `/repos/{owner}/{repo}/contents` | `repoChangeFiles` | `write_mutating` | `yes` |
| `get_repository_file` | `GET` | `/repos/{owner}/{repo}/contents/{filepath}` | `repoGetContents` | `read_private` | `no` |
| `create_repository_file` | `POST` | `/repos/{owner}/{repo}/contents/{filepath}` | `repoCreateFile` | `write_mutating` | `yes` |
| `update_repository_file` | `PUT` | `/repos/{owner}/{repo}/contents/{filepath}` | `repoUpdateFile` | `write_mutating` | `yes` |
| `list_webhooks` | `GET` | `/repos/{owner}/{repo}/hooks` | `repoListHooks` | `secret` | `no` |
| `create_webhook` | `POST` | `/repos/{owner}/{repo}/hooks` | `repoCreateHook` | `write_mutating` | `yes` |
| `delete_webhook` | `DELETE` | `/repos/{owner}/{repo}/hooks/{id}` | `repoDeleteHook` | `destructive` | `yes` |
| `get_webhook` | `GET` | `/repos/{owner}/{repo}/hooks/{id}` | `repoGetHook` | `secret` | `no` |
| `update_webhook` | `PATCH` | `/repos/{owner}/{repo}/hooks/{id}` | `repoEditHook` | `write_mutating` | `yes` |
| `test_webhook` | `POST` | `/repos/{owner}/{repo}/hooks/{id}/tests` | `repoTestHook` | `network_egress` | `no` |
| `list_repository_issues` | `GET` | `/repos/{owner}/{repo}/issues` | `issueListIssues` | `read_private` | `no` |
| `create_issue` | `POST` | `/repos/{owner}/{repo}/issues` | `issueCreateIssue` | `write_mutating` | `yes` |
| `update_issue_state` / `update_issue_milestone` | `PATCH` | `/repos/{owner}/{repo}/issues/{index}` | `issueEditIssue` | `write_mutating` | `yes` |
| `list_issue_comments` | `GET` | `/repos/{owner}/{repo}/issues/{index}/comments` | `issueGetComments` | `read_private` | `no` |
| `create_issue_comment` | `POST` | `/repos/{owner}/{repo}/issues/{index}/comments` | `issueCreateComment` | `write_additive` | `no` |
| `list_repository_milestones` | `GET` | `/repos/{owner}/{repo}/milestones` | `issueGetMilestonesList` | `read_private` | `no` |
| `create_repository_milestone` | `POST` | `/repos/{owner}/{repo}/milestones` | `issueCreateMilestone` | `write_additive` | `no` |
| `delete_repository_milestone` | `DELETE` | `/repos/{owner}/{repo}/milestones/{id}` | `issueDeleteMilestone` | `destructive` | `yes` |
| `get_repository_milestone` | `GET` | `/repos/{owner}/{repo}/milestones/{id}` | `issueGetMilestone` | `read_private` | `no` |
| `update_repository_milestone` | `PATCH` | `/repos/{owner}/{repo}/milestones/{id}` | `issueEditMilestone` | `write_mutating` | `yes` |
| `list_pull_requests` | `GET` | `/repos/{owner}/{repo}/pulls` | `repoListPullRequests` | `read_private` | `no` |
| `create_pull_request` | `POST` | `/repos/{owner}/{repo}/pulls` | `repoCreatePullRequest` | `write_mutating` | `yes` |
| `update_pull_request` | `PATCH` | `/repos/{owner}/{repo}/pulls/{index}` | `repoEditPullRequest` | `write_mutating` | `yes` |
| `get_pull_request_diff` | `GET` | `/repos/{owner}/{repo}/pulls/{index}.{diffType}` | `repoDownloadPullDiffOrPatch` | `read_private` | `no` |
| `merge_pull_request` | `POST` | `/repos/{owner}/{repo}/pulls/{index}/merge` | `repoMergePullRequest` | `write_mutating` | `yes` |
| `request_reviewers` | `POST` | `/repos/{owner}/{repo}/pulls/{index}/requested_reviewers` | `repoCreatePullReviewRequests` | `write_mutating` | `yes` |
| `list_pull_request_reviews` | `GET` | `/repos/{owner}/{repo}/pulls/{index}/reviews` | `repoListPullReviews` | `read_private` | `no` |
| `submit_pull_request_review` | `POST` | `/repos/{owner}/{repo}/pulls/{index}/reviews` | `repoCreatePullReview` | `write_mutating` | `yes` |
| `submit_pull_request_review` | `POST` | `/repos/{owner}/{repo}/pulls/{index}/reviews/{id}` | `repoSubmitPullReview` | `write_mutating` | `yes` |
| `update_pull_request_branch` | `POST` | `/repos/{owner}/{repo}/pulls/{index}/update` | `repoUpdatePullRequest` | `write_mutating` | `yes` |
| `list_releases` | `GET` | `/repos/{owner}/{repo}/releases` | `repoListReleases` | `read_private` | `no` |
| `create_release` | `POST` | `/repos/{owner}/{repo}/releases` | `repoCreateRelease` | `write_mutating` | `yes` |
| `upload_release_asset` | `POST` | `/repos/{owner}/{repo}/releases/{id}/assets` | `repoCreateReleaseAttachment` | `write_mutating` | `yes` |
| `create_wiki_page` | `POST` | `/repos/{owner}/{repo}/wiki/new` | `repoCreateWikiPage` | `write_mutating` | `yes` |
| `get_wiki_page` | `GET` | `/repos/{owner}/{repo}/wiki/page/{pageName}` | `repoGetWikiPage` | `read_private` | `no` |
| `update_wiki_page` | `PATCH` | `/repos/{owner}/{repo}/wiki/page/{pageName}` | `repoEditWikiPage` | `write_mutating` | `yes` |
| `list_wiki_pages` | `GET` | `/repos/{owner}/{repo}/wiki/pages` | `repoGetWikiPages` | `read_private` | `no` |

## Disabled Destructive/Admin Examples

| Method | Path | operationId | Risk | Target |
| --- | --- | --- | --- | --- |
| `GET` | `/admin/actions/runners` | `getAdminRunners` | `site_admin` | `admin` |
| `POST` | `/admin/actions/runners` | `registerAdminRunner` | `site_admin` | `admin` |
| `GET` | `/admin/actions/runners/jobs` | `adminGetActionRunJobs` | `site_admin` | `admin` |
| `GET` | `/admin/actions/runners/registration-token` | `adminGetRunnerRegistrationToken` | `site_admin` | `admin` |
| `DELETE` | `/admin/actions/runners/{runner_id}` | `deleteAdminRunner` | `site_admin` | `admin` |
| `GET` | `/admin/actions/runners/{runner_id}` | `getAdminRunner` | `site_admin` | `admin` |
| `GET` | `/admin/cron` | `adminCronList` | `site_admin` | `admin` |
| `POST` | `/admin/cron/{task}` | `adminCronRun` | `site_admin` | `admin` |
| `GET` | `/admin/emails` | `adminGetAllEmails` | `site_admin` | `admin` |
| `GET` | `/admin/emails/search` | `adminSearchEmails` | `site_admin` | `admin` |
| `GET` | `/admin/hooks` | `adminListHooks` | `site_admin` | `admin` |
| `POST` | `/admin/hooks` | `adminCreateHook` | `site_admin` | `admin` |
| `DELETE` | `/admin/hooks/{id}` | `adminDeleteHook` | `site_admin` | `admin` |
| `GET` | `/admin/hooks/{id}` | `adminGetHook` | `site_admin` | `admin` |
| `PATCH` | `/admin/hooks/{id}` | `adminEditHook` | `site_admin` | `admin` |
| `GET` | `/admin/orgs` | `adminGetAllOrgs` | `site_admin` | `admin` |
| `GET` | `/admin/quota/groups` | `adminListQuotaGroups` | `site_admin` | `admin` |
| `POST` | `/admin/quota/groups` | `adminCreateQuotaGroup` | `site_admin` | `admin` |
| `DELETE` | `/admin/quota/groups/{quotagroup}` | `adminDeleteQuotaGroup` | `site_admin` | `admin` |
| `GET` | `/admin/quota/groups/{quotagroup}` | `adminGetQuotaGroup` | `site_admin` | `admin` |
| `DELETE` | `/admin/quota/groups/{quotagroup}/rules/{quotarule}` | `adminRemoveRuleFromQuotaGroup` | `site_admin` | `admin` |
| `PUT` | `/admin/quota/groups/{quotagroup}/rules/{quotarule}` | `adminAddRuleToQuotaGroup` | `site_admin` | `admin` |
| `GET` | `/admin/quota/groups/{quotagroup}/users` | `adminListUsersInQuotaGroup` | `site_admin` | `admin` |
| `DELETE` | `/admin/quota/groups/{quotagroup}/users/{username}` | `adminRemoveUserFromQuotaGroup` | `site_admin` | `admin` |
| `PUT` | `/admin/quota/groups/{quotagroup}/users/{username}` | `adminAddUserToQuotaGroup` | `site_admin` | `admin` |
| `GET` | `/admin/quota/rules` | `adminListQuotaRules` | `site_admin` | `admin` |
| `POST` | `/admin/quota/rules` | `adminCreateQuotaRule` | `site_admin` | `admin` |
| `DELETE` | `/admin/quota/rules/{quotarule}` | `adminDeleteQuotaRule` | `site_admin` | `admin` |
| `GET` | `/admin/quota/rules/{quotarule}` | `adminGetQuotaRule` | `site_admin` | `admin` |
| `PATCH` | `/admin/quota/rules/{quotarule}` | `adminEditQuotaRule` | `site_admin` | `admin` |
| `GET` | `/admin/runners/jobs` | `adminSearchRunJobs` | `site_admin` | `admin` |
| `GET` | `/admin/runners/registration-token` | `adminGetRegistrationToken` | `site_admin` | `admin` |
| `GET` | `/admin/unadopted` | `adminUnadoptedList` | `site_admin` | `admin` |
| `DELETE` | `/admin/unadopted/{owner}/{repo}` | `adminDeleteUnadoptedRepository` | `site_admin` | `admin` |
| `POST` | `/admin/unadopted/{owner}/{repo}` | `adminAdoptRepository` | `site_admin` | `admin` |
| `GET` | `/admin/users` | `adminSearchUsers` | `site_admin` | `admin` |
| `POST` | `/admin/users` | `adminCreateUser` | `site_admin` | `admin` |
| `DELETE` | `/admin/users/{username}` | `adminDeleteUser` | `site_admin` | `admin` |
| `PATCH` | `/admin/users/{username}` | `adminEditUser` | `site_admin` | `admin` |
| `DELETE` | `/admin/users/{username}/emails` | `adminDeleteUserEmails` | `site_admin` | `admin` |
