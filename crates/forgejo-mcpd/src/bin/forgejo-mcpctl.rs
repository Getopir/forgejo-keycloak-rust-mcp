// SPDX-License-Identifier: AGPL-3.0-or-later

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Parser)]
#[command(about = "CLI wrapper for forgejo-mcpd curated MCP operations")]
struct Cli {
    #[arg(
        long,
        env = "FORGEJO_MCPCTL_GATEWAY",
        default_value = "http://127.0.0.1:7080/mcp"
    )]
    gateway: String,
    #[arg(long, env = "FORGEJO_MCPCTL_TOKEN_ENV", default_value = "ACCESS_JWT")]
    token_env: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    GatewayProbe(TargetArgs),
    RepositoryMetadata(TargetArgs),
    RepositoryBranches(NumberedListArgs),
    BranchStatus(TargetArgs),
    RequiredChecks(TargetArgs),
    RepositoryFile(RepositoryFileReadArgs),
    CreateRepositoryFile(PullMutationArgs),
    UpdateRepositoryFile(PullMutationArgs),
    DeleteBranch(ApprovalTargetArgs),
    UpdateBranchProtection(PullMutationArgs),
    UpdateRepository(PullMutationArgs),
    GrantRepositoryCollaboratorAccess(PullMutationArgs),
    DeleteRepository(ApprovalTargetArgs),
    RepositoryIssues(ListTargetArgs),
    RepositoryAssignees(TargetArgs),
    RepositoryMilestones(ListTargetArgs),
    RepositoryMilestone(TargetArgs),
    CreateIssue(CreateIssueArgs),
    IssueComment(CommentArgs),
    PullRequests(ListTargetArgs),
    CreatePullRequest(CreatePullRequestArgs),
    PullReviews(NumberedListArgs),
    PullRequestDiff(DiffArgs),
    PullRequestChecks(TargetArgs),
    UpdatePullRequest(PullMutationArgs),
    RequestReviewers(ReviewerRequestArgs),
    Releases(ListTargetArgs),
    WikiPages(NumberedListArgs),
    WikiPage(WikiPageReadArgs),
    CreateWikiPage(WikiPageWriteArgs),
    UpdateWikiPage(WikiPageWriteArgs),
    CredentialReferenceStatus,
    ApiCoverage(ApiCoverageArgs),
    CreateRelease(CreateReleaseArgs),
    Notifications(NotificationArgs),
    ActionRuns(ListTargetArgs),
    ActionRunners(ActionRunnerListArgs),
    RunnerRegistrationToken(TargetArgs),
    DeleteActionRunner(DeleteActionRunnerArgs),
    ActionRunJobs(ActionRunJobsArgs),
    RerunActionRun(ActionRerunArgs),
    /// Retry a failed PR job and dependents, including successful ones; invalidates ALL run artifacts.
    RerunFailedActionJob(ActionJobRerunArgs),
    ActionJobLogs(ActionJobLogsArgs),
    CreateApproval(ApprovalArgs),
    MergePullRequest(MergePullRequestArgs),
    UpdatePullRequestBranch(UpdatePullRequestBranchArgs),
}

#[derive(Debug, Parser)]
struct TargetArgs {
    target: String,
}

#[derive(Debug, Parser)]
struct ActionRunnerListArgs {
    /// owner/repository, organization name (or forgejo://organization/name), or forgejo://admin.
    target: String,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Parser)]
struct DeleteActionRunnerArgs {
    /// owner/repository, organization name (or forgejo://organization/name), or forgejo://admin.
    target: String,
    /// Exact API runner id from action-runners.
    #[arg(long)]
    runner_id: u64,
    /// Exact runner uuid from action-runners.
    #[arg(long)]
    expected_uuid: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ActionRunJobsArgs {
    /// owner/repository#API-run-id, not the UI run index.
    target: String,
    #[arg(long)]
    expected_head_sha: String,
}

#[derive(Debug, Parser)]
struct ActionRerunArgs {
    /// owner/repository#API-run-id from action-runs, not a UI run index or PR number.
    target: String,
    #[arg(long)]
    expected_head_sha: String,
    /// Maximum actual job attempt returned by action-run-jobs.
    #[arg(long)]
    expected_attempt: u64,
    #[arg(long, value_parser = ["success", "failure", "cancelled", "skipped"])]
    expected_status: String,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ActionJobRerunArgs {
    /// owner/repository#API-run-id, not a UI index or PR number.
    target: String,
    #[arg(long)]
    expected_head_sha: String,
    /// The selected failed job's actual attempt.
    #[arg(long)]
    expected_attempt: u64,
    #[arg(long)]
    job_id: u64,
    /// Authorize invalidating ALL run artifacts and rerunning dependents, including successful ones.
    #[arg(long, required = true)]
    allow_run_artifact_reset: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ActionJobLogsArgs {
    /// owner/repository#API-run-id.
    target: String,
    #[arg(long)]
    expected_head_sha: String,
    #[arg(long)]
    job_id: u64,
    #[arg(long)]
    attempt: u64,
    #[arg(long)]
    max_bytes: Option<usize>,
    #[arg(long)]
    tail: bool,
}

#[derive(Debug, Parser)]
struct ListTargetArgs {
    target: String,
    #[arg(long)]
    state: Option<String>,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Parser)]
struct NumberedListArgs {
    target: String,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Parser)]
struct DiffArgs {
    target: String,
    #[arg(long)]
    limit: Option<u32>,
}

#[derive(Debug, Parser)]
struct NotificationArgs {
    #[arg(long)]
    state: Option<String>,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Parser)]
struct ApiCoverageArgs {
    #[arg(long)]
    filter: Option<String>,
    #[arg(long)]
    query: Option<String>,
    #[arg(long)]
    limit: Option<u32>,
    #[arg(long)]
    cursor: Option<String>,
}

#[derive(Debug, Parser)]
struct CommentArgs {
    target: String,
    #[arg(long)]
    body: String,
}

#[derive(Debug, Parser)]
struct CreateIssueArgs {
    target: String,
    #[arg(long)]
    title: String,
    #[arg(long)]
    body: Option<String>,
    #[arg(long)]
    assignee: Option<String>,
    #[arg(long)]
    assignee_user: Vec<String>,
    #[arg(long)]
    label: Vec<i64>,
}

#[derive(Debug, Parser)]
struct WikiPageReadArgs {
    target: String,
    #[arg(long)]
    page: String,
}

#[derive(Debug, Parser)]
struct WikiPageWriteArgs {
    target: String,
    #[arg(long)]
    title: String,
    #[arg(long)]
    content_base64: String,
    #[arg(long)]
    message: Option<String>,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ApprovalArgs {
    requested_operation: String,
    target: String,
    #[arg(long)]
    body: Option<String>,
    #[arg(long)]
    state: Option<String>,
}

#[derive(Debug, Parser)]
struct MergePullRequestArgs {
    target: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value = "merge")]
    method: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    message: Option<String>,
    #[arg(long)]
    delete_branch_after_merge: bool,
    #[arg(long)]
    status_check_wait_seconds: Option<u64>,
    #[arg(long)]
    status_check_poll_seconds: Option<u64>,
}

#[derive(Debug, Parser)]
struct UpdatePullRequestBranchArgs {
    target: String,
    #[arg(long, value_parser = ["rebase", "merge"])]
    style: String,
    /// Exact current PR head approved for this update.
    #[arg(long)]
    head_commit_id: String,
    /// Exact current PR base commit approved for this update.
    #[arg(long)]
    base_commit_id: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct RepositoryFileReadArgs {
    target: String,
    #[arg(long, name = "REF")]
    reference: Option<String>,
}

#[derive(Debug, Parser)]
struct PullMutationArgs {
    target: String,
    #[arg(long)]
    body: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ApprovalTargetArgs {
    target: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ReviewerRequestArgs {
    target: String,
    #[arg(long)]
    reviewer: Vec<String>,
    #[arg(long)]
    team_reviewer: Vec<String>,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct CreatePullRequestArgs {
    target: String,
    #[arg(long)]
    head: String,
    #[arg(long)]
    base: String,
    #[arg(long)]
    title: String,
    #[arg(long)]
    body: Option<String>,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    draft: bool,
    #[arg(long)]
    assignee: Option<String>,
    #[arg(long)]
    assignee_user: Vec<String>,
    #[arg(long)]
    reviewer: Vec<String>,
}

impl CreatePullRequestArgs {
    fn into_request(self) -> McpRequest {
        let mut body = serde_json::json!({
            "head": self.head,
            "base": self.base,
            "title": self.title,
        });
        if let Some(value) = self.body {
            body["body"] = serde_json::json!(value);
        }
        if self.draft {
            body["draft"] = serde_json::json!(true);
        }
        if let Some(value) = self.assignee {
            body["assignee"] = serde_json::json!(value);
        }
        if !self.assignee_user.is_empty() {
            body["assignees"] = serde_json::json!(self.assignee_user);
        }
        if !self.reviewer.is_empty() {
            body["reviewers"] = serde_json::json!(self.reviewer);
        }
        McpRequest {
            operation: "create_pull_request",
            requested_operation: None,
            target: Some(self.target),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            body: Some(body.to_string()),
            approval_id: self.approval_id,
            dry_run: self.dry_run,
        }
    }
}

#[derive(Debug, Parser)]
struct CreateReleaseArgs {
    target: String,
    #[arg(long)]
    tag_name: String,
    #[arg(long)]
    approval_id: Option<String>,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    target_commitish: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    body: Option<String>,
    #[arg(long)]
    draft: bool,
    #[arg(long)]
    prerelease: bool,
    #[arg(long)]
    hide_archive_links: bool,
}

#[derive(Debug, Serialize)]
struct McpRequest {
    operation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let token =
        std::env::var(&cli.token_env).with_context(|| format!("{} is not set", cli.token_env))?;
    if token.trim().is_empty() {
        bail!("{} is empty", cli.token_env);
    }

    let request = cli.command.into_request();
    let response = reqwest::Client::new()
        .post(cli.gateway)
        .bearer_auth(token.trim())
        .json(&request)
        .send()
        .await
        .context("MCP request failed")?;
    let status = response.status();
    let body = response
        .json::<Value>()
        .await
        .context("MCP response was not JSON")?;
    println!("{}", serde_json::to_string_pretty(&body)?);
    if !status.is_success() {
        bail!("MCP request returned {status}");
    }
    Ok(())
}

impl Command {
    fn into_request(self) -> McpRequest {
        match self {
            Command::GatewayProbe(args) => target_request("gateway_probe", args.target),
            Command::RepositoryMetadata(args) => {
                target_request("list_repository_metadata", args.target)
            }
            Command::RepositoryBranches(args) => list_request(
                "list_repository_branches",
                Some(args.target),
                None,
                args.limit,
                args.cursor,
            ),
            Command::BranchStatus(args) => target_request("get_branch_status", args.target),
            Command::RequiredChecks(args) => target_request("get_required_checks", args.target),
            Command::RepositoryFile(args) => McpRequest {
                operation: "get_repository_file",
                requested_operation: None,
                target: Some(args.target),
                query: args.reference,
                limit: None,
                cursor: None,
                state: None,
                body: None,
                approval_id: None,
                dry_run: false,
            },
            Command::CreateRepositoryFile(args) => {
                governed_body_request("create_repository_file", args)
            }
            Command::UpdateRepositoryFile(args) => {
                governed_body_request("update_repository_file", args)
            }
            Command::DeleteBranch(args) => governed_target_request("delete_branch", args),
            Command::UpdateBranchProtection(args) => {
                governed_body_request("update_branch_protection", args)
            }
            Command::UpdateRepository(args) => governed_body_request("update_repository", args),
            Command::GrantRepositoryCollaboratorAccess(args) => {
                governed_body_request("grant_repository_collaborator_access", args)
            }
            Command::DeleteRepository(args) => governed_target_request("delete_repository", args),
            Command::RepositoryIssues(args) => list_request(
                "list_repository_issues",
                Some(args.target),
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::RepositoryAssignees(args) => {
                target_request("list_repository_assignees", args.target)
            }
            Command::CreateIssue(args) => McpRequest {
                operation: "create_issue",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(issue_body(
                    args.title,
                    args.body,
                    args.assignee,
                    args.assignee_user,
                    args.label,
                )),
                approval_id: None,
                dry_run: false,
            },
            Command::IssueComment(args) => McpRequest {
                operation: "create_issue_comment",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(args.body),
                approval_id: None,
                dry_run: false,
            },
            Command::PullRequests(args) => list_request(
                "list_pull_requests",
                Some(args.target),
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::CreatePullRequest(args) => args.into_request(),
            Command::PullReviews(args) => list_request(
                "list_pull_request_reviews",
                Some(args.target),
                None,
                args.limit,
                args.cursor,
            ),
            Command::PullRequestDiff(args) => McpRequest {
                operation: "get_pull_request_diff",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: args.limit,
                cursor: None,
                state: None,
                body: None,
                approval_id: None,
                dry_run: false,
            },
            Command::PullRequestChecks(args) => target_request("get_pr_checks", args.target),
            Command::UpdatePullRequest(args) => McpRequest {
                operation: "update_pull_request",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(args.body),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
            Command::RequestReviewers(args) => McpRequest {
                operation: "request_reviewers",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(
                    serde_json::json!({
                        "reviewers": args.reviewer,
                        "team_reviewers": args.team_reviewer,
                    })
                    .to_string(),
                ),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
            Command::Releases(args) => list_request(
                "list_releases",
                Some(args.target),
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::RepositoryMilestones(args) => list_request(
                "list_repository_milestones",
                Some(args.target),
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::RepositoryMilestone(args) => {
                target_request("get_repository_milestone", args.target)
            }
            Command::WikiPages(args) => list_request(
                "list_wiki_pages",
                Some(args.target),
                None,
                args.limit,
                args.cursor,
            ),
            Command::WikiPage(args) => McpRequest {
                operation: "get_wiki_page",
                requested_operation: None,
                target: Some(args.target),
                query: Some(args.page),
                limit: None,
                cursor: None,
                state: None,
                body: None,
                approval_id: None,
                dry_run: false,
            },
            Command::CreateWikiPage(args) => wiki_write_request("create_wiki_page", args),
            Command::UpdateWikiPage(args) => wiki_write_request("update_wiki_page", args),
            Command::CredentialReferenceStatus => McpRequest {
                operation: "credential_reference_status",
                requested_operation: None,
                target: None,
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: None,
                approval_id: None,
                dry_run: false,
            },
            Command::ApiCoverage(args) => McpRequest {
                operation: "forgejo_api_coverage",
                requested_operation: None,
                target: None,
                query: args.query,
                limit: args.limit,
                cursor: args.cursor,
                state: args.filter,
                body: None,
                approval_id: None,
                dry_run: false,
            },
            Command::CreateRelease(args) => McpRequest {
                operation: "create_release",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(release_body(
                    args.tag_name,
                    args.target_commitish,
                    args.name,
                    args.body,
                    args.draft,
                    args.prerelease,
                    args.hide_archive_links,
                )),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
            Command::Notifications(args) => list_request(
                "list_notifications",
                None,
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::ActionRuns(args) => list_request(
                "list_action_runs",
                Some(args.target),
                args.state,
                args.limit,
                args.cursor,
            ),
            Command::ActionRunners(args) => list_request(
                "list_action_runners",
                Some(args.target),
                None,
                args.limit,
                args.cursor,
            ),
            Command::RunnerRegistrationToken(args) => {
                target_request("get_action_runner_registration_token", args.target)
            }
            Command::DeleteActionRunner(args) => McpRequest {
                operation: "delete_action_runner",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(
                    serde_json::json!({
                        "runner_id": args.runner_id,
                        "expected_uuid": args.expected_uuid,
                    })
                    .to_string(),
                ),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
            Command::ActionRunJobs(args) => {
                let mut request = target_request("list_action_run_jobs", args.target);
                request.body = Some(
                    serde_json::json!({"expected_head_sha": args.expected_head_sha}).to_string(),
                );
                request
            }
            Command::RerunActionRun(args) => {
                let mut request = target_request("rerun_action_run", args.target);
                request.body = Some(serde_json::json!({"expected_head_sha":args.expected_head_sha,
                    "expected_attempt":args.expected_attempt,"expected_status":args.expected_status}).to_string());
                request.dry_run = args.dry_run;
                request
            }
            Command::RerunFailedActionJob(args) => {
                let mut request = target_request("rerun_failed_action_job", args.target);
                request.body = Some(
                    serde_json::json!({"expected_head_sha":args.expected_head_sha,
                    "expected_attempt":args.expected_attempt,"job_id":args.job_id,
                    "allow_run_artifact_reset":args.allow_run_artifact_reset})
                    .to_string(),
                );
                request.dry_run = args.dry_run;
                request
            }
            Command::ActionJobLogs(args) => {
                let mut request = target_request("get_action_job_logs", args.target);
                let mut body = serde_json::json!({"expected_head_sha": args.expected_head_sha,
                    "job_id": args.job_id, "attempt": args.attempt, "tail": args.tail});
                if let Some(max_bytes) = args.max_bytes {
                    body["max_bytes"] = max_bytes.into();
                }
                request.body = Some(body.to_string());
                request
            }
            Command::CreateApproval(args) => McpRequest {
                operation: "create_approval",
                requested_operation: Some(args.requested_operation),
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: args.state,
                body: args.body,
                approval_id: None,
                dry_run: false,
            },
            Command::MergePullRequest(args) => McpRequest {
                operation: "merge_pull_request",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(merge_body(
                    args.method,
                    args.title,
                    args.message,
                    args.delete_branch_after_merge,
                    args.status_check_wait_seconds,
                    args.status_check_poll_seconds,
                )),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
            Command::UpdatePullRequestBranch(args) => McpRequest {
                operation: "update_pull_request_branch",
                requested_operation: None,
                target: Some(args.target),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                body: Some(
                    serde_json::json!({
                        "style": args.style,
                        "head_commit_id": args.head_commit_id,
                        "base_commit_id": args.base_commit_id,
                    })
                    .to_string(),
                ),
                approval_id: args.approval_id,
                dry_run: args.dry_run,
            },
        }
    }
}

fn governed_body_request(operation: &'static str, args: PullMutationArgs) -> McpRequest {
    McpRequest {
        operation,
        requested_operation: None,
        target: Some(args.target),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        body: Some(args.body),
        approval_id: args.approval_id,
        dry_run: args.dry_run,
    }
}

fn governed_target_request(operation: &'static str, args: ApprovalTargetArgs) -> McpRequest {
    McpRequest {
        operation,
        requested_operation: None,
        target: Some(args.target),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        body: None,
        approval_id: args.approval_id,
        dry_run: args.dry_run,
    }
}

fn target_request(operation: &'static str, target: String) -> McpRequest {
    McpRequest {
        operation,
        requested_operation: None,
        target: Some(target),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        body: None,
        approval_id: None,
        dry_run: false,
    }
}

fn list_request(
    operation: &'static str,
    target: Option<String>,
    state: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
) -> McpRequest {
    McpRequest {
        operation,
        requested_operation: None,
        target,
        query: None,
        limit,
        cursor,
        state,
        body: None,
        approval_id: None,
        dry_run: false,
    }
}

fn issue_body(
    title: String,
    body: Option<String>,
    assignee: Option<String>,
    assignees: Vec<String>,
    labels: Vec<i64>,
) -> String {
    let mut value = serde_json::json!({ "title": title });
    if let Some(body) = body {
        value["body"] = serde_json::json!(body);
    }
    if let Some(assignee) = assignee {
        value["assignee"] = serde_json::json!(assignee);
    }
    if !assignees.is_empty() {
        value["assignees"] = serde_json::json!(assignees);
    }
    if !labels.is_empty() {
        value["labels"] = serde_json::json!(labels);
    }
    value.to_string()
}

fn wiki_write_request(operation: &'static str, args: WikiPageWriteArgs) -> McpRequest {
    let mut value = serde_json::json!({
        "title": args.title,
        "content_base64": args.content_base64,
    });
    if let Some(message) = args.message {
        value["message"] = serde_json::json!(message);
    }
    McpRequest {
        operation,
        requested_operation: None,
        target: Some(args.target),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        body: Some(value.to_string()),
        approval_id: args.approval_id,
        dry_run: args.dry_run,
    }
}

fn merge_body(
    method: String,
    title: Option<String>,
    message: Option<String>,
    delete_branch_after_merge: bool,
    status_check_wait_seconds: Option<u64>,
    status_check_poll_seconds: Option<u64>,
) -> String {
    let mut value = serde_json::json!({ "method": method });
    if let Some(title) = title {
        value["title"] = serde_json::json!(title);
    }
    if let Some(message) = message {
        value["message"] = serde_json::json!(message);
    }
    if delete_branch_after_merge {
        value["delete_branch_after_merge"] = serde_json::json!(true);
    }
    if let Some(wait) = status_check_wait_seconds {
        value["status_check_wait_seconds"] = serde_json::json!(wait);
    }
    if let Some(poll) = status_check_poll_seconds {
        value["status_check_poll_seconds"] = serde_json::json!(poll);
    }
    value.to_string()
}

fn release_body(
    tag_name: String,
    target_commitish: Option<String>,
    name: Option<String>,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
    hide_archive_links: bool,
) -> String {
    let mut value = serde_json::json!({ "tag_name": tag_name });
    if let Some(target_commitish) = target_commitish {
        value["target_commitish"] = serde_json::json!(target_commitish);
    }
    if let Some(name) = name {
        value["name"] = serde_json::json!(name);
    }
    if let Some(body) = body {
        value["body"] = serde_json::json!(body);
    }
    if draft {
        value["draft"] = serde_json::json!(true);
    }
    if prerelease {
        value["prerelease"] = serde_json::json!(true);
    }
    if hide_archive_links {
        value["hide_archive_links"] = serde_json::json!(true);
    }
    value.to_string()
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milestone_cli_maps_list_and_get_targets() {
        let list = Cli::try_parse_from([
            "forgejo-mcpctl",
            "repository-milestones",
            "example/project",
            "--state",
            "open",
            "--limit",
            "25",
            "--cursor",
            "2",
        ])
        .unwrap()
        .command
        .into_request();
        assert_eq!(list.operation, "list_repository_milestones");
        assert_eq!(list.target.as_deref(), Some("example/project"));
        assert_eq!(list.state.as_deref(), Some("open"));
        assert_eq!(list.limit, Some(25));
        assert_eq!(list.cursor.as_deref(), Some("2"));

        let get = Cli::try_parse_from([
            "forgejo-mcpctl",
            "repository-milestone",
            "example/project@milestone/7",
        ])
        .unwrap()
        .command
        .into_request();
        assert_eq!(get.operation, "get_repository_milestone");
        assert_eq!(get.target.as_deref(), Some("example/project@milestone/7"));
        assert!(get.state.is_none());
    }

    #[test]
    fn failed_job_cli_requires_explicit_reset_and_encodes_selected_job_attempt() {
        let args = [
            "forgejo-mcpctl",
            "rerun-failed-action-job",
            "example/project#733",
            "--expected-head-sha",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--expected-attempt",
            "2",
            "--job-id",
            "91",
            "--allow-run-artifact-reset",
            "--dry-run",
        ];
        let request = Cli::try_parse_from(args).unwrap().command.into_request();
        assert_eq!(request.operation, "rerun_failed_action_job");
        assert_eq!(request.target.as_deref(), Some("example/project#733"));
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "expected_attempt":2,"job_id":91,"allow_run_artifact_reset":true})
        );
        assert!(request.approval_id.is_none());
        assert!(request.dry_run);
        for missing in [
            "--allow-run-artifact-reset",
            "--job-id",
            "--expected-attempt",
            "--expected-head-sha",
        ] {
            let mut invalid = args.to_vec();
            let index = invalid.iter().position(|arg| *arg == missing).unwrap();
            invalid.remove(index);
            if missing != "--allow-run-artifact-reset" {
                invalid.remove(index);
            }
            assert!(
                Cli::try_parse_from(invalid).is_err(),
                "{missing} must be explicit"
            );
        }
    }

    #[test]
    fn rerun_cli_encodes_observed_attempt_status_and_exact_run_without_approval() {
        let cli = Cli::try_parse_from([
            "forgejo-mcpctl",
            "rerun-action-run",
            "example/project#733",
            "--expected-head-sha",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--expected-attempt",
            "2",
            "--expected-status",
            "failure",
            "--dry-run",
        ])
        .unwrap();
        let request = cli.command.into_request();
        assert_eq!(request.operation, "rerun_action_run");
        assert_eq!(request.target.as_deref(), Some("example/project#733"));
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["expected_attempt"], 2);
        assert_eq!(body["expected_status"], "failure");
        assert_eq!(
            body["expected_head_sha"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(request.approval_id.is_none());
        assert!(request.dry_run);
        assert!(
            Cli::try_parse_from(["forgejo-mcpctl", "rerun-action-run", "example/project#733"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "forgejo-mcpctl",
                "rerun-action-run",
                "example/project#733",
                "--expected-head-sha",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--expected-attempt",
                "2",
                "--expected-status",
                "running"
            ])
            .is_err()
        );
    }

    #[test]
    fn action_log_cli_encodes_exact_candidate_job_attempt_and_lower_bound() {
        let cli = Cli::try_parse_from([
            "forgejo-mcpctl",
            "action-job-logs",
            "example/project#733",
            "--expected-head-sha",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--job-id",
            "91",
            "--attempt",
            "2",
            "--max-bytes",
            "4096",
            "--tail",
        ])
        .unwrap();
        let request = cli.command.into_request();
        assert_eq!(request.operation, "get_action_job_logs");
        assert_eq!(request.target.as_deref(), Some("example/project#733"));
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["attempt"], 2);
        assert_eq!(body["job_id"], 91);
        assert_eq!(body["max_bytes"], 4096);
        assert_eq!(body["tail"], true);
        assert_eq!(
            body["expected_head_sha"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(request.approval_id.is_none());
        assert!(!request.dry_run);
    }

    #[test]
    fn action_log_cli_never_defaults_a_missing_attempt_or_head() {
        assert!(
            Cli::try_parse_from([
                "forgejo-mcpctl",
                "action-job-logs",
                "example/project#733",
                "--job-id",
                "91"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["forgejo-mcpctl", "action-run-jobs", "example/project#733"])
                .is_err()
        );
    }
}
