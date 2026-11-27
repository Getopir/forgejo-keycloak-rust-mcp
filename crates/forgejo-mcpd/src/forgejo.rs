// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::close_keyword::IssueFacts;
use crate::hex::lower_hex;
use base64::Engine as _;
use reqwest::StatusCode;
use semver::Version;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

#[path = "action_logs.rs"]
mod action_logs;
pub(crate) use action_logs::canonical_action_head;
pub use action_logs::{ActionLogError, ActionLogLimits, ActionLogRequest, ActionRunJobsRequest};

#[path = "workflow_dispatch.rs"]
mod workflow_dispatch;
pub use workflow_dispatch::{
    WorkflowDispatchError, WorkflowDispatchOutcome, WorkflowDispatchRequest,
};

#[path = "action_rerun.rs"]
mod action_rerun;
#[path = "mode_publication.rs"]
pub(crate) mod mode_publication;
pub use action_rerun::{
    ActionJobRerunRequest, ActionRerunError, ActionRerunOutcome, ActionRerunRequest,
};

#[path = "collaborator_access.rs"]
mod collaborator_access;
pub use collaborator_access::GrantRepositoryCollaboratorAccessOptions;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Extra time reserved for candidate-branch readback after an ambiguous
/// publication. The whole operation is bounded by the configured request
/// timeout plus this allowance; every individual request keeps the configured
/// timeout unchanged.
const CHANGE_FILES_RECONCILIATION_ALLOWANCE: Duration = Duration::from_secs(10);
pub const REQUIRED_FORGEJO_VERSION: &str = "16.0.0";
/// Upper bound for one completeness scan over repository pull requests.
/// Exceeding it fails closed instead of returning a partial history.
const MAX_PULL_REQUEST_ENUMERATION_PAGES: usize = 2_000;

/// Dedicated per-page bound for the completeness scan. A full `state=all` page
/// of 20 pull requests measured 78-158 KiB on the target repositories; 2 MiB
/// leaves room for larger records while keeping one page bounded. This is
/// deliberately separate from `MAX_STATUS_RESPONSE_BYTES`, which is sized for
/// status lists and is smaller than a real pull-request page.
pub(crate) const MAX_PR_ENUMERATION_PAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ForgejoClient {
    base_url: String,
    http: reqwest::Client,
    artifact_http: reqwest::Client,
    strict_diffpatch_cas: bool,
    mode_patch_limit: usize,
    commit_files_limit: usize,
    commit_source_limit: usize,
    request_timeout: Duration,
    rerun_gates: std::sync::Arc<action_rerun::ActionRerunGates>,
    collaborator_gate: std::sync::Arc<tokio::sync::Mutex<()>>,
    collaborator_http: reqwest::Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryTarget {
    pub owner: String,
    pub repo: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTarget {
    pub repository: RepositoryTarget,
    pub branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryFileTarget {
    pub repository: RepositoryTarget,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateBranchOptions {
    pub new_branch_name: String,
    #[serde(default)]
    pub old_branch_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatedBranchSummary {
    pub resource_uri: String,
    pub name: String,
    pub source_branch: String,
    pub commit_sha: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryFileWriteOptions {
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_id: Option<String>,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub new_branch: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub signoff: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepositoryFileWriteSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub path: String,
    pub branch: Option<String>,
    pub new_branch: Option<String>,
    pub commit_sha: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ChangeFileOperation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_prior_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub operation: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeFilesBlobExpectation {
    pub path: String,
    pub blob_sha: String,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeFilesReadbackExpectation {
    pub base_sha: String,
    pub message: String,
    pub paths: Vec<String>,
    pub blobs: Vec<ChangeFilesBlobExpectation>,
    pub deleted_paths: Vec<String>,
}

impl ChangeFilesReadbackExpectation {
    pub fn from_options(
        base_sha: String,
        message: String,
        options: &ChangeFilesOptions,
    ) -> Result<Self, ForgejoError> {
        let mut paths = Vec::with_capacity(options.files.len());
        let mut blobs = Vec::new();
        let mut deleted_paths = Vec::new();
        for file in &options.files {
            paths.push(file.path.clone());
            match file.operation.as_str() {
                "create" | "update" => {
                    let content = file
                        .content
                        .as_deref()
                        .ok_or(ForgejoError::InvalidCommitManifest)?;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(
                            content
                                .chars()
                                .filter(|c| !c.is_whitespace())
                                .collect::<String>(),
                        )
                        .map_err(|_| ForgejoError::InvalidCommitManifest)?;
                    blobs.push(ChangeFilesBlobExpectation {
                        path: file.path.clone(),
                        blob_sha: git_blob_oid(&bytes),
                        mode: file.mode.clone(),
                    });
                }
                "delete" => deleted_paths.push(file.path.clone()),
                _ => return Err(ForgejoError::InvalidCommitManifest),
            }
        }
        paths.sort();
        deleted_paths.sort();
        Ok(Self {
            base_sha,
            message,
            paths,
            blobs,
            deleted_paths,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ChangeFilesOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signoff: Option<bool>,
    pub files: Vec<ChangeFileOperation>,
}

/// Safe, bounded diagnostics for one repository publication. It never carries
/// request bodies, credentials, staged content, or response bodies. `phase` is
/// `dispatch` while the upstream write is in flight and `reconciliation` while
/// the candidate branch is inspected after an ambiguous result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeFilesDiagnostic {
    pub phase: String,
    /// The branch that was actually inspected. This is `new_branch` whenever
    /// the manifest requested a new branch, otherwise `branch`.
    pub candidate_branch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl std::fmt::Display for ChangeFilesDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "phase={} candidate_branch={}",
            self.phase, self.candidate_branch
        )?;
        if let Some(status) = self.upstream_status {
            write!(formatter, " upstream_status={status}")?;
        }
        if let Some(request_id) = self.request_id.as_deref() {
            write!(formatter, " request_id={request_id}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeFilesOutcome {
    /// Forgejo answered the write synchronously with a commit SHA.
    DirectResponse,
    /// An ambiguous write result was confirmed against the candidate branch.
    Reconciled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeFilesReconciliation {
    pub outcome: ChangeFilesOutcome,
    pub diagnostic: ChangeFilesDiagnostic,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepositoryCommitSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    pub repository_uri: String,
    pub branch: Option<String>,
    pub new_branch: Option<String>,
    pub commit_sha: Option<String>,
    pub file_count: usize,
    /// Safe publication diagnostics. Present for every gateway-issued commit.
    pub reconciliation: Option<ChangeFilesReconciliation>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoRepositoryFile {
    name: String,
    path: String,
    sha: String,
    #[serde(rename = "type")]
    entry_type: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    download_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCommitMeta {
    sha: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCommitAffectedFile {
    filename: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoGitCommitReadback {
    sha: String,
    #[serde(default)]
    parents: Vec<ForgejoCommitMeta>,
    #[serde(default)]
    files: Vec<ForgejoCommitAffectedFile>,
    commit: ForgejoGitCommitReadbackInner,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoGitCommitReadbackInner {
    message: String,
    #[serde(default)]
    tree: Option<ForgejoShaRef>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCommitTreeSha {
    commit: ForgejoCommitTreeShaInner,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCommitTreeShaInner {
    tree: ForgejoShaRef,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoShaRef {
    sha: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoGitTreeEntry {
    #[serde(default)]
    mode: Option<String>,
    path: String,
    sha: String,
    #[serde(rename = "type")]
    entry_type: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepositoryFileSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub name: String,
    pub path: String,
    pub sha: String,
    pub size: Option<u64>,
    pub encoding: Option<String>,
    pub content: Option<String>,
    pub html_url: Option<String>,
    pub download_url: Option<String>,
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRepositoryOptions {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub private: Option<bool>,
    #[serde(default)]
    pub archived: Option<bool>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub has_issues: Option<bool>,
    #[serde(default)]
    pub has_wiki: Option<bool>,
    #[serde(default)]
    pub has_pull_requests: Option<bool>,
    #[serde(default)]
    pub has_actions: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganizationTeamOptions {
    pub name: String,
    #[serde(default = "default_team_permission")]
    pub permission: String,
    #[serde(default)]
    pub includes_all_repositories: bool,
    #[serde(default)]
    pub can_create_org_repo: bool,
    pub units_map: std::collections::BTreeMap<String, String>,
}

fn default_team_permission() -> String {
    "read".to_string()
}

impl CreateOrganizationTeamOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, String> {
        let raw = body.ok_or_else(|| "body is required".to_string())?;
        let options =
            serde_json::from_str::<Self>(raw).map_err(|err| format!("invalid team body: {err}"))?;
        options.validate().map_err(|err| err.to_string())?;
        Ok(options)
    }

    pub fn validate(&self) -> Result<(), ForgejoError> {
        if self.name.trim().is_empty() {
            return Err(ForgejoError::Request("team name must not be empty".into()));
        }
        if !matches!(self.permission.as_str(), "read" | "write" | "admin") {
            return Err(ForgejoError::Request(
                "team permission must be read, write or admin".into(),
            ));
        }
        if self.includes_all_repositories {
            return Err(ForgejoError::Request(
                "includes_all_repositories must stay false; list repositories explicitly".into(),
            ));
        }
        if self.units_map.is_empty() {
            return Err(ForgejoError::Request(
                "units_map must grant at least one unit".into(),
            ));
        }
        for (unit, granted) in &self.units_map {
            if !matches!(granted.as_str(), "read" | "write" | "admin") {
                return Err(ForgejoError::Request(format!(
                    "unit {unit} must be read, write or admin"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateBranchProtectionOptions {
    pub required_approvals: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_status_check: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_check_contexts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_to_admins: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_push: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_push_whitelist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_whitelist_usernames: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_merge_whitelist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_whitelist_usernames: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismiss_stale_approvals: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_on_rejected_reviews: Option<bool>,
    #[serde(default, skip_serializing)]
    pub create_if_missing: bool,
}

/// The protection fields this gateway reads back and compares. Unrelated
/// Forgejo protection fields are never part of the managed set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchProtectionSettings {
    pub required_approvals: i64,
    pub enable_status_check: bool,
    pub status_check_contexts: Vec<String>,
    pub apply_to_admins: bool,
    pub enable_push: bool,
    pub enable_push_whitelist: bool,
    pub push_whitelist_usernames: Vec<String>,
    pub enable_merge_whitelist: bool,
    pub merge_whitelist_usernames: Vec<String>,
    pub dismiss_stale_approvals: bool,
    pub block_on_rejected_reviews: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoBranchProtection {
    branch_name: String,
    #[serde(default)]
    rule_name: Option<String>,
    required_approvals: i64,
    #[serde(default)]
    enable_status_check: bool,
    #[serde(default)]
    status_check_contexts: Vec<String>,
    #[serde(default)]
    apply_to_admins: bool,
    #[serde(default)]
    enable_push: bool,
    #[serde(default)]
    enable_push_whitelist: bool,
    #[serde(default)]
    push_whitelist_usernames: Vec<String>,
    #[serde(default)]
    push_whitelist_teams: Vec<String>,
    #[serde(default)]
    push_whitelist_deploy_keys: bool,
    #[serde(default)]
    enable_merge_whitelist: bool,
    #[serde(default)]
    merge_whitelist_usernames: Vec<String>,
    #[serde(default)]
    merge_whitelist_teams: Vec<String>,
    #[serde(default)]
    dismiss_stale_approvals: bool,
    #[serde(default)]
    block_on_rejected_reviews: bool,
}

impl ForgejoBranchProtection {
    fn settings(&self) -> BranchProtectionSettings {
        BranchProtectionSettings {
            required_approvals: self.required_approvals,
            enable_status_check: self.enable_status_check,
            status_check_contexts: self.status_check_contexts.clone(),
            apply_to_admins: self.apply_to_admins,
            enable_push: self.enable_push,
            enable_push_whitelist: self.enable_push_whitelist,
            push_whitelist_usernames: self.push_whitelist_usernames.clone(),
            enable_merge_whitelist: self.enable_merge_whitelist,
            merge_whitelist_usernames: self.merge_whitelist_usernames.clone(),
            dismiss_stale_approvals: self.dismiss_stale_approvals,
            block_on_rejected_reviews: self.block_on_rejected_reviews,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchProtectionSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub branch: String,
    pub rule_name: Option<String>,
    pub required_approvals: i64,
    pub enable_status_check: bool,
    pub required_contexts: Vec<String>,
    pub apply_to_admins: bool,
    pub enable_push: bool,
    pub enable_push_whitelist: bool,
    pub push_whitelist_usernames: Vec<String>,
    pub push_whitelist_teams: Vec<String>,
    pub push_whitelist_deploy_keys: bool,
    pub enable_merge_whitelist: bool,
    pub merge_whitelist_usernames: Vec<String>,
    pub merge_whitelist_teams: Vec<String>,
    pub dismiss_stale_approvals: bool,
    pub block_on_rejected_reviews: bool,
}

/// One changed managed field, with the value observed before and after the
/// governed write. List values are compared as sets; the displayed order is the
/// order Forgejo returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BranchProtectionFieldChange {
    pub field: &'static str,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BranchProtectionChange {
    pub before: Option<BranchProtectionSettings>,
    pub after: BranchProtectionSettings,
    pub changes: Vec<BranchProtectionFieldChange>,
    /// Identities absent from the complete materialized writer projection. A
    /// dry-run exposes them so an approver does not treat the projected
    /// username list as authoritative.
    pub projection_gap_identities: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchProtectionUpdate {
    pub protection: BranchProtectionSummary,
    pub change: BranchProtectionChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberedTarget {
    pub repository: RepositoryTarget,
    pub number: u64,
}

/// One repository milestone, addressed by its Forgejo milestone id.
///
/// The accepted spellings always carry the `milestone/` marker so a milestone
/// id can never be parsed as an issue number or a pull-request index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilestoneTarget {
    pub repository: RepositoryTarget,
    pub id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    pub page: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub limit: u32,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoRepository {
    #[serde(default)]
    id: Option<i64>,
    full_name: String,
    name: String,
    owner: ForgejoOwner,
    private: bool,
    #[serde(default)]
    empty: bool,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    clone_url: Option<String>,
    #[serde(default)]
    ssh_url: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    open_issues_count: Option<u64>,
    #[serde(default)]
    permissions: Option<ForgejoPermissions>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoOwner {
    login: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ForgejoPermissions {
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub pull: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepositoryMetadata {
    pub resource_uri: String,
    pub id: Option<i64>,
    pub full_name: String,
    pub owner: String,
    pub name: String,
    pub private: bool,
    pub empty: bool,
    pub archived: bool,
    pub description: Option<String>,
    pub default_branch: Option<String>,
    pub clone_url: Option<String>,
    pub ssh_url: Option<String>,
    pub updated_at: Option<String>,
    pub open_issues_count: Option<u64>,
    pub permissions: Option<ForgejoPermissions>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoUser {
    login: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoServerVersion {
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoBranch {
    name: String,
    #[serde(default)]
    commit: Option<ForgejoPayloadCommit>,
    #[serde(default)]
    protected: Option<bool>,
    #[serde(default)]
    effective_branch_protection_name: Option<String>,
    #[serde(default)]
    enable_status_check: Option<bool>,
    #[serde(default)]
    required_approvals: Option<i64>,
    #[serde(default)]
    status_check_contexts: Option<Vec<String>>,
    #[serde(default)]
    user_can_merge: Option<bool>,
    #[serde(default)]
    user_can_push: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoPayloadCommit {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchStatusSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub commit_message: Option<String>,
    pub commit_timestamp: Option<String>,
    pub commit_url: Option<String>,
    pub protected: Option<bool>,
    pub effective_branch_protection_name: Option<String>,
    pub enable_status_check: Option<bool>,
    pub required_approvals: Option<i64>,
    pub required_contexts: Vec<String>,
    pub required_contexts_truncated: bool,
    pub user_can_merge: Option<bool>,
    pub user_can_push: Option<bool>,
    pub combined_state: Option<String>,
    pub total_status_count: usize,
    pub returned_status_count: usize,
    pub statuses_truncated: bool,
    pub statuses: Vec<CommitStatusSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub name: String,
    pub commit_sha: Option<String>,
    pub protected: Option<bool>,
    pub user_can_merge: Option<bool>,
    pub user_can_push: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequiredChecksSummary {
    pub resource_uri: String,
    pub repository_uri: String,
    pub branch: String,
    pub protected: Option<bool>,
    pub enable_status_check: Option<bool>,
    pub required_contexts: Vec<String>,
    pub required_contexts_truncated: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoIssue {
    number: u64,
    title: String,
    state: Option<String>,
    #[serde(default)]
    user: Option<ForgejoUser>,
    html_url: Option<String>,
    comments: Option<u64>,
    created_at: Option<String>,
    updated_at: Option<String>,
    pull_request: Option<serde_json::Value>,
    #[serde(default)]
    assignees: Option<Vec<ForgejoUser>>,
    #[serde(default)]
    labels: Option<Vec<ForgejoIssueLabel>>,
    #[serde(default)]
    milestone: Option<ForgejoMilestone>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueSummary {
    pub resource_uri: String,
    pub number: u64,
    pub title: String,
    pub state: Option<String>,
    pub html_url: Option<String>,
    pub comments: Option<u64>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub assignees: Vec<String>,
    pub is_pull_request: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MilestoneSummary {
    pub resource_uri: String,
    pub id: i64,
    pub title: String,
    pub description: Option<String>,
    pub state: Option<String>,
    pub open_issues: Option<u64>,
    pub closed_issues: Option<u64>,
    pub due_on: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub closed_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoMilestone {
    id: i64,
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    open_issues: Option<u64>,
    #[serde(default)]
    closed_issues: Option<u64>,
    #[serde(default)]
    due_on: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    closed_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoIssueLabel {
    #[serde(default)]
    name: Option<String>,
}

/// The bounded issue fields a milestone-only edit must leave untouched.
///
/// Every value is read from Forgejo before and after the PATCH so a milestone
/// link change cannot silently close, retitle, relabel, or reassign the issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueMilestoneSnapshot {
    pub resource_uri: String,
    pub number: u64,
    pub title: String,
    pub state: Option<String>,
    pub assignees: Vec<String>,
    pub labels: Vec<String>,
    pub milestone: Option<MilestoneReference>,
    pub is_pull_request: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MilestoneReference {
    pub id: i64,
    pub title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateMilestoneResult {
    pub resource_uri: String,
    pub milestone: MilestoneSummary,
    pub readback_verified: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMilestoneOptions {
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub due_on: Option<String>,
}

/// A milestone edit carries only the supplied fields.
///
/// `due_on` keeps the raw JSON value so an explicit `null` is distinguishable
/// from an absent field. Forgejo 17.0.1 ignores a null/zero deadline instead of
/// clearing it, so the gateway answers `unsupported` instead of silently
/// succeeding. `clear_due_on` makes that unsupported intent explicit as well.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMilestoneOptions {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_json_value")]
    pub due_on: Option<serde_json::Value>,
    #[serde(default)]
    pub clear_due_on: Option<bool>,
    #[serde(default)]
    pub expected_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateMilestoneResult {
    pub resource_uri: String,
    pub before: MilestoneSummary,
    pub milestone: MilestoneSummary,
    pub changed_fields: Vec<&'static str>,
    pub concurrency: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteMilestoneOptions {
    #[serde(default)]
    pub force: bool,
}

/// Exactly one of a positive milestone id or `clear_milestone: true`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIssueMilestoneOptions {
    #[serde(default)]
    pub milestone: Option<u64>,
    #[serde(default)]
    pub clear_milestone: Option<bool>,
}

impl UpdateIssueMilestoneOptions {
    /// `Some(Some(id))` sets a milestone, `Some(None)` clears it.
    pub fn requested_milestone(&self) -> Result<Option<Option<u64>>, ForgejoError> {
        match (self.milestone, self.clear_milestone) {
            (Some(id), None) if id > 0 => Ok(Some(Some(id))),
            (None, Some(true)) => Ok(Some(None)),
            _ => Err(ForgejoError::InvalidIssueMilestoneOptions),
        }
    }

    pub fn clears_milestone(&self) -> bool {
        self.clear_milestone == Some(true) && self.milestone.is_none()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateIssueMilestoneResult {
    pub resource_uri: String,
    pub before: IssueMilestoneSnapshot,
    pub issue: IssueMilestoneSnapshot,
    pub changed: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateIssueOptions {
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub assignees: Vec<String>,
    #[serde(default)]
    pub labels: Vec<i64>,
    #[serde(default)]
    pub milestone: Option<i64>,
    #[serde(default)]
    pub due_date: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateIssueResult {
    pub resource_uri: String,
    pub issue: IssueSummary,
}

/// Reviewed `PATCH /repos/{owner}/{repo}/issues/{index}` overlay payload.
///
/// Only the issue state transition and a bounded title/label/assignee update
/// are accepted. Every other field of the generated `EditIssueOption` payload
/// stays disabled until it receives its own semantic review.
///
/// An assignee array replaces the complete assignee set; an empty array clears
/// it. `Some([])` is therefore preserved instead of being skipped.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIssueStateOptions {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignees: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateIssueStateResult {
    pub resource_uri: String,
    pub requested_state: String,
    pub issue: IssueSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssigneeListSummary {
    pub resource_uri: String,
    pub returned: usize,
    pub truncated: bool,
    pub assignees: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoPullRequest {
    #[serde(default)]
    number: Option<u64>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    user: Option<ForgejoUser>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    mergeable: Option<bool>,
    #[serde(default)]
    merged: Option<bool>,
    #[serde(default)]
    merge_commit_sha: Option<String>,
    #[serde(default)]
    head: Option<ForgejoPullRequestBranch>,
    #[serde(default)]
    base: Option<ForgejoPullRequestBranch>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    assignees: Option<Vec<ForgejoUser>>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCombinedStatus {
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    total_count: Option<i64>,
    #[serde(default)]
    statuses: Option<Vec<ForgejoCommitStatus>>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoCommitStatus {
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoPullRequestBranch {
    #[serde(default, rename = "ref")]
    ref_name: Option<String>,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    repo_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestBranchSummary {
    #[serde(rename = "ref")]
    pub ref_name: Option<String>,
    pub sha: Option<String>,
    pub label: Option<String>,
    pub repo_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestSummary {
    pub resource_uri: String,
    pub number: u64,
    pub url: Option<String>,
    /// Login of the pull-request author, or `null` when Forgejo did not provide it.
    pub author: Option<String>,
    pub title: String,
    pub state: Option<String>,
    pub html_url: Option<String>,
    pub draft: Option<bool>,
    pub mergeable: Option<bool>,
    pub merged: Option<bool>,
    pub merge_commit_sha: Option<String>,
    pub head: Option<PullRequestBranchSummary>,
    pub base: Option<PullRequestBranchSummary>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub assignees: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommitStatusReadiness {
    pub sha: String,
    pub state: Option<String>,
    pub total_count: Option<i64>,
    pub statuses: Vec<CommitStatusSummary>,
    pub failing_contexts: Vec<CommitStatusSummary>,
    pub pending_contexts: Vec<CommitStatusSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommitStatusSummary {
    pub context: Option<String>,
    pub status: Option<String>,
    pub target_url: Option<String>,
    pub url: Option<String>,
    pub description: Option<String>,
}

/// One pull-request check plus the identity of the action run behind it.
///
/// A check's `target_url` is a browser path (`.../actions/runs/<index>/jobs/<n>`);
/// its run segment is `index_in_repo`, never the API run id. Resolving each
/// distinct run here lets a caller fetch the exact jobs and log without paging
/// the repository-wide run history, and distinguishes a retained run from one
/// the forge no longer has.
#[derive(Debug, Clone, Serialize)]
pub struct PullRequestCheckSummary {
    pub context: Option<String>,
    pub status: Option<String>,
    pub target_url: Option<String>,
    pub url: Option<String>,
    pub description: Option<String>,
    /// The `index_in_repo` parsed from `target_url`, when the status names an action run.
    pub run_number: Option<u64>,
    /// The API run id resolved for `run_number`; absent when unresolved or no longer retained.
    pub run_id: Option<u64>,
    /// True when the status names an action run that the repository no longer retains,
    /// so no job log can be fetched for it. False when the run is present or not referenced.
    pub log_unavailable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestChecksSummary {
    pub resource_uri: String,
    pub pull_request_uri: String,
    pub number: u64,
    pub head_sha: String,
    pub combined_state: Option<String>,
    pub total_status_count: usize,
    pub returned_status_count: usize,
    pub statuses_truncated: bool,
    pub statuses: Vec<PullRequestCheckSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestStaleClassification {
    pub is_stale: bool,
    pub reason: String,
    pub commit_count: usize,
    pub changed_file_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestReadback {
    pub pull_request: PullRequestSummary,
    pub number: u64,
    pub head_sha: Option<String>,
    pub state: Option<String>,
    pub merged: Option<bool>,
    pub merge_commit_sha: Option<String>,
    pub required_check_state: Option<CommitStatusReadiness>,
    pub branch_ref_exists: Option<bool>,
    pub stale: PullRequestStaleClassification,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreatePullRequestOptions {
    pub head: String,
    pub base: String,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: Option<bool>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub assignees: Vec<String>,
    #[serde(default)]
    pub reviewers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreatePullRequestResult {
    pub resource_uri: String,
    pub pull_request: PullRequestSummary,
    pub readback: PullRequestReadback,
    pub requested_reviewers: Vec<String>,
    pub reviewer_request_status: Option<u16>,
    pub reviewer_request_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePullRequestOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_maintainer_edit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignees: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unset_due_date: Option<bool>,
    /// Forgejo derives draft state from a work-in-progress title prefix rather
    /// than an editable column. The gateway translates this flag into the
    /// title sent upstream and verifies the returned draft state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<bool>,
    /// Optional configured WIP prefix when the instance overrides the default
    /// `WIP:` / `[WIP]` pair. Never sent to Forgejo as a field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_prefix: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestReviewersOptions {
    #[serde(default)]
    pub reviewers: Vec<String>,
    #[serde(default)]
    pub team_reviewers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequestedReviewersSummary {
    pub resource_uri: String,
    pub reviewers: Vec<String>,
    pub team_reviewers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoActionRunList {
    #[serde(default)]
    total_count: Option<u64>,
    #[serde(default)]
    workflow_runs: Vec<ForgejoActionRun>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoActionRun {
    id: u64,
    #[serde(default)]
    index_in_repo: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    trigger_event: Option<String>,
    #[serde(default)]
    workflow_id: Option<String>,
    #[serde(default)]
    commit_sha: Option<String>,
    #[serde(default)]
    prettyref: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    started: Option<String>,
    #[serde(default)]
    stopped: Option<String>,
    #[serde(default)]
    updated: Option<String>,
    #[serde(default)]
    need_approval: Option<bool>,
    #[serde(default)]
    approved_by: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunSummary {
    pub resource_uri: String,
    pub id: u64,
    pub index_in_repo: Option<u64>,
    pub title: Option<String>,
    pub status: Option<String>,
    pub event: Option<String>,
    pub trigger_event: Option<String>,
    pub workflow_id: Option<String>,
    pub commit_sha: Option<String>,
    #[serde(rename = "ref")]
    pub ref_name: Option<String>,
    pub html_url: Option<String>,
    pub created: Option<String>,
    pub started: Option<String>,
    pub stopped: Option<String>,
    pub updated: Option<String>,
    pub need_approval: Option<bool>,
    pub approved_by: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunPage {
    pub items: Vec<ActionRunSummary>,
    pub total_count: u64,
    pub limit: u32,
    pub next_cursor: Option<String>,
}

/// One reviewed runner-registration scope. The admin scope is explicit so a
/// bare organization name can never silently widen to the whole instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerScopeTarget {
    Repository(RepositoryTarget),
    Organization(String),
    Admin,
}

impl RunnerScopeTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(ForgejoError::InvalidRunnerTarget);
        }
        if value == "forgejo://admin" {
            return Ok(Self::Admin);
        }
        if let Some(organization) = value.strip_prefix("forgejo://organization/") {
            return Self::organization(organization);
        }
        if let Some(repository) = value
            .strip_prefix("forgejo://repository/")
            .or_else(|| value.strip_prefix("forgejo://repo/"))
        {
            return RepositoryTarget::parse(repository).map(Self::Repository);
        }
        if value.contains('/') {
            return RepositoryTarget::parse(value).map(Self::Repository);
        }
        Self::organization(value)
    }

    fn organization(value: &str) -> Result<Self, ForgejoError> {
        let organization = value.trim().trim_end_matches('/');
        if !valid_repository_segment(organization) {
            return Err(ForgejoError::InvalidRunnerTarget);
        }
        Ok(Self::Organization(organization.to_string()))
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Repository(_) => "repository",
            Self::Organization(_) => "organization",
            Self::Admin => "admin",
        }
    }

    pub fn resource_uri(&self) -> String {
        match self {
            Self::Repository(target) => target.resource_uri(),
            Self::Organization(organization) => {
                format!("forgejo://organization/{organization}")
            }
            Self::Admin => "forgejo://admin".to_string(),
        }
    }

    fn path(&self) -> String {
        match self {
            Self::Repository(target) => {
                format!("/repos/{}/{}/actions/runners", target.owner, target.repo)
            }
            Self::Organization(organization) => format!(
                "/orgs/{}/actions/runners",
                percent_encode_path_segment(organization)
            ),
            Self::Admin => "/admin/actions/runners".to_string(),
        }
    }

    fn runner_path(&self, runner_id: u64) -> String {
        format!("{}/{runner_id}", self.path())
    }

    fn registration_token_path(&self) -> String {
        format!("{}/registration-token", self.path())
    }

    fn visible_query(&self) -> (&'static str, String) {
        // Repository and organization inventory must prove directly owned
        // registrations. Admin inventory intentionally includes every visible
        // runner so a split pool can be verified from one readback.
        match self {
            Self::Admin => ("visible", "true".to_string()),
            Self::Repository(_) | Self::Organization(_) => ("visible", "false".to_string()),
        }
    }
}

/// One reviewed webhook read scope. The repository form needs `owner/repo`;
/// the organization form is a bare name. There is deliberately no admin form:
/// user and site-admin hooks stay outside the reviewed surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookTarget {
    Repository(RepositoryTarget),
    Organization(String),
}

impl WebhookTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(ForgejoError::InvalidWebhookTarget);
        }
        if let Some(organization) = value.strip_prefix("forgejo://organization/") {
            return Self::organization(organization);
        }
        if let Some(repository) = value.strip_prefix("forgejo://repository/") {
            return RepositoryTarget::parse(repository)
                .map(Self::Repository)
                .map_err(|_| ForgejoError::InvalidWebhookTarget);
        }
        // A different forgejo:// kind, and every other scheme, is an unknown
        // target kind rather than a repository or organization name.
        if value.contains("://") {
            return Err(ForgejoError::InvalidWebhookTarget);
        }
        if value.contains('/') {
            return RepositoryTarget::parse(value)
                .map(Self::Repository)
                .map_err(|_| ForgejoError::InvalidWebhookTarget);
        }
        // A bare target is always an organization and never a repository.
        Self::organization(value)
    }

    fn organization(value: &str) -> Result<Self, ForgejoError> {
        let organization = value.trim().trim_end_matches('/');
        if !valid_repository_segment(organization) {
            return Err(ForgejoError::InvalidWebhookTarget);
        }
        Ok(Self::Organization(organization.to_string()))
    }

    fn hooks_path(&self) -> String {
        match self {
            Self::Repository(target) => {
                format!("/repos/{}/{}/hooks", target.owner, target.repo)
            }
            Self::Organization(organization) => {
                format!("/orgs/{}/hooks", percent_encode_path_segment(organization))
            }
        }
    }

    fn hook_path(&self, hook_id: u64) -> String {
        format!("{}/{hook_id}", self.hooks_path())
    }

    /// Case-folded identity for rate-limit and reservation keys. Forgejo
    /// resolves repository owner and name case-insensitively, so every
    /// accepted spelling of one target must share one bucket.
    pub fn canonical_identity(&self) -> String {
        match self {
            Self::Repository(target) => format!(
                "forgejo://repository/{}/{}",
                target.owner.to_ascii_lowercase(),
                target.repo.to_ascii_lowercase()
            ),
            Self::Organization(organization) => {
                format!(
                    "forgejo://organization/{}",
                    organization.to_ascii_lowercase()
                )
            }
        }
    }

    /// Stable audit target for the canonical parsed target, independent of the
    /// spelling the caller used.
    pub fn audit_uri(&self) -> String {
        match self {
            Self::Repository(target) => {
                format!("forgejo://repository/{}/{}", target.owner, target.repo)
            }
            Self::Organization(organization) => {
                format!("forgejo://organization/{organization}")
            }
        }
    }

    pub fn repository(&self) -> Option<&RepositoryTarget> {
        match self {
            Self::Repository(target) => Some(target),
            Self::Organization(_) => None,
        }
    }

    pub fn hook_resource_uri(&self, hook_id: u64) -> String {
        match self {
            Self::Repository(target) => format!(
                "forgejo://repository-webhook/{}/{}/{hook_id}",
                target.owner, target.repo
            ),
            Self::Organization(organization) => {
                format!("forgejo://organization-webhook/{organization}/{hook_id}")
            }
        }
    }
}

/// The closed webhook output allowlist. This is both the deserialization and
/// serialization shape: `config.secret`, `config.authorization_header`,
/// `authorization_header`, `metadata`, and every unknown config key are absent
/// from the typed document, so no response, audit record, or error path can
/// forward them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebhookSummary {
    pub resource_uri: String,
    pub id: u64,
    pub r#type: String,
    pub url: Option<String>,
    pub content_type: Option<String>,
    pub events: Vec<String>,
    pub active: bool,
    pub branch_filter: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ForgejoHookConfig {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ForgejoHook {
    #[serde(default)]
    id: i64,
    #[serde(default, rename = "type")]
    hook_type: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    active: bool,
    #[serde(default)]
    branch_filter: String,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    config: Option<ForgejoHookConfig>,
}

impl WebhookSummary {
    fn from_forgejo(hook: ForgejoHook, target: &WebhookTarget) -> Result<Self, ForgejoError> {
        let hook_id = u64::try_from(hook.id)
            .ok()
            .filter(|hook_id| *hook_id > 0)
            .ok_or_else(|| {
                ForgejoError::Request("Forgejo returned a hook without a positive id".to_string())
            })?;
        let config = hook.config.unwrap_or_default();
        Ok(Self {
            resource_uri: target.hook_resource_uri(hook_id),
            id: hook_id,
            r#type: hook.hook_type,
            url: non_empty(hook.url).or_else(|| non_empty(config.url)),
            content_type: non_empty(hook.content_type).or_else(|| non_empty(config.content_type)),
            events: hook.events,
            active: hook.active,
            branch_filter: non_empty(Some(hook.branch_filter)),
            created_at: non_empty(hook.created_at),
            updated_at: non_empty(hook.updated_at),
        })
    }
}

/// A get_webhook body. This shape has no free-form or value-like field: the
/// only accepted key is a positive integer id.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookHookOptions {
    pub hook_id: u64,
}

impl WebhookHookOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidWebhookOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidWebhookOptions)?;
        if options.hook_id == 0 {
            return Err(ForgejoError::InvalidWebhookOptions);
        }
        Ok(options)
    }
}

/// One hook document read only to preserve the authorization header the pinned
/// Forgejo edit route would otherwise clear. The value is held for one request
/// and never serialized into a response, audit record, error, or log.
#[derive(Clone)]
pub struct WebhookCurrentState {
    pub summary: WebhookSummary,
    authorization_header: Option<String>,
}

impl WebhookCurrentState {
    pub fn authorization_header(&self) -> Option<&str> {
        self.authorization_header.as_deref()
    }
}

/// A pre-read hook document: the redacted summary plus the one secret-bearing
/// field an update must resend. Nothing else from the upstream document is
/// retained.
#[derive(Debug, Clone, Default, Deserialize)]
struct ForgejoHookEditState {
    #[serde(default)]
    authorization_header: Option<String>,
    #[serde(flatten)]
    hook: ForgejoHook,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ForgejoCreatedHook {
    #[serde(default)]
    id: i64,
}

/// The reviewed create body. The secret and authorization header are resolved
/// from references immediately before execution and are never serialized into
/// an MCP response.
#[derive(Serialize)]
pub struct CreateWebhookRequest<'a> {
    #[serde(rename = "type")]
    pub hook_type: &'static str,
    pub config: CreateWebhookConfig<'a>,
    pub events: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_filter: Option<&'a str>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_header: Option<&'a str>,
}

#[derive(Serialize)]
pub struct CreateWebhookConfig<'a> {
    pub url: &'a str,
    pub content_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<&'a str>,
}

/// The reviewed edit body. An omitted authorization header is cleared by the
/// pinned Forgejo PATCH route, so an update that means to preserve it must
/// resend the current value explicitly.
#[derive(Serialize)]
pub struct EditWebhookRequest<'a> {
    pub config: EditWebhookConfig<'a>,
    pub events: &'a [String],
    pub branch_filter: &'a str,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_header: Option<&'a str>,
}

#[derive(Serialize)]
pub struct EditWebhookConfig<'a> {
    pub url: &'a str,
    pub content_type: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunnerSummary {
    pub resource_uri: String,
    pub id: u64,
    pub uuid: String,
    pub name: String,
    pub labels: Vec<String>,
    pub labels_truncated: bool,
    pub status: Option<String>,
    /// Forgejo reports `active` while a task is executing on that
    /// registration; `idle` means online and unoccupied.
    pub busy: bool,
    pub version: Option<String>,
    pub ephemeral: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunnerPage {
    pub items: Vec<ActionRunnerSummary>,
    pub limit: u32,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoActionRunner {
    id: u64,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    ephemeral: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteActionRunnerOptions {
    pub runner_id: u64,
    pub expected_uuid: String,
}

impl DeleteActionRunnerOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidRunnerDeleteOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidRunnerDeleteOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.runner_id == 0 || !valid_runner_uuid(&self.expected_uuid) {
            return Err(ForgejoError::InvalidRunnerDeleteOptions);
        }
        Ok(())
    }

    pub fn normalized_uuid(&self) -> String {
        self.expected_uuid.trim().to_ascii_lowercase()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoRegistrationToken {
    #[serde(default)]
    token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteActionRunnerResult {
    pub resource_uri: String,
    pub runner_id: u64,
    pub uuid: String,
    pub deleted: bool,
    pub already_absent: bool,
}

impl ActionRunnerSummary {
    fn from_runner(runner: ForgejoActionRunner, target: &RunnerScopeTarget) -> Self {
        let mut labels_truncated = runner.labels.len() > 50;
        let labels = runner
            .labels
            .into_iter()
            .take(50)
            .map(|label| bounded_runner_text(label, 255, Some(&mut labels_truncated)))
            .collect::<Vec<_>>();
        let status = runner
            .status
            .map(|status| bounded_runner_text(status, 32, None));
        Self {
            resource_uri: runner_resource_uri(target, runner.id),
            id: runner.id,
            uuid: bounded_runner_text(runner.uuid, 64, None),
            name: bounded_runner_text(runner.name, 255, None),
            labels,
            labels_truncated,
            busy: status.as_deref() == Some("active"),
            status,
            version: runner
                .version
                .map(|version| bounded_runner_text(version, 128, None)),
            ephemeral: runner.ephemeral,
        }
    }
}

fn bounded_runner_text(value: String, max_chars: usize, truncated: Option<&mut bool>) -> String {
    if value.chars().count() <= max_chars {
        return value;
    }
    if let Some(truncated) = truncated {
        *truncated = true;
    }
    value.chars().take(max_chars).collect()
}

fn runner_resource_uri(target: &RunnerScopeTarget, runner_id: u64) -> String {
    match target {
        RunnerScopeTarget::Repository(repository) => format!(
            "forgejo://action-runner/repository/{}/{}/{}",
            repository.owner, repository.repo, runner_id
        ),
        RunnerScopeTarget::Organization(organization) => format!(
            "forgejo://action-runner/organization/{}/{}",
            organization, runner_id
        ),
        RunnerScopeTarget::Admin => format!("forgejo://action-runner/admin/{runner_id}"),
    }
}

fn valid_runner_uuid(value: &str) -> bool {
    let value = value.trim();
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoActionArtifact {
    id: u64,
    run_id: u64,
    name: String,
    size_in_bytes: u64,
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionArtifactSummary {
    pub resource_uri: String,
    pub id: u64,
    pub run_id: u64,
    pub name: String,
    pub size_in_bytes: u64,
    pub expired: bool,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub updated_at: Option<String>,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionArtifactPage {
    pub items: Vec<ActionArtifactSummary>,
    pub limit: u32,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub struct ActionArtifactDownload {
    pub response: reqwest::Response,
    pub size_in_bytes: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoPullRequestReview {
    id: i64,
    commit_id: Option<String>,
    dismissed: Option<bool>,
    stale: Option<bool>,
    official: Option<bool>,
    state: Option<String>,
    body: Option<String>,
    user: Option<ForgejoUser>,
    submitted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestReviewSummary {
    pub resource_uri: String,
    pub id: i64,
    pub commit_id: Option<String>,
    pub dismissed: Option<bool>,
    pub stale: Option<bool>,
    pub official: Option<bool>,
    pub state: Option<String>,
    pub body: Option<String>,
    pub user: Option<String>,
    pub submitted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubmitPullRequestReviewResult {
    pub resource_uri: String,
    pub review: PullRequestReviewSummary,
    pub create_status: u16,
    pub submit_status: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoPullRequestChangedFile {
    filename: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    additions: Option<u64>,
    #[serde(default)]
    deletions: Option<u64>,
    #[serde(default)]
    changes: Option<u64>,
    #[serde(default)]
    previous_filename: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestChangedFileSummary {
    pub filename: String,
    pub status: Option<String>,
    pub additions: u64,
    pub deletions: u64,
    pub changes: u64,
    pub previous_filename: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestDiffSummary {
    pub resource_uri: String,
    pub pull_request: PullRequestSummary,
    pub file_count: usize,
    pub returned_file_count: usize,
    pub files_truncated: bool,
    pub files: Vec<PullRequestChangedFileSummary>,
    pub diff: String,
    pub diff_bytes: usize,
    pub diff_total_bytes: usize,
    pub diff_truncated: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoRelease {
    id: i64,
    tag_name: String,
    name: Option<String>,
    draft: Option<bool>,
    prerelease: Option<bool>,
    published_at: Option<String>,
    html_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoReleaseAsset {
    id: i64,
    name: String,
    size: Option<i64>,
    browser_download_url: Option<String>,
    created_at: Option<String>,
    download_count: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseSummary {
    pub resource_uri: String,
    pub id: i64,
    pub tag_name: String,
    pub name: Option<String>,
    pub draft: Option<bool>,
    pub prerelease: Option<bool>,
    pub published_at: Option<String>,
    pub html_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoNotificationRepository {
    full_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoNotificationSubject {
    title: Option<String>,
    #[serde(rename = "type")]
    subject_type: Option<String>,
    url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoNotification {
    id: String,
    unread: Option<bool>,
    pinned: Option<bool>,
    updated_at: Option<String>,
    repository: Option<ForgejoNotificationRepository>,
    subject: Option<ForgejoNotificationSubject>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationSummary {
    pub resource_uri: String,
    pub id: String,
    pub unread: Option<bool>,
    pub pinned: Option<bool>,
    pub updated_at: Option<String>,
    pub repository_full_name: Option<String>,
    pub subject_title: Option<String>,
    pub subject_type: Option<String>,
    pub subject_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoIssueComment {
    id: i64,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    user: Option<ForgejoUser>,
    html_url: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueCommentSummary {
    pub resource_uri: String,
    pub id: i64,
    pub author: Option<String>,
    pub body: Option<String>,
    pub body_bytes: usize,
    pub body_truncated: bool,
    pub html_url: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoWikiPage {
    title: String,
    html_url: Option<String>,
    sub_url: Option<String>,
    content_base64: Option<String>,
    commit_count: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ForgejoWikiPageMetaData {
    title: String,
    html_url: Option<String>,
    sub_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WikiPageSummary {
    pub resource_uri: String,
    pub title: String,
    pub html_url: Option<String>,
    pub sub_url: Option<String>,
    pub commit_count: Option<i64>,
    pub has_content_base64: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WikiPageMetaSummary {
    pub resource_uri: String,
    pub title: String,
    pub html_url: Option<String>,
    pub sub_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WikiPageOptions {
    pub title: String,
    pub content_base64: String,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateReleaseOptions {
    pub tag_name: String,
    #[serde(default)]
    pub target_commitish: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: Option<bool>,
    #[serde(default)]
    pub prerelease: Option<bool>,
    #[serde(default)]
    pub hide_archive_links: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateReleaseResult {
    pub resource_uri: String,
    pub release: ReleaseSummary,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UploadReleaseAssetOptions {
    pub name: String,
    pub staging_id: String,
    pub content_sha256: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReleaseAssetSummary {
    pub resource_uri: String,
    pub id: i64,
    pub name: String,
    pub size: Option<i64>,
    pub browser_download_url: Option<String>,
    pub created_at: Option<String>,
    pub download_count: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MergePullRequestOptions {
    #[serde(default = "default_merge_method")]
    pub method: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub delete_branch_after_merge: Option<bool>,
    #[serde(default)]
    pub force_merge: Option<bool>,
    #[serde(default)]
    pub head_commit_id: Option<String>,
    #[serde(default)]
    pub status_check_wait_seconds: Option<u64>,
    #[serde(default)]
    pub status_check_poll_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MergePullRequestResult {
    pub resource_uri: String,
    pub merged: bool,
    pub method: String,
    pub forgejo_response: serde_json::Value,
    pub readback: PullRequestReadback,
}

pub const PULL_REQUEST_BRANCH_UPDATE_STYLES: [&str; 2] = ["rebase", "merge"];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePullRequestBranchOptions {
    pub style: String,
    /// Exact current PR head the approver reviewed. The update is refused if the
    /// live head has moved since the approval.
    pub head_commit_id: String,
    /// Exact current PR base commit the approver reviewed. The update is refused
    /// if the base has moved since the approval.
    pub base_commit_id: String,
}

impl UpdatePullRequestBranchOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body else {
            return Err(ForgejoError::InvalidPullRequestBranchUpdate);
        };
        serde_json::from_str::<Self>(body)
            .map_err(|_| ForgejoError::InvalidPullRequestBranchUpdate)
            .and_then(Self::validate)
    }

    pub fn validate(mut self) -> Result<Self, ForgejoError> {
        self.style = self.style.trim().to_ascii_lowercase();
        if !PULL_REQUEST_BRANCH_UPDATE_STYLES.contains(&self.style.as_str()) {
            return Err(ForgejoError::InvalidPullRequestBranchUpdate);
        }
        self.head_commit_id = normalize_commit_id(&self.head_commit_id)
            .ok_or(ForgejoError::InvalidPullRequestBranchUpdate)?;
        self.base_commit_id = normalize_commit_id(&self.base_commit_id)
            .ok_or(ForgejoError::InvalidPullRequestBranchUpdate)?;
        Ok(self)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PullRequestBranchUpdatePreState {
    pub head_sha: String,
    pub base_sha: String,
    pub head_branch: Option<String>,
    pub base_branch: Option<String>,
    pub head_repo_id: Option<i64>,
    pub base_repo_id: Option<i64>,
    pub default_branch: Option<String>,
    pub mergeable: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdatePullRequestBranchResult {
    pub resource_uri: String,
    pub style: String,
    pub head_commit_id: String,
    pub base_commit_id: String,
    /// True when Forgejo created a new head commit. False means the approved
    /// head already contained the approved base and the update was a no-op.
    pub head_moved: bool,
    pub already_up_to_date: bool,
    pub base_moved_during_update: bool,
    pub pre_state: PullRequestBranchUpdatePreState,
    pub readback: PullRequestReadback,
}

fn normalize_commit_id(value: &str) -> Option<String> {
    let value = value.trim();
    let valid_length = value.len() == 40 || value.len() == 64;
    if !valid_length || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

/// Normalize a pull-request review head commit id. Reviews are pinned to one
/// exact 40-character commit; SHA-256 object ids are not accepted here because
/// the review contract and the Forgejo review API both use the 40-character
/// repository head id.
pub fn normalize_review_commit_id(value: &str) -> Result<String, ForgejoError> {
    let value = value.trim();
    if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ForgejoError::InvalidPullRequestReviewCommitId);
    }
    Ok(value.to_ascii_lowercase())
}

#[derive(Debug, thiserror::Error)]
pub enum ForgejoError {
    #[error("repository target must be owner/repository")]
    InvalidTarget,
    #[error(
        "webhook target must be owner/repository, forgejo://repository/owner/repository, an organization name, or forgejo://organization/organization"
    )]
    InvalidWebhookTarget,
    #[error("webhook body must be a JSON object containing only a positive hook_id")]
    InvalidWebhookOptions,
    #[error("Forgejo rejected the webhook read with {status}")]
    WebhookUpstream { status: StatusCode },
    #[error("Forgejo rejected the webhook write with {status}")]
    WebhookMutationUpstream { status: StatusCode },
    #[error("webhook {hook_id} was not found")]
    WebhookNotFound { hook_id: u64 },
    #[error(
        "Forgejo accepted the webhook create but did not return a usable hook id; the hook may exist and requires manual verification"
    )]
    WebhookCreateUnconfirmed,
    #[error(
        "numbered target must be owner/repository#number or owner/repository#pull/<number>; forgejo://issue/owner/repository/<number> and forgejo://pull/owner/repository/<number> are also accepted"
    )]
    InvalidNumberedTarget,
    #[error(
        "milestone target must be owner/repository@milestone/<id> or forgejo://milestone/owner/repository/<id>; the id is a positive Forgejo milestone id, not an issue number"
    )]
    InvalidMilestoneTarget,
    #[error("milestone state must be open, closed, or all")]
    InvalidMilestoneState,
    #[error(
        "requested milestone id {requested} was not found; Forgejo answered with a different milestone id {actual} (name fallback is not accepted)"
    )]
    MilestoneIdMismatch { requested: u64, actual: i64 },
    #[error(
        "branch target must be owner/repository@branch or forgejo://branch/owner/repository/branch"
    )]
    InvalidBranchTarget,
    #[error("Forgejo response exceeded the {limit}-byte operation limit")]
    ResponseTooLarge { limit: usize },
    #[error("cursor must be a positive page number")]
    InvalidCursor,
    #[error("issue #{number} state is unreadable; refusing the close-keyword decision")]
    IssueStateUnreadable { number: u64 },
    #[error("issue comment body is required")]
    MissingCommentBody,
    #[error("pull request review body is required")]
    MissingPullRequestReviewBody,
    #[error("pull request review state must be COMMENT, REQUEST_CHANGES, or APPROVED")]
    InvalidPullRequestReviewState,
    #[error("pull request review commit_id is required")]
    MissingPullRequestReviewCommitId,
    #[error("pull request review commit_id must be a full 40-character hexadecimal commit sha")]
    InvalidPullRequestReviewCommitId,
    #[error("pull request review readback commit_id mismatch: expected {expected}, got {actual}")]
    PullRequestReviewCommitIdMismatch { expected: String, actual: String },
    #[error("pull request review readback state mismatch: expected {expected}, got {actual}")]
    PullRequestReviewStateMismatch { expected: String, actual: String },
    #[error("issue options body must be JSON when supplied")]
    InvalidIssueOptions,
    #[error("issue title is required")]
    MissingIssueTitle,
    #[error("issue state is required and must be open or closed")]
    InvalidIssueState,
    #[error("issue state options body must be JSON with a supported state")]
    InvalidIssueStateOptions,
    #[error("issue state assignees must be at most 50 distinct, valid Forgejo logins")]
    InvalidIssueStateAssignees,
    #[error("issue state readback mismatch: expected {expected}, got {actual}")]
    IssueStateMismatch { expected: String, actual: String },
    #[error("issue assignee readback mismatch: expected {expected:?}, got {actual:?}")]
    IssueAssigneesMismatch {
        expected: Vec<String>,
        actual: Vec<String>,
    },
    #[error("milestone options body must be a JSON object with only supported fields")]
    InvalidMilestoneOptions,
    #[error(
        "milestone title is required, must not be whitespace, and must be at most 255 characters"
    )]
    InvalidMilestoneTitle,
    #[error("milestone description must be empty or non-whitespace, and at most 65536 bytes")]
    InvalidMilestoneDescription,
    #[error("milestone state must be open or closed for a create or update")]
    InvalidMilestoneWriteState,
    #[error(
        "milestone due_on must be an RFC3339 timestamp with a timezone, or null to request a clear"
    )]
    InvalidMilestoneDueOn,
    #[error(
        "milestone update must contain at least one supported field: title, description, state, due_on, or clear_due_on"
    )]
    EmptyMilestoneUpdate,
    #[error(
        "Forgejo 17.0.1 cannot clear a milestone deadline: it ignores a null due_on and a zero-valued deadline. This gateway refuses an explicit clear (due_on:null or clear_due_on:true) with `unsupported` instead of silently keeping the old deadline"
    )]
    MilestoneDeadlineClearUnsupported,
    #[error("expected_updated_at must be an RFC3339 timestamp with a timezone")]
    InvalidMilestonePrecondition,
    #[error(
        "a different milestone (id {colliding_id}) is titled exactly \"{requested}\"; Forgejo may resolve the numeric milestone path by that name, so this write is refused"
    )]
    MilestoneNumericNameCollision { requested: u64, colliding_id: i64 },
    #[error(
        "could not verify that no other milestone is titled like the requested numeric id after {pages} result pages; the write is refused because a name fallback could target the wrong milestone"
    )]
    MilestoneNameFallbackUnverifiable { pages: u32 },
    #[error(
        "milestone precondition failed: expected updated_at {expected}, observed {actual}; nothing was written"
    )]
    MilestoneStaleUpdate { expected: String, actual: String },
    #[error(
        "milestone readback mismatch after PATCH: field {field} expected {expected:?}, got {actual:?}"
    )]
    MilestoneReadbackMismatch {
        field: &'static str,
        expected: serde_json::Value,
        actual: serde_json::Value,
    },
    #[error(
        "milestone {in_use} linked issue(s) remain attached; pass force=true with an exact-payload approval to delete it and detach them, or detach the issues first"
    )]
    MilestoneInUse { in_use: u64 },
    #[error(
        "Forgejo accepted the milestone delete but the milestone still reads back; the delete outcome is unconfirmed and requires manual verification"
    )]
    MilestoneDeleteUnconfirmed,
    #[error(
        "Forgejo accepted the milestone create but returned no usable milestone id; the milestone may exist and requires manual verification"
    )]
    MilestoneCreateUnconfirmed,
    #[error(
        "issue milestone options must contain exactly one of a positive `milestone` id or `clear_milestone: true`"
    )]
    InvalidIssueMilestoneOptions,
    #[error("issue milestone readback mismatch: expected {expected:?}, got {actual:?}")]
    IssueMilestoneMismatch {
        expected: Option<u64>,
        actual: Option<u64>,
    },
    #[error(
        "issue milestone edit changed an unrelated issue field: {field} before {before:?}, after {after:?}; the issue requires manual verification"
    )]
    IssueMilestoneSideEffect {
        field: &'static str,
        before: serde_json::Value,
        after: serde_json::Value,
    },
    #[error("wiki page options body must be JSON when supplied")]
    InvalidWikiPageOptions,
    #[error("wiki page title is required")]
    MissingWikiPageTitle,
    #[error("wiki page content_base64 is required")]
    MissingWikiPageContent,
    #[error("release options body must be JSON when supplied")]
    InvalidReleaseOptions,
    #[error("release tag_name is required")]
    MissingReleaseTag,
    #[error("release asset options body must be valid JSON")]
    InvalidReleaseAssetOptions,
    #[error("release asset name, staging_id, and content_sha256 are required")]
    MissingReleaseAssetFields,
    #[error("pull request options body must be JSON when supplied")]
    InvalidPullRequestOptions,
    #[error("pull request update body must be a JSON object with at least one supported field")]
    InvalidPullRequestUpdate,
    #[error("pull request update contains an invalid or oversized field")]
    InvalidPullRequestUpdateField,
    #[error(
        "pull request is a draft but its title has no recognized work-in-progress prefix; pass the configured draft_prefix to clear it"
    )]
    PullRequestDraftPrefixUnknown,
    #[error(
        "pull request title is only a work-in-progress prefix; give the pull request a title first"
    )]
    PullRequestDraftTitleEmpty,
    #[error("pull request draft readback mismatch: expected {expected}, got {actual}")]
    PullRequestDraftStateMismatch { expected: bool, actual: bool },
    #[error("reviewer request body must be JSON with at least one bounded reviewer")]
    InvalidReviewerRequest,
    #[error(
        "pull request #{number} author is unavailable; refusing reviewer selection because reviewer independence cannot be verified"
    )]
    ReviewerAuthorUnknown { number: u64 },
    #[error(
        "reviewer {reviewer} is the author of pull request #{number}; refusing a non-independent review request"
    )]
    ReviewerIsAuthor { number: u64, reviewer: String },
    #[error(
        "Forgejo refused reviewer selection on {repository}: the mapped identity is not the pull-request poster, the repository owner, a collaborator, or a member of an organization team with at least Read on the Pull Requests unit"
    )]
    ReviewerSelectionDenied { repository: String },
    #[error(
        "action-run status must be unknown, waiting, running, success, failure, cancelled, skipped, or blocked"
    )]
    InvalidActionRunStatus,
    #[error("action run and artifact IDs must be positive integers")]
    InvalidArtifactId,
    #[error(
        "runner target must be owner/repository, an organization name, forgejo://organization/name, or forgejo://admin"
    )]
    InvalidRunnerTarget,
    #[error("runner delete body must contain a positive runner_id and a UUID expected_uuid")]
    InvalidRunnerDeleteOptions,
    #[error("runner {runner_id} uuid mismatch: expected {expected}, got {actual}")]
    RunnerIdentityMismatch {
        runner_id: u64,
        expected: String,
        actual: String,
    },
    #[error("Forgejo returned an invalid runner registration token")]
    InvalidRunnerRegistrationToken,
    #[error("artifact does not belong to the requested action run")]
    ArtifactNotInRun,
    #[error("artifact has expired")]
    ArtifactExpired,
    #[error("artifact exceeds the configured {limit}-byte download limit")]
    ArtifactTooLarge { limit: u64 },
    #[error("branch options body must be JSON")]
    InvalidBranchOptions,
    #[error("new_branch_name is required and must be a valid branch name")]
    InvalidNewBranchName,
    #[error("old_branch_name must be a valid branch name")]
    InvalidOldBranchName,
    #[error(
        "repository file target must be owner/repository:path or forgejo://file/owner/repository/path"
    )]
    InvalidRepositoryFileTarget,
    #[error("repository file options must contain bounded base64 content and valid branch fields")]
    InvalidRepositoryFileOptions,
    #[error(
        "repository commit manifest must bind branch, base sha, message, and staged file entries"
    )]
    InvalidCommitManifest,
    #[error("mode publication capability unavailable: {reason}")]
    ModePublicationUnavailable { reason: &'static str },
    #[error("repository update body must contain at least one supported bounded field")]
    InvalidRepositoryUpdate,
    #[error(
        "branch protection requires approvals from 0 through 100, paired status-check settings with at most 50 unique bounded contexts, paired whitelist settings with at most 50 unique bounded identities, and safe explicit main creation settings"
    )]
    InvalidBranchProtectionUpdate,
    #[error(
        "branch protection update would leave the enabled merge whitelist with no merge-authorized identity, locking the repository"
    )]
    BranchProtectionLockoutRisk,
    #[error(
        "branch-protection {list} whitelist identity {login} does not exist on {repository}; refusing the update before writing because Forgejo cannot resolve it"
    )]
    BranchProtectionIdentityUnknown {
        list: &'static str,
        repository: String,
        login: String,
    },
    #[error(
        "branch-protection {list} whitelist identity {login} has effective permission {permission} on {repository}; Forgejo requires write access to the code unit and silently drops ineligible identities, so the update is refused before writing"
    )]
    BranchProtectionIdentityNotWritable {
        list: &'static str,
        repository: String,
        login: String,
        permission: String,
    },
    #[error(
        "cannot verify branch-protection {list} whitelist identity {login} on {repository}: {reason}; refusing the update before writing without a verified identity"
    )]
    BranchProtectionIdentityUnverifiable {
        list: &'static str,
        repository: String,
        login: String,
        reason: String,
    },
    #[error(
        "cannot verify the branch-protection writer projection on {repository}: {reason}; apply is refused before PATCH"
    )]
    BranchProtectionWriterProjectionUnverifiable { repository: String, reason: String },
    #[error(
        "branch-protection update is not verifiable for {identities} on {repository}: the supplied identities are absent from the complete materialized writer projection, so Forgejo's username projection may hide a stored identity. Apply is refused before PATCH; the dry-run exposes projection_gap_identities. Resolve the writer/projection gap without an automatic grant or role change"
    )]
    BranchProtectionProjectionUnverifiable {
        repository: String,
        identities: String,
    },
    #[error(
        "the current branch-protection rule on {repository} has unmanaged whitelist settings: {fields}. This operation sets usernames only and cannot set or clear teams or deploy keys, so the requested rule cannot be verified; clear them with a separately reviewed operation before retrying"
    )]
    BranchProtectionUnmanagedWhitelistsPresent { repository: String, fields: String },
    #[error(
        "Forgejo accepted the branch-protection update but the result is not sufficiently verified: {field} expected {expected}, observed {actual}. The API response projects stored identity ids through GetRepoReaders, so it cannot prove the stored list, and a non-empty team or deploy-key whitelist can grant push independently. Inspect the stored rule with a repo-admin read; this operation does not roll back or retry automatically."
    )]
    BranchProtectionReadbackMismatch {
        field: &'static str,
        expected: serde_json::Value,
        actual: serde_json::Value,
    },
    #[error("the repository default branch cannot be deleted")]
    CannotDeleteDefaultBranch,
    #[error("pull request head, base, and title are required")]
    MissingPullRequestFields,
    #[error(
        "pull request creation succeeded but readback found no open PR for repo={repo} head={head} base={base} title={title}"
    )]
    PullRequestReadbackNoMatch {
        repo: String,
        head: String,
        base: String,
        title: String,
    },
    #[error(
        "pull request creation readback is ambiguous for repo={repo} head={head} base={base} title={title}; candidates={candidates}"
    )]
    PullRequestReadbackAmbiguous {
        repo: String,
        head: String,
        base: String,
        title: String,
        candidates: String,
    },
    #[error(
        "repository file change transport was ambiguous but branch readback did not prove the intended commit for repo={repo} branch={branch}; {reason}; {diagnostic}"
    )]
    ChangeFilesReadbackNoMatch {
        repo: String,
        branch: String,
        reason: String,
        diagnostic: Box<ChangeFilesDiagnostic>,
    },
    #[error(
        "repository file change outcome is pending for repo={repo} branch={branch}; the mutation may still complete and was not replayed; {reason}; {diagnostic}"
    )]
    ChangeFilesOutcomePending {
        repo: String,
        branch: String,
        reason: String,
        diagnostic: Box<ChangeFilesDiagnostic>,
    },
    #[error("pull request #{number} is not stale: {reason}")]
    PullRequestNotStale { number: u64, reason: String },
    #[error("required checks did not pass for head {sha}: {contexts}")]
    RequiredChecksFailed { sha: String, contexts: String },
    #[error("merge options body must be JSON when supplied")]
    InvalidMergeOptions,
    #[error("unsupported merge method")]
    UnsupportedMergeMethod,
    #[error(
        "pull request branch update body must contain style rebase or merge, an exact head_commit_id, and an exact base_commit_id"
    )]
    InvalidPullRequestBranchUpdate,
    #[error(
        "pull request #{number} readback did not include the same-repository head and base commits required for a branch update"
    )]
    PullRequestBranchUpdateIncomplete { number: u64 },
    #[error("pull request #{number} must be open and unmerged before its head can be updated")]
    PullRequestBranchUpdateNotOpen { number: u64 },
    #[error(
        "pull request #{number} head repository does not match its base repository; only same-repository pull request heads can be updated"
    )]
    PullRequestBranchUpdateCrossRepository { number: u64 },
    #[error(
        "pull request #{number} head branch {branch} is the repository default branch and cannot be updated by this operation"
    )]
    CannotUpdateDefaultBranch { number: u64, branch: String },
    #[error(
        "pull request #{number} head moved: approved {expected}, live {actual}; re-review the new head before updating"
    )]
    PullRequestBranchHeadMismatch {
        number: u64,
        expected: String,
        actual: String,
    },
    #[error(
        "pull request #{number} base moved: approved {expected}, live {actual}; re-review the new base before updating"
    )]
    PullRequestBranchBaseMismatch {
        number: u64,
        expected: String,
        actual: String,
    },
    #[error("mapped principal has no Forgejo API token environment variable")]
    MissingTokenEnv,
    #[error("Forgejo API token environment variable is not set")]
    MissingToken,
    #[error("Forgejo returned {status}: {body}")]
    Api { status: StatusCode, body: String },
    #[error("Forgejo rejected the PR mutation with {status}: {body}")]
    PullRequestRejected { status: StatusCode, body: String },
    #[error("pull request merge was dispatched but its readback failed: {reason}")]
    MergeReadbackFailed { reason: String },
    #[error("Forgejo request failed: {0}")]
    Request(String),
    #[error("Forgejo returned an invalid server version {reported:?}: {reason}")]
    InvalidServerVersion { reported: String, reason: String },
    #[error(
        "unsupported Forgejo server version {reported}; the gateway supports stable 16.0.x from {required} or stable 17.0.x from 17.0.1"
    )]
    UnsupportedServerVersion {
        required: &'static str,
        reported: String,
    },
}

impl ForgejoClient {
    pub const MAX_BRANCH_STATUSES: usize = 50;
    pub const MAX_BRANCH_CONTEXTS: usize = 50;
    pub const MAX_BRANCH_RESPONSE_BYTES: usize = 64 * 1024;
    pub const MAX_STATUS_RESPONSE_BYTES: usize = 256 * 1024;
    pub const MAX_BRANCH_OUTPUT_BYTES: usize = 320 * 1024;
    pub const MAX_FILE_RESPONSE_BYTES: usize = 1536 * 1024;
    pub const MAX_ASSIGNEE_RESPONSE_BYTES: usize = 256 * 1024;
    /// Largest upstream milestone document accepted for a create, edit, or
    /// single readback. List reads use the same whole-document bound.
    pub const MAX_MILESTONE_RESPONSE_BYTES: usize = 512 * 1024;
    pub const MAX_MILESTONE_DESCRIPTION_BYTES: usize = 64 * 1024;
    pub const MAX_MILESTONE_TITLE_CHARS: usize = 255;
    /// Largest upstream webhook list/get document accepted. A hook document
    /// is secret-bearing, so it is parsed whole and immediately reduced to the
    /// allowlist instead of being streamed to a caller.
    pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 512 * 1024;
    pub const MAX_ASSIGNEES: usize = 50;
    /// Maximum rolling parse window retained while successful repository-file
    /// write responses are streamed. Forgejo may echo the complete base64 file
    /// before the compact `commit` object, so total response size must not be
    /// confused with the amount retained in memory.
    pub const MAX_FILE_WRITE_PARSE_BYTES: usize = 1536 * 1024;
    /// Largest upstream issue-comment thread read accepted before pagination.
    /// The response is bounded as one complete JSON document.
    pub const MAX_COMMENT_RESPONSE_BYTES: usize = 1024 * 1024;
    /// Per-comment body bytes returned before an explicit truncation marker.
    pub const MAX_COMMENT_BODY_BYTES: usize = 16 * 1024;

    pub fn with_timeouts(
        base_url: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, ForgejoError> {
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let artifact_http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .read_timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let collaborator_http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok(Self {
            collaborator_http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
            artifact_http,
            strict_diffpatch_cas: false,
            mode_patch_limit: 96 * 1024 * 1024,
            commit_files_limit: crate::content_staging::DEFAULT_COMMIT_FILES,
            commit_source_limit: crate::content_staging::DEFAULT_COMMIT_SOURCE_BYTES,
            request_timeout,
            rerun_gates: std::sync::Arc::new(action_rerun::ActionRerunGates::default()),
            collaborator_gate: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub const fn default_connect_timeout_seconds() -> u64 {
        DEFAULT_CONNECT_TIMEOUT.as_secs()
    }

    pub const fn default_request_timeout_seconds() -> u64 {
        DEFAULT_REQUEST_TIMEOUT.as_secs()
    }

    pub async fn verify_server_version(&self) -> Result<String, ForgejoError> {
        let url = format!("{}/api/v1/version", self.base_url);
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let reported = response
            .json::<ForgejoServerVersion>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?
            .version;
        validate_server_version(&reported)?;
        Ok(reported)
    }

    pub async fn repository_metadata(
        &self,
        token: &str,
        target: &RepositoryTarget,
    ) -> Result<(RepositoryMetadata, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let repository = response
            .json::<ForgejoRepository>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((
            RepositoryMetadata::from_repository(repository, target),
            status.as_u16(),
        ))
    }

    pub async fn branch_status(
        &self,
        token: &str,
        target: &BranchTarget,
    ) -> Result<(BranchStatusSummary, u16), ForgejoError> {
        let branch_url = format!(
            "{}/api/v1/repos/{}/{}/branches/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&target.branch)
        );
        let (branch, branch_status) = self
            .get_json_bounded::<ForgejoBranch>(
                token,
                branch_url,
                &[],
                Self::MAX_BRANCH_RESPONSE_BYTES,
            )
            .await?;
        let commit_sha = branch
            .commit
            .as_ref()
            .and_then(|commit| non_empty(commit.id.clone()));
        let combined = if let Some(sha) = commit_sha.as_deref() {
            let status_url = format!(
                "{}/api/v1/repos/{}/{}/commits/{}/status",
                self.base_url,
                target.repository.owner,
                target.repository.repo,
                percent_encode_path_segment(sha)
            );
            let (status, _) = self
                .get_json_bounded::<ForgejoCombinedStatus>(
                    token,
                    status_url,
                    &[],
                    Self::MAX_STATUS_RESPONSE_BYTES,
                )
                .await?;
            Some(status)
        } else {
            None
        };
        Ok((
            BranchStatusSummary::from_forgejo(branch, combined, target),
            branch_status,
        ))
    }

    pub async fn list_branches(
        &self,
        token: &str,
        target: &RepositoryTarget,
        page: PageRequest,
    ) -> Result<(Page<BranchSummary>, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/branches",
            self.base_url, target.owner, target.repo
        );
        let (branches, status) = self
            .get_json::<Vec<ForgejoBranch>>(token, url, &page.query())
            .await?;
        Ok((
            Page::new(
                branches
                    .into_iter()
                    .map(|branch| BranchSummary::from_forgejo(branch, target))
                    .collect(),
                page,
            ),
            status,
        ))
    }

    pub async fn required_checks(
        &self,
        token: &str,
        target: &BranchTarget,
    ) -> Result<(RequiredChecksSummary, u16), ForgejoError> {
        let branch_url = format!(
            "{}/api/v1/repos/{}/{}/branches/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&target.branch)
        );
        let (branch, status) = self
            .get_json_bounded::<ForgejoBranch>(
                token,
                branch_url,
                &[],
                Self::MAX_BRANCH_RESPONSE_BYTES,
            )
            .await?;
        Ok((RequiredChecksSummary::from_forgejo(branch, target), status))
    }

    pub async fn create_branch(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreateBranchOptions,
    ) -> Result<(CreatedBranchSummary, u16), ForgejoError> {
        options.validate()?;
        let source_branch = options.source_branch();
        let url = format!(
            "{}/api/v1/repos/{}/{}/branches",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let branch = response
            .json::<ForgejoBranch>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let summary = CreatedBranchSummary {
            resource_uri: format!(
                "forgejo://branch/{}/{}/{}",
                target.owner, target.repo, branch.name
            ),
            name: branch.name,
            source_branch: source_branch.to_string(),
            commit_sha: branch
                .commit
                .as_ref()
                .and_then(|commit| non_empty(commit.id.clone())),
        };
        Ok((summary, status.as_u16()))
    }

    pub async fn write_repository_file(
        &self,
        token: &str,
        target: &RepositoryFileTarget,
        options: &RepositoryFileWriteOptions,
        update: bool,
    ) -> Result<(RepositoryFileWriteSummary, u16), ForgejoError> {
        options.validate(update)?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/contents/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path(&target.path)
        );
        let response = self
            .http
            .request(
                if update {
                    reqwest::Method::PUT
                } else {
                    reqwest::Method::POST
                },
                url,
            )
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let commit_sha = if status.is_success() {
            extract_commit_sha_from_file_write_response(response, Self::MAX_FILE_WRITE_PARSE_BYTES)
                .await?
        } else {
            let response_body =
                read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&response_body, 4096),
            });
        };
        Ok((
            RepositoryFileWriteSummary {
                resource_uri: target.resource_uri(),
                repository_uri: target.repository.resource_uri(),
                path: target.path.clone(),
                branch: options.branch.clone(),
                new_branch: options.new_branch.clone(),
                commit_sha,
            },
            status.as_u16(),
        ))
    }

    pub async fn change_repository_files(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &ChangeFilesOptions,
        readback: Option<&ChangeFilesReadbackExpectation>,
    ) -> Result<(RepositoryCommitSummary, u16), ForgejoError> {
        if options.files.is_empty() {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        if options
            .files
            .iter()
            .any(|file| file.mode.is_some() || file.expected_prior_mode.is_some())
        {
            return self
                .change_repository_modes(
                    token,
                    target,
                    options,
                    readback.ok_or(ForgejoError::InvalidCommitManifest)?,
                )
                .await;
        }
        // One budget bounds the write and every readback the gateway may need
        // after it. Individual requests also keep their configured timeout.
        let candidate_branch = change_files_diagnostic_branch(options).unwrap_or_default();
        let trace = ChangeFilesTrace::default();
        match tokio::time::timeout(
            self.request_timeout + CHANGE_FILES_RECONCILIATION_ALLOWANCE,
            self.change_repository_files_owned(token, target, options, readback, &trace),
        )
        .await
        {
            Ok(result) => result,
            Err(_) if trace.submitted() => Err(change_files_outcome_pending(
                target,
                &candidate_branch,
                "the single commit-plus-reconciliation deadline elapsed after dispatch",
                trace.diagnostic(&candidate_branch),
            )),
            Err(_) => Err(ForgejoError::Request(
                "repository commit deadline elapsed before dispatch; no mutation was sent".into(),
            )),
        }
    }

    async fn change_repository_files_owned(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &ChangeFilesOptions,
        readback: Option<&ChangeFilesReadbackExpectation>,
        trace: &ChangeFilesTrace,
    ) -> Result<(RepositoryCommitSummary, u16), ForgejoError> {
        let candidate_branch = change_files_diagnostic_branch(options).unwrap_or_default();
        let url = format!(
            "{}/api/v1/repos/{}/{}/contents",
            self.base_url, target.owner, target.repo
        );
        trace.mark_dispatch();
        let response = match self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
        {
            Ok(response) => {
                trace.record_response(response.status(), response.headers());
                response
            }
            Err(err) if readback.is_some() && transport_error_is_ambiguous(&err) => {
                trace.mark_reconciliation();
                return self
                    .reconcile_change_files_commit(token, target, options, readback.unwrap(), trace)
                    .await;
            }
            Err(err) => return Err(ForgejoError::Request(err.to_string())),
        };
        let status = response.status();
        if status.is_success() {
            match extract_commit_sha_from_file_write_response(
                response,
                Self::MAX_FILE_WRITE_PARSE_BYTES,
            )
            .await
            {
                Ok(Some(commit_sha)) => {
                    return Ok((
                        RepositoryCommitSummary {
                            tree_sha: None,
                            repository_uri: target.resource_uri(),
                            branch: options.branch.clone(),
                            new_branch: options.new_branch.clone(),
                            commit_sha: Some(commit_sha),
                            file_count: options.files.len(),
                            reconciliation: Some(ChangeFilesReconciliation {
                                outcome: ChangeFilesOutcome::DirectResponse,
                                diagnostic: trace.diagnostic(&candidate_branch),
                            }),
                        },
                        status.as_u16(),
                    ));
                }
                // A successful status without a parseable receipt is not an
                // authoritative outcome when the manifest is available.
                Ok(None) if readback.is_none() => {
                    return Ok((
                        RepositoryCommitSummary {
                            tree_sha: None,
                            repository_uri: target.resource_uri(),
                            branch: options.branch.clone(),
                            new_branch: options.new_branch.clone(),
                            commit_sha: None,
                            file_count: options.files.len(),
                            reconciliation: Some(ChangeFilesReconciliation {
                                outcome: ChangeFilesOutcome::DirectResponse,
                                diagnostic: trace.diagnostic(&candidate_branch),
                            }),
                        },
                        status.as_u16(),
                    ));
                }
                Ok(None) => {
                    trace.mark_reconciliation();
                    return self
                        .reconcile_change_files_commit(
                            token,
                            target,
                            options,
                            readback.unwrap(),
                            trace,
                        )
                        .await;
                }
                Err(ForgejoError::Request(_)) if readback.is_some() => {
                    trace.mark_reconciliation();
                    return self
                        .reconcile_change_files_commit(
                            token,
                            target,
                            options,
                            readback.unwrap(),
                            trace,
                        )
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
        let body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await;
        let ambiguous_status = status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT;
        if ambiguous_status && let Some(readback) = readback {
            trace.mark_reconciliation();
            return self
                .reconcile_change_files_commit(token, target, options, readback, trace)
                .await;
        }
        let body = body?;
        Err(ForgejoError::Api {
            status,
            body: bounded_utf8(&body, 4096),
        })
    }

    pub async fn repository_file(
        &self,
        token: &str,
        target: &RepositoryFileTarget,
        reference: Option<&str>,
    ) -> Result<(RepositoryFileSummary, u16), ForgejoError> {
        if reference.is_some_and(|value| value.trim().is_empty() || value.len() > 255) {
            return Err(ForgejoError::InvalidRepositoryFileTarget);
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/contents/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path(&target.path)
        );
        let query = reference
            .map(|value| vec![("ref", value.to_string())])
            .unwrap_or_default();
        let (file, status) = self
            .get_json_bounded::<ForgejoRepositoryFile>(
                token,
                url,
                &query,
                Self::MAX_FILE_RESPONSE_BYTES,
            )
            .await?;
        if file.entry_type != "file" {
            return Err(ForgejoError::InvalidRepositoryFileTarget);
        }
        if let Some(content) = file.content.as_deref() {
            let compact = content
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect::<String>();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(compact)
                .map_err(|_| ForgejoError::InvalidRepositoryFileTarget)?;
            if decoded.len() > 1024 * 1024 {
                return Err(ForgejoError::ResponseTooLarge { limit: 1024 * 1024 });
            }
        }
        Ok((
            RepositoryFileSummary {
                resource_uri: target.resource_uri(),
                repository_uri: target.repository.resource_uri(),
                name: bounded_string(file.name, 255),
                path: bounded_string(file.path, 1024),
                sha: bounded_string(file.sha, 128),
                size: file.size,
                encoding: file.encoding.map(|value| bounded_string(value, 32)),
                content: file.content,
                html_url: file.html_url.map(|value| bounded_string(value, 2048)),
                download_url: file.download_url.map(|value| bounded_string(value, 2048)),
                reference: reference.map(ToString::to_string),
            },
            status,
        ))
    }

    pub async fn repository_file_metadata(
        &self,
        token: &str,
        target: &RepositoryFileTarget,
        reference: Option<&str>,
    ) -> Result<(RepositoryFileSummary, u16), ForgejoError> {
        if reference.is_some_and(|value| value.trim().is_empty() || value.len() > 255) {
            return Err(ForgejoError::InvalidRepositoryFileTarget);
        }
        let ref_name = match reference.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => value.to_string(),
            None => {
                let (metadata, _) = self.repository_metadata(token, &target.repository).await?;
                metadata
                    .default_branch
                    .filter(|branch| !branch.trim().is_empty())
                    .ok_or(ForgejoError::InvalidRepositoryFileTarget)?
            }
        };
        let tree_sha = self
            .git_commit_tree_sha(token, &target.repository, &ref_name)
            .await?;
        let (entry, status) = self
            .git_tree_blob_entry(token, &target.repository, &tree_sha, &target.path)
            .await?;
        let name = target
            .path
            .rsplit('/')
            .next()
            .unwrap_or(target.path.as_str());
        Ok((
            RepositoryFileSummary {
                resource_uri: target.resource_uri(),
                repository_uri: target.repository.resource_uri(),
                name: bounded_string(name.to_string(), 255),
                path: bounded_string(target.path.clone(), 1024),
                sha: bounded_string(entry.sha, 128),
                size: entry.size,
                encoding: None,
                content: None,
                html_url: None,
                download_url: None,
                reference: Some(ref_name),
            },
            status,
        ))
    }

    pub async fn delete_branch(
        &self,
        token: &str,
        target: &BranchTarget,
    ) -> Result<u16, ForgejoError> {
        let (repository, _) = self.repository_metadata(token, &target.repository).await?;
        if repository.default_branch.as_deref() == Some(target.branch.as_str()) {
            return Err(ForgejoError::CannotDeleteDefaultBranch);
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/branches/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&target.branch)
        );
        self.empty_mutation(token, reqwest::Method::DELETE, url)
            .await
    }

    pub async fn create_organization_team(
        &self,
        token: &str,
        organization: &str,
        options: &CreateOrganizationTeamOptions,
    ) -> Result<(serde_json::Value, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/orgs/{}/teams",
            self.base_url,
            percent_encode_path_segment(organization)
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let team = serde_json::from_slice::<serde_json::Value>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((team, status.as_u16()))
    }

    pub async fn update_repository(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &UpdateRepositoryOptions,
    ) -> Result<(RepositoryMetadata, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let repository = serde_json::from_slice::<ForgejoRepository>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((
            RepositoryMetadata::from_repository(repository, target),
            status.as_u16(),
        ))
    }

    async fn read_branch_protection(
        &self,
        token: &str,
        target: &BranchTarget,
    ) -> Result<Option<ForgejoBranchProtection>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/branch_protections/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&target.branch)
        );
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = read_bounded_body(response, Self::MAX_BRANCH_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let protection = serde_json::from_slice::<ForgejoBranchProtection>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok(Some(protection))
    }

    /// Refuse a whitelist identity that Forgejo would silently drop at write
    /// time or that is absent from the materialized writer/readback projection.
    ///
    /// Forgejo 17.0.1 (`models/git/protected_branch.go:updateUserWhitelist`)
    /// keeps only users whose effective permission grants write to the code
    /// unit. The API response (`services/convert/convert.go:ToBranchProtection`)
    /// then projects stored ids through `GetRepoReaders`: materialized access
    /// rows with at least read, plus the non-organization owner. Access rows are
    /// materialized from collaborations and team membership, so a team-only
    /// writer is projected and must not be refused. The generated assignees
    /// endpoint returns the active materialized write-access subset; it is used
    /// as the supported writer projection. An identity absent from a complete
    /// projection is a known gap and apply is refused; a truncated projection is
    /// unverifiable. This preflight never changes access or roles.
    async fn preflight_branch_protection_identities(
        &self,
        token: &str,
        target: &BranchTarget,
        options: &UpdateBranchProtectionOptions,
    ) -> Result<Vec<String>, ForgejoError> {
        if options.push_whitelist_usernames.is_none() && options.merge_whitelist_usernames.is_none()
        {
            return Ok(Vec::new());
        }
        let writers = match self.list_assignees(token, &target.repository).await {
            Ok((summary, _)) => summary,
            Err(ForgejoError::Api { status, .. }) => {
                return Err(ForgejoError::BranchProtectionWriterProjectionUnverifiable {
                    repository: target.repository.resource_uri(),
                    reason: format!("Forgejo answered {status} for the writer projection"),
                });
            }
            Err(err) => {
                return Err(ForgejoError::BranchProtectionWriterProjectionUnverifiable {
                    repository: target.repository.resource_uri(),
                    reason: err.to_string(),
                });
            }
        };
        let mut projection_gap = Vec::new();
        if let Some(identities) = &options.push_whitelist_usernames {
            for login in identities {
                self.preflight_branch_protection_identity(
                    token,
                    target,
                    "push",
                    login,
                    &writers,
                    &mut projection_gap,
                )
                .await?;
            }
        }
        if let Some(identities) = &options.merge_whitelist_usernames {
            for login in identities {
                self.preflight_branch_protection_identity(
                    token,
                    target,
                    "merge",
                    login,
                    &writers,
                    &mut projection_gap,
                )
                .await?;
            }
        }
        projection_gap.sort();
        projection_gap.dedup();
        Ok(projection_gap)
    }

    async fn preflight_branch_protection_identity(
        &self,
        token: &str,
        target: &BranchTarget,
        list: &'static str,
        login: &str,
        writers: &AssigneeListSummary,
        projection_gap: &mut Vec<String>,
    ) -> Result<(), ForgejoError> {
        let repository = target.repository.resource_uri();
        let permission = match self
            .repo_user_permission(
                token,
                &target.repository.owner,
                &target.repository.repo,
                login,
            )
            .await
        {
            Ok(permission) => permission,
            Err(ForgejoError::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                return Err(ForgejoError::BranchProtectionIdentityUnknown {
                    list,
                    repository,
                    login: login.to_string(),
                });
            }
            Err(ForgejoError::Api { status, .. }) => {
                return Err(ForgejoError::BranchProtectionIdentityUnverifiable {
                    list,
                    repository,
                    login: login.to_string(),
                    reason: format!("Forgejo answered {status} for the permission check"),
                });
            }
            Err(err) => {
                return Err(ForgejoError::BranchProtectionIdentityUnverifiable {
                    list,
                    repository,
                    login: login.to_string(),
                    reason: err.to_string(),
                });
            }
        };
        if !matches!(permission.as_str(), "write" | "admin" | "owner") {
            return Err(ForgejoError::BranchProtectionIdentityNotWritable {
                list,
                repository,
                login: login.to_string(),
                permission,
            });
        }
        let visible = writers
            .assignees
            .iter()
            .any(|writer| writer.eq_ignore_ascii_case(login));
        if !visible {
            if writers.truncated {
                return Err(ForgejoError::BranchProtectionIdentityUnverifiable {
                    list,
                    repository,
                    login: login.to_string(),
                    reason: format!(
                        "the writer projection is truncated at {} entries and cannot prove absence",
                        writers.returned
                    ),
                });
            }
            if !projection_gap
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(login))
            {
                projection_gap.push(login.to_string());
            }
        }
        Ok(())
    }

    /// Read the current branch protection and return the diff this update would
    /// apply. Nothing is written and no approval is consumed.
    pub async fn preview_branch_protection(
        &self,
        token: &str,
        target: &BranchTarget,
        options: &UpdateBranchProtectionOptions,
    ) -> Result<BranchProtectionChange, ForgejoError> {
        options.validate()?;
        options.validate_target(target)?;
        let projection_gap = self
            .preflight_branch_protection_identities(token, target, options)
            .await?;
        let current = self.read_branch_protection(token, target).await?;
        if current.is_none() && !options.create_if_missing {
            return Err(ForgejoError::Api {
                status: StatusCode::NOT_FOUND,
                body: format!(
                    "no branch protection rule named {} exists for {}/{}",
                    target.branch, target.repository.owner, target.repository.repo
                ),
            });
        }
        if let Some(current) = current.as_ref() {
            let fields = unmanaged_protection_whitelists(current);
            if !fields.is_empty() {
                return Err(ForgejoError::BranchProtectionUnmanagedWhitelistsPresent {
                    repository: target.repository.resource_uri(),
                    fields: fields.join(", "),
                });
            }
        }
        let mut change = options.change_for(current.as_ref())?;
        change.projection_gap_identities = projection_gap;
        Ok(change)
    }

    pub async fn update_branch_protection(
        &self,
        token: &str,
        target: &BranchTarget,
        options: &UpdateBranchProtectionOptions,
    ) -> Result<(BranchProtectionUpdate, u16), ForgejoError> {
        options.validate()?;
        options.validate_target(target)?;
        let projection_gap = self
            .preflight_branch_protection_identities(token, target, options)
            .await?;
        if !projection_gap.is_empty() {
            return Err(ForgejoError::BranchProtectionProjectionUnverifiable {
                repository: target.repository.resource_uri(),
                identities: projection_gap.join(", "),
            });
        }
        let current = self.read_branch_protection(token, target).await?;
        let mut proposed_change = options.change_for(current.as_ref())?;
        proposed_change.projection_gap_identities = projection_gap;
        if current.is_none() && !options.create_if_missing {
            return Err(ForgejoError::Api {
                status: StatusCode::NOT_FOUND,
                body: format!(
                    "no branch protection rule named {} exists for {}/{}",
                    target.branch, target.repository.owner, target.repository.repo
                ),
            });
        }
        if let Some(current) = current.as_ref() {
            let fields = unmanaged_protection_whitelists(current);
            if !fields.is_empty() {
                return Err(ForgejoError::BranchProtectionUnmanagedWhitelistsPresent {
                    repository: target.repository.resource_uri(),
                    fields: fields.join(", "),
                });
            }
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/branch_protections/{}",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&target.branch)
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let mut status = response.status();
        let mut body = read_bounded_body(response, Self::MAX_BRANCH_RESPONSE_BYTES).await?;
        if status == StatusCode::NOT_FOUND && options.create_if_missing {
            let mut creation = serde_json::to_value(options)
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            creation["rule_name"] = serde_json::Value::String(target.branch.clone());
            let response = self
                .http
                .post(format!(
                    "{}/api/v1/repos/{}/{}/branch_protections",
                    self.base_url, target.repository.owner, target.repository.repo
                ))
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(&creation)
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            status = response.status();
            body = read_bounded_body(response, Self::MAX_BRANCH_RESPONSE_BYTES).await?;
        }
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        // The write response is not authoritative: read the rule back and
        // compare the observed state with the approved proposed state.
        let readback = self
            .read_branch_protection(token, target)
            .await?
            .ok_or_else(|| ForgejoError::BranchProtectionReadbackMismatch {
                field: "rule name",
                expected: serde_json::json!(target.branch.as_str()),
                actual: serde_json::Value::Null,
            })?;
        let observed_rule_name = readback
            .rule_name
            .as_deref()
            .unwrap_or(&readback.branch_name);
        if observed_rule_name != target.branch {
            return Err(ForgejoError::BranchProtectionReadbackMismatch {
                field: "rule name",
                expected: serde_json::json!(target.branch.as_str()),
                actual: serde_json::json!(observed_rule_name),
            });
        }
        verify_branch_protection_readback(&proposed_change.after, &readback)?;
        let after = readback.settings();
        let changes = branch_protection_changes(proposed_change.before.as_ref(), &after);
        let change = BranchProtectionChange {
            before: proposed_change.before,
            after,
            changes,
            projection_gap_identities: proposed_change.projection_gap_identities,
        };
        Ok((
            BranchProtectionUpdate {
                protection: branch_protection_summary(target, &readback),
                change,
            },
            status.as_u16(),
        ))
    }

    pub async fn delete_repository(
        &self,
        token: &str,
        target: &RepositoryTarget,
    ) -> Result<u16, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}",
            self.base_url, target.owner, target.repo
        );
        self.empty_mutation(token, reqwest::Method::DELETE, url)
            .await
    }

    async fn empty_mutation(
        &self,
        token: &str,
        method: reqwest::Method,
        url: String,
    ) -> Result<u16, ForgejoError> {
        let response = self
            .http
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, 4096).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        Ok(status.as_u16())
    }

    pub async fn list_issues(
        &self,
        token: &str,
        target: &RepositoryTarget,
        state: Option<&str>,
        page: PageRequest,
    ) -> Result<(Page<IssueSummary>, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues",
            self.base_url, target.owner, target.repo
        );
        let mut query = page.query();
        query.push(("type", "issues".to_string()));
        if let Some(state) = state {
            query.push(("state", state.to_string()));
        }
        let (items, status) = self
            .get_json::<Vec<ForgejoIssue>>(token, url, &query)
            .await?;
        Ok((
            Page::new(
                items
                    .into_iter()
                    .map(|issue| IssueSummary::from_issue(issue, target))
                    .collect(),
                page,
            ),
            status,
        ))
    }

    /// Read one issue or pull request's state for the close-keyword decision.
    ///
    /// A `404` is an absent issue: merging the pull request cannot close it, so the
    /// caller needs no marker. A state that is neither `open` nor `closed` is refused
    /// rather than guessed, because that decision would silently accept an unmarked
    /// open issue or refuse a closed one.
    ///
    /// # Arguments
    ///
    /// * `token` - The mapped Forgejo token.
    /// * `target` - The repository the number belongs to.
    /// * `number` - The issue or pull-request index.
    ///
    /// # Returns
    ///
    /// The facts when the issue exists, or `None` when Forgejo reports no such issue.
    pub async fn get_issue_facts(
        &self,
        token: &str,
        target: &RepositoryTarget,
        number: u64,
    ) -> Result<Option<IssueFacts>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}",
            self.base_url, target.owner, target.repo, number
        );
        let issue = match self.get_json::<ForgejoIssue>(token, url, &[]).await {
            Ok((issue, _)) => issue,
            Err(ForgejoError::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let open = match issue.state.as_deref() {
            Some("open") => true,
            Some("closed") => false,
            _ => return Err(ForgejoError::IssueStateUnreadable { number }),
        };
        Ok(Some(IssueFacts {
            open,
            is_pull_request: issue.pull_request.is_some(),
        }))
    }

    /// List one bounded page of repository milestones.
    ///
    /// `state` is normalized to the documented `open`, `closed`, or `all`
    /// filter; an unsupported value is rejected before any Forgejo request. An
    /// empty upstream list is a real empty page, never an invented error.
    pub async fn list_milestones(
        &self,
        token: &str,
        target: &RepositoryTarget,
        state: Option<&str>,
        page: PageRequest,
    ) -> Result<(Page<MilestoneSummary>, u16), ForgejoError> {
        let state = normalize_milestone_state(state)?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/milestones",
            self.base_url, target.owner, target.repo
        );
        let mut query = page.query();
        query.push(("state", state.to_string()));
        let (items, status) = self
            .get_json_bounded::<Vec<ForgejoMilestone>>(
                token,
                url,
                &query,
                Self::MAX_MILESTONE_RESPONSE_BYTES,
            )
            .await?;
        Ok((
            Page::new(
                items
                    .into_iter()
                    .map(|milestone| {
                        let resource_uri = format!(
                            "forgejo://milestone/{}/{}/{}",
                            target.owner, target.repo, milestone.id
                        );
                        MilestoneSummary::from_forgejo(milestone, resource_uri)
                    })
                    .collect(),
                page,
            ),
            status,
        ))
    }

    /// Refuse a write when another milestone is titled exactly like the
    /// requested numeric id.
    ///
    /// Forgejo resolves `/milestones/{id}` first by numeric id and then by an
    /// exact milestone-name lookup. If the requested id disappears between the
    /// gateway's preflight read and the write, a milestone titled `"7"` would
    /// be edited or deleted by a request for id 7. A bounded preflight list
    /// detects that collision before any write; an unverifiable list refuses
    /// the write rather than guessing.
    pub async fn ensure_milestone_numeric_name_is_unique(
        &self,
        token: &str,
        target: &MilestoneTarget,
    ) -> Result<(), ForgejoError> {
        const PAGE_LIMIT: u32 = 50;
        const MAX_PAGES: u32 = 20;
        let numeric = target.id.to_string();
        for page in 1..=MAX_PAGES {
            let (results, _) = self
                .list_milestones(
                    token,
                    &target.repository,
                    Some("all"),
                    PageRequest {
                        page,
                        limit: PAGE_LIMIT,
                    },
                )
                .await?;
            for milestone in results.items {
                if u64::try_from(milestone.id).ok() != Some(target.id) && milestone.title == numeric
                {
                    return Err(ForgejoError::MilestoneNumericNameCollision {
                        requested: target.id,
                        colliding_id: milestone.id,
                    });
                }
            }
            if results.next_cursor.is_none() {
                return Ok(());
            }
        }
        Err(ForgejoError::MilestoneNameFallbackUnverifiable { pages: MAX_PAGES })
    }

    /// Read one repository milestone by its positive Forgejo milestone id.
    pub async fn repository_milestone(
        &self,
        token: &str,
        target: &MilestoneTarget,
    ) -> Result<(MilestoneSummary, u16), ForgejoError> {
        match self.repository_milestone_optional(token, target).await? {
            Some(result) => Ok(result),
            None => Err(ForgejoError::Api {
                status: reqwest::StatusCode::NOT_FOUND,
                body: format!("milestone {} was not found", target.id),
            }),
        }
    }

    /// List users with write access that Forgejo accepts as issue assignees.
    ///
    /// The generated endpoint has no pagination. The reply is parsed from a
    /// bounded body and reduced to at most `MAX_ASSIGNEES` login strings so a
    /// large collaborator set cannot become an unbounded model-visible result.
    pub async fn list_assignees(
        &self,
        token: &str,
        target: &RepositoryTarget,
    ) -> Result<(AssigneeListSummary, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/assignees",
            self.base_url, target.owner, target.repo
        );
        let (users, status) = self
            .get_json_bounded::<Vec<ForgejoUser>>(
                token,
                url,
                &[],
                Self::MAX_ASSIGNEE_RESPONSE_BYTES,
            )
            .await?;
        let mut assignees = users
            .into_iter()
            .filter_map(|user| non_empty(user.login))
            .collect::<Vec<_>>();
        let truncated = assignees.len() > Self::MAX_ASSIGNEES;
        assignees.truncate(Self::MAX_ASSIGNEES);
        Ok((
            AssigneeListSummary {
                resource_uri: target.resource_uri(),
                returned: assignees.len(),
                truncated,
                assignees,
            },
            status,
        ))
    }

    pub async fn list_action_runs(
        &self,
        token: &str,
        target: &RepositoryTarget,
        status_filter: Option<&str>,
        page: PageRequest,
    ) -> Result<(ActionRunPage, u16), ForgejoError> {
        if status_filter.is_some_and(|status| {
            !matches!(
                status.trim().to_ascii_lowercase().as_str(),
                "unknown"
                    | "waiting"
                    | "running"
                    | "success"
                    | "failure"
                    | "cancelled"
                    | "skipped"
                    | "blocked"
            )
        }) {
            return Err(ForgejoError::InvalidActionRunStatus);
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/actions/runs",
            self.base_url, target.owner, target.repo
        );
        let mut query = page.query();
        if let Some(status) = status_filter {
            query.push(("status", status.trim().to_ascii_lowercase()));
        }
        let (response, forgejo_status) = self
            .get_json_bounded::<ForgejoActionRunList>(
                token,
                url,
                &query,
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let mut items = response
            .workflow_runs
            .into_iter()
            .map(|run| ActionRunSummary::from_run(run, target))
            .collect::<Vec<_>>();
        items.truncate(page.limit as usize);
        let total_count = response.total_count.unwrap_or(items.len() as u64);
        let returned_through = u64::from(page.page).saturating_mul(u64::from(page.limit));
        let next_cursor = (returned_through < total_count).then(|| (page.page + 1).to_string());
        Ok((
            ActionRunPage {
                items,
                total_count,
                limit: page.limit,
                next_cursor,
            },
            forgejo_status,
        ))
    }

    pub async fn list_action_runners(
        &self,
        token: &str,
        target: &RunnerScopeTarget,
        page: PageRequest,
    ) -> Result<(ActionRunnerPage, u16), ForgejoError> {
        let url = format!("{}/api/v1{}", self.base_url, target.path());
        let mut query = page.query();
        let (visible_name, visible_value) = target.visible_query();
        query.push((visible_name, visible_value));
        let (runners, status) = self
            .get_json_bounded::<Vec<ForgejoActionRunner>>(
                token,
                url,
                &query,
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let returned_count = runners.len();
        let items = runners
            .into_iter()
            .take(page.limit as usize)
            .map(|runner| ActionRunnerSummary::from_runner(runner, target))
            .collect::<Vec<_>>();
        let next_cursor = (returned_count == page.limit as usize)
            .then(|| page.page.saturating_add(1).to_string());
        Ok((
            ActionRunnerPage {
                items,
                limit: page.limit,
                next_cursor,
            },
            status,
        ))
    }

    /// The token is returned only to the trusted caller so it can be staged;
    /// it must never be serialized into an MCP response or audit event.
    pub async fn get_action_runner_registration_token(
        &self,
        token: &str,
        target: &RunnerScopeTarget,
    ) -> Result<(String, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1{}",
            self.base_url,
            target.registration_token_path()
        );
        let (response, status) = self
            .get_json_bounded::<ForgejoRegistrationToken>(
                token,
                url,
                &[],
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let registration_token = response.token.trim().to_string();
        if registration_token.is_empty()
            || registration_token.len() > 4096
            || !registration_token
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
        {
            return Err(ForgejoError::InvalidRunnerRegistrationToken);
        }
        Ok((registration_token, status))
    }

    pub async fn delete_action_runner(
        &self,
        token: &str,
        target: &RunnerScopeTarget,
        options: &DeleteActionRunnerOptions,
    ) -> Result<(DeleteActionRunnerResult, u16), ForgejoError> {
        let expected_uuid = options.normalized_uuid();
        let resource_uri = runner_resource_uri(target, options.runner_id);
        let url = format!(
            "{}/api/v1{}",
            self.base_url,
            target.runner_path(options.runner_id)
        );
        let Some((runner, _)) = self
            .get_json_optional::<ForgejoActionRunner>(token, url.clone(), &[])
            .await?
        else {
            // Deleting an absent registration is the idempotent success the
            // split procedure needs before it registers a replacement.
            return Ok((
                DeleteActionRunnerResult {
                    resource_uri,
                    runner_id: options.runner_id,
                    uuid: expected_uuid,
                    deleted: false,
                    already_absent: true,
                },
                StatusCode::NOT_FOUND.as_u16(),
            ));
        };
        let actual_uuid = runner.uuid.trim().to_ascii_lowercase();
        if actual_uuid != expected_uuid {
            return Err(ForgejoError::RunnerIdentityMismatch {
                runner_id: options.runner_id,
                expected: expected_uuid,
                actual: if actual_uuid.is_empty() {
                    "missing".to_string()
                } else {
                    actual_uuid
                },
            });
        }
        let status = self
            .empty_mutation(token, reqwest::Method::DELETE, url)
            .await?;
        Ok((
            DeleteActionRunnerResult {
                resource_uri,
                runner_id: options.runner_id,
                uuid: expected_uuid,
                deleted: true,
                already_absent: false,
            },
            status,
        ))
    }

    pub async fn list_action_run_artifacts(
        &self,
        token: &str,
        target: &NumberedTarget,
        page: PageRequest,
        gateway_base_url: &str,
    ) -> Result<(ActionArtifactPage, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/actions/runs/{}/artifacts",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let (artifacts, status) = self
            .get_json_bounded::<Vec<ForgejoActionArtifact>>(
                token,
                url,
                &page.query(),
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let returned_count = artifacts.len();
        let next_cursor = (returned_count == page.limit as usize)
            .then(|| page.page.saturating_add(1).to_string());
        let base = gateway_base_url.trim_end_matches('/');
        let items = artifacts
            .into_iter()
            .take(page.limit as usize)
            .map(|artifact| ActionArtifactSummary {
                resource_uri: format!(
                    "forgejo://action-artifact/{}/{}/{}",
                    target.repository.owner, target.repository.repo, artifact.id
                ),
                id: artifact.id,
                run_id: artifact.run_id,
                name: bounded_string(artifact.name, 512),
                size_in_bytes: artifact.size_in_bytes,
                expired: artifact.expired,
                created_at: artifact.created_at.map(|value| bounded_string(value, 64)),
                expires_at: artifact.expires_at.map(|value| bounded_string(value, 64)),
                updated_at: artifact.updated_at.map(|value| bounded_string(value, 64)),
                download_url: format!(
                    "{base}/artifacts/{}/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number, artifact.id
                ),
            })
            .collect();
        Ok((
            ActionArtifactPage {
                items,
                limit: page.limit,
                next_cursor,
            },
            status,
        ))
    }

    pub async fn open_action_artifact(
        &self,
        token: &str,
        repository: &RepositoryTarget,
        run_id: u64,
        artifact_id: u64,
        max_bytes: u64,
    ) -> Result<ActionArtifactDownload, ForgejoError> {
        if run_id == 0 || artifact_id == 0 {
            return Err(ForgejoError::InvalidArtifactId);
        }
        let metadata_url = format!(
            "{}/api/v1/repos/{}/{}/actions/artifacts/{artifact_id}",
            self.base_url, repository.owner, repository.repo
        );
        let (artifact, _) = self
            .get_json_bounded::<ForgejoActionArtifact>(
                token,
                metadata_url,
                &[],
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        if artifact.run_id != run_id || artifact.id != artifact_id {
            return Err(ForgejoError::ArtifactNotInRun);
        }
        if artifact.expired {
            return Err(ForgejoError::ArtifactExpired);
        }
        if artifact.size_in_bytes > max_bytes {
            return Err(ForgejoError::ArtifactTooLarge { limit: max_bytes });
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/actions/artifacts/{artifact_id}/zip",
            self.base_url, repository.owner, repository.repo
        );
        let response = self
            .artifact_http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = read_bounded_body(response, 4096).await?;
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        if response
            .content_length()
            .is_some_and(|content_length| content_length > max_bytes)
        {
            return Err(ForgejoError::ArtifactTooLarge { limit: max_bytes });
        }
        Ok(ActionArtifactDownload {
            response,
            size_in_bytes: artifact.size_in_bytes,
        })
    }

    pub async fn create_issue(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreateIssueOptions,
    ) -> Result<(CreateIssueResult, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let issue = response
            .json::<ForgejoIssue>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let issue = IssueSummary::from_issue(issue, target);
        Ok((
            CreateIssueResult {
                resource_uri: issue.resource_uri.clone(),
                issue,
            },
            status.as_u16(),
        ))
    }

    /// Reviewed issue-state transition and assignee replacement.
    ///
    /// Forgejo remains the authority for repository access. The response must
    /// read back the exact requested state and, when requested, the exact
    /// assignee set; anything else is a visible failure instead of a silent
    /// dropped field.
    pub async fn update_issue_state(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &UpdateIssueStateOptions,
    ) -> Result<(UpdateIssueStateResult, u16), ForgejoError> {
        options.validate()?;
        let requested_state = options.normalized_state()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload()?)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let response_body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&response_body, 4096),
            });
        }
        let issue = serde_json::from_slice::<ForgejoIssue>(&response_body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let issue = IssueSummary::from_issue(issue, &target.repository);
        let actual_state = issue.state.clone().unwrap_or_default();
        if actual_state != requested_state {
            return Err(ForgejoError::IssueStateMismatch {
                expected: requested_state.to_string(),
                actual: actual_state,
            });
        }
        if let Some(expected) = &options.assignees {
            let expected_set = expected.iter().map(String::as_str).collect::<BTreeSet<_>>();
            let actual_set = issue
                .assignees
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            if expected_set != actual_set {
                return Err(ForgejoError::IssueAssigneesMismatch {
                    expected: expected.clone(),
                    actual: issue.assignees.clone(),
                });
            }
        }
        Ok((
            UpdateIssueStateResult {
                resource_uri: issue.resource_uri.clone(),
                requested_state: requested_state.to_string(),
                issue,
            },
            status.as_u16(),
        ))
    }

    /// Author of one issue, read through the mapped Forgejo identity.
    ///
    /// This is the only ownership input for the close-own-issue exemption. It
    /// is a bounded, non-mutating read; callers must treat an error or a missing
    /// user as "not the author" and keep the approval gate.
    pub async fn issue_author_login(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<Option<String>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let response_body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&response_body, 4096),
            });
        }
        let issue = serde_json::from_slice::<ForgejoIssue>(&response_body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok(issue.user.and_then(|user| user.login))
    }

    pub async fn create_issue_comment(
        &self,
        token: &str,
        target: &NumberedTarget,
        body: &str,
    ) -> Result<(IssueCommentSummary, u16), ForgejoError> {
        if body.trim().is_empty() {
            return Err(ForgejoError::MissingCommentBody);
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}/comments",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&serde_json::json!({ "body": body }))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let comment = response
            .json::<ForgejoIssueComment>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((
            IssueCommentSummary::from_comment(comment, target),
            status.as_u16(),
        ))
    }

    /// Create one repository milestone and verify the returned document.
    ///
    /// Forgejo has no create idempotency key. The gateway issues exactly one
    /// POST and never replays it; a transport failure is reported to the
    /// caller as an uncertain outcome instead of an invented success or a
    /// second attempt.
    pub async fn create_milestone(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreateMilestoneOptions,
    ) -> Result<(CreateMilestoneResult, u16), ForgejoError> {
        options.validate()?;
        let requested_state = options.normalized_state()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/milestones",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_MILESTONE_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let milestone = serde_json::from_slice::<ForgejoMilestone>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        if milestone.id <= 0 {
            return Err(ForgejoError::MilestoneCreateUnconfirmed);
        }
        let resource_uri = format!(
            "forgejo://milestone/{}/{}/{}",
            target.owner, target.repo, milestone.id
        );
        let summary = MilestoneSummary::from_forgejo(milestone, resource_uri);
        if summary.title != options.title.trim()
            || summary.state.as_deref() != Some(requested_state)
        {
            return Err(ForgejoError::MilestoneCreateUnconfirmed);
        }
        if let Some(description) = &options.description {
            let expected = if description.trim().is_empty() {
                None
            } else {
                Some(description.as_str())
            };
            if summary.description.as_deref() != expected {
                return Err(ForgejoError::MilestoneCreateUnconfirmed);
            }
        }
        if let Some(requested_due_on) = options.normalized_due_on()?
            && !same_instant(summary.due_on.as_deref(), Some(requested_due_on.as_str()))
        {
            return Err(ForgejoError::MilestoneCreateUnconfirmed);
        }
        Ok((
            CreateMilestoneResult {
                resource_uri: summary.resource_uri.clone(),
                milestone: summary,
                readback_verified: true,
            },
            status.as_u16(),
        ))
    }

    async fn repository_milestone_optional(
        &self,
        token: &str,
        target: &MilestoneTarget,
    ) -> Result<Option<(MilestoneSummary, u16)>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/milestones/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.id
        );
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_MILESTONE_RESPONSE_BYTES).await?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let milestone = serde_json::from_slice::<ForgejoMilestone>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let actual = u64::try_from(milestone.id).unwrap_or(0);
        if actual != target.id {
            return Err(ForgejoError::MilestoneIdMismatch {
                requested: target.id,
                actual: milestone.id,
            });
        }
        Ok(Some((
            MilestoneSummary::from_forgejo(milestone, target.resource_uri()),
            status.as_u16(),
        )))
    }

    /// PATCH only the supplied milestone fields, then verify each one.
    ///
    /// A stale precondition is refused before the write. Without a precondition
    /// the response still carries the preflight `before` snapshot and names the
    /// last-writer-wins race so a concurrent edit is never silently hidden.
    pub async fn update_milestone(
        &self,
        token: &str,
        target: &MilestoneTarget,
        options: &UpdateMilestoneOptions,
        before: MilestoneSummary,
    ) -> Result<(UpdateMilestoneResult, u16), ForgejoError> {
        options.validate()?;
        if let Some(expected) = options.expected_updated_at.as_deref() {
            let actual = before.updated_at.as_deref().unwrap_or_default();
            if expected != actual {
                return Err(ForgejoError::MilestoneStaleUpdate {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                });
            }
        }
        let requested_state = options.normalized_state()?;
        let payload = options.to_forgejo_payload()?;
        let changed_fields = options.changed_fields(&before);
        if changed_fields.is_empty() {
            return Ok((
                UpdateMilestoneResult {
                    resource_uri: before.resource_uri.clone(),
                    before: before.clone(),
                    milestone: before,
                    changed_fields,
                    concurrency: if options.expected_updated_at.is_some() {
                        "conditional".to_string()
                    } else {
                        "last-writer-wins".to_string()
                    },
                },
                200,
            ));
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/milestones/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.id
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&payload)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_MILESTONE_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let updated = serde_json::from_slice::<ForgejoMilestone>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        // The path resolves by id and then by exact name. A name fallback here
        // would edit a different milestone, so the returned identity must match
        // the preflight-verified id.
        let actual = u64::try_from(updated.id).unwrap_or(0);
        if actual != target.id {
            return Err(ForgejoError::MilestoneIdMismatch {
                requested: target.id,
                actual: updated.id,
            });
        }
        let updated = MilestoneSummary::from_forgejo(updated, target.resource_uri());
        options.verify_readback(&updated, requested_state)?;
        Ok((
            UpdateMilestoneResult {
                resource_uri: updated.resource_uri.clone(),
                before,
                milestone: updated,
                changed_fields,
                concurrency: if options.expected_updated_at.is_some() {
                    "conditional".to_string()
                } else {
                    "last-writer-wins".to_string()
                },
            },
            status.as_u16(),
        ))
    }

    /// Delete one milestone and confirm it no longer reads back.
    pub async fn delete_milestone(
        &self,
        token: &str,
        target: &MilestoneTarget,
        before: MilestoneSummary,
    ) -> Result<(u16, MilestoneSummary), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/milestones/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.id
        );
        let response = self
            .http
            .delete(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_MILESTONE_RESPONSE_BYTES).await?;
        if !status.is_success() && status != reqwest::StatusCode::NOT_FOUND {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        // A 404 or a name-fallback answer for the requested numeric id means
        // the requested id no longer exists, which confirms the delete. A
        // milestone that still reads back, or an unreadable confirmation,
        // cannot prove the outcome.
        match self.repository_milestone_optional(token, target).await {
            Ok(None) | Err(ForgejoError::MilestoneIdMismatch { .. }) => {}
            Ok(Some(_)) | Err(_) => return Err(ForgejoError::MilestoneDeleteUnconfirmed),
        }
        Ok((status.as_u16(), before))
    }

    /// Read the exact issue fields a milestone-only edit must preserve.
    pub async fn issue_milestone_snapshot(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<(IssueMilestoneSnapshot, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let (issue, status) = self
            .get_json_bounded::<ForgejoIssue>(
                token,
                url,
                &[],
                ForgejoClient::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        Ok((IssueMilestoneSnapshot::from_issue(issue, target), status))
    }

    /// Set or clear the milestone on an existing issue with one PATCH that
    /// carries nothing but the milestone field.
    pub async fn update_issue_milestone(
        &self,
        token: &str,
        target: &NumberedTarget,
        milestone: Option<u64>,
        before: IssueMilestoneSnapshot,
    ) -> Result<(UpdateIssueMilestoneResult, u16), ForgejoError> {
        let before_id = before
            .milestone
            .as_ref()
            .and_then(|value| u64::try_from(value.id).ok());
        if before_id == milestone {
            return Ok((
                UpdateIssueMilestoneResult {
                    resource_uri: before.resource_uri.clone(),
                    before: before.clone(),
                    issue: before,
                    changed: false,
                },
                200,
            ));
        }
        let payload = serde_json::json!({ "milestone": milestone.unwrap_or(0) });
        let url = format!(
            "{}/api/v1/repos/{}/{}/issues/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&payload)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let issue = serde_json::from_slice::<ForgejoIssue>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let after = IssueMilestoneSnapshot::from_issue(issue, target);
        let actual = after
            .milestone
            .as_ref()
            .and_then(|value| u64::try_from(value.id).ok());
        if actual != milestone {
            return Err(ForgejoError::IssueMilestoneMismatch {
                expected: milestone,
                actual,
            });
        }
        after.verify_unrelated_fields_unchanged(&before)?;
        Ok((
            UpdateIssueMilestoneResult {
                resource_uri: after.resource_uri.clone(),
                before,
                issue: after,
                changed: true,
            },
            status.as_u16(),
        ))
    }

    /// Read one bounded page of conversation comments for an issue or pull
    /// request. Forgejo stores pull-request conversation comments on the issue
    /// endpoint and returns the complete thread at once; the gateway applies
    /// the page window locally so callers still receive the ordinary
    /// `limit`/`next_cursor` contract.
    pub async fn list_issue_comments(
        &self,
        token: &str,
        target: &NumberedTarget,
        page: PageRequest,
        max_input_bytes: usize,
    ) -> Result<(Page<IssueCommentSummary>, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!(
                "{}/api/v1/repos/{}/{}/issues/{}/comments",
                self.base_url, target.repository.owner, target.repository.repo, target.number
            );
            let (comments, status) = self
                .get_diagnostic_json::<Vec<ForgejoIssueComment>>(token, url, &[], max_input_bytes)
                .await?;
            let total = comments.len();
            let start = (page.page.saturating_sub(1) as usize).saturating_mul(page.limit as usize);
            let items = comments
                .into_iter()
                .skip(start)
                .take(page.limit as usize)
                .map(|comment| IssueCommentSummary::from_comment(comment, target))
                .collect::<Vec<_>>();
            let next_cursor = (start.saturating_add(items.len()) < total)
                .then(|| page.page.saturating_add(1).to_string());
            Ok((
                Page {
                    items,
                    limit: page.limit,
                    next_cursor,
                },
                status,
            ))
        })
        .await
        .map_err(|_| {
            ForgejoError::Request("Forgejo issue-comment operation timed out".to_string())
        })?
    }

    pub async fn list_pull_requests(
        &self,
        token: &str,
        target: &RepositoryTarget,
        state: Option<&str>,
        page: PageRequest,
    ) -> Result<(Page<PullRequestSummary>, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls",
            self.base_url, target.owner, target.repo
        );
        let mut query = page.query();
        if let Some(state) = state {
            query.push(("state", state.to_string()));
        }
        let (items, status) = self
            .get_json::<Vec<ForgejoPullRequest>>(token, url, &query)
            .await?;
        Ok((
            Page::new(
                items
                    .into_iter()
                    .filter_map(|pull| PullRequestSummary::from_pull_request(pull, target))
                    .collect(),
                page,
            ),
            status,
        ))
    }

    /// Count every open PR, including drafts, without dropping sparse records.
    /// A bounded whole scan rejects duplicate pages or changing declared totals.
    pub async fn count_open_pull_requests(
        &self,
        token: &str,
        target: &RepositoryTarget,
    ) -> Result<usize, ForgejoError> {
        #[derive(Deserialize)]
        struct OpenPull {
            number: u64,
            state: String,
        }
        tokio::time::timeout(self.request_timeout, async {
            let mut numbers = std::collections::BTreeSet::new();
            let mut declared_total = None;
            for page in 1..=10_000 {
                let url = format!(
                    "{}/api/v1/repos/{}/{}/pulls",
                    self.base_url, target.owner, target.repo
                );
                let response = self
                    .http
                    .get(url)
                    .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                    .query(&[
                        ("state", "open".to_string()),
                        ("sort", "oldest".into()),
                        ("limit", "20".into()),
                        ("page", page.to_string()),
                    ])
                    .send()
                    .await
                    .map_err(|err| ForgejoError::Request(err.to_string()))?;
                let status = response.status();
                let total = response
                    .headers()
                    .get("x-total-count")
                    .map(|value| {
                        value
                            .to_str()
                            .ok()
                            .and_then(|value| value.parse::<usize>().ok())
                            .ok_or_else(|| ForgejoError::Request("invalid PR queue total".into()))
                    })
                    .transpose()?;
                let body = read_bounded_body(response, MAX_PR_ENUMERATION_PAGE_BYTES).await?;
                if !status.is_success() {
                    return Err(ForgejoError::Api {
                        status,
                        body: bounded_utf8(&body, 4096),
                    });
                }
                if page == 1 {
                    declared_total = total;
                }
                if total != declared_total {
                    return Err(ForgejoError::Request(
                        "PR queue changed during enumeration".into(),
                    ));
                }
                let pulls: Vec<OpenPull> = serde_json::from_slice(&body)
                    .map_err(|err| ForgejoError::Request(err.to_string()))?;
                if pulls.is_empty() {
                    if declared_total.is_some_and(|total| total != numbers.len()) {
                        return Err(ForgejoError::Request(
                            "incomplete PR queue enumeration".into(),
                        ));
                    }
                    return Ok(numbers.len());
                }
                for pull in pulls {
                    if pull.number == 0 || pull.state != "open" || !numbers.insert(pull.number) {
                        return Err(ForgejoError::Request(
                            "invalid or repeated PR queue page".into(),
                        ));
                    }
                }
            }
            Err(ForgejoError::Request(
                "PR queue scan exceeds page limit".into(),
            ))
        })
        .await
        .map_err(|_| ForgejoError::Request("PR queue scan timed out".into()))?
    }

    /// Enumerate every pull request in one upstream state under one bounded
    /// deadline. Unlike a paginated read, this scan proves completeness: it
    /// refuses a missing or changing declared total, repeated or sparse
    /// records and an incomplete final page, so a caller may treat an empty or
    /// exhausted result as the whole repository history. Each page is bounded
    /// by `MAX_PR_ENUMERATION_PAGE_BYTES`, not the smaller status-list bound.
    pub async fn enumerate_pull_requests(
        &self,
        token: &str,
        target: &RepositoryTarget,
        state: &str,
    ) -> Result<Vec<PullRequestSummary>, ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let mut numbers = std::collections::BTreeSet::new();
            let mut declared_total = None;
            let mut pulls = Vec::new();
            for page in 1..=MAX_PULL_REQUEST_ENUMERATION_PAGES {
                let url = format!(
                    "{}/api/v1/repos/{}/{}/pulls",
                    self.base_url, target.owner, target.repo
                );
                let response = self
                    .http
                    .get(url)
                    .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                    .query(&[
                        ("state", state.to_string()),
                        ("sort", "oldest".into()),
                        ("limit", "20".into()),
                        ("page", page.to_string()),
                    ])
                    .send()
                    .await
                    .map_err(|err| ForgejoError::Request(err.to_string()))?;
                let status = response.status();
                let declared = response
                    .headers()
                    .get("x-total-count")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let body = read_bounded_body(response, MAX_PR_ENUMERATION_PAGE_BYTES).await?;
                if !status.is_success() {
                    return Err(ForgejoError::Api {
                        status,
                        body: bounded_utf8(&body, 4096),
                    });
                }
                let total = declared
                    .and_then(|value| value.parse::<usize>().ok())
                    .ok_or_else(|| {
                        ForgejoError::Request(
                            "PR enumeration requires a valid declared total".into(),
                        )
                    })?;
                if page == 1 {
                    declared_total = Some(total);
                }
                if declared_total != Some(total) {
                    return Err(ForgejoError::Request(
                        "PR enumeration changed during scan".into(),
                    ));
                }
                let records: Vec<ForgejoPullRequest> = serde_json::from_slice(&body)
                    .map_err(|err| ForgejoError::Request(err.to_string()))?;
                if records.is_empty() {
                    if declared_total != Some(numbers.len()) {
                        return Err(ForgejoError::Request("incomplete PR enumeration".into()));
                    }
                    return Ok(pulls);
                }
                for record in records {
                    let number = record.number.ok_or_else(|| {
                        ForgejoError::Request("sparse PR record during enumeration".into())
                    })?;
                    if number == 0 || !numbers.insert(number) {
                        return Err(ForgejoError::Request(
                            "invalid or repeated PR record during enumeration".into(),
                        ));
                    }
                    let pull =
                        PullRequestSummary::from_pull_request(record, target).ok_or_else(|| {
                            ForgejoError::Request("incomplete PR record during enumeration".into())
                        })?;
                    pulls.push(pull);
                }
            }
            Err(ForgejoError::Request(
                "PR enumeration exceeds page limit".into(),
            ))
        })
        .await
        .map_err(|_| ForgejoError::Request("PR enumeration timed out".into()))?
    }

    pub async fn get_pull_request(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<(PullRequestSummary, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let (pull, status) = self
            .get_json_bounded::<ForgejoPullRequest>(
                token,
                url,
                &[],
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let pull =
            PullRequestSummary::from_pull_request(pull, &target.repository).ok_or_else(|| {
                ForgejoError::Request("Forgejo returned a sparse pull-request readback".to_string())
            })?;
        Ok((pull, status))
    }

    pub async fn pull_request_checks(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<(PullRequestChecksSummary, u16), ForgejoError> {
        let (pull, pull_status) = self.get_pull_request(token, target).await?;
        let head_sha = pull
            .head
            .as_ref()
            .and_then(|head| head.sha.clone())
            .ok_or_else(|| {
                ForgejoError::Request(
                    "Forgejo pull-request readback did not include a head SHA".to_string(),
                )
            })?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/commits/{}/status",
            self.base_url,
            target.repository.owner,
            target.repository.repo,
            percent_encode_path_segment(&head_sha)
        );
        let (combined, _) = self
            .get_json_bounded::<ForgejoCombinedStatus>(
                token,
                url,
                &[],
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        let mut summary = PullRequestChecksSummary::from_combined_status(
            combined,
            target,
            &pull.resource_uri,
            head_sha.clone(),
        );
        for run_number in summary.unresolved_run_numbers() {
            let run = self
                .action_run_by_number(token, &target.repository, &head_sha, run_number)
                .await?;
            summary.resolve_run(run_number, run.map(|run| run.id));
        }
        Ok((summary, pull_status))
    }

    /// Reads the one action run that reported `run_number` for `head_sha`.
    ///
    /// Forgejo filters on repository-wide `index_in_repo` here, so a single
    /// bounded request turns a check's browser run number into its API run id
    /// without paging the complete run history. `None` means the repository no
    /// longer retains a run with that number at this head.
    async fn action_run_by_number(
        &self,
        token: &str,
        target: &RepositoryTarget,
        head_sha: &str,
        run_number: u64,
    ) -> Result<Option<ActionRunSummary>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/actions/runs",
            self.base_url, target.owner, target.repo
        );
        let query = [
            ("head_sha", head_sha.to_string()),
            ("run_number", run_number.to_string()),
            ("limit", "1".to_string()),
        ];
        let (response, _) = self
            .get_json_bounded::<ForgejoActionRunList>(
                token,
                url,
                &query,
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        // Both pinned Forgejo contracts filter on repository-wide
        // `run_number`; `index_in_repo` is undocumented and may be absent, so
        // the filtered first row is authoritative.
        Ok(response
            .workflow_runs
            .into_iter()
            .next()
            .map(|run| ActionRunSummary::from_run(run, target)))
    }

    pub async fn get_pull_request_by_branch(
        &self,
        token: &str,
        target: &RepositoryTarget,
        base: &str,
        head: &str,
    ) -> Result<(PullRequestSummary, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(base),
            percent_encode_path_segment(head)
        );
        let (pull, status) = self.get_json::<ForgejoPullRequest>(token, url, &[]).await?;
        let pull = PullRequestSummary::from_pull_request(pull, target).ok_or_else(|| {
            ForgejoError::Request(
                "Forgejo returned a sparse pull-request branch readback".to_string(),
            )
        })?;
        Ok((pull, status))
    }

    pub async fn update_pull_request(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &UpdatePullRequestOptions,
    ) -> Result<(PullRequestSummary, u16), ForgejoError> {
        options.validate()?;
        let mut options = options.clone();
        let desired_draft = options.draft;
        if let Some(desired) = desired_draft {
            // Forgejo computes draft from a configurable title prefix and has no
            // draft column. Reading the current pull request is the only way to
            // translate the requested boolean without silently changing nothing.
            // A 4xx pre-read is a definitive pre-mutation rejection; surfacing it
            // as an API error would leave a PR-queue reservation unresolved.
            let (current, _) = self
                .get_pull_request(token, target)
                .await
                .map_err(pull_request_pre_read_error)?;
            let current_draft = current.draft.unwrap_or(false);
            let explicit_title = options.title.take();
            let source_title = explicit_title.as_deref().unwrap_or(&current.title);
            let prefixes = draft_prefixes(options.draft_prefix.as_deref());
            let matched = draft_prefix_match(source_title, &prefixes);
            match (desired, matched) {
                (false, Some(prefix)) => {
                    let remainder = source_title[prefix.len()..].trim_start();
                    if remainder.is_empty() {
                        return Err(ForgejoError::PullRequestDraftTitleEmpty);
                    }
                    options.title = Some(remainder.to_string());
                }
                (false, None) => {
                    if explicit_title.is_some() {
                        // A caller-supplied title without a prefix is already
                        // ready; keep it so a simultaneous title edit applies.
                        options.title = explicit_title;
                    } else if current_draft {
                        return Err(ForgejoError::PullRequestDraftPrefixUnknown);
                    }
                }
                (true, Some(_)) => {
                    options.title = explicit_title;
                }
                (true, None) => {
                    let prefix = options
                        .draft_prefix
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .unwrap_or("WIP:");
                    let separator = if prefix.chars().last().is_some_and(char::is_whitespace) {
                        ""
                    } else {
                        " "
                    };
                    options.title = Some(format!("{prefix}{separator}{source_title}"));
                }
            }
            if !options.has_forgejo_field() {
                if current.draft == Some(desired) {
                    // The pull request is already in the requested state and no
                    // other field was supplied; do not generate a no-op mutation.
                    return Ok((current, 200));
                }
                // The title already carries the prefix this gateway would use,
                // yet Forgejo reports the opposite state. Silently posting an
                // empty update would repeat the defect this operation repairs.
                return Err(ForgejoError::PullRequestDraftStateMismatch {
                    expected: desired,
                    actual: current_draft,
                });
            }
        }
        let payload = options.to_forgejo_payload()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&payload)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let response_body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ForgejoError::PullRequestRejected {
                status,
                body: bounded_utf8(&response_body, 4096),
            });
        }
        let pull = serde_json::from_slice::<ForgejoPullRequest>(&response_body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let pull =
            PullRequestSummary::from_pull_request(pull, &target.repository).ok_or_else(|| {
                ForgejoError::Request("Forgejo returned a sparse pull-request update".to_string())
            })?;
        if let Some(desired) = desired_draft {
            let actual = pull.draft.unwrap_or(false);
            if actual != desired {
                return Err(ForgejoError::PullRequestDraftStateMismatch {
                    expected: desired,
                    actual,
                });
            }
        }
        Ok((pull, status.as_u16()))
    }

    pub async fn request_reviewers(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &RequestReviewersOptions,
    ) -> Result<(RequestedReviewersSummary, u16), ForgejoError> {
        options.validate()?;
        // Independence is a property of the live pull request, so the author is read from
        // Forgejo immediately before the write. A missing author fails closed: this gateway
        // must never turn "author unknown" into "reviewer assumed independent".
        let (pull, _) = self.get_pull_request(token, target).await?;
        let author = pull.author.ok_or(ForgejoError::ReviewerAuthorUnknown {
            number: target.number,
        })?;
        if let Some(reviewer) = options
            .reviewers
            .iter()
            .find(|reviewer| reviewer.eq_ignore_ascii_case(&author))
        {
            return Err(ForgejoError::ReviewerIsAuthor {
                number: target.number,
                reviewer: reviewer.clone(),
            });
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/requested_reviewers",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(options)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let response_body = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !status.is_success() {
            let body = bounded_utf8(&response_body, 4096);
            if is_reviewer_selection_denial(status, &body) {
                return Err(ForgejoError::ReviewerSelectionDenied {
                    repository: format!("{}/{}", target.repository.owner, target.repository.repo),
                });
            }
            return Err(ForgejoError::Api { status, body });
        }
        Ok((
            RequestedReviewersSummary {
                resource_uri: format!(
                    "forgejo://pull-review-requests/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                reviewers: options.reviewers.clone(),
                team_reviewers: options.team_reviewers.clone(),
            },
            status.as_u16(),
        ))
    }

    pub async fn create_pull_request(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreatePullRequestOptions,
    ) -> Result<(CreatePullRequestResult, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::PullRequestRejected { status, body });
        }
        let raw_body = response.text().await.unwrap_or_default();
        let pull = match serde_json::from_str::<ForgejoPullRequest>(&raw_body)
            .ok()
            .and_then(|pull| PullRequestSummary::from_pull_request(pull, target))
        {
            Some(pull) => pull,
            None => {
                self.readback_created_pull_request(token, target, options)
                    .await?
            }
        };
        let mut reviewer_request_status = None;
        let mut reviewer_request_error = None;
        if !options.reviewers.is_empty() {
            let review_url = format!(
                "{}/api/v1/repos/{}/{}/pulls/{}/requested_reviewers",
                self.base_url, target.owner, target.repo, pull.number
            );
            let review_response = self
                .http
                .post(review_url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(&serde_json::json!({ "reviewers": &options.reviewers }))
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let review_status = review_response.status();
            reviewer_request_status = Some(review_status.as_u16());
            if !review_status.is_success() {
                let body = review_response.text().await.unwrap_or_default();
                reviewer_request_error = Some(
                    if is_reviewer_selection_denial(review_status, &body) {
                        format!(
                            "Forgejo refused reviewer selection on {}/{}: {REVIEWER_SELECTION_RULE}",
                            target.owner, target.repo
                        )
                    } else {
                        body
                    },
                );
            }
        }
        let readback = self
            .pull_request_readback_for_pull(token, target, pull)
            .await?;
        let pull = readback.pull_request.clone();
        Ok((
            CreatePullRequestResult {
                resource_uri: pull.resource_uri.clone(),
                pull_request: pull,
                readback,
                requested_reviewers: options.reviewers.clone(),
                reviewer_request_status,
                reviewer_request_error,
            },
            status.as_u16(),
        ))
    }

    async fn readback_created_pull_request(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreatePullRequestOptions,
    ) -> Result<PullRequestSummary, ForgejoError> {
        match self
            .get_pull_request_by_branch(token, target, &options.base, &options.head)
            .await
        {
            Ok((pull, _)) => return Ok(pull),
            Err(ForgejoError::Api { status, .. }) if status == StatusCode::NOT_FOUND => {}
            Err(_) => {}
        }
        let mut candidates = Vec::new();
        let mut page = 1;
        loop {
            let (pulls, _) = self
                .list_pull_requests(token, target, Some("open"), PageRequest { page, limit: 50 })
                .await?;
            let item_count = pulls.items.len();
            let has_next = pulls.next_cursor.is_some();
            candidates.extend(pulls.items);
            if !has_next || item_count == 0 {
                break;
            }
            page += 1;
        }
        select_created_pull_request(candidates, target, options)
    }

    pub async fn pull_request_readback(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<(PullRequestReadback, u16), ForgejoError> {
        let (pull, status) = self.get_pull_request(token, target).await?;
        let readback = self
            .pull_request_readback_for_pull(token, &target.repository, pull)
            .await?;
        Ok((readback, status))
    }

    async fn pull_request_readback_for_pull(
        &self,
        token: &str,
        target: &RepositoryTarget,
        pull: PullRequestSummary,
    ) -> Result<PullRequestReadback, ForgejoError> {
        let numbered = NumberedTarget {
            repository: target.clone(),
            number: pull.number,
        };
        let head_sha = pull.head.as_ref().and_then(|head| head.sha.clone());
        let branch_ref_exists = match pull
            .head
            .as_ref()
            .and_then(|head| head.ref_name.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(branch) => Some(self.branch_exists(token, target, branch).await?),
            None => None,
        };
        let required_check_state = match head_sha.as_deref() {
            Some(sha) => self.combined_status(token, target, sha).await?,
            None => None,
        };
        let commit_count = self.pull_request_commit_count(token, &numbered).await?;
        let changed_file_count = self
            .pull_request_changed_file_count(token, &numbered)
            .await?;
        let no_diff_ahead = commit_count == 0 && changed_file_count == 0;
        let stale = PullRequestStaleClassification {
            is_stale: no_diff_ahead,
            reason: if no_diff_ahead {
                "no commits or changed files ahead of base".to_string()
            } else {
                "pull request has commits or changed files ahead of base".to_string()
            },
            commit_count,
            changed_file_count,
        };
        Ok(PullRequestReadback {
            number: pull.number,
            head_sha,
            state: pull.state.clone(),
            merged: pull.merged,
            merge_commit_sha: pull.merge_commit_sha.clone(),
            required_check_state,
            branch_ref_exists,
            stale,
            pull_request: pull,
        })
    }

    async fn combined_status(
        &self,
        token: &str,
        target: &RepositoryTarget,
        sha: &str,
    ) -> Result<Option<CommitStatusReadiness>, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/commits/{}/status",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(sha)
        );
        let Some((status, _)) = self
            .get_json_optional::<ForgejoCombinedStatus>(token, url, &[])
            .await?
        else {
            return Ok(None);
        };
        Ok(commit_status_readiness(status, sha))
    }

    async fn branch_exists(
        &self,
        token: &str,
        target: &RepositoryTarget,
        branch: &str,
    ) -> Result<bool, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/branches/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(branch)
        );
        Ok(self
            .get_json_optional::<serde_json::Value>(token, url, &[])
            .await?
            .is_some())
    }

    async fn pull_request_commit_count(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<usize, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/commits",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        self.count_paged::<serde_json::Value>(
            token,
            url,
            vec![
                ("verification", "false".to_string()),
                ("files", "false".to_string()),
            ],
        )
        .await
    }

    async fn pull_request_changed_file_count(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<usize, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/files",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        self.count_paged::<serde_json::Value>(token, url, Vec::new())
            .await
    }

    async fn count_paged<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        extra_query: Vec<(&'static str, String)>,
    ) -> Result<usize, ForgejoError> {
        let mut count = 0usize;
        let mut page = 1u32;
        let limit = 100u32;
        loop {
            let mut query = vec![("page", page.to_string()), ("limit", limit.to_string())];
            query.extend(extra_query.iter().cloned());
            let (items, _) = self.get_json::<Vec<T>>(token, url.clone(), &query).await?;
            let item_count = items.len();
            count = count.saturating_add(item_count);
            if item_count < limit as usize {
                return Ok(count);
            }
            page += 1;
        }
    }

    pub async fn list_pull_request_reviews(
        &self,
        token: &str,
        target: &NumberedTarget,
        page: PageRequest,
        max_input_bytes: usize,
    ) -> Result<(Page<PullRequestReviewSummary>, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!(
                "{}/api/v1/repos/{}/{}/pulls/{}/reviews",
                self.base_url, target.repository.owner, target.repository.repo, target.number
            );
            let query = page.query();
            let (items, status) = self
                .get_diagnostic_json::<Vec<ForgejoPullRequestReview>>(
                    token,
                    url,
                    &query,
                    max_input_bytes,
                )
                .await?;
            Ok((
                Page::new(
                    items
                        .into_iter()
                        .map(|review| PullRequestReviewSummary::from_review(review, target))
                        .collect(),
                    page,
                ),
                status,
            ))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo review operation timed out".to_string()))?
    }

    pub async fn submit_pull_request_review(
        &self,
        token: &str,
        target: &NumberedTarget,
        body: &str,
        state: &str,
        commit_id: &str,
    ) -> Result<(SubmitPullRequestReviewResult, u16), ForgejoError> {
        if body.trim().is_empty() {
            return Err(ForgejoError::MissingPullRequestReviewBody);
        }
        let event = normalized_pull_request_review_state(state)?;
        let commit_id = normalize_review_commit_id(commit_id)?;
        let reviews_url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/reviews",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let create_response = self
            .http
            .post(&reviews_url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&serde_json::json!({
                "body": body,
                "event": event,
                "commit_id": &commit_id,
            }))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let create_status = create_response.status();
        if !create_status.is_success() {
            let body = create_response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api {
                status: create_status,
                body,
            });
        }
        let created = create_response
            .json::<ForgejoPullRequestReview>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let (review, submit_status) = if created
            .state
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("PENDING"))
        {
            let submit_url = format!("{reviews_url}/{}", created.id);
            let submit_response = self
                .http
                .post(submit_url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(&serde_json::json!({
                    "body": body,
                    "event": event,
                    "commit_id": &commit_id,
                }))
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = submit_response.status();
            if !status.is_success() {
                let body = submit_response.text().await.unwrap_or_default();
                return Err(ForgejoError::Api { status, body });
            }
            let review = submit_response
                .json::<ForgejoPullRequestReview>()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            (review, Some(status.as_u16()))
        } else {
            (created, None)
        };
        let actual_state = review.state.as_deref().unwrap_or("<missing>");
        if !actual_state.eq_ignore_ascii_case(event) {
            return Err(ForgejoError::PullRequestReviewStateMismatch {
                expected: event.to_string(),
                actual: actual_state.to_string(),
            });
        }
        let actual_commit_id = review.commit_id.as_deref().unwrap_or("<missing>");
        if !actual_commit_id.eq_ignore_ascii_case(&commit_id) {
            return Err(ForgejoError::PullRequestReviewCommitIdMismatch {
                expected: commit_id,
                actual: actual_commit_id.to_string(),
            });
        }
        let review = PullRequestReviewSummary::from_review(review, target);
        Ok((
            SubmitPullRequestReviewResult {
                resource_uri: review.resource_uri.clone(),
                review,
                create_status: create_status.as_u16(),
                submit_status,
            },
            submit_status.unwrap_or(create_status.as_u16()),
        ))
    }

    pub async fn get_pull_request_diff(
        &self,
        token: &str,
        target: &NumberedTarget,
        max_files: u32,
        max_diff_bytes: usize,
        max_input_bytes: usize,
    ) -> Result<(PullRequestDiffSummary, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let pull_url = format!(
                "{}/api/v1/repos/{}/{}/pulls/{}",
                self.base_url, target.repository.owner, target.repository.repo, target.number
            );
            let (raw_pull, _) = self
                .get_diagnostic_json::<ForgejoPullRequest>(token, pull_url, &[], max_input_bytes)
                .await?;
            let pull_request = PullRequestSummary::from_pull_request(raw_pull, &target.repository)
                .ok_or(ForgejoError::MissingPullRequestFields)?;
            let files_url = format!(
                "{}/api/v1/repos/{}/{}/pulls/{}/files",
                self.base_url, target.repository.owner, target.repository.repo, target.number
            );
            let files_query = vec![("page", "1".to_string()), ("limit", max_files.to_string())];
            let (raw_files, _) = self
                .get_diagnostic_json::<Vec<ForgejoPullRequestChangedFile>>(
                    token,
                    files_url,
                    &files_query,
                    max_input_bytes,
                )
                .await?;
            let files = raw_files
                .into_iter()
                .map(PullRequestChangedFileSummary::from_changed_file)
                .collect::<Vec<_>>();

            let diff_url = format!(
                "{}/api/v1/repos/{}/{}/pulls/{}.diff",
                self.base_url, target.repository.owner, target.repository.repo, target.number
            );
            let response = self
                .artifact_http
                .get(diff_url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .header(reqwest::header::ACCEPT, "text/plain")
                .send()
                .await
                .map_err(|_| {
                    ForgejoError::Request("Forgejo diff upstream request failed".to_string())
                })?;
            let status = response.status();
            if !status.is_success() {
                return Err(ForgejoError::Api {
                    status,
                    body: "Forgejo diff upstream request failed".to_string(),
                });
            }
            let raw_diff = read_bounded_body(response, max_input_bytes).await?;
            std::str::from_utf8(&raw_diff).map_err(|_| {
                ForgejoError::Request("Forgejo diff response is not UTF-8".to_string())
            })?;
            let diff_total_bytes = raw_diff.len();
            let diff = bounded_utf8(&raw_diff, max_diff_bytes.max(1));
            let diff_bytes = diff.len();
            let file_count = files.len();
            Ok((
                PullRequestDiffSummary {
                    resource_uri: format!(
                        "forgejo://pull/{}/{}/{}#diff",
                        target.repository.owner, target.repository.repo, target.number
                    ),
                    pull_request,
                    file_count,
                    returned_file_count: file_count,
                    files_truncated: file_count >= max_files as usize,
                    files,
                    diff,
                    diff_bytes,
                    diff_total_bytes,
                    diff_truncated: diff_total_bytes > max_diff_bytes.max(1),
                },
                status.as_u16(),
            ))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo diff operation timed out".to_string()))?
    }

    /// Read review/diff metadata without exposing upstream errors or following redirects.
    async fn get_diagnostic_json<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        query: &[(&'static str, String)],
        max_bytes: usize,
    ) -> Result<(T, u16), ForgejoError> {
        if max_bytes == 0 {
            return Err(ForgejoError::ResponseTooLarge { limit: 0 });
        }
        let response = self
            .artifact_http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|error| {
                ForgejoError::Request(
                    if error.is_timeout() {
                        "Forgejo diagnostic upstream request timed out"
                    } else {
                        "Forgejo diagnostic upstream request failed"
                    }
                    .to_string(),
                )
            })?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(ForgejoError::Api {
                status,
                body: "Forgejo diagnostic upstream request failed".to_string(),
            });
        }
        let bytes = read_bounded_body(response, max_bytes).await?;
        let value = serde_json::from_slice(&bytes).map_err(|_| {
            ForgejoError::Request("Forgejo diagnostic response is invalid".to_string())
        })?;
        Ok((value, status.as_u16()))
    }

    pub async fn list_releases(
        &self,
        token: &str,
        target: &RepositoryTarget,
        page: PageRequest,
    ) -> Result<(Page<ReleaseSummary>, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/releases",
            self.base_url, target.owner, target.repo
        );
        let query = page.query();
        let (items, status) = self
            .get_json::<Vec<ForgejoRelease>>(token, url, &query)
            .await?;
        Ok((
            Page::new(
                items
                    .into_iter()
                    .map(|release| ReleaseSummary::from_release(release, target))
                    .collect(),
                page,
            ),
            status,
        ))
    }

    /// List one bounded page of repository or organization hooks. Each item is
    /// rebuilt from the closed allowlist, and a failed upstream call yields no
    /// downstream body.
    pub async fn list_webhooks(
        &self,
        token: &str,
        target: &WebhookTarget,
        page: PageRequest,
    ) -> Result<(Page<WebhookSummary>, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hooks_path());
            let query = page.query();
            let (hooks, status) = self
                .get_webhook_json::<Vec<ForgejoHook>>(token, url, &query)
                .await?;
            let items = hooks
                .into_iter()
                .map(|hook| WebhookSummary::from_forgejo(hook, target))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((Page::new(items, page), status))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Read one repository or organization hook by positive id.
    pub async fn get_webhook(
        &self,
        token: &str,
        target: &WebhookTarget,
        hook_id: u64,
    ) -> Result<(WebhookSummary, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hook_path(hook_id));
            let (hook, status) = self
                .get_webhook_json::<ForgejoHook>(token, url, &[])
                .await?;
            Ok((WebhookSummary::from_forgejo(hook, target)?, status))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Bounded webhook-document read.
    ///
    /// Unlike the ordinary client helpers, a non-success upstream response is
    /// reduced to its status before the body is read, so a hook document or
    /// upstream error text cannot reach an MCP error, an audit record, or a
    /// log. Successful documents are size-bounded before parsing.
    async fn get_webhook_json<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        query: &[(&'static str, String)],
    ) -> Result<(T, u16), ForgejoError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ForgejoError::WebhookUpstream { status });
        }
        let body = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
        let value = serde_json::from_slice::<T>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((value, status.as_u16()))
    }

    /// Read one hook for an update, retaining the authorization header that the
    /// pinned PATCH route clears when it is omitted. Only the redacted summary
    /// and that one field survive this call.
    pub async fn webhook_current_state(
        &self,
        token: &str,
        target: &WebhookTarget,
        hook_id: u64,
    ) -> Result<Option<(WebhookCurrentState, u16)>, ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hook_path(hook_id));
            let response = self
                .http
                .get(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = response.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(ForgejoError::WebhookUpstream { status });
            }
            let body = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
            let state = serde_json::from_slice::<ForgejoHookEditState>(&body)
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let summary = WebhookSummary::from_forgejo(state.hook, target)?;
            Ok(Some((
                WebhookCurrentState {
                    summary,
                    authorization_header: non_empty(state.authorization_header),
                },
                status.as_u16(),
            )))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Create one hook. The upstream document is bounded and reduced to the new
    /// positive id before anything else is read; a failed or unparseable
    /// response never carries a hook config or error body to the caller.
    pub async fn create_webhook(
        &self,
        token: &str,
        target: &WebhookTarget,
        request: &CreateWebhookRequest<'_>,
    ) -> Result<(u64, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hooks_path());
            let response = self
                .http
                .post(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(request)
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = response.status();
            let body = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
            if !status.is_success() {
                return Err(ForgejoError::WebhookMutationUpstream { status });
            }
            let created = serde_json::from_slice::<ForgejoCreatedHook>(&body)
                .map_err(|_| ForgejoError::WebhookCreateUnconfirmed)?;
            let hook_id = u64::try_from(created.id)
                .ok()
                .filter(|hook_id| *hook_id > 0)
                .ok_or(ForgejoError::WebhookCreateUnconfirmed)?;
            Ok((hook_id, status.as_u16()))
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Replace the named mutable fields of one hook.
    pub async fn edit_webhook(
        &self,
        token: &str,
        target: &WebhookTarget,
        hook_id: u64,
        request: &EditWebhookRequest<'_>,
    ) -> Result<u16, ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hook_path(hook_id));
            let response = self
                .http
                .patch(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(request)
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = response.status();
            // Consume the body under the bound before deciding, so an error or
            // echo of the hook config cannot reach a caller.
            let _ = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
            if !status.is_success() {
                return Err(ForgejoError::WebhookMutationUpstream { status });
            }
            Ok(status.as_u16())
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Delete one hook. A 404 is an explicit absence result, not a generic
    /// upstream failure, because the reviewed contract reports it as
    /// `already_absent`.
    pub async fn delete_webhook(
        &self,
        token: &str,
        target: &WebhookTarget,
        hook_id: u64,
    ) -> Result<u16, ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!("{}/api/v1{}", self.base_url, target.hook_path(hook_id));
            let response = self
                .http
                .delete(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = response.status();
            let _ = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
            if status == StatusCode::NOT_FOUND {
                return Err(ForgejoError::WebhookNotFound { hook_id });
            }
            if !status.is_success() {
                return Err(ForgejoError::WebhookMutationUpstream { status });
            }
            Ok(status.as_u16())
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    /// Request exactly one Forgejo test delivery for a stored repository hook.
    /// The pinned contract has no organization test route.
    pub async fn test_webhook(
        &self,
        token: &str,
        repository: &RepositoryTarget,
        hook_id: u64,
    ) -> Result<u16, ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let url = format!(
                "{}/api/v1/repos/{}/{}/hooks/{hook_id}/tests",
                self.base_url, repository.owner, repository.repo
            );
            let response = self
                .http
                .post(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?;
            let status = response.status();
            let _ = read_bounded_body(response, Self::MAX_WEBHOOK_RESPONSE_BYTES).await?;
            if status == StatusCode::NOT_FOUND {
                return Err(ForgejoError::WebhookNotFound { hook_id });
            }
            if !status.is_success() {
                return Err(ForgejoError::WebhookMutationUpstream { status });
            }
            Ok(status.as_u16())
        })
        .await
        .map_err(|_| ForgejoError::Request("Forgejo webhook operation timed out".to_string()))?
    }

    pub async fn create_release(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &CreateReleaseOptions,
    ) -> Result<(CreateReleaseResult, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/releases",
            self.base_url, target.owner, target.repo
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let release = response
            .json::<ForgejoRelease>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let release = ReleaseSummary::from_release(release, target);
        Ok((
            CreateReleaseResult {
                resource_uri: release.resource_uri.clone(),
                release,
            },
            status.as_u16(),
        ))
    }

    pub async fn upload_release_asset(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &UploadReleaseAssetOptions,
        content: Vec<u8>,
    ) -> Result<(ReleaseAssetSummary, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/releases/{}/assets",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let mut part = reqwest::multipart::Part::bytes(content).file_name(options.name.clone());
        if let Some(content_type) = options
            .content_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            part = part
                .mime_str(content_type)
                .map_err(|_| ForgejoError::InvalidReleaseAssetOptions)?;
        }
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(&[("name", options.name.trim())])
            .multipart(reqwest::multipart::Form::new().part("attachment", part))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let asset = response
            .json::<ForgejoReleaseAsset>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((
            ReleaseAssetSummary {
                resource_uri: format!(
                    "forgejo://release-asset/{}/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number, asset.id
                ),
                id: asset.id,
                name: asset.name,
                size: asset.size,
                browser_download_url: asset.browser_download_url,
                created_at: asset.created_at,
                download_count: asset.download_count,
            },
            status.as_u16(),
        ))
    }

    pub async fn list_notifications(
        &self,
        token: &str,
        status_types: Option<&str>,
        page: PageRequest,
    ) -> Result<(Page<NotificationSummary>, u16), ForgejoError> {
        let url = format!("{}/api/v1/notifications", self.base_url);
        let mut query = page.query();
        if let Some(status_types) = status_types {
            query.push(("status-types", status_types.to_string()));
        }
        let (items, status) = self
            .get_json::<Vec<ForgejoNotification>>(token, url, &query)
            .await?;
        Ok((
            Page::new(
                items.into_iter().map(NotificationSummary::from).collect(),
                page,
            ),
            status,
        ))
    }

    pub async fn list_wiki_pages(
        &self,
        token: &str,
        target: &RepositoryTarget,
        page: PageRequest,
    ) -> Result<(Page<WikiPageMetaSummary>, u16), ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/wiki/pages",
            self.base_url, target.owner, target.repo
        );
        let query = page.query();
        let (items, status) = self
            .get_json::<Vec<ForgejoWikiPageMetaData>>(token, url, &query)
            .await?;
        Ok((
            Page::new(
                items
                    .into_iter()
                    .map(|item| WikiPageMetaSummary::from_page(item, target))
                    .collect(),
                page,
            ),
            status,
        ))
    }

    pub async fn get_wiki_page(
        &self,
        token: &str,
        target: &RepositoryTarget,
        page_name: &str,
    ) -> Result<(WikiPageSummary, u16), ForgejoError> {
        let page_name = page_name.trim();
        if page_name.is_empty() {
            return Err(ForgejoError::MissingWikiPageTitle);
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/wiki/page/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(page_name)
        );
        let (page, status) = self.get_json::<ForgejoWikiPage>(token, url, &[]).await?;
        Ok((WikiPageSummary::from_page(page, target), status))
    }

    pub async fn create_wiki_page(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &WikiPageOptions,
    ) -> Result<(WikiPageSummary, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/wiki/new",
            self.base_url, target.owner, target.repo
        );
        self.write_wiki_page(token, target, url, reqwest::Method::POST, options)
            .await
    }

    pub async fn update_wiki_page(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &WikiPageOptions,
    ) -> Result<(WikiPageSummary, u16), ForgejoError> {
        options.validate()?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/wiki/page/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(&options.title)
        );
        self.write_wiki_page(token, target, url, reqwest::Method::PATCH, options)
            .await
    }

    async fn write_wiki_page(
        &self,
        token: &str,
        target: &RepositoryTarget,
        url: String,
        method: reqwest::Method,
        options: &WikiPageOptions,
    ) -> Result<(WikiPageSummary, u16), ForgejoError> {
        let response = self
            .http
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let page = response
            .json::<ForgejoWikiPage>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((WikiPageSummary::from_page(page, target), status.as_u16()))
    }

    pub async fn merge_pull_request_with_readback(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &MergePullRequestOptions,
        readback: &PullRequestReadback,
    ) -> Result<(MergePullRequestResult, u16), ForgejoError> {
        options.validate()?;
        self.wait_for_merge_checks(token, &target.repository, readback, options)
            .await?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/merge",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&options.to_forgejo_payload())
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ForgejoError::Api { status, body });
        }
        let forgejo_response = if body.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&body).unwrap_or_else(|_| serde_json::json!({ "body": body }))
        };
        let (post_merge_readback, _) =
            self.pull_request_readback(token, target)
                .await
                .map_err(|err| ForgejoError::MergeReadbackFailed {
                    reason: err.to_string(),
                })?;
        Ok((
            MergePullRequestResult {
                resource_uri: format!(
                    "forgejo://pull/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                merged: true,
                method: options.method.clone(),
                forgejo_response,
                readback: post_merge_readback,
            },
            status.as_u16(),
        ))
    }

    pub async fn update_pull_request_branch(
        &self,
        token: &str,
        target: &NumberedTarget,
        options: &UpdatePullRequestBranchOptions,
    ) -> Result<(UpdatePullRequestBranchResult, u16), ForgejoError> {
        let options = options.clone().validate()?;
        let (pull, _) = self.get_pull_request(token, target).await?;
        if pull.state.as_deref() != Some("open") || pull.merged == Some(true) {
            return Err(ForgejoError::PullRequestBranchUpdateNotOpen {
                number: target.number,
            });
        }
        let head = pull
            .head
            .as_ref()
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        let base = pull
            .base
            .as_ref()
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        let head_sha = head
            .sha
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        let base_sha = base
            .sha
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        let (repository, _) = self.repository_metadata(token, &target.repository).await?;
        let repository_id =
            repository
                .id
                .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                    number: target.number,
                })?;
        if head.repo_id != Some(repository_id) || base.repo_id != Some(repository_id) {
            return Err(ForgejoError::PullRequestBranchUpdateCrossRepository {
                number: target.number,
            });
        }
        let default_branch = repository
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        let head_branch = head
            .ref_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?;
        if head_branch == default_branch {
            return Err(ForgejoError::CannotUpdateDefaultBranch {
                number: target.number,
                branch: head_branch.to_string(),
            });
        }
        if !head_sha.eq_ignore_ascii_case(&options.head_commit_id) {
            return Err(ForgejoError::PullRequestBranchHeadMismatch {
                number: target.number,
                expected: options.head_commit_id.clone(),
                actual: head_sha.to_ascii_lowercase(),
            });
        }
        if !base_sha.eq_ignore_ascii_case(&options.base_commit_id) {
            return Err(ForgejoError::PullRequestBranchBaseMismatch {
                number: target.number,
                expected: options.base_commit_id.clone(),
                actual: base_sha.to_ascii_lowercase(),
            });
        }
        let pre_state = PullRequestBranchUpdatePreState {
            head_sha: head_sha.to_ascii_lowercase(),
            base_sha: base_sha.to_ascii_lowercase(),
            head_branch: Some(head_branch.to_string()),
            base_branch: base
                .ref_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string),
            head_repo_id: head.repo_id,
            base_repo_id: base.repo_id,
            default_branch: Some(default_branch.to_string()),
            mergeable: pull.mergeable,
        };
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}/update",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(&[("style", options.style.as_str())])
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        // Forgejo returns an empty 200. Drain a small bounded body so a proxy
        // cannot pin the connection on unexpected content.
        let _ = read_bounded_body(response, 4096).await?;
        let (readback, _) = self.pull_request_readback(token, target).await?;
        let post_head = readback
            .head_sha
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?
            .to_ascii_lowercase();
        let post_base = readback
            .pull_request
            .base
            .as_ref()
            .and_then(|branch| branch.sha.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::PullRequestBranchUpdateIncomplete {
                number: target.number,
            })?
            .to_ascii_lowercase();
        if readback.state.as_deref() != Some("open") || readback.merged == Some(true) {
            return Err(ForgejoError::PullRequestBranchUpdateNotOpen {
                number: target.number,
            });
        }
        let head_moved = post_head != options.head_commit_id;
        Ok((
            UpdatePullRequestBranchResult {
                resource_uri: format!(
                    "forgejo://pull/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                style: options.style,
                head_commit_id: options.head_commit_id,
                base_commit_id: options.base_commit_id.clone(),
                head_moved,
                already_up_to_date: !head_moved,
                base_moved_during_update: post_base != options.base_commit_id,
                pre_state,
                readback,
            },
            status.as_u16(),
        ))
    }

    pub async fn close_stale_pull_request(
        &self,
        token: &str,
        target: &NumberedTarget,
    ) -> Result<(PullRequestReadback, u16), ForgejoError> {
        let (readback, _) = self.pull_request_readback(token, target).await?;
        if !readback.stale.is_stale {
            return Err(ForgejoError::PullRequestNotStale {
                number: target.number,
                reason: readback.stale.reason,
            });
        }
        let comment = format!(
            "Closing stale PR #{number}: no commits or diff are ahead of the base branch. head_sha={head_sha} branch_ref_exists={branch_ref_exists:?}",
            number = target.number,
            head_sha = readback.head_sha.as_deref().unwrap_or("unknown"),
            branch_ref_exists = readback.branch_ref_exists,
        );
        self.create_issue_comment(token, target, &comment).await?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let response = self
            .http
            .patch(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&serde_json::json!({ "state": "closed" }))
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let (closed_readback, _) = self.pull_request_readback(token, target).await?;
        Ok((closed_readback, status.as_u16()))
    }

    async fn wait_for_merge_checks(
        &self,
        token: &str,
        target: &RepositoryTarget,
        readback: &PullRequestReadback,
        options: &MergePullRequestOptions,
    ) -> Result<(), ForgejoError> {
        let Some(head_sha) = readback.head_sha.as_deref() else {
            return Ok(());
        };
        let Some(base_branch) = readback
            .pull_request
            .base
            .as_ref()
            .and_then(|base| base.ref_name.as_deref())
        else {
            return Ok(());
        };
        let branch_url = format!(
            "{}/api/v1/repos/{}/{}/branches/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(base_branch)
        );
        let (branch, _) = self
            .get_json_bounded::<ForgejoBranch>(
                token,
                branch_url,
                &[],
                Self::MAX_BRANCH_RESPONSE_BYTES,
            )
            .await?;
        let required_contexts = merge_required_contexts(branch);
        if required_contexts.is_empty() {
            return Ok(());
        }
        let wait_seconds = options.status_check_wait_seconds.unwrap_or(0);
        let poll_seconds = options.status_check_poll_seconds.unwrap_or(5).max(1);
        let started = std::time::Instant::now();
        loop {
            let readiness = self.combined_status(token, target, head_sha).await?;
            let blocking_contexts =
                blocking_required_contexts(readiness.as_ref(), &required_contexts);
            if blocking_contexts.is_empty() {
                return Ok(());
            }
            if started.elapsed().as_secs() >= wait_seconds {
                return Err(ForgejoError::RequiredChecksFailed {
                    sha: head_sha.to_string(),
                    contexts: blocking_contexts.join("; "),
                });
            }
            tokio::time::sleep(std::time::Duration::from_secs(poll_seconds)).await;
        }
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        query: &[(&'static str, String)],
    ) -> Result<(T, u16), ForgejoError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(ForgejoError::Api { status, body });
        }
        let value = response
            .json::<T>()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((value, status.as_u16()))
    }

    async fn get_json_bounded<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        query: &[(&'static str, String)],
        max_bytes: usize,
    ) -> Result<(T, u16), ForgejoError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = read_bounded_body(response, max_bytes).await?;
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: bounded_utf8(&body, 4096),
            });
        }
        let value = serde_json::from_slice::<T>(&body)
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        Ok((value, status.as_u16()))
    }

    async fn git_commit_tree_sha(
        &self,
        token: &str,
        repository: &RepositoryTarget,
        reference: &str,
    ) -> Result<String, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/git/commits/{}",
            self.base_url,
            repository.owner,
            repository.repo,
            percent_encode_path(reference),
        );
        let query = [
            ("stat", "false".to_string()),
            ("verification", "false".to_string()),
            ("files", "false".to_string()),
        ];
        let (commit, _) = self
            .get_json_bounded::<ForgejoCommitTreeSha>(
                token,
                url,
                &query,
                Self::MAX_STATUS_RESPONSE_BYTES,
            )
            .await?;
        Ok(commit.commit.tree.sha)
    }

    async fn reconcile_change_files_commit(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &ChangeFilesOptions,
        expectation: &ChangeFilesReadbackExpectation,
        trace: &ChangeFilesTrace,
    ) -> Result<(RepositoryCommitSummary, u16), ForgejoError> {
        // The write response was ambiguous. Only the branch Forgejo was asked
        // to publish to can prove this exact commit; `branch` alone is the
        // base branch whenever `new_branch` is present.
        let candidate_branch = change_files_candidate_branch(options)?;
        trace.mark_reconciliation();
        let branch_target = BranchTarget {
            repository: RepositoryTarget {
                owner: target.owner.clone(),
                repo: target.repo.clone(),
            },
            branch: candidate_branch.clone(),
        };
        let branch_status = match self.branch_status(token, &branch_target).await {
            Ok((status, _)) => status,
            Err(ForgejoError::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                return Err(change_files_outcome_pending(
                    target,
                    &candidate_branch,
                    "candidate branch readback returned 404; branch absence does not prove the mutation was rejected",
                    trace.diagnostic(&candidate_branch),
                ));
            }
            Err(err) => {
                return Err(change_files_pending_readback_error(
                    target,
                    &candidate_branch,
                    "candidate branch readback",
                    &err,
                    trace,
                ));
            }
        };
        let Some(head_sha) = branch_status
            .commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Err(change_files_outcome_pending(
                target,
                &candidate_branch,
                "candidate branch readback did not include a commit SHA; the commit may still complete",
                trace.diagnostic(&candidate_branch),
            ));
        };
        if head_sha == expectation.base_sha.trim() {
            return Err(change_files_outcome_pending(
                target,
                &candidate_branch,
                "candidate branch head still matches the intended base SHA; the commit may still complete",
                trace.diagnostic(&candidate_branch),
            ));
        }
        let url = format!(
            "{}/api/v1/repos/{}/{}/git/commits/{}",
            self.base_url,
            target.owner,
            target.repo,
            percent_encode_path_segment(head_sha),
        );
        let query = [
            ("stat", "false".to_string()),
            ("verification", "false".to_string()),
            ("files", "true".to_string()),
        ];
        let commit = match self
            .get_json_bounded::<ForgejoGitCommitReadback>(
                token,
                url,
                &query,
                if options
                    .files
                    .iter()
                    .any(|file| file.mode.is_some() || file.expected_prior_mode.is_some())
                {
                    self.mode_patch_limit
                } else {
                    Self::MAX_STATUS_RESPONSE_BYTES
                },
            )
            .await
        {
            Ok((commit, _)) => commit,
            Err(err) => {
                return Err(change_files_pending_readback_error(
                    target,
                    &candidate_branch,
                    "commit readback",
                    &err,
                    trace,
                ));
            }
        };
        let diagnostic = trace.diagnostic(&candidate_branch);
        if !commit_message_matches(&expectation.message, &commit.commit.message) {
            return Err(change_files_readback_no_match(
                target,
                &candidate_branch,
                "commit message does not match the intended manifest message",
                diagnostic,
            ));
        }
        let base_sha = expectation.base_sha.trim();
        if commit.parents.len() != 1 || commit.parents[0].sha.trim() != base_sha {
            return Err(change_files_readback_no_match(
                target,
                &candidate_branch,
                "commit parents do not include the intended base SHA",
                diagnostic,
            ));
        }
        let mut expected_paths = expectation.paths.clone();
        expected_paths.sort();
        let mut actual_paths = commit
            .files
            .iter()
            .map(|file| file.filename.clone())
            .collect::<Vec<_>>();
        actual_paths.sort();
        if expected_paths != actual_paths {
            return Err(change_files_readback_no_match(
                target,
                &candidate_branch,
                "commit affected files do not match the intended manifest paths",
                diagnostic,
            ));
        }
        let tree_sha = match commit
            .commit
            .tree
            .as_ref()
            .map(|tree| tree.sha.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
        {
            Some(tree_sha) => tree_sha,
            None => {
                return Err(change_files_readback_no_match(
                    target,
                    &candidate_branch,
                    "commit readback did not include a tree SHA",
                    diagnostic,
                ));
            }
        };
        let mode_aware = options
            .files
            .iter()
            .any(|file| file.mode.is_some() || file.expected_prior_mode.is_some());
        let mut cache = mode_publication::TreeCache::default();
        for blob in &expectation.blobs {
            if !mode_aware {
                cache = mode_publication::TreeCache::default();
            }
            let entry = match self
                .mode_entry(token, target, &tree_sha, &blob.path, &mut cache)
                .await
            {
                Ok(entry) => entry,
                Err(err) => {
                    return Err(change_files_pending_readback_error(
                        target,
                        &candidate_branch,
                        "commit tree readback",
                        &err,
                        trace,
                    ));
                }
            };
            let Some(entry) = entry else {
                return Err(change_files_readback_no_match(
                    target,
                    &candidate_branch,
                    "committed blob is absent from complete tree",
                    diagnostic,
                ));
            };
            if entry.sha.trim() != blob.blob_sha.trim()
                || blob
                    .mode
                    .as_ref()
                    .is_some_and(|mode| entry.mode.as_ref() != Some(mode))
            {
                return Err(change_files_readback_no_match(
                    target,
                    &candidate_branch,
                    &format!(
                        "committed blob for {} does not match staged content",
                        blob.path
                    ),
                    diagnostic,
                ));
            }
        }
        for path in &expectation.deleted_paths {
            if !mode_aware {
                cache = mode_publication::TreeCache::default();
            }
            let entry = match self
                .mode_entry(token, target, &tree_sha, path, &mut cache)
                .await
            {
                Ok(entry) => entry,
                Err(err) => {
                    return Err(change_files_pending_readback_error(
                        target,
                        &candidate_branch,
                        "commit tree readback",
                        &err,
                        trace,
                    ));
                }
            };
            if entry.is_some() {
                return Err(change_files_readback_no_match(
                    target,
                    &candidate_branch,
                    &format!("deleted path {} is still present in the commit tree", path),
                    diagnostic,
                ));
            }
        }
        Ok((
            RepositoryCommitSummary {
                tree_sha: Some(cache.resolved(&tree_sha).to_string()),
                repository_uri: target.resource_uri(),
                branch: options.branch.clone(),
                new_branch: options.new_branch.clone(),
                commit_sha: Some(bounded_string(commit.sha, 128)),
                file_count: options.files.len(),
                reconciliation: Some(ChangeFilesReconciliation {
                    outcome: ChangeFilesOutcome::Reconciled,
                    diagnostic: trace.diagnostic(&candidate_branch),
                }),
            },
            StatusCode::CREATED.as_u16(),
        ))
    }

    async fn git_tree_blob_entry(
        &self,
        token: &str,
        repository: &RepositoryTarget,
        tree_sha: &str,
        path: &str,
    ) -> Result<(ForgejoGitTreeEntry, u16), ForgejoError> {
        let mut cache = mode_publication::TreeCache::default();
        let entry = tokio::time::timeout(
            self.request_timeout,
            self.mode_entry(token, repository, tree_sha, path, &mut cache),
        )
        .await
        .map_err(|_| ForgejoError::Request("complete Git tree read timed out".into()))??
        .ok_or(ForgejoError::InvalidRepositoryFileTarget)?;
        if entry.entry_type != "blob" {
            return Err(ForgejoError::InvalidRepositoryFileTarget);
        }
        Ok((entry, StatusCode::OK.as_u16()))
    }

    async fn get_json_optional<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
        query: &[(&'static str, String)],
    ) -> Result<Option<(T, u16)>, ForgejoError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|err| ForgejoError::Request(err.to_string()))?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(ForgejoError::Api {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(decode_optional_json(&body)?.map(|value| (value, status.as_u16())))
    }
}

fn decode_optional_json<T: for<'de> Deserialize<'de>>(
    body: &[u8],
) -> Result<Option<T>, ForgejoError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(body)
        .map(Some)
        .map_err(|err| ForgejoError::Request(err.to_string()))
}

impl CreateIssueOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::MissingIssueTitle);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidIssueOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.title.trim().is_empty() {
            return Err(ForgejoError::MissingIssueTitle);
        }
        Ok(())
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({ "title": self.title.trim() });
        if let Some(body) = &self.body {
            value["body"] = serde_json::json!(body);
        }
        if let Some(assignee) = self
            .assignee
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["assignee"] = serde_json::json!(assignee);
        }
        let assignees = self
            .assignees
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if !assignees.is_empty() {
            value["assignees"] = serde_json::json!(assignees);
        }
        if !self.labels.is_empty() {
            value["labels"] = serde_json::json!(self.labels);
        }
        if let Some(milestone) = self.milestone {
            value["milestone"] = serde_json::json!(milestone);
        }
        if let Some(due_date) = &self.due_date {
            value["due_date"] = serde_json::json!(due_date);
        }
        if let Some(reference) = self
            .reference
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["ref"] = serde_json::json!(reference);
        }
        value
    }
}

impl WikiPageOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::MissingWikiPageTitle);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidWikiPageOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.title.trim().is_empty() {
            return Err(ForgejoError::MissingWikiPageTitle);
        }
        if self.content_base64.trim().is_empty() {
            return Err(ForgejoError::MissingWikiPageContent);
        }
        Ok(())
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "title": self.title.trim(),
            "content_base64": self.content_base64.trim(),
        });
        if let Some(message) = self
            .message
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["message"] = serde_json::json!(message);
        }
        value
    }
}

impl CreateReleaseOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::MissingReleaseTag);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidReleaseOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.tag_name.trim().is_empty() {
            return Err(ForgejoError::MissingReleaseTag);
        }
        Ok(())
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "tag_name": self.tag_name.trim(),
        });
        if let Some(target_commitish) = self
            .target_commitish
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["target_commitish"] = serde_json::json!(target_commitish);
        }
        if let Some(name) = self
            .name
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["name"] = serde_json::json!(name);
        }
        if let Some(body) = &self.body {
            value["body"] = serde_json::json!(body);
        }
        if let Some(draft) = self.draft {
            value["draft"] = serde_json::json!(draft);
        }
        if let Some(prerelease) = self.prerelease {
            value["prerelease"] = serde_json::json!(prerelease);
        }
        if let Some(hide_archive_links) = self.hide_archive_links {
            value["hide_archive_links"] = serde_json::json!(hide_archive_links);
        }
        value
    }
}

impl UploadReleaseAssetOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::MissingReleaseAssetFields);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidReleaseAssetOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.name.trim().is_empty()
            || self.staging_id.trim().is_empty()
            || self.content_sha256.trim().is_empty()
        {
            return Err(ForgejoError::MissingReleaseAssetFields);
        }
        Ok(())
    }
}

impl CreatePullRequestOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::MissingPullRequestFields);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidPullRequestOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.head.trim().is_empty()
            || self.base.trim().is_empty()
            || self.title.trim().is_empty()
        {
            return Err(ForgejoError::MissingPullRequestFields);
        }
        Ok(())
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "head": self.head.trim(),
            "base": self.base.trim(),
            "title": self.title.trim(),
        });
        if let Some(body) = &self.body {
            value["body"] = serde_json::json!(body);
        }
        if let Some(draft) = self.draft {
            value["draft"] = serde_json::json!(draft);
        }
        if let Some(assignee) = self
            .assignee
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
        {
            value["assignee"] = serde_json::json!(assignee);
        }
        let assignees = self
            .assignees
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if !assignees.is_empty() {
            value["assignees"] = serde_json::json!(assignees);
        }
        value
    }
}

impl UpdateIssueStateOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidIssueState);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidIssueStateOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        self.normalized_state()?;
        if let Some(title) = &self.title
            && title.trim().is_empty()
        {
            return Err(ForgejoError::MissingIssueTitle);
        }
        if let Some(assignees) = &self.assignees {
            let unique = assignees.iter().collect::<BTreeSet<_>>().len();
            if assignees.len() > ForgejoClient::MAX_ASSIGNEES
                || unique != assignees.len()
                || assignees
                    .iter()
                    .any(|login| login.trim() != login || !valid_reviewer_name(login))
            {
                return Err(ForgejoError::InvalidIssueStateAssignees);
            }
        }
        Ok(())
    }

    /// True only for the exact `{"state":"closed"}` payload.
    ///
    /// The author-closure exemption in the gateway must never broaden to a
    /// title, label, or reopen edit, so this predicate is deliberately strict:
    /// any additional field makes the payload a different operation.
    pub fn closes_issue_only(&self) -> bool {
        self.normalized_state().ok() == Some("closed")
            && self.title.is_none()
            && self.labels.is_none()
            && self.assignees.is_none()
    }

    /// Only `open` and `closed` are reviewed transitions.
    pub fn normalized_state(&self) -> Result<&'static str, ForgejoError> {
        match self.state.trim().to_ascii_lowercase().as_str() {
            "open" => Ok("open"),
            "closed" => Ok("closed"),
            _ => Err(ForgejoError::InvalidIssueState),
        }
    }

    fn to_forgejo_payload(&self) -> Result<serde_json::Value, ForgejoError> {
        let mut value = serde_json::json!({ "state": self.normalized_state()? });
        if let Some(title) = self
            .title
            .as_deref()
            .map(str::trim)
            .filter(|title| !title.is_empty())
        {
            value["title"] = serde_json::json!(title);
        }
        if let Some(labels) = &self.labels {
            value["labels"] = serde_json::json!(labels);
        }
        if let Some(assignees) = &self.assignees {
            value["assignees"] = serde_json::json!(assignees);
        }
        Ok(value)
    }
}

impl UpdatePullRequestOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidPullRequestUpdate)?;
        let options = serde_json::from_str::<Self>(body)
            .map_err(|_| ForgejoError::InvalidPullRequestUpdate)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        let has_field = self.has_forgejo_field() || self.draft.is_some();
        if !has_field {
            return Err(ForgejoError::InvalidPullRequestUpdate);
        }
        if self
            .title
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 512)
            || self
                .body
                .as_ref()
                .is_some_and(|value| value.len() > 64 * 1024)
            || self
                .base
                .as_ref()
                .is_some_and(|value| !valid_branch_name(value))
            || self.state.as_ref().is_some_and(|value| {
                !matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "open" | "closed"
                )
            })
            || self
                .assignee
                .as_ref()
                .is_some_and(|value| !valid_reviewer_name(value))
            || self.assignees.as_ref().is_some_and(|values| {
                values.len() > 50 || values.iter().any(|value| !valid_reviewer_name(value))
            })
            || self.labels.as_ref().is_some_and(|values| values.len() > 50)
            || self
                .due_date
                .as_ref()
                .is_some_and(|value| value.trim().is_empty() || value.len() > 64)
            || self.draft_prefix.as_ref().is_some_and(|value| {
                value.trim().is_empty() || value.len() > 32 || value.chars().any(char::is_control)
            })
        {
            return Err(ForgejoError::InvalidPullRequestUpdateField);
        }
        Ok(())
    }

    /// Fields Forgejo accepts directly. Draft state is translated into `title`
    /// and is never sent as its own upstream field.
    fn has_forgejo_field(&self) -> bool {
        self.title.is_some()
            || self.body.is_some()
            || self.base.is_some()
            || self.state.is_some()
            || self.allow_maintainer_edit.is_some()
            || self.assignee.is_some()
            || self.assignees.is_some()
            || self.labels.is_some()
            || self.milestone.is_some()
            || self.due_date.is_some()
            || self.unset_due_date.is_some()
    }

    fn to_forgejo_payload(&self) -> Result<serde_json::Value, ForgejoError> {
        let mut value =
            serde_json::to_value(self).map_err(|err| ForgejoError::Request(err.to_string()))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("draft");
            object.remove("draft_prefix");
        }
        Ok(value)
    }
}

fn pull_request_pre_read_error(error: ForgejoError) -> ForgejoError {
    match error {
        ForgejoError::Api { status, body } if status.is_client_error() => {
            ForgejoError::PullRequestRejected { status, body }
        }
        error => error,
    }
}

fn draft_prefixes(override_prefix: Option<&str>) -> Vec<String> {
    match override_prefix
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(prefix) => vec![prefix.to_string()],
        None => vec!["WIP:".to_string(), "[WIP]".to_string()],
    }
}

fn draft_prefix_match<'a>(title: &str, prefixes: &'a [String]) -> Option<&'a str> {
    prefixes
        .iter()
        .find(|prefix| {
            title
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
        .map(String::as_str)
}

impl RequestReviewersOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidReviewerRequest)?;
        let options =
            serde_json::from_str::<Self>(body).map_err(|_| ForgejoError::InvalidReviewerRequest)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        let total = self
            .reviewers
            .len()
            .saturating_add(self.team_reviewers.len());
        if total == 0
            || total > 50
            || self
                .reviewers
                .iter()
                .chain(self.team_reviewers.iter())
                .any(|value| !valid_reviewer_name(value))
        {
            return Err(ForgejoError::InvalidReviewerRequest);
        }
        Ok(())
    }
}

/// The Forgejo rule that decides whether the mapped identity may choose reviewers.
///
/// Forgejo's `CanDoerChangeReviewRequests` admits the pull-request poster, the
/// repository owner, a collaborator, or a member of an organization team with at
/// least Read on the Pull Requests unit. Every refusal message names this rule
/// instead of guessing a wider role such as repository Write.
pub(crate) const REVIEWER_SELECTION_RULE: &str = "the doer must be the pull-request poster, the repository owner, a collaborator, or a member of an organization team with at least Read on the Pull Requests unit";

/// Classify the exact Forgejo refusal that means "the doer may not choose reviewers".
///
/// Forgejo maps `ErrNotValidReviewRequest{Reason: "Doer can't choose reviewer"}`
/// to `422 Unprocessable Entity` (`apiReviewRequest` in
/// `routers/api/v1/repo/pull_review.go`). That measured status is the primary
/// class; a `403` carrying the same reason text is accepted as a bounded
/// compatibility branch. Any other status or message keeps its own error class
/// and body: a server error must never be reported as a missing reviewer grant.
fn is_reviewer_selection_denial(status: StatusCode, body: &str) -> bool {
    matches!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN
    ) && body
        .to_ascii_lowercase()
        .contains("doer can't choose reviewer")
}

fn valid_reviewer_name(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

impl CreateBranchOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidBranchOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidBranchOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if !valid_branch_name(self.new_branch_name.trim()) {
            return Err(ForgejoError::InvalidNewBranchName);
        }
        if self
            .old_branch_name
            .as_deref()
            .is_some_and(|branch| !valid_branch_name(branch.trim()))
        {
            return Err(ForgejoError::InvalidOldBranchName);
        }
        Ok(())
    }

    fn source_branch(&self) -> &str {
        self.old_branch_name
            .as_deref()
            .map(str::trim)
            .filter(|branch| !branch.is_empty())
            .unwrap_or("main")
    }
}

impl Default for MergePullRequestOptions {
    fn default() -> Self {
        Self {
            method: default_merge_method(),
            title: None,
            message: None,
            delete_branch_after_merge: None,
            force_merge: None,
            head_commit_id: None,
            status_check_wait_seconds: None,
            status_check_poll_seconds: None,
        }
    }
}

impl MergePullRequestOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Ok(Self::default());
        };
        serde_json::from_str(body).map_err(|_| ForgejoError::InvalidMergeOptions)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        match self.method.as_str() {
            "merge" | "squash" | "rebase" | "rebase-merge" => Ok(()),
            _ => Err(ForgejoError::UnsupportedMergeMethod),
        }
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "Do": self.method,
        });
        if let Some(title) = &self.title {
            value["MergeTitleField"] = serde_json::json!(title);
        }
        if let Some(message) = &self.message {
            value["MergeMessageField"] = serde_json::json!(message);
        }
        if let Some(delete_branch_after_merge) = self.delete_branch_after_merge {
            value["delete_branch_after_merge"] = serde_json::json!(delete_branch_after_merge);
        }
        if let Some(force_merge) = self.force_merge {
            value["ForceMerge"] = serde_json::json!(force_merge);
        }
        if let Some(head_commit_id) = &self.head_commit_id {
            value["HeadCommitID"] = serde_json::json!(head_commit_id);
        }
        value
    }
}

fn default_merge_method() -> String {
    "merge".to_string()
}

fn validate_server_version(reported: &str) -> Result<(), ForgejoError> {
    let parsed = Version::parse(reported).map_err(|err| ForgejoError::InvalidServerVersion {
        reported: reported.to_string(),
        reason: err.to_string(),
    })?;
    let required = Version::parse(REQUIRED_FORGEJO_VERSION).expect("required version is valid");
    let supported_16 = parsed.major == required.major
        && parsed.minor == required.minor
        && parsed.patch >= required.patch;
    if (!supported_16 && !supports_action_rerun(reported)) || !parsed.pre.is_empty() {
        return Err(ForgejoError::UnsupportedServerVersion {
            required: REQUIRED_FORGEJO_VERSION,
            reported: reported.to_string(),
        });
    }
    Ok(())
}

/// The rerun endpoint is present in the reviewed stable Forgejo 17.0.1 contract.
pub(crate) fn supports_action_rerun(reported: &str) -> bool {
    Version::parse(reported).is_ok_and(|version| {
        version.major == 17 && version.minor == 0 && version.patch >= 1 && version.pre.is_empty()
    })
}

impl RepositoryTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        if let Some(target) = value.strip_prefix("forgejo://repository/") {
            return Self::parse_owner_repo_parts(target);
        }
        if let Some(target) = value.strip_prefix("forgejo://repo/") {
            return Self::parse_owner_repo_parts(target);
        }
        Self::parse_owner_repo_parts(value)
    }

    fn parse_owner_repo_parts(value: &str) -> Result<Self, ForgejoError> {
        let mut parts = value.split('/');
        let owner = parts.next().unwrap_or_default().trim();
        let repo = parts.next().unwrap_or_default().trim();
        if !valid_repository_segment(owner)
            || !valid_repository_segment(repo)
            || parts.next().is_some()
        {
            return Err(ForgejoError::InvalidTarget);
        }
        Ok(Self {
            owner: owner.to_string(),
            repo: repo.to_string(),
        })
    }

    pub fn resource_uri(&self) -> String {
        format!("forgejo://repository/{}/{}", self.owner, self.repo)
    }

    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}

fn valid_repository_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

impl BranchTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        let (repository, branch) = if let Some(target) = value.strip_prefix("forgejo://branch/") {
            let mut parts = target.splitn(3, '/');
            let owner = parts.next().unwrap_or_default();
            let repo = parts.next().unwrap_or_default();
            let branch = parts.next().unwrap_or_default();
            (RepositoryTarget::parse(&format!("{owner}/{repo}"))?, branch)
        } else if let Some((repository, branch)) = value.rsplit_once('@') {
            (RepositoryTarget::parse(repository)?, branch)
        } else {
            return Err(ForgejoError::InvalidBranchTarget);
        };
        let branch = branch.trim();
        if !valid_branch_name(branch) {
            return Err(ForgejoError::InvalidBranchTarget);
        }
        Ok(Self {
            repository,
            branch: branch.to_string(),
        })
    }

    pub fn resource_uri(&self) -> String {
        format!(
            "forgejo://branch/{}/{}/{}",
            self.repository.owner, self.repository.repo, self.branch
        )
    }
}

impl RepositoryFileTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        let value = value.trim();
        let (repository, path) = if let Some(rest) = value.strip_prefix("forgejo://file/") {
            let mut parts = rest.splitn(3, '/');
            let owner = parts.next().unwrap_or_default();
            let repo = parts.next().unwrap_or_default();
            let path = parts.next().unwrap_or_default();
            (
                RepositoryTarget::parse(&format!("{owner}/{repo}"))?,
                path.to_string(),
            )
        } else {
            let (repository, path) = value
                .split_once(':')
                .ok_or(ForgejoError::InvalidRepositoryFileTarget)?;
            (RepositoryTarget::parse(repository)?, path.to_string())
        };
        if !valid_repository_path(&path) {
            return Err(ForgejoError::InvalidRepositoryFileTarget);
        }
        Ok(Self { repository, path })
    }

    pub fn resource_uri(&self) -> String {
        format!(
            "forgejo://file/{}/{}/{}",
            self.repository.owner, self.repository.repo, self.path
        )
    }
}

impl RepositoryFileWriteOptions {
    pub fn from_body(body: Option<&str>, update: bool) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidRepositoryFileOptions)?;
        let options = serde_json::from_str::<Self>(body)
            .map_err(|_| ForgejoError::InvalidRepositoryFileOptions)?;
        options.validate(update)?;
        Ok(options)
    }

    pub fn is_staged(&self) -> bool {
        self.staging_id
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty())
            || self
                .content_sha256
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty())
    }

    pub fn apply_resolved_content(
        &mut self,
        staging_id: &str,
        content_sha256: &str,
        content_base64: &str,
    ) -> Result<(), ForgejoError> {
        let expected_id = self
            .staging_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::InvalidRepositoryFileOptions)?;
        if expected_id != staging_id {
            return Err(ForgejoError::InvalidRepositoryFileOptions);
        }
        let expected_hash = self
            .content_sha256
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(ForgejoError::InvalidRepositoryFileOptions)?;
        if expected_hash != content_sha256 {
            return Err(ForgejoError::InvalidRepositoryFileOptions);
        }
        self.content = Some(content_base64.to_string());
        self.staging_id = None;
        self.content_sha256 = None;
        Ok(())
    }

    fn validate(&self, update: bool) -> Result<(), ForgejoError> {
        let inline = self
            .content
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty());
        let staged = self.is_staged();
        if inline == staged {
            return Err(ForgejoError::InvalidRepositoryFileOptions);
        }
        if inline {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(self.content.as_ref().unwrap().trim())
                .map_err(|_| ForgejoError::InvalidRepositoryFileOptions)?;
            if decoded.len() > 1024 * 1024 {
                return Err(ForgejoError::InvalidRepositoryFileOptions);
            }
        } else {
            let staging_id = self
                .staging_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(ForgejoError::InvalidRepositoryFileOptions)?;
            uuid::Uuid::parse_str(staging_id)
                .map_err(|_| ForgejoError::InvalidRepositoryFileOptions)?;
            let content_sha256 = self
                .content_sha256
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(ForgejoError::InvalidRepositoryFileOptions)?;
            if content_sha256.len() != 64
                || !content_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(ForgejoError::InvalidRepositoryFileOptions);
            }
        }
        if update
            != self
                .sha
                .as_ref()
                .is_some_and(|sha| !sha.trim().is_empty() && sha.len() <= 128)
            || self
                .branch
                .as_ref()
                .is_some_and(|branch| !valid_branch_name(branch))
            || self
                .new_branch
                .as_ref()
                .is_some_and(|branch| !valid_branch_name(branch))
            || self
                .message
                .as_ref()
                .is_some_and(|message| message.trim().is_empty() || message.len() > 4096)
        {
            return Err(ForgejoError::InvalidRepositoryFileOptions);
        }
        Ok(())
    }
}

impl UpdateRepositoryOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidRepositoryUpdate)?;
        let options = serde_json::from_str::<Self>(body)
            .map_err(|_| ForgejoError::InvalidRepositoryUpdate)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        let any = self.name.is_some()
            || self.description.is_some()
            || self.website.is_some()
            || self.private.is_some()
            || self.archived.is_some()
            || self.default_branch.is_some()
            || self.has_issues.is_some()
            || self.has_wiki.is_some()
            || self.has_pull_requests.is_some()
            || self.has_actions.is_some();
        if !any
            || self
                .name
                .as_ref()
                .is_some_and(|value| value.trim().is_empty() || value.len() > 255)
            || self
                .description
                .as_ref()
                .is_some_and(|value| value.len() > 4096)
            || self
                .website
                .as_ref()
                .is_some_and(|value| value.len() > 2048)
            || self
                .default_branch
                .as_ref()
                .is_some_and(|value| !valid_branch_name(value))
        {
            return Err(ForgejoError::InvalidRepositoryUpdate);
        }
        Ok(())
    }
}

impl UpdateBranchProtectionOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidBranchProtectionUpdate)?;
        let options = serde_json::from_str::<Self>(body)
            .map_err(|_| ForgejoError::InvalidBranchProtectionUpdate)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if !(0..=100).contains(&self.required_approvals) {
            return Err(ForgejoError::InvalidBranchProtectionUpdate);
        }
        if self.enable_status_check == Some(false)
            || self.apply_to_admins == Some(false)
            || self.enable_push == Some(false)
        {
            return Err(ForgejoError::InvalidBranchProtectionUpdate);
        }
        // Forgejo applies `enable_push_whitelist` only inside its
        // `enable_push` edit branch, so the approved payload must pin
        // `enable_push: true` whenever the push whitelist is governed.
        if (self.enable_push_whitelist.is_some() || self.push_whitelist_usernames.is_some())
            && self.enable_push != Some(true)
        {
            return Err(ForgejoError::InvalidBranchProtectionUpdate);
        }
        match (&self.enable_status_check, &self.status_check_contexts) {
            (None, None) => {}
            (Some(enabled), Some(contexts)) => {
                let mut seen = std::collections::BTreeSet::new();
                if contexts.len() > 50
                    || (*enabled && contexts.is_empty())
                    || (!*enabled && !contexts.is_empty())
                    || contexts.iter().any(|context| {
                        context.is_empty()
                            || context.len() > 255
                            || context.trim() != context
                            || context.chars().any(char::is_control)
                            || !seen.insert(context)
                    })
                {
                    return Err(ForgejoError::InvalidBranchProtectionUpdate);
                }
            }
            _ => return Err(ForgejoError::InvalidBranchProtectionUpdate),
        }
        // Push and merge whitelists are paired settings: enabling one without
        // its identity list (or disabling it with a list) would leave the rule
        // describing a state Forgejo never applied.
        match (&self.enable_push_whitelist, &self.push_whitelist_usernames) {
            (None, None) => {}
            (Some(enabled), Some(identities)) => {
                // An empty push whitelist is deliberate: it removes direct
                // pushes from every non-owner identity.
                if !valid_protection_identities(identities) || (!*enabled && !identities.is_empty())
                {
                    return Err(ForgejoError::InvalidBranchProtectionUpdate);
                }
            }
            _ => return Err(ForgejoError::InvalidBranchProtectionUpdate),
        }
        match (
            &self.enable_merge_whitelist,
            &self.merge_whitelist_usernames,
        ) {
            (None, None) => {}
            (Some(enabled), Some(identities)) => {
                if !valid_protection_identities(identities)
                    || (*enabled && identities.is_empty())
                    || (!*enabled && !identities.is_empty())
                {
                    return Err(ForgejoError::InvalidBranchProtectionUpdate);
                }
            }
            _ => return Err(ForgejoError::InvalidBranchProtectionUpdate),
        }
        if self.create_if_missing
            && (self.required_approvals == 0
                || self.enable_status_check != Some(true)
                || self.apply_to_admins != Some(true))
        {
            return Err(ForgejoError::InvalidBranchProtectionUpdate);
        }
        Ok(())
    }

    pub fn validate_target(&self, target: &BranchTarget) -> Result<(), ForgejoError> {
        if self.create_if_missing && target.branch != "main" {
            return Err(ForgejoError::InvalidBranchProtectionUpdate);
        }
        Ok(())
    }

    /// Apply the requested fields to the current rule. Omitted fields keep the
    /// current value; a missing rule is described by an all-default rule with
    /// the requested required-approval count.
    pub fn proposed_settings(
        &self,
        current: Option<&BranchProtectionSettings>,
    ) -> BranchProtectionSettings {
        let base = current.cloned().unwrap_or(BranchProtectionSettings {
            required_approvals: self.required_approvals,
            enable_status_check: false,
            status_check_contexts: Vec::new(),
            apply_to_admins: false,
            enable_push: false,
            enable_push_whitelist: false,
            push_whitelist_usernames: Vec::new(),
            enable_merge_whitelist: false,
            merge_whitelist_usernames: Vec::new(),
            dismiss_stale_approvals: false,
            block_on_rejected_reviews: false,
        });
        BranchProtectionSettings {
            required_approvals: self.required_approvals,
            enable_status_check: self.enable_status_check.unwrap_or(base.enable_status_check),
            status_check_contexts: self
                .status_check_contexts
                .clone()
                .unwrap_or(base.status_check_contexts),
            apply_to_admins: self.apply_to_admins.unwrap_or(base.apply_to_admins),
            enable_push: self.enable_push.unwrap_or(base.enable_push),
            enable_push_whitelist: self
                .enable_push_whitelist
                .unwrap_or(base.enable_push_whitelist),
            push_whitelist_usernames: self
                .push_whitelist_usernames
                .clone()
                .unwrap_or(base.push_whitelist_usernames),
            enable_merge_whitelist: self
                .enable_merge_whitelist
                .unwrap_or(base.enable_merge_whitelist),
            merge_whitelist_usernames: self
                .merge_whitelist_usernames
                .clone()
                .unwrap_or(base.merge_whitelist_usernames),
            dismiss_stale_approvals: self
                .dismiss_stale_approvals
                .unwrap_or(base.dismiss_stale_approvals),
            block_on_rejected_reviews: self
                .block_on_rejected_reviews
                .unwrap_or(base.block_on_rejected_reviews),
        }
    }

    fn change_for(
        &self,
        current: Option<&ForgejoBranchProtection>,
    ) -> Result<BranchProtectionChange, ForgejoError> {
        let before = current.map(ForgejoBranchProtection::settings);
        let after = self.proposed_settings(before.as_ref());
        validate_branch_protection_safety(&after)?;
        let changes = branch_protection_changes(before.as_ref(), &after);
        Ok(BranchProtectionChange {
            before,
            after,
            changes,
            projection_gap_identities: Vec::new(),
        })
    }
}

fn valid_protection_identities(identities: &[String]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    identities.len() <= 50
        && identities.iter().all(|identity| {
            !identity.is_empty()
                && identity.len() <= 100
                && identity.trim() == identity
                && !identity.chars().any(char::is_control)
                && seen.insert(identity)
        })
}

fn normalize_protection_identities(identities: &[String]) -> Vec<String> {
    let mut normalized = identities.to_vec();
    normalized.sort();
    normalized
}

fn same_protection_identities(left: &[String], right: &[String]) -> bool {
    normalize_protection_identities(left) == normalize_protection_identities(right)
}

/// Whitelist surfaces that this operation neither sets nor reads back. Forgejo
/// can grant direct push or merge through teams and deploy keys. Its username
/// projection reads materialized access readers, while the supported writer
/// projection used by the preflight is the active write-access subset from the
/// assignees endpoint. A success claim over an unmanaged surface would be
/// unverifiable.
fn unmanaged_protection_whitelists(readback: &ForgejoBranchProtection) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if !readback.push_whitelist_teams.is_empty() {
        fields.push("push_whitelist_teams");
    }
    if readback.push_whitelist_deploy_keys {
        fields.push("push_whitelist_deploy_keys");
    }
    if !readback.merge_whitelist_teams.is_empty() {
        fields.push("merge_whitelist_teams");
    }
    fields
}

/// A rule that keeps the merge whitelist enabled with no identity on it would
/// leave the repository with no merge authority at all. The operation refuses
/// to create that state instead of locking the repository.
fn validate_branch_protection_safety(
    settings: &BranchProtectionSettings,
) -> Result<(), ForgejoError> {
    if settings.enable_merge_whitelist && settings.merge_whitelist_usernames.is_empty() {
        return Err(ForgejoError::BranchProtectionLockoutRisk);
    }
    Ok(())
}

fn branch_protection_changes(
    before: Option<&BranchProtectionSettings>,
    after: &BranchProtectionSettings,
) -> Vec<BranchProtectionFieldChange> {
    let mut changes = Vec::new();
    let mut push = |field: &'static str,
                    changed: bool,
                    before_value: Option<serde_json::Value>,
                    after_value: serde_json::Value| {
        if changed {
            changes.push(BranchProtectionFieldChange {
                field,
                before: before_value.unwrap_or(serde_json::Value::Null),
                after: after_value,
            });
        }
    };
    let changed = |current: Option<bool>| current != Some(true);
    push(
        "required_approvals",
        before.is_none_or(|value| value.required_approvals != after.required_approvals),
        before.map(|value| serde_json::json!(value.required_approvals)),
        serde_json::json!(after.required_approvals),
    );
    push(
        "enable_status_check",
        changed(before.map(|value| value.enable_status_check == after.enable_status_check)),
        before.map(|value| serde_json::json!(value.enable_status_check)),
        serde_json::json!(after.enable_status_check),
    );
    push(
        "status_check_contexts",
        before.is_none_or(|value| {
            !same_protection_identities(&value.status_check_contexts, &after.status_check_contexts)
        }),
        before.map(|value| serde_json::json!(value.status_check_contexts)),
        serde_json::json!(after.status_check_contexts),
    );
    push(
        "apply_to_admins",
        changed(before.map(|value| value.apply_to_admins == after.apply_to_admins)),
        before.map(|value| serde_json::json!(value.apply_to_admins)),
        serde_json::json!(after.apply_to_admins),
    );
    push(
        "enable_push",
        changed(before.map(|value| value.enable_push == after.enable_push)),
        before.map(|value| serde_json::json!(value.enable_push)),
        serde_json::json!(after.enable_push),
    );
    push(
        "enable_push_whitelist",
        changed(before.map(|value| value.enable_push_whitelist == after.enable_push_whitelist)),
        before.map(|value| serde_json::json!(value.enable_push_whitelist)),
        serde_json::json!(after.enable_push_whitelist),
    );
    push(
        "push_whitelist_usernames",
        before.is_none_or(|value| {
            !same_protection_identities(
                &value.push_whitelist_usernames,
                &after.push_whitelist_usernames,
            )
        }),
        before.map(|value| serde_json::json!(value.push_whitelist_usernames)),
        serde_json::json!(after.push_whitelist_usernames),
    );
    push(
        "enable_merge_whitelist",
        changed(before.map(|value| value.enable_merge_whitelist == after.enable_merge_whitelist)),
        before.map(|value| serde_json::json!(value.enable_merge_whitelist)),
        serde_json::json!(after.enable_merge_whitelist),
    );
    push(
        "merge_whitelist_usernames",
        before.is_none_or(|value| {
            !same_protection_identities(
                &value.merge_whitelist_usernames,
                &after.merge_whitelist_usernames,
            )
        }),
        before.map(|value| serde_json::json!(value.merge_whitelist_usernames)),
        serde_json::json!(after.merge_whitelist_usernames),
    );
    push(
        "dismiss_stale_approvals",
        changed(before.map(|value| value.dismiss_stale_approvals == after.dismiss_stale_approvals)),
        before.map(|value| serde_json::json!(value.dismiss_stale_approvals)),
        serde_json::json!(after.dismiss_stale_approvals),
    );
    push(
        "block_on_rejected_reviews",
        changed(
            before.map(|value| value.block_on_rejected_reviews == after.block_on_rejected_reviews),
        ),
        before.map(|value| serde_json::json!(value.block_on_rejected_reviews)),
        serde_json::json!(after.block_on_rejected_reviews),
    );
    changes
}

/// The independent read-back must match the approved proposed state, not the
/// body that was sent. List order is not significant; membership is.
fn verify_branch_protection_readback(
    proposed: &BranchProtectionSettings,
    readback: &ForgejoBranchProtection,
) -> Result<(), ForgejoError> {
    let actual = readback.settings();
    let mismatch = |field: &'static str, expected: serde_json::Value, actual: serde_json::Value| {
        Err(ForgejoError::BranchProtectionReadbackMismatch {
            field,
            expected,
            actual,
        })
    };
    if actual.required_approvals != proposed.required_approvals {
        return mismatch(
            "required approvals",
            serde_json::json!(proposed.required_approvals),
            serde_json::json!(actual.required_approvals),
        );
    }
    if actual.enable_status_check != proposed.enable_status_check {
        return mismatch(
            "status-check enablement",
            serde_json::json!(proposed.enable_status_check),
            serde_json::json!(actual.enable_status_check),
        );
    }
    if !same_protection_identities(
        &actual.status_check_contexts,
        &proposed.status_check_contexts,
    ) {
        return mismatch(
            "status contexts",
            serde_json::json!(proposed.status_check_contexts),
            serde_json::json!(actual.status_check_contexts),
        );
    }
    if actual.apply_to_admins != proposed.apply_to_admins {
        return mismatch(
            "administrator protection",
            serde_json::json!(proposed.apply_to_admins),
            serde_json::json!(actual.apply_to_admins),
        );
    }
    if actual.enable_push != proposed.enable_push {
        return mismatch(
            "direct-push enablement",
            serde_json::json!(proposed.enable_push),
            serde_json::json!(actual.enable_push),
        );
    }
    if actual.enable_push_whitelist != proposed.enable_push_whitelist {
        return mismatch(
            "push whitelist enablement",
            serde_json::json!(proposed.enable_push_whitelist),
            serde_json::json!(actual.enable_push_whitelist),
        );
    }
    if !same_protection_identities(
        &actual.push_whitelist_usernames,
        &proposed.push_whitelist_usernames,
    ) {
        return mismatch(
            "push whitelist identities",
            serde_json::json!(proposed.push_whitelist_usernames),
            serde_json::json!(actual.push_whitelist_usernames),
        );
    }
    if actual.enable_merge_whitelist != proposed.enable_merge_whitelist {
        return mismatch(
            "merge whitelist enablement",
            serde_json::json!(proposed.enable_merge_whitelist),
            serde_json::json!(actual.enable_merge_whitelist),
        );
    }
    if !same_protection_identities(
        &actual.merge_whitelist_usernames,
        &proposed.merge_whitelist_usernames,
    ) {
        return mismatch(
            "merge whitelist identities",
            serde_json::json!(proposed.merge_whitelist_usernames),
            serde_json::json!(actual.merge_whitelist_usernames),
        );
    }
    if actual.dismiss_stale_approvals != proposed.dismiss_stale_approvals {
        return mismatch(
            "stale approval dismissal",
            serde_json::json!(proposed.dismiss_stale_approvals),
            serde_json::json!(actual.dismiss_stale_approvals),
        );
    }
    if actual.block_on_rejected_reviews != proposed.block_on_rejected_reviews {
        return mismatch(
            "rejected-review blocking",
            serde_json::json!(proposed.block_on_rejected_reviews),
            serde_json::json!(actual.block_on_rejected_reviews),
        );
    }
    let unmanaged = unmanaged_protection_whitelists(readback);
    if !unmanaged.is_empty() {
        return mismatch(
            "unmanaged whitelists",
            serde_json::json!([]),
            serde_json::json!(unmanaged),
        );
    }
    Ok(())
}

fn branch_protection_summary(
    target: &BranchTarget,
    readback: &ForgejoBranchProtection,
) -> BranchProtectionSummary {
    let settings = readback.settings();
    BranchProtectionSummary {
        resource_uri: format!(
            "forgejo://branch-protection/{}/{}/{}",
            target.repository.owner, target.repository.repo, target.branch
        ),
        repository_uri: target.repository.resource_uri(),
        branch: readback.branch_name.clone(),
        rule_name: readback.rule_name.clone(),
        required_approvals: settings.required_approvals,
        enable_status_check: settings.enable_status_check,
        required_contexts: settings.status_check_contexts,
        apply_to_admins: settings.apply_to_admins,
        enable_push: settings.enable_push,
        enable_push_whitelist: settings.enable_push_whitelist,
        push_whitelist_usernames: settings.push_whitelist_usernames,
        push_whitelist_teams: readback.push_whitelist_teams.clone(),
        push_whitelist_deploy_keys: readback.push_whitelist_deploy_keys,
        enable_merge_whitelist: settings.enable_merge_whitelist,
        merge_whitelist_usernames: settings.merge_whitelist_usernames,
        merge_whitelist_teams: readback.merge_whitelist_teams.clone(),
        dismiss_stale_approvals: settings.dismiss_stale_approvals,
        block_on_rejected_reviews: settings.block_on_rejected_reviews,
    }
}

fn valid_repository_path(value: &str) -> bool {
    let value = value.trim_matches('/');
    !value.is_empty()
        && value.len() <= 1024
        && !value.contains('\\')
        && !value.split('/').any(|segment| {
            segment.is_empty() || matches!(segment, "." | "..") || segment.contains('\0')
        })
}

fn valid_branch_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value != "@"
        && value != "."
        && value != ".."
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.ends_with('.')
        && !value.ends_with(".lock")
        && !value.contains("..")
        && !value.contains("//")
        && !value.contains("@{")
        && !value
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || b"~^:?*[\\".contains(&byte))
}

impl NumberedTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        if let Some(target) = value.strip_prefix("forgejo://issue/") {
            return Self::parse_owner_repo_number_parts(target);
        }
        if let Some(target) = value.strip_prefix("forgejo://pull/") {
            return Self::parse_owner_repo_number_parts(target);
        }
        if let Some((repo_target, number)) = value.rsplit_once('#') {
            // An issue and a pull request share one index in Forgejo, so
            // `owner/repository#<number>` already addresses a pull request.
            // `owner/repository#pull/<number>` is the explicit spelling a caller
            // writes when it wants to say "pull request" out loud; it resolves to
            // the same numbered target instead of a contradictory parse error.
            let number = number.strip_prefix("pull/").unwrap_or(number);
            return Ok(Self {
                repository: RepositoryTarget::parse(repo_target)?,
                number: parse_positive_number(number)?,
            });
        }
        Self::parse_owner_repo_number_parts(value)
    }

    fn parse_owner_repo_number_parts(value: &str) -> Result<Self, ForgejoError> {
        let mut parts = value.split('/');
        let owner = parts.next().unwrap_or_default().trim();
        let repo = parts.next().unwrap_or_default().trim();
        let number = parts.next().unwrap_or_default().trim();
        if owner.is_empty() || repo.is_empty() || number.is_empty() || parts.next().is_some() {
            return Err(ForgejoError::InvalidNumberedTarget);
        }
        Ok(Self {
            repository: RepositoryTarget {
                owner: owner.to_string(),
                repo: repo.to_string(),
            },
            number: parse_positive_number(number)?,
        })
    }
}

impl MilestoneTarget {
    pub fn parse(value: &str) -> Result<Self, ForgejoError> {
        let value = value.trim();
        if let Some(rest) = value.strip_prefix("forgejo://milestone/") {
            let mut parts = rest.split('/');
            let owner = parts.next().unwrap_or_default().trim();
            let repo = parts.next().unwrap_or_default().trim();
            let id = parts.next().unwrap_or_default().trim();
            if owner.is_empty() || repo.is_empty() || id.is_empty() || parts.next().is_some() {
                return Err(ForgejoError::InvalidMilestoneTarget);
            }
            return Ok(Self {
                repository: RepositoryTarget::parse(&format!("{owner}/{repo}"))?,
                id: parse_positive_milestone_id(id)?,
            });
        }
        let Some((repository, milestone)) = value.rsplit_once('@') else {
            return Err(ForgejoError::InvalidMilestoneTarget);
        };
        let Some(id) = milestone.strip_prefix("milestone/") else {
            return Err(ForgejoError::InvalidMilestoneTarget);
        };
        Ok(Self {
            repository: RepositoryTarget::parse(repository)?,
            id: parse_positive_milestone_id(id)?,
        })
    }

    pub fn resource_uri(&self) -> String {
        format!(
            "forgejo://milestone/{}/{}/{}",
            self.repository.owner, self.repository.repo, self.id
        )
    }
}

impl MilestoneSummary {
    fn from_forgejo(value: ForgejoMilestone, resource_uri: String) -> Self {
        Self {
            resource_uri,
            id: value.id,
            title: value.title,
            description: value.description.filter(|text| !text.trim().is_empty()),
            state: value.state,
            open_issues: value.open_issues,
            closed_issues: value.closed_issues,
            due_on: value.due_on,
            created_at: value.created_at,
            updated_at: value.updated_at,
            closed_at: value.closed_at,
        }
    }

    pub fn in_use(&self) -> Option<u64> {
        self.open_issues
            .zip(self.closed_issues)
            .map(|(open, closed)| open.saturating_add(closed))
    }
}

impl CreateMilestoneOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidMilestoneOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidMilestoneOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        validate_milestone_title(&self.title)?;
        if let Some(description) = &self.description {
            validate_milestone_description(description)?;
        }
        self.normalized_state()?;
        self.normalized_due_on()?;
        Ok(())
    }

    fn normalized_state(&self) -> Result<&'static str, ForgejoError> {
        normalize_milestone_write_state(self.state.as_deref())
    }

    fn normalized_due_on(&self) -> Result<Option<String>, ForgejoError> {
        match self.due_on.as_deref() {
            None => Ok(None),
            Some(value) if value.trim().is_empty() => Err(ForgejoError::InvalidMilestoneDueOn),
            Some(value) => {
                let value = value.trim();
                if parse_rfc3339_epoch(value).is_none() || is_zero_deadline(value) {
                    return Err(ForgejoError::InvalidMilestoneDueOn);
                }
                Ok(Some(value.to_string()))
            }
        }
    }

    fn to_forgejo_payload(&self) -> serde_json::Value {
        let mut value = serde_json::json!({ "title": self.title.trim() });
        if let Some(description) = &self.description {
            value["description"] = serde_json::json!(description);
        }
        if let Some(state) = self.state.as_deref() {
            value["state"] = serde_json::json!(state.trim().to_ascii_lowercase());
        }
        if let Some(due_on) = self.normalized_due_on().ok().flatten() {
            value["due_on"] = serde_json::json!(due_on);
        }
        value
    }
}

impl UpdateMilestoneOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidMilestoneOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidMilestoneOptions)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.title.is_none()
            && self.description.is_none()
            && self.state.is_none()
            && self.due_on.is_none()
            && self.clear_due_on.is_none()
        {
            return Err(ForgejoError::EmptyMilestoneUpdate);
        }
        if self.clear_due_on == Some(true) {
            return Err(ForgejoError::MilestoneDeadlineClearUnsupported);
        }
        if let Some(title) = &self.title {
            validate_milestone_title(title)?;
        }
        if let Some(description) = &self.description {
            validate_milestone_description(description)?;
        }
        self.normalized_state()?;
        self.normalized_due_on()?;
        if let Some(expected) = &self.expected_updated_at
            && parse_rfc3339_epoch(expected).is_none()
        {
            return Err(ForgejoError::InvalidMilestonePrecondition);
        }
        Ok(())
    }

    fn normalized_state(&self) -> Result<Option<&'static str>, ForgejoError> {
        self.state
            .as_deref()
            .map(|state| normalize_milestone_write_state(Some(state)))
            .transpose()
    }

    fn normalized_due_on(&self) -> Result<Option<String>, ForgejoError> {
        match self.due_on.as_ref() {
            None => Ok(None),
            Some(serde_json::Value::Null) => Err(ForgejoError::MilestoneDeadlineClearUnsupported),
            Some(serde_json::Value::String(value)) if value.trim().is_empty() => {
                Err(ForgejoError::InvalidMilestoneDueOn)
            }
            Some(serde_json::Value::String(value)) => {
                let value = value.trim();
                if parse_rfc3339_epoch(value).is_none() {
                    return Err(ForgejoError::InvalidMilestoneDueOn);
                }
                if is_zero_deadline(value) {
                    return Err(ForgejoError::MilestoneDeadlineClearUnsupported);
                }
                Ok(Some(value.to_string()))
            }
            Some(_) => Err(ForgejoError::InvalidMilestoneDueOn),
        }
    }

    fn to_forgejo_payload(&self) -> Result<serde_json::Value, ForgejoError> {
        let mut value = serde_json::Map::new();
        if let Some(title) = &self.title {
            value.insert("title".to_string(), serde_json::json!(title.trim()));
        }
        if let Some(description) = &self.description {
            value.insert("description".to_string(), serde_json::json!(description));
        }
        if let Some(state) = self.normalized_state()? {
            value.insert("state".to_string(), serde_json::json!(state));
        }
        if let Some(due_on) = self.normalized_due_on()? {
            value.insert("due_on".to_string(), serde_json::json!(due_on));
        }
        Ok(serde_json::Value::Object(value))
    }

    pub fn changed_fields(&self, before: &MilestoneSummary) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if let Some(title) = &self.title
            && title.trim() != before.title
        {
            fields.push("title");
        }
        if let Some(description) = &self.description {
            let expected = if description.trim().is_empty() {
                None
            } else {
                Some(description.as_str())
            };
            if expected != before.description.as_deref() {
                fields.push("description");
            }
        }
        if let Ok(Some(state)) = self.normalized_state()
            && before.state.as_deref() != Some(state)
        {
            fields.push("state");
        }
        if let Ok(Some(due_on)) = self.normalized_due_on()
            && !same_instant(before.due_on.as_deref(), Some(due_on.as_str()))
        {
            fields.push("due_on");
        }
        fields
    }

    fn verify_readback(
        &self,
        updated: &MilestoneSummary,
        requested_state: Option<&'static str>,
    ) -> Result<(), ForgejoError> {
        if let Some(title) = &self.title
            && updated.title != title.trim()
        {
            return Err(ForgejoError::MilestoneReadbackMismatch {
                field: "title",
                expected: serde_json::json!(title.trim()),
                actual: serde_json::json!(updated.title),
            });
        }
        if let Some(description) = &self.description {
            let expected = if description.trim().is_empty() {
                None
            } else {
                Some(description.as_str())
            };
            if updated.description.as_deref() != expected {
                return Err(ForgejoError::MilestoneReadbackMismatch {
                    field: "description",
                    expected: serde_json::json!(description),
                    actual: serde_json::json!(updated.description),
                });
            }
        }
        if let Some(state) = requested_state
            && updated.state.as_deref() != Some(state)
        {
            return Err(ForgejoError::MilestoneReadbackMismatch {
                field: "state",
                expected: serde_json::json!(state),
                actual: serde_json::json!(updated.state),
            });
        }
        if let Some(expected_due_on) = self.normalized_due_on()?
            && !same_instant(updated.due_on.as_deref(), Some(expected_due_on.as_str()))
        {
            return Err(ForgejoError::MilestoneReadbackMismatch {
                field: "due_on",
                expected: serde_json::json!(expected_due_on),
                actual: serde_json::json!(updated.due_on),
            });
        }
        Ok(())
    }
}

impl UpdateIssueMilestoneOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Err(ForgejoError::InvalidIssueMilestoneOptions);
        };
        let options: Self =
            serde_json::from_str(body).map_err(|_| ForgejoError::InvalidIssueMilestoneOptions)?;
        options.requested_milestone()?;
        Ok(options)
    }
}

impl IssueMilestoneSnapshot {
    fn from_issue(issue: ForgejoIssue, target: &NumberedTarget) -> Self {
        let mut assignees = issue
            .assignees
            .unwrap_or_default()
            .into_iter()
            .filter_map(|user| user.login)
            .collect::<Vec<_>>();
        assignees.sort();
        let mut labels = issue
            .labels
            .unwrap_or_default()
            .into_iter()
            .filter_map(|label| label.name)
            .collect::<Vec<_>>();
        labels.sort();
        Self {
            resource_uri: format!(
                "forgejo://issue/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.number
            ),
            number: issue.number,
            title: issue.title,
            state: issue.state,
            assignees,
            labels,
            milestone: issue.milestone.map(|milestone| MilestoneReference {
                id: milestone.id,
                title: milestone.title,
            }),
            is_pull_request: issue.pull_request.is_some(),
        }
    }

    fn verify_unrelated_fields_unchanged(
        &self,
        before: &IssueMilestoneSnapshot,
    ) -> Result<(), ForgejoError> {
        if self.title != before.title {
            return Err(ForgejoError::IssueMilestoneSideEffect {
                field: "title",
                before: serde_json::json!(before.title),
                after: serde_json::json!(self.title),
            });
        }
        if self.state != before.state {
            return Err(ForgejoError::IssueMilestoneSideEffect {
                field: "state",
                before: serde_json::json!(before.state),
                after: serde_json::json!(self.state),
            });
        }
        let expected_assignees = before.assignees.iter().collect::<BTreeSet<_>>();
        let actual_assignees = self.assignees.iter().collect::<BTreeSet<_>>();
        if expected_assignees != actual_assignees {
            return Err(ForgejoError::IssueMilestoneSideEffect {
                field: "assignees",
                before: serde_json::json!(before.assignees),
                after: serde_json::json!(self.assignees),
            });
        }
        let expected_labels = before.labels.iter().collect::<BTreeSet<_>>();
        let actual_labels = self.labels.iter().collect::<BTreeSet<_>>();
        if expected_labels != actual_labels {
            return Err(ForgejoError::IssueMilestoneSideEffect {
                field: "labels",
                before: serde_json::json!(before.labels),
                after: serde_json::json!(self.labels),
            });
        }
        Ok(())
    }
}

impl DeleteMilestoneOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
            return Ok(Self::default());
        };
        serde_json::from_str(body).map_err(|_| ForgejoError::InvalidMilestoneOptions)
    }
}

impl PageRequest {
    pub fn from_cursor(
        cursor: Option<&str>,
        requested_limit: Option<u32>,
        max_limit: u32,
    ) -> Result<Self, ForgejoError> {
        let page = match cursor {
            Some(cursor) => parse_positive_page(cursor)?,
            None => 1,
        };
        let requested = requested_limit.unwrap_or(max_limit).max(1);
        Ok(Self {
            page,
            limit: requested.min(max_limit.max(1)),
        })
    }

    fn query(self) -> Vec<(&'static str, String)> {
        vec![
            ("page", self.page.to_string()),
            ("limit", self.limit.to_string()),
        ]
    }
}

impl<T> Page<T> {
    fn new(items: Vec<T>, request: PageRequest) -> Self {
        let next_cursor = if items.len() >= request.limit as usize {
            Some((request.page + 1).to_string())
        } else {
            None
        };
        Self {
            items,
            limit: request.limit,
            next_cursor,
        }
    }
}

impl CommitStatusReadiness {
    fn from_combined_status(value: ForgejoCombinedStatus, fallback_sha: &str) -> Self {
        let statuses = value
            .statuses
            .unwrap_or_default()
            .into_iter()
            .map(CommitStatusSummary::from_status)
            .collect::<Vec<_>>();
        let failing_contexts = statuses
            .iter()
            .filter(|status| status.is_failure())
            .cloned()
            .collect::<Vec<_>>();
        let pending_contexts = statuses
            .iter()
            .filter(|status| status.is_pending())
            .cloned()
            .collect::<Vec<_>>();
        Self {
            sha: value.sha.unwrap_or_else(|| fallback_sha.to_string()),
            state: value.state,
            total_count: value.total_count,
            statuses,
            failing_contexts,
            pending_contexts,
        }
    }

    #[cfg(test)]
    fn is_success(&self) -> bool {
        self.state.as_deref() == Some("success")
            && self.failing_contexts.is_empty()
            && self.pending_contexts.is_empty()
    }

    #[cfg(test)]
    fn context_report(&self) -> String {
        let report = self
            .statuses
            .iter()
            .filter(|status| !status.is_non_blocking())
            .map(CommitStatusSummary::report)
            .collect::<Vec<_>>();
        if report.is_empty() {
            format!(
                "combined_state={}",
                self.state.as_deref().unwrap_or("unknown")
            )
        } else {
            report.join("; ")
        }
    }
}

impl PullRequestCheckSummary {
    fn from_status_bounded(value: ForgejoCommitStatus) -> Self {
        let summary = CommitStatusSummary::from_status_bounded(value);
        let run_number = summary.target_url.as_deref().and_then(ui_run_number);
        Self {
            context: summary.context,
            status: summary.status,
            target_url: summary.target_url,
            url: summary.url,
            description: summary.description,
            run_number,
            run_id: None,
            log_unavailable: false,
        }
    }
}

/// Parses the run segment out of a browser action path such as
/// `/Rawholding/Punch/actions/runs/5134/jobs/1`. The segment is
/// `index_in_repo`; it is not an API run id.
fn ui_run_number(target_url: &str) -> Option<u64> {
    let (_, after_marker) = target_url.split_once("/actions/runs/")?;
    let digits = after_marker.split('/').next()?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

impl PullRequestChecksSummary {
    /// Distinct run numbers still awaiting an API run id, in first-seen order.
    fn unresolved_run_numbers(&self) -> Vec<u64> {
        let mut numbers = Vec::new();
        for status in &self.statuses {
            if let Some(run_number) = status.run_number
                && status.run_id.is_none()
                && !numbers.contains(&run_number)
            {
                numbers.push(run_number);
            }
        }
        numbers
    }

    fn resolve_run(&mut self, run_number: u64, run_id: Option<u64>) {
        for status in &mut self.statuses {
            if status.run_number != Some(run_number) {
                continue;
            }
            status.run_id = run_id;
            status.log_unavailable = run_id.is_none();
        }
    }

    fn from_combined_status(
        combined: ForgejoCombinedStatus,
        target: &NumberedTarget,
        pull_request_uri: &str,
        head_sha: String,
    ) -> Self {
        let declared_total = combined
            .total_count
            .and_then(|value| usize::try_from(value).ok());
        let combined_state = combined.state.map(|value| bounded_string(value, 32));
        let mut statuses = combined
            .statuses
            .unwrap_or_default()
            .into_iter()
            .map(PullRequestCheckSummary::from_status_bounded)
            .collect::<Vec<_>>();
        let observed_total = statuses.len();
        let total_status_count = declared_total.unwrap_or(observed_total).max(observed_total);
        let statuses_truncated = statuses.len() > ForgejoClient::MAX_BRANCH_STATUSES
            || total_status_count > ForgejoClient::MAX_BRANCH_STATUSES;
        statuses.truncate(ForgejoClient::MAX_BRANCH_STATUSES);
        Self {
            resource_uri: format!(
                "forgejo://pull-checks/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.number
            ),
            pull_request_uri: pull_request_uri.to_string(),
            number: target.number,
            head_sha: bounded_string(head_sha, 128),
            combined_state,
            total_status_count,
            returned_status_count: statuses.len(),
            statuses_truncated,
            statuses,
        }
    }
}

impl ActionRunSummary {
    fn from_run(run: ForgejoActionRun, target: &RepositoryTarget) -> Self {
        Self {
            resource_uri: format!(
                "forgejo://action-run/{}/{}/{}",
                target.owner, target.repo, run.id
            ),
            id: run.id,
            index_in_repo: run.index_in_repo,
            title: run.title.map(|value| bounded_string(value, 512)),
            status: run.status.map(|value| bounded_string(value, 32)),
            event: run.event.map(|value| bounded_string(value, 64)),
            trigger_event: run.trigger_event.map(|value| bounded_string(value, 64)),
            workflow_id: run.workflow_id.map(|value| bounded_string(value, 512)),
            commit_sha: run.commit_sha.map(|value| bounded_string(value, 128)),
            ref_name: run.prettyref.map(|value| bounded_string(value, 512)),
            html_url: run.html_url.map(|value| bounded_string(value, 2048)),
            created: run.created.map(|value| bounded_string(value, 64)),
            started: run.started.map(|value| bounded_string(value, 64)),
            stopped: run.stopped.map(|value| bounded_string(value, 64)),
            updated: run.updated.map(|value| bounded_string(value, 64)),
            need_approval: run.need_approval,
            approved_by: run.approved_by,
        }
    }
}

impl BranchStatusSummary {
    fn from_forgejo(
        branch: ForgejoBranch,
        combined: Option<ForgejoCombinedStatus>,
        target: &BranchTarget,
    ) -> Self {
        let commit = branch.commit.unwrap_or(ForgejoPayloadCommit {
            id: None,
            message: None,
            timestamp: None,
            url: None,
        });
        let mut required_contexts = branch
            .status_check_contexts
            .unwrap_or_default()
            .into_iter()
            .map(|value| bounded_string(value, 256))
            .collect::<Vec<_>>();
        let required_contexts_truncated =
            required_contexts.len() > ForgejoClient::MAX_BRANCH_CONTEXTS;
        required_contexts.truncate(ForgejoClient::MAX_BRANCH_CONTEXTS);

        let combined_state = combined.as_ref().and_then(|value| value.state.clone());
        let declared_total = combined
            .as_ref()
            .and_then(|value| value.total_count)
            .and_then(|value| usize::try_from(value).ok());
        let mut statuses = combined
            .and_then(|value| value.statuses)
            .unwrap_or_default()
            .into_iter()
            .map(CommitStatusSummary::from_status_bounded)
            .collect::<Vec<_>>();
        let observed_total = statuses.len();
        let total_status_count = declared_total.unwrap_or(observed_total).max(observed_total);
        let statuses_truncated = statuses.len() > ForgejoClient::MAX_BRANCH_STATUSES
            || total_status_count > ForgejoClient::MAX_BRANCH_STATUSES;
        statuses.truncate(ForgejoClient::MAX_BRANCH_STATUSES);

        Self {
            resource_uri: target.resource_uri(),
            repository_uri: target.repository.resource_uri(),
            branch: bounded_string(branch.name, 255),
            commit_sha: commit.id.map(|value| bounded_string(value, 128)),
            commit_message: commit.message.map(|value| bounded_string(value, 1024)),
            commit_timestamp: commit.timestamp.map(|value| bounded_string(value, 64)),
            commit_url: commit.url.map(|value| bounded_string(value, 2048)),
            protected: branch.protected,
            effective_branch_protection_name: branch
                .effective_branch_protection_name
                .map(|value| bounded_string(value, 255)),
            enable_status_check: branch.enable_status_check,
            required_approvals: branch.required_approvals,
            required_contexts,
            required_contexts_truncated,
            user_can_merge: branch.user_can_merge,
            user_can_push: branch.user_can_push,
            combined_state: combined_state.map(|value| bounded_string(value, 32)),
            total_status_count,
            returned_status_count: statuses.len(),
            statuses_truncated,
            statuses,
        }
    }
}

impl BranchSummary {
    fn from_forgejo(branch: ForgejoBranch, target: &RepositoryTarget) -> Self {
        let name = branch.name;
        Self {
            resource_uri: format!(
                "forgejo://branch/{}/{}/{}",
                target.owner,
                target.repo,
                percent_encode_path_segment(&name)
            ),
            repository_uri: format!("forgejo://repository/{}/{}", target.owner, target.repo),
            name,
            commit_sha: branch
                .commit
                .as_ref()
                .and_then(|commit| non_empty(commit.id.clone())),
            protected: branch.protected,
            user_can_merge: branch.user_can_merge,
            user_can_push: branch.user_can_push,
        }
    }
}

impl RequiredChecksSummary {
    fn from_forgejo(branch: ForgejoBranch, target: &BranchTarget) -> Self {
        let mut required_contexts = branch
            .status_check_contexts
            .unwrap_or_default()
            .into_iter()
            .map(|value| bounded_string(value, 256))
            .collect::<Vec<_>>();
        let required_contexts_truncated =
            required_contexts.len() > ForgejoClient::MAX_BRANCH_CONTEXTS;
        required_contexts.truncate(ForgejoClient::MAX_BRANCH_CONTEXTS);
        Self {
            resource_uri: format!(
                "forgejo://required-checks/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.branch
            ),
            repository_uri: target.repository.resource_uri(),
            branch: bounded_string(branch.name, 255),
            protected: branch.protected,
            enable_status_check: branch.enable_status_check,
            required_contexts,
            required_contexts_truncated,
        }
    }
}

fn commit_status_readiness(
    value: ForgejoCombinedStatus,
    fallback_sha: &str,
) -> Option<CommitStatusReadiness> {
    let readiness = CommitStatusReadiness::from_combined_status(value, fallback_sha);
    if readiness.statuses.is_empty() && readiness.total_count.unwrap_or(0) == 0 {
        None
    } else {
        Some(readiness)
    }
}

fn merge_required_contexts(branch: ForgejoBranch) -> Vec<String> {
    if branch.enable_status_check != Some(true) {
        return Vec::new();
    }
    branch
        .status_check_contexts
        .unwrap_or_default()
        .into_iter()
        .filter(|context| !context.trim().is_empty())
        .collect()
}

/// Apply the same required-context rule to one pull-request check summary that
/// the merge readiness path applies, so admission and merge cannot disagree
/// about `skipped` or a missing required context.
pub(crate) fn blocking_required_contexts_for_checks(
    checks: &PullRequestChecksSummary,
    required_contexts: &[String],
) -> Vec<String> {
    let readiness = CommitStatusReadiness {
        sha: checks.head_sha.clone(),
        state: checks.combined_state.clone(),
        total_count: Some(checks.total_status_count as i64),
        statuses: checks
            .statuses
            .iter()
            .map(|status| CommitStatusSummary {
                context: status.context.clone(),
                status: status.status.clone(),
                target_url: status.target_url.clone(),
                url: status.url.clone(),
                description: status.description.clone(),
            })
            .collect(),
        failing_contexts: Vec::new(),
        pending_contexts: Vec::new(),
    };
    blocking_required_contexts(Some(&readiness), required_contexts)
}

fn blocking_required_contexts(
    readiness: Option<&CommitStatusReadiness>,
    required_contexts: &[String],
) -> Vec<String> {
    required_contexts
        .iter()
        .filter_map(|required| {
            let status = readiness.and_then(|value| {
                value
                    .statuses
                    .iter()
                    .find(|status| status.context.as_deref() == Some(required.as_str()))
            });
            match status {
                Some(status) if status.is_non_blocking() => None,
                Some(status) => Some(status.report()),
                None => Some(format!(
                    "context={required} status=missing target_url=none status_url=none description=required context has not reported"
                )),
            }
        })
        .collect()
}

impl CommitStatusSummary {
    fn from_status(value: ForgejoCommitStatus) -> Self {
        Self {
            context: non_empty(value.context),
            status: non_empty(value.status),
            target_url: non_empty(value.target_url),
            url: non_empty(value.url),
            description: non_empty(value.description),
        }
    }

    fn from_status_bounded(value: ForgejoCommitStatus) -> Self {
        Self {
            context: value.context.map(|value| bounded_string(value, 256)),
            status: value.status.map(|value| bounded_string(value, 32)),
            target_url: value.target_url.map(|value| bounded_string(value, 2048)),
            url: value.url.map(|value| bounded_string(value, 2048)),
            description: value.description.map(|value| bounded_string(value, 512)),
        }
    }

    fn is_success(&self) -> bool {
        self.status.as_deref() == Some("success")
    }

    /// Forgejo emits `skipped` for jobs whose workflow condition does not
    /// apply to the current event. A skipped push-only or pull-request-only
    /// job is terminal and non-blocking; treating it as pending makes an
    /// otherwise green commit permanently unmergeable.
    fn is_skipped(&self) -> bool {
        self.status.as_deref() == Some("skipped")
    }

    fn is_non_blocking(&self) -> bool {
        self.is_success() || self.is_skipped()
    }

    fn is_failure(&self) -> bool {
        matches!(self.status.as_deref(), Some("error" | "failure"))
    }

    fn is_pending(&self) -> bool {
        !self.is_non_blocking() && !self.is_failure()
    }

    fn report(&self) -> String {
        format!(
            "context={} status={} target_url={} status_url={} description={}",
            self.context.as_deref().unwrap_or("unknown"),
            self.status.as_deref().unwrap_or("unknown"),
            self.target_url.as_deref().unwrap_or("none"),
            self.url.as_deref().unwrap_or("none"),
            self.description.as_deref().unwrap_or("")
        )
    }
}

fn select_created_pull_request(
    pulls: Vec<PullRequestSummary>,
    target: &RepositoryTarget,
    options: &CreatePullRequestOptions,
) -> Result<PullRequestSummary, ForgejoError> {
    let head = options.head.trim();
    let base = options.base.trim();
    let mut exact_branch_matches = pulls
        .into_iter()
        .filter(|pull| {
            pull_branch_matches(pull.head.as_ref(), head)
                && pull_branch_matches(pull.base.as_ref(), base)
        })
        .collect::<Vec<_>>();

    match exact_branch_matches.len() {
        0 => Err(readback_no_match(target, options)),
        1 => Ok(exact_branch_matches.remove(0)),
        _ => {
            let mut title_matches = exact_branch_matches
                .iter()
                .filter(|pull| pull.title == options.title.trim())
                .cloned()
                .collect::<Vec<_>>();
            match title_matches.len() {
                1 => Ok(title_matches.remove(0)),
                0 => Err(readback_ambiguous(target, options, &exact_branch_matches)),
                _ => Err(readback_ambiguous(target, options, &title_matches)),
            }
        }
    }
}

fn readback_no_match(
    target: &RepositoryTarget,
    options: &CreatePullRequestOptions,
) -> ForgejoError {
    ForgejoError::PullRequestReadbackNoMatch {
        repo: target.full_name(),
        head: options.head.trim().to_string(),
        base: options.base.trim().to_string(),
        title: options.title.trim().to_string(),
    }
}

fn readback_ambiguous(
    target: &RepositoryTarget,
    options: &CreatePullRequestOptions,
    candidates: &[PullRequestSummary],
) -> ForgejoError {
    ForgejoError::PullRequestReadbackAmbiguous {
        repo: target.full_name(),
        head: options.head.trim().to_string(),
        base: options.base.trim().to_string(),
        title: options.title.trim().to_string(),
        candidates: candidates
            .iter()
            .map(|pull| {
                format!(
                    "#{} head={} base={} title={}",
                    pull.number,
                    branch_label(pull.head.as_ref()),
                    branch_label(pull.base.as_ref()),
                    pull.title
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
    }
}

fn pull_branch_matches(branch: Option<&PullRequestBranchSummary>, expected: &str) -> bool {
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    branch.is_some_and(|branch| {
        branch.ref_name.as_deref() == Some(expected)
            || branch.label.as_deref() == Some(expected)
            || branch
                .label
                .as_deref()
                .and_then(|label| label.rsplit_once(':').map(|(_, name)| name))
                == Some(expected)
    })
}

fn branch_label(branch: Option<&PullRequestBranchSummary>) -> String {
    branch
        .and_then(|branch| {
            branch
                .label
                .clone()
                .or_else(|| branch.ref_name.clone())
                .or_else(|| branch.sha.clone())
        })
        .unwrap_or_else(|| "<unknown>".to_string())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn assignee_logins(value: Option<Vec<ForgejoUser>>) -> Vec<String> {
    value
        .unwrap_or_default()
        .into_iter()
        .filter_map(|user| non_empty(user.login))
        .collect()
}

fn parse_positive_number(value: &str) -> Result<u64, ForgejoError> {
    let number = value
        .trim()
        .parse::<u64>()
        .map_err(|_| ForgejoError::InvalidNumberedTarget)?;
    if number == 0 {
        return Err(ForgejoError::InvalidNumberedTarget);
    }
    Ok(number)
}

fn normalize_milestone_state(state: Option<&str>) -> Result<&'static str, ForgejoError> {
    let Some(state) = state else {
        return Ok("open");
    };
    match state.trim().to_ascii_lowercase().as_str() {
        "open" => Ok("open"),
        "closed" => Ok("closed"),
        "all" => Ok("all"),
        _ => Err(ForgejoError::InvalidMilestoneState),
    }
}

/// Create and update accept only real states; `all` is a list filter, not a
/// value a write may persist.
fn normalize_milestone_write_state(state: Option<&str>) -> Result<&'static str, ForgejoError> {
    match normalize_milestone_state(state)? {
        "all" => Err(ForgejoError::InvalidMilestoneWriteState),
        state => Ok(state),
    }
}

fn parse_positive_page(value: &str) -> Result<u32, ForgejoError> {
    let page = value
        .trim()
        .parse::<u32>()
        .map_err(|_| ForgejoError::InvalidCursor)?;
    if page == 0 {
        return Err(ForgejoError::InvalidCursor);
    }
    Ok(page)
}

fn parse_positive_milestone_id(value: &str) -> Result<u64, ForgejoError> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ForgejoError::InvalidMilestoneTarget);
    }
    let id = value
        .parse::<u64>()
        .map_err(|_| ForgejoError::InvalidMilestoneTarget)?;
    if id == 0 {
        return Err(ForgejoError::InvalidMilestoneTarget);
    }
    Ok(id)
}

/// Keep an explicit JSON `null` distinct from an absent optional field.
///
/// Plain `Option<serde_json::Value>` treats `null` as `None`, which would turn
/// an explicit deadline-clear request into an ignored field.
fn deserialize_present_json_value<'de, D>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(serde_json::Value::deserialize(deserializer)?))
}

fn validate_milestone_title(title: &str) -> Result<(), ForgejoError> {
    let title = title.trim();
    if title.is_empty()
        || title.chars().count() > ForgejoClient::MAX_MILESTONE_TITLE_CHARS
        || title.chars().any(|character| character == '\0')
    {
        return Err(ForgejoError::InvalidMilestoneTitle);
    }
    Ok(())
}

fn validate_milestone_description(description: &str) -> Result<(), ForgejoError> {
    if description.len() > ForgejoClient::MAX_MILESTONE_DESCRIPTION_BYTES
        || (!description.is_empty() && description.trim().is_empty())
    {
        return Err(ForgejoError::InvalidMilestoneDescription);
    }
    Ok(())
}

/// Compare two RFC3339 timestamps by instant, not by spelling.
///
/// Forgejo echoes the stored instant in its own timezone spelling, so a
/// requested `+01:00` offset and a returned `Z` value can name the same
/// deadline. Both absent values compare equal.
pub(crate) fn same_instant(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            match (parse_rfc3339_epoch(left), parse_rfc3339_epoch(right)) {
                (Some(left), Some(right)) => left == right,
                _ => left.trim() == right.trim(),
            }
        }
        _ => false,
    }
}

/// The Go zero time that Forgejo treats as "no deadline": 0001-01-01T00:00:00Z.
fn is_zero_deadline(value: &str) -> bool {
    parse_rfc3339_epoch(value) == parse_rfc3339_epoch("0001-01-01T00:00:00Z")
}

fn parse_rfc3339_epoch(value: &str) -> Option<i64> {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = value.get(0..4)?.parse::<i64>().ok()?;
    let month = value.get(5..7)?.parse::<u32>().ok()?;
    let day = value.get(8..10)?.parse::<u32>().ok()?;
    let hour = value.get(11..13)?.parse::<u32>().ok()?;
    let minute = value.get(14..16)?.parse::<u32>().ok()?;
    let second = value.get(17..19)?.parse::<u32>().ok()?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == start {
            return None;
        }
    }
    let offset_seconds = match bytes.get(index) {
        Some(b'Z') | Some(b'z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let sign = if *sign == b'-' { -1 } else { 1 };
            let offset_hour = value.get(index + 1..index + 3)?.parse::<i64>().ok()?;
            if value.get(index + 3..index + 4)? != ":" {
                return None;
            }
            let offset_minute = value.get(index + 4..index + 6)?.parse::<i64>().ok()?;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            index += 6;
            sign * (offset_hour * 3600 + offset_minute * 60)
        }
        _ => return None,
    };
    if index != value.len() {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
            - offset_seconds,
    )
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * i64::from(shifted_month) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn percent_encode_path_segment(value: &str) -> String {
    let mut encoded = String::new();
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

fn percent_encode_path(value: &str) -> String {
    value
        .split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

impl RepositoryMetadata {
    fn from_repository(value: ForgejoRepository, target: &RepositoryTarget) -> Self {
        Self {
            resource_uri: target.resource_uri(),
            id: value.id,
            full_name: value.full_name,
            owner: value.owner.login,
            name: value.name,
            private: value.private,
            empty: value.empty,
            archived: value.archived,
            description: value.description,
            default_branch: value.default_branch,
            clone_url: value.clone_url,
            ssh_url: value.ssh_url,
            updated_at: value.updated_at,
            open_issues_count: value.open_issues_count,
            permissions: value.permissions,
        }
    }
}

impl IssueSummary {
    fn from_issue(value: ForgejoIssue, target: &RepositoryTarget) -> Self {
        Self {
            resource_uri: format!(
                "forgejo://issue/{}/{}/{}",
                target.owner, target.repo, value.number
            ),
            number: value.number,
            title: value.title,
            state: value.state,
            html_url: value.html_url,
            comments: value.comments,
            created_at: value.created_at,
            updated_at: value.updated_at,
            assignees: assignee_logins(value.assignees),
            is_pull_request: value.pull_request.is_some(),
        }
    }
}

impl WikiPageSummary {
    fn from_page(value: ForgejoWikiPage, target: &RepositoryTarget) -> Self {
        let title = value.title;
        Self {
            resource_uri: format!(
                "forgejo://wiki-page/{}/{}/{}",
                target.owner, target.repo, title
            ),
            title,
            html_url: value.html_url,
            sub_url: value.sub_url,
            commit_count: value.commit_count,
            has_content_base64: value.content_base64.is_some(),
        }
    }
}

impl WikiPageMetaSummary {
    fn from_page(value: ForgejoWikiPageMetaData, target: &RepositoryTarget) -> Self {
        let title = value.title;
        Self {
            resource_uri: format!(
                "forgejo://wiki-page/{}/{}/{}",
                target.owner, target.repo, title
            ),
            title,
            html_url: value.html_url,
            sub_url: value.sub_url,
        }
    }
}

impl PullRequestSummary {
    fn from_pull_request(value: ForgejoPullRequest, target: &RepositoryTarget) -> Option<Self> {
        let number = value.number?;
        let title = non_empty(value.title)?;
        let state = non_empty(value.state)?;
        let url = non_empty(value.url);
        let html_url = non_empty(value.html_url);
        if url.is_none() && html_url.is_none() {
            return None;
        }
        let assignees = assignee_logins(value.assignees);
        Some(Self {
            resource_uri: format!("forgejo://pull/{}/{}/{}", target.owner, target.repo, number),
            number,
            url,
            author: value.user.and_then(|user| non_empty(user.login)),
            title,
            state: Some(state),
            html_url,
            draft: value.draft,
            mergeable: value.mergeable,
            merged: value.merged,
            merge_commit_sha: non_empty(value.merge_commit_sha),
            head: value
                .head
                .and_then(PullRequestBranchSummary::from_forgejo_branch),
            base: value
                .base
                .and_then(PullRequestBranchSummary::from_forgejo_branch),
            created_at: value.created_at,
            updated_at: value.updated_at,
            assignees,
        })
    }
}

impl PullRequestChangedFileSummary {
    fn from_changed_file(file: ForgejoPullRequestChangedFile) -> Self {
        let additions = file.additions.unwrap_or_default();
        let deletions = file.deletions.unwrap_or_default();
        Self {
            filename: file.filename,
            status: file.status,
            additions,
            deletions,
            changes: file.changes.unwrap_or(additions.saturating_add(deletions)),
            previous_filename: file.previous_filename,
        }
    }
}

fn bounded_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let decoded = String::from_utf8_lossy(bytes);
    if decoded.len() <= max_bytes {
        return decoded.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !decoded.is_char_boundary(end) {
        end -= 1;
    }
    decoded[..end].to_string()
}

fn bounded_string(value: String, max_bytes: usize) -> String {
    bounded_utf8(value.as_bytes(), max_bytes)
}

fn transport_error_is_ambiguous(err: &reqwest::Error) -> bool {
    // A write is ambiguous once it may have reached Forgejo. Connection setup
    // failures stay conservative because a proxy can forward a request even
    // when the client observes a connect error. Builder and URL errors never
    // reach the upstream and remain definitive.
    err.is_timeout()
        || err.is_connect()
        || err.is_request()
        || err.is_body()
        || err.is_decode()
        || err.is_redirect()
}

fn git_blob_oid(content: &[u8]) -> String {
    let header = format!("blob {}\0", content.len());
    let mut hasher = sha1::Sha1::new();
    use sha1::Digest as _;
    hasher.update(header.as_bytes());
    hasher.update(content);
    lower_hex(hasher.finalize())
}

/// The branch whose head must prove this publication. `new_branch` wins
/// whenever it is supplied; `branch` is only the base branch in that case.
fn change_files_candidate_branch(options: &ChangeFilesOptions) -> Result<String, ForgejoError> {
    change_files_diagnostic_branch(options).ok_or(ForgejoError::InvalidCommitManifest)
}

/// Best-effort branch name for diagnostics, without rejecting a direct write
/// that Forgejo itself may still validate.
fn change_files_diagnostic_branch(options: &ChangeFilesOptions) -> Option<String> {
    options
        .new_branch
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            options
                .branch
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_string)
}

fn commit_message_matches(expected: &str, actual: &str) -> bool {
    let expected = expected.trim();
    let actual = actual.trim();
    actual == expected || actual.starts_with(expected)
}

const CHANGE_FILES_PHASE_DISPATCH: u8 = 1;
const CHANGE_FILES_PHASE_RECONCILIATION: u8 = 2;

#[derive(Debug, Clone, Default)]
struct UpstreamResponseMeta {
    status: Option<u16>,
    request_id: Option<String>,
}

/// Bookkeeping shared by the write and its bounded readback. The mutex only
/// holds one small, already-sanitized record and is never held across an await.
#[derive(Debug, Default)]
struct ChangeFilesTrace {
    phase: std::sync::atomic::AtomicU8,
    response: std::sync::Mutex<Option<UpstreamResponseMeta>>,
}

impl ChangeFilesTrace {
    fn mark_dispatch(&self) {
        self.phase.store(
            CHANGE_FILES_PHASE_DISPATCH,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn mark_reconciliation(&self) {
        self.phase.store(
            CHANGE_FILES_PHASE_RECONCILIATION,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn submitted(&self) -> bool {
        self.phase.load(std::sync::atomic::Ordering::Relaxed) >= CHANGE_FILES_PHASE_DISPATCH
    }

    fn record_response(&self, status: StatusCode, headers: &reqwest::header::HeaderMap) {
        let meta = UpstreamResponseMeta {
            status: Some(status.as_u16()),
            request_id: safe_request_id(headers),
        };
        let mut response = self
            .response
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *response = Some(meta);
    }

    fn diagnostic(&self, candidate_branch: &str) -> ChangeFilesDiagnostic {
        let phase = match self.phase.load(std::sync::atomic::Ordering::Relaxed) {
            CHANGE_FILES_PHASE_DISPATCH => "dispatch",
            CHANGE_FILES_PHASE_RECONCILIATION => "reconciliation",
            _ => "prepared",
        };
        let response = self
            .response
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_default();
        ChangeFilesDiagnostic {
            phase: phase.to_string(),
            candidate_branch: bounded_string(candidate_branch.trim().to_string(), 255),
            upstream_status: response.status,
            request_id: response.request_id,
        }
    }
}

/// Keep only bounded printable identifier characters from a response header.
fn safe_request_id(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for name in [
        "x-request-id",
        "x-forgejo-request-id",
        "x-gitea-request-id",
        "x-correlation-id",
    ] {
        let Some(value) = headers.get(name) else {
            continue;
        };
        let Ok(value) = value.to_str() else {
            continue;
        };
        let cleaned = value
            .chars()
            .filter(char::is_ascii_graphic)
            .take(128)
            .collect::<String>();
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

fn change_files_readback_no_match(
    target: &RepositoryTarget,
    branch: &str,
    reason: &str,
    diagnostic: ChangeFilesDiagnostic,
) -> ForgejoError {
    ForgejoError::ChangeFilesReadbackNoMatch {
        repo: target.full_name(),
        branch: bounded_string(branch.to_string(), 255),
        reason: reason.to_string(),
        diagnostic: Box::new(diagnostic),
    }
}

fn change_files_outcome_pending(
    target: &RepositoryTarget,
    branch: &str,
    reason: &str,
    diagnostic: ChangeFilesDiagnostic,
) -> ForgejoError {
    ForgejoError::ChangeFilesOutcomePending {
        repo: target.full_name(),
        branch: bounded_string(branch.to_string(), 255),
        reason: reason.to_string(),
        diagnostic: Box::new(diagnostic),
    }
}

fn change_files_pending_readback_error(
    target: &RepositoryTarget,
    branch: &str,
    stage: &str,
    error: &ForgejoError,
    trace: &ChangeFilesTrace,
) -> ForgejoError {
    // Never copy an upstream error body into a diagnostic: it is unrelated to
    // the typed outcome and may contain deployment-specific text.
    let reason = match error {
        ForgejoError::Api { status, .. } => {
            format!("{stage} returned upstream status {}", status.as_u16())
        }
        ForgejoError::Request(_) => format!("{stage} transport failed"),
        _ => format!("{stage} could not be read"),
    };
    change_files_outcome_pending(target, branch, &reason, trace.diagnostic(branch))
}

async fn extract_commit_sha_from_file_write_response(
    mut response: reqwest::Response,
    max_parse_bytes: usize,
) -> Result<Option<String>, ForgejoError> {
    let mut buffer = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| ForgejoError::Request(err.to_string()))?
    {
        buffer.extend_from_slice(&chunk);
        if buffer.len() > max_parse_bytes {
            let discard = buffer.len() - max_parse_bytes;
            buffer.drain(..discard);
        }
        if commit_sha_from_file_write_json(&buffer).is_some() {
            while response
                .chunk()
                .await
                .map_err(|err| ForgejoError::Request(err.to_string()))?
                .is_some()
            {}
            return Ok(commit_sha_from_file_write_json(&buffer));
        }
    }
    Ok(commit_sha_from_file_write_json(&buffer))
}

fn commit_sha_from_file_write_json(buffer: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(buffer).ok();
    if let Some(value) = value {
        return value
            .pointer("/commit/sha")
            .or_else(|| value.pointer("/commit/id"))
            .and_then(|value| value.as_str())
            .map(|value| bounded_string(value.to_string(), 128));
    }
    let text = String::from_utf8_lossy(buffer);
    let commit_start = text.rfind("\"commit\"")?;
    let slice = &text[commit_start..];
    for key in ["\"sha\"", "\"id\""] {
        if let Some(pos) = slice.find(key) {
            let after_key = slice[pos + key.len()..].trim_start();
            if !after_key.starts_with(':') {
                continue;
            }
            let after_colon = after_key[1..].trim_start();
            if !after_colon.starts_with('"') {
                continue;
            }
            let inner = &after_colon[1..];
            let end = inner.find('"')?;
            let sha = inner[..end].trim();
            if sha.is_empty() || sha.len() > 128 {
                continue;
            }
            return Some(bounded_string(sha.to_string(), 128));
        }
    }
    None
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ForgejoError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| ForgejoError::Request(err.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ForgejoError::ResponseTooLarge { limit: max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl PullRequestBranchSummary {
    fn from_forgejo_branch(value: ForgejoPullRequestBranch) -> Option<Self> {
        let ref_name = non_empty(value.ref_name);
        let sha = non_empty(value.sha);
        let label = non_empty(value.label);
        if ref_name.is_none() && sha.is_none() && label.is_none() && value.repo_id.is_none() {
            return None;
        }
        Some(Self {
            ref_name,
            sha,
            label,
            repo_id: value.repo_id,
        })
    }
}

impl PullRequestReviewSummary {
    fn from_review(value: ForgejoPullRequestReview, target: &NumberedTarget) -> Self {
        Self {
            resource_uri: format!(
                "forgejo://pull-review/{}/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.number, value.id
            ),
            id: value.id,
            commit_id: value.commit_id,
            dismissed: value.dismissed,
            stale: value.stale,
            official: value.official,
            state: value.state,
            body: value.body,
            user: value.user.and_then(|user| user.login),
            submitted_at: value.submitted_at,
        }
    }
}

fn normalized_pull_request_review_state(state: &str) -> Result<&'static str, ForgejoError> {
    policy::normalize_pull_request_review_state(state)
        .map_err(|_| ForgejoError::InvalidPullRequestReviewState)
}

impl ReleaseSummary {
    fn from_release(value: ForgejoRelease, target: &RepositoryTarget) -> Self {
        let tag_name = value.tag_name;
        Self {
            resource_uri: format!(
                "forgejo://release/{}/{}/{}",
                target.owner, target.repo, tag_name
            ),
            id: value.id,
            tag_name,
            name: value.name,
            draft: value.draft,
            prerelease: value.prerelease,
            published_at: value.published_at,
            html_url: value.html_url,
        }
    }
}

impl From<ForgejoNotification> for NotificationSummary {
    fn from(value: ForgejoNotification) -> Self {
        let subject = value.subject;
        Self {
            resource_uri: format!("forgejo://notification/{}", value.id),
            id: value.id,
            unread: value.unread,
            pinned: value.pinned,
            updated_at: value.updated_at,
            repository_full_name: value.repository.and_then(|repository| repository.full_name),
            subject_title: subject.as_ref().and_then(|subject| subject.title.clone()),
            subject_type: subject
                .as_ref()
                .and_then(|subject| subject.subject_type.clone()),
            subject_url: subject.and_then(|subject| subject.url),
        }
    }
}

impl IssueCommentSummary {
    fn from_comment(value: ForgejoIssueComment, target: &NumberedTarget) -> Self {
        let ForgejoIssueComment {
            id,
            mut body,
            user,
            html_url,
            created_at,
            updated_at,
        } = value;
        let body_bytes = body.as_ref().map_or(0, String::len);
        let body_truncated = body_bytes > ForgejoClient::MAX_COMMENT_BODY_BYTES;
        if let Some(value) = body.take() {
            body = Some(bounded_string(value, ForgejoClient::MAX_COMMENT_BODY_BYTES));
        }
        Self {
            resource_uri: format!(
                "forgejo://issue-comment/{}/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.number, id
            ),
            id,
            author: user.and_then(|user| user.login),
            body,
            body_bytes,
            body_truncated,
            html_url,
            created_at,
            updated_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milestone_targets_use_a_marker_and_never_an_issue_number() {
        let target = MilestoneTarget::parse("Rawholding/example@milestone/7").unwrap();
        assert_eq!(target.repository.owner, "Rawholding");
        assert_eq!(target.repository.repo, "example");
        assert_eq!(target.id, 7);
        assert_eq!(
            target.resource_uri(),
            "forgejo://milestone/Rawholding/example/7"
        );

        let uri = MilestoneTarget::parse("forgejo://milestone/Rawholding/example/7").unwrap();
        assert_eq!(uri, target);

        for invalid in [
            "Rawholding/example#7",
            "Rawholding/example",
            "Rawholding/example@7",
            "Rawholding/example@milestone/0",
            "Rawholding/example@milestone/seven",
            "Rawholding/example@milestone/7/8",
            "forgejo://milestone/Rawholding/example",
            "forgejo://milestone//example/7",
        ] {
            assert!(
                MilestoneTarget::parse(invalid).is_err(),
                "{invalid} must not parse as a milestone target"
            );
        }
    }

    #[test]
    fn milestone_state_defaults_open_and_rejects_unknown_values() {
        assert_eq!(normalize_milestone_state(None).unwrap(), "open");
        assert_eq!(normalize_milestone_state(Some("OPEN")).unwrap(), "open");
        assert_eq!(normalize_milestone_state(Some("closed")).unwrap(), "closed");
        assert_eq!(normalize_milestone_state(Some("all")).unwrap(), "all");
        for invalid in ["", "opened", "open,closed", "0"] {
            assert!(
                normalize_milestone_state(Some(invalid)).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn milestone_summary_returns_stable_identity_and_optional_fields() {
        let target = MilestoneTarget::parse("Rawholding/example@milestone/7").unwrap();
        let summary = MilestoneSummary::from_forgejo(
            ForgejoMilestone {
                id: 7,
                title: "Research ↔ Plan".to_string(),
                description: Some("   ".to_string()),
                state: Some("open".to_string()),
                open_issues: Some(3),
                closed_issues: Some(1),
                due_on: Some("2027-01-14T00:00:00Z".to_string()),
                created_at: Some("2026-11-21T10:00:00Z".to_string()),
                updated_at: Some("2026-11-21T10:00:00Z".to_string()),
                closed_at: None,
            },
            target.resource_uri(),
        );
        assert_eq!(summary.id, 7);
        assert_eq!(summary.state.as_deref(), Some("open"));
        assert_eq!(summary.description, None);
        assert_eq!(summary.closed_at, None);
        assert_eq!(
            summary.resource_uri,
            "forgejo://milestone/Rawholding/example/7"
        );
    }

    #[test]
    fn runner_targets_distinguish_repository_organization_and_admin() {
        assert_eq!(
            RunnerScopeTarget::parse("Rawholding/Punch").unwrap(),
            RunnerScopeTarget::Repository(RepositoryTarget {
                owner: "Rawholding".to_string(),
                repo: "Punch".to_string(),
            })
        );
        assert_eq!(
            RunnerScopeTarget::parse("forgejo://organization/Rawholding").unwrap(),
            RunnerScopeTarget::Organization("Rawholding".to_string())
        );
        assert_eq!(
            RunnerScopeTarget::parse("Rawholding").unwrap(),
            RunnerScopeTarget::Organization("Rawholding".to_string())
        );
        assert_eq!(
            RunnerScopeTarget::parse("forgejo://admin").unwrap(),
            RunnerScopeTarget::Admin
        );
        assert_eq!(
            RunnerScopeTarget::parse("admin").unwrap(),
            RunnerScopeTarget::Organization("admin".to_string())
        );
        assert!(RunnerScopeTarget::parse("../Punch").is_err());
        assert!(RunnerScopeTarget::parse("").is_err());
    }

    #[test]
    fn runner_delete_options_bind_positive_id_and_exact_uuid() {
        let options = DeleteActionRunnerOptions::from_body(Some(
            r#"{"runner_id":21,"expected_uuid":"A2DCB055-4BA9-44F7-AFB1-DE531BC124B1"}"#,
        ))
        .unwrap();
        assert_eq!(options.runner_id, 21);
        assert_eq!(
            options.normalized_uuid(),
            "a2dcb055-4ba9-44f7-afb1-de531bc124b1"
        );

        for body in [
            r#"{"runner_id":0,"expected_uuid":"a2dcb055-4ba9-44f7-afb1-de531bc124b1"}"#,
            r#"{"runner_id":21,"expected_uuid":"not-a-uuid"}"#,
            r#"{"runner_id":21}"#,
            r#"{"runner_id":21,"expected_uuid":"a2dcb055-4ba9-44f7-afb1-de531bc124b1","extra":1}"#,
        ] {
            assert!(DeleteActionRunnerOptions::from_body(Some(body)).is_err());
        }
        assert!(DeleteActionRunnerOptions::from_body(None).is_err());
    }

    #[test]
    fn runner_summary_derives_busy_and_bounds_output() {
        let target = RunnerScopeTarget::parse("Rawholding/Punch").unwrap();
        let summary = ActionRunnerSummary::from_runner(
            ForgejoActionRunner {
                id: 21,
                uuid: "a2dcb055-4ba9-44f7-afb1-de531bc124b1".to_string(),
                name: "ci1".to_string(),
                labels: vec!["docker".to_string()],
                status: Some("active".to_string()),
                version: Some("13.2.0".to_string()),
                ephemeral: Some(false),
            },
            &target,
        );
        assert_eq!(summary.id, 21);
        assert_eq!(summary.name, "ci1");
        assert!(summary.busy);
        assert_eq!(
            summary.resource_uri,
            "forgejo://action-runner/repository/Rawholding/Punch/21"
        );

        let mut labels = (0..60)
            .map(|index| format!("label-{index}"))
            .collect::<Vec<_>>();
        labels.push("x".repeat(300));
        let summary = ActionRunnerSummary::from_runner(
            ForgejoActionRunner {
                id: 22,
                uuid: "b2dcb055-4ba9-44f7-afb1-de531bc124b1".to_string(),
                name: "n".repeat(300),
                labels,
                status: Some("idle".to_string()),
                version: None,
                ephemeral: None,
            },
            &target,
        );
        assert!(!summary.busy);
        assert_eq!(summary.labels.len(), 50);
        assert!(summary.labels_truncated);
        assert_eq!(summary.name.chars().count(), 255);
    }

    #[test]
    fn create_organization_team_accepts_an_explicit_team_body() {
        let options = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-x","permission":"write",
                "units_map":{"repo.code":"write","repo.issues":"read"}}"#,
        ))
        .unwrap();
        assert_eq!(options.name, "kb-node-x");
        assert_eq!(options.permission, "write");
        assert!(!options.includes_all_repositories);
        assert_eq!(
            options.units_map.get("repo.code").map(String::as_str),
            Some("write")
        );
    }

    #[test]
    fn create_organization_team_defaults_permission_to_read() {
        let options = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-y","units_map":{"repo.code":"read"}}"#,
        ))
        .unwrap();
        assert_eq!(options.permission, "read");
    }

    #[test]
    fn create_organization_team_refuses_all_repository_scope() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-z","includes_all_repositories":true,
                "units_map":{"repo.code":"read"}}"#,
        ))
        .unwrap_err();
        assert!(err.contains("includes_all_repositories"), "{err}");
    }

    #[test]
    fn create_organization_team_refuses_empty_units() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-empty","units_map":{}}"#,
        ))
        .unwrap_err();
        assert!(err.contains("at least one unit"), "{err}");
    }

    #[test]
    fn create_organization_team_refuses_unknown_unit_grant() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-bad","units_map":{"repo.code":"own"}}"#,
        ))
        .unwrap_err();
        assert!(err.contains("must be read, write or admin"), "{err}");
    }

    #[test]
    fn create_organization_team_refuses_unknown_permission() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-p","permission":"own","units_map":{"repo.code":"read"}}"#,
        ))
        .unwrap_err();
        assert!(err.contains("permission"), "{err}");
    }

    #[test]
    fn create_organization_team_refuses_blank_name() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"   ","units_map":{"repo.code":"read"}}"#,
        ))
        .unwrap_err();
        assert!(err.contains("must not be empty"), "{err}");
    }

    #[test]
    fn create_organization_team_refuses_unknown_fields_and_missing_body() {
        let err = CreateOrganizationTeamOptions::from_body(Some(
            r#"{"name":"kb-node-u","units_map":{"repo.code":"read"},"surprise":1}"#,
        ))
        .unwrap_err();
        assert!(err.contains("invalid team body"), "{err}");
        let err = CreateOrganizationTeamOptions::from_body(None).unwrap_err();
        assert!(err.contains("body is required"), "{err}");
    }
    use std::io::{BufRead, BufReader, Read, Write};

    fn spawn_version_server(
        status: &str,
        body: &str,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let status = status.to_string();
        let body = body.to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request_line = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            reader.read_line(&mut request_line).unwrap();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            request_line
        });
        (address, server)
    }

    fn spawn_json_sequence(
        responses: Vec<(&str, String)>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status.to_string(), body))
            .collect::<std::collections::VecDeque<_>>();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let entries = std::collections::HashMap::new();
            let writers = default_test_writers();
            let mut responses = responses;
            loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request_line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                reader.read_line(&mut request_line).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .split('?')
                    .next()
                    .unwrap_or_default();
                if serve_preflight(&mut stream, path, &entries, &writers) {
                    continue;
                }
                let Some((status, body)) = responses.pop_front() else {
                    break;
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                requests.push(request_line);
                if responses.is_empty() {
                    break;
                }
            }
            requests
        });
        (address, server)
    }

    #[tokio::test]
    async fn get_issue_facts_maps_open_closed_pull_request_and_absent() {
        let (address, server) = spawn_json_sequence(vec![
            (
                "200 OK",
                r#"{"number":1587,"title":"register","state":"open"}"#.to_string(),
            ),
            (
                "200 OK",
                r#"{"number":1587,"title":"register","state":"closed"}"#.to_string(),
            ),
            (
                "200 OK",
                r#"{"number":1707,"title":"fix","state":"open","pull_request":{"merged":false}}"#
                    .to_string(),
            ),
            ("404 Not Found", r#"{"message":"not found"}"#.to_string()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget {
            owner: "Rawholding".to_string(),
            repo: "Punch".to_string(),
        };

        let open = client
            .get_issue_facts("token", &target, 1587)
            .await
            .unwrap()
            .unwrap();
        assert!(open.open);
        assert!(!open.is_pull_request);
        let closed = client
            .get_issue_facts("token", &target, 1587)
            .await
            .unwrap()
            .unwrap();
        assert!(!closed.open);
        let pull_request = client
            .get_issue_facts("token", &target, 1707)
            .await
            .unwrap()
            .unwrap();
        assert!(pull_request.open);
        assert!(pull_request.is_pull_request);
        assert_eq!(
            client
                .get_issue_facts("token", &target, 9999)
                .await
                .unwrap(),
            None
        );

        let requests = server.join().unwrap();
        assert!(
            requests[0].starts_with("GET /api/v1/repos/Rawholding/Punch/issues/1587 "),
            "{requests:?}"
        );
    }

    #[test]
    fn webhook_targets_distinguish_repository_organization_and_unknown_kinds() {
        assert_eq!(
            WebhookTarget::parse("Rawholding/example").unwrap(),
            WebhookTarget::Repository(RepositoryTarget {
                owner: "Rawholding".to_string(),
                repo: "example".to_string(),
            })
        );
        assert_eq!(
            WebhookTarget::parse("forgejo://repository/Rawholding/example").unwrap(),
            WebhookTarget::Repository(RepositoryTarget {
                owner: "Rawholding".to_string(),
                repo: "example".to_string(),
            })
        );
        assert_eq!(
            WebhookTarget::parse("Rawholding").unwrap(),
            WebhookTarget::Organization("Rawholding".to_string())
        );
        assert_eq!(
            WebhookTarget::parse("forgejo://organization/Rawholding").unwrap(),
            WebhookTarget::Organization("Rawholding".to_string())
        );
        for invalid in [
            "",
            "   ",
            "owner/repository/extra",
            "forgejo://repo/owner/repository",
            "forgejo://admin",
            "forgejo://user/owner",
            "https://forgejo.example/owner/repository",
            "../example",
            "owner/",
            "/repository",
        ] {
            assert!(
                matches!(
                    WebhookTarget::parse(invalid),
                    Err(ForgejoError::InvalidWebhookTarget)
                ),
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn webhook_hook_options_accept_only_one_positive_integer() {
        assert_eq!(
            WebhookHookOptions::from_body(Some(r#"{"hook_id":17}"#))
                .unwrap()
                .hook_id,
            17
        );
        for invalid in [
            None,
            Some(""),
            Some("{}"),
            Some(r#"{"hook_id":0}"#),
            Some(r#"{"hook_id":-1}"#),
            Some(r#"{"hook_id":"17"}"#),
            Some(r#"{"hook_id":1.5}"#),
            Some(r#"{"hook_id":17,"target":"x"}"#),
            Some(r#"{"hook_id":17,"url":"https://hooks.example/x"}"#),
            Some(r#"{"hook_id":17,"config":{"secret":"x"}}"#),
            Some("not-json"),
        ] {
            assert!(
                matches!(
                    WebhookHookOptions::from_body(invalid),
                    Err(ForgejoError::InvalidWebhookOptions)
                ),
                "{invalid:?} must be rejected"
            );
        }
    }

    fn secret_bearing_hook(id: i64, event: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "type": "forgejo",
            "url": "https://hooks.example.net/forgejo",
            "content_type": "json",
            "events": [event],
            "active": true,
            "branch_filter": "main",
            "created_at": "2026-11-22T00:00:00Z",
            "updated_at": "2026-11-22T00:00:01Z",
            "authorization_header": "Bearer top-level-secret-header",
            "config": {
                "url": "https://hooks.example.net/forgejo",
                "content_type": "json",
                "secret": "hook-secret-value",
                "authorization_header": "Bearer config-secret-header",
                "unknown_key": "unknown-config-value"
            },
            "metadata": {"secret": "metadata-secret-value"},
            "surprise": "unknown-top-level-value"
        })
    }

    /// Markers that must never survive the redacted summary, shared by the
    /// list and get regressions so both sides assert the same closed shape.
    fn webhook_redaction_markers() -> [&'static str; 9] {
        [
            "hook-secret-value",
            "top-level-secret-header",
            "config-secret-header",
            "metadata-secret-value",
            "unknown-config-value",
            "unknown-top-level-value",
            "authorization_header",
            "metadata",
            "\"config\"",
        ]
    }

    #[tokio::test]
    async fn webhook_list_returns_only_the_closed_allowlist() {
        let body = serde_json::json!([
            secret_bearing_hook(17, "push"),
            secret_bearing_hook(18, "issues")
        ])
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", body)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = WebhookTarget::parse("Rawholding/example").unwrap();
        let (page, status) = client
            .list_webhooks("token", &target, PageRequest { page: 2, limit: 2 })
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(page.limit, 2);
        assert_eq!(page.next_cursor.as_deref(), Some("3"));
        assert_eq!(page.items.len(), 2);
        assert_eq!(
            page.items[0].resource_uri,
            "forgejo://repository-webhook/Rawholding/example/17"
        );
        assert_eq!(page.items[0].id, 17);
        assert_eq!(page.items[0].r#type, "forgejo");
        assert_eq!(
            page.items[0].url.as_deref(),
            Some("https://hooks.example.net/forgejo")
        );
        assert_eq!(page.items[0].content_type.as_deref(), Some("json"));
        assert_eq!(page.items[0].events, vec!["push".to_string()]);
        assert!(page.items[0].active);
        assert_eq!(page.items[0].branch_filter.as_deref(), Some("main"));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/Rawholding/example/hooks?page=2&limit=2 HTTP/1.1\r\n"]
        );

        let serialized = serde_json::to_string(&page).unwrap();
        for forbidden in webhook_redaction_markers() {
            assert!(
                !serialized.contains(forbidden),
                "{forbidden:?} leaked into {serialized}"
            );
        }
    }

    #[tokio::test]
    async fn webhook_get_reads_organization_scope_with_typed_resource_uri() {
        let body = secret_bearing_hook(23, "push").to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", body)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = WebhookTarget::parse("Rawholding").unwrap();
        let (hook, status) = client.get_webhook("token", &target, 23).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            hook.resource_uri,
            "forgejo://organization-webhook/Rawholding/23"
        );
        assert_eq!(hook.id, 23);
        assert_eq!(hook.r#type, "forgejo");
        assert_eq!(
            hook.url.as_deref(),
            Some("https://hooks.example.net/forgejo")
        );
        assert_eq!(hook.content_type.as_deref(), Some("json"));
        assert_eq!(hook.events, vec!["push".to_string()]);
        assert!(hook.active);
        assert_eq!(hook.branch_filter.as_deref(), Some("main"));
        let serialized = serde_json::to_string(&hook).unwrap();
        for forbidden in webhook_redaction_markers() {
            assert!(
                !serialized.contains(forbidden),
                "{forbidden:?} leaked into {serialized}"
            );
        }
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/orgs/Rawholding/hooks/23 HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn webhook_list_returns_an_empty_page_without_a_cursor() {
        let (address, server) = spawn_json_sequence(vec![("200 OK", "[]".to_string())]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = WebhookTarget::parse("Rawholding/example").unwrap();
        let (page, status) = client
            .list_webhooks("token", &target, PageRequest { page: 1, limit: 10 })
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(page.items.is_empty());
        assert!(page.next_cursor.is_none());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn webhook_reads_are_bounded_and_never_expose_upstream_error_bodies() {
        for (status, body, expect_too_large) in [
            (
                "200 OK",
                " ".repeat(ForgejoClient::MAX_WEBHOOK_RESPONSE_BYTES + 1),
                true,
            ),
            (
                "403 Forbidden",
                "upstream-private-hook-secret".to_string(),
                false,
            ),
        ] {
            let (address, server) = spawn_json_sequence(vec![(status, body)]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            let target = WebhookTarget::parse("Rawholding/example").unwrap();
            let error = client
                .list_webhooks("token", &target, PageRequest { page: 1, limit: 1 })
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("upstream-private-hook-secret"));
            if expect_too_large {
                assert!(matches!(
                    error,
                    ForgejoError::ResponseTooLarge { limit }
                        if limit == ForgejoClient::MAX_WEBHOOK_RESPONSE_BYTES
                ));
            } else {
                assert!(matches!(
                    error,
                    ForgejoError::WebhookUpstream { status } if status == reqwest::StatusCode::FORBIDDEN
                ));
            }
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn review_diagnostics_preserve_exact_revision_verdict_and_full_body() {
        let body = serde_json::json!([{"id":12,"commit_id":"abc123", "state":"COMMENT", "body":"PASS\ncomplete exact-head evidence", "user":{"login":"independent-reviewer"},"dismissed":false,"stale":false,"official":false}]).to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", body)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let (page, status) = client
            .list_pull_request_reviews("token", &target, PageRequest { page: 2, limit: 2 }, 4096)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(page.items[0].commit_id.as_deref(), Some("abc123"));
        assert_eq!(page.items[0].user.as_deref(), Some("independent-reviewer"));
        assert_eq!(page.items[0].state.as_deref(), Some("COMMENT"));
        assert_eq!(
            page.items[0].body.as_deref(),
            Some("PASS\ncomplete exact-head evidence")
        );
        assert_eq!(page.items[0].dismissed, Some(false));
        assert_eq!(page.items[0].stale, Some(false));
        assert_eq!(page.next_cursor, None);
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42/reviews?page=2&limit=2 HTTP/1.1\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn review_diagnostics_reject_oversize_and_never_return_upstream_error_bodies() {
        for (status, body, maximum) in [
            ("200 OK", " ".repeat(2048), 1024),
            ("403 Forbidden", "upstream-private-secret".to_string(), 4096),
        ] {
            let (address, server) = spawn_json_sequence(vec![(status, body)]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            let target = NumberedTarget::parse("rawholding/example#42").unwrap();
            let error = client
                .list_pull_request_reviews(
                    "token",
                    &target,
                    PageRequest { page: 1, limit: 1 },
                    maximum,
                )
                .await
                .unwrap_err();
            if status == "200 OK" {
                assert!(matches!(
                    error,
                    ForgejoError::ResponseTooLarge { limit: 1024 }
                ));
            } else {
                assert!(!error.to_string().contains("upstream-private-secret"));
            }
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn review_diagnostics_have_whole_operation_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(150));
        });
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_millis(40),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let error = client
            .list_pull_request_reviews("token", &target, PageRequest { page: 1, limit: 1 }, 4096)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        server.join().unwrap();
    }

    fn diagnostic_pull() -> String {
        serde_json::json!({"number":42,"title":"Change","state":"open","html_url":"https://forgejo.example/rawholding/example/pulls/42","head":{"sha":"abc123"}}).to_string()
    }

    #[tokio::test]
    async fn diff_diagnostics_preserve_complete_size_and_explicit_output_truncation() {
        let diff = "diff --git a/å b/å\n".to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", diagnostic_pull()),
            ("200 OK", "[]".to_string()),
            ("200 OK", diff.clone()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let (result, status) = client
            .get_pull_request_diff("token", &target, 2, 13, 4096)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.diff_total_bytes, diff.len());
        assert!(result.diff_truncated);
        assert!(result.diff.is_char_boundary(result.diff.len()));
        assert_eq!(
            result.pull_request.head.unwrap().sha.as_deref(),
            Some("abc123")
        );
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn diff_diagnostics_reject_oversize_and_hide_upstream_error_body() {
        for (status, body) in [
            ("200 OK", "x".repeat(2048)),
            ("403 Forbidden", "upstream-private-secret".to_string()),
        ] {
            let (address, server) = spawn_json_sequence(vec![
                ("200 OK", diagnostic_pull()),
                ("200 OK", "[]".to_string()),
                (status, body),
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            let target = NumberedTarget::parse("rawholding/example#42").unwrap();
            let error = client
                .get_pull_request_diff("token", &target, 2, 128, 1024)
                .await
                .unwrap_err();
            if status == "200 OK" {
                assert!(matches!(
                    error,
                    ForgejoError::ResponseTooLarge { limit: 1024 }
                ));
            } else {
                assert!(!error.to_string().contains("upstream-private-secret"));
            }
            assert_eq!(server.join().unwrap().len(), 3);
        }
    }

    #[test]
    fn forgejo_16_version_contract_accepts_stable_patches_and_build_metadata() {
        assert!(validate_server_version("16.0.0").is_ok());
        assert!(validate_server_version("16.0.0+gitea-1.22.0").is_ok());
        assert!(validate_server_version("16.0.1").is_ok());
        assert!(validate_server_version("16.0.2+gitea-1.22.0").is_ok());
        for supported in ["17.0.1", "17.0.1+gitea-1.22.0", "17.0.2"] {
            assert!(validate_server_version(supported).is_ok());
            assert!(supports_action_rerun(supported));
        }
        assert!(!supports_action_rerun("16.0.2"));
        for unsupported in [
            "15.0.3",
            "16.1.0",
            "17.0.0",
            "16.0.0-rc.1",
            "17.0.2-rc.1",
            "17.1.0",
            "18.0.1",
        ] {
            assert!(matches!(
                validate_server_version(unsupported),
                Err(ForgejoError::UnsupportedServerVersion { .. })
            ));
            assert!(!supports_action_rerun(unsupported));
        }
        assert!(matches!(
            validate_server_version("Forgejo 16.0.0"),
            Err(ForgejoError::InvalidServerVersion { .. })
        ));
    }

    #[tokio::test]
    async fn compatibility_probe_uses_public_forgejo_version_endpoint() {
        let (address, server) =
            spawn_version_server("200 OK", r#"{"version":"16.0.0+gitea-1.22.0"}"#);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();

        let version = client.verify_server_version().await.unwrap();

        assert_eq!(version, "16.0.0+gitea-1.22.0");
        assert_eq!(server.join().unwrap(), "GET /api/v1/version HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn compatibility_probe_rejects_an_older_forgejo_server() {
        let (address, server) = spawn_version_server("200 OK", r#"{"version":"15.0.3"}"#);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();

        let error = client.verify_server_version().await.unwrap_err();

        assert!(matches!(
            error,
            ForgejoError::UnsupportedServerVersion {
                required: "16.0.0",
                reported
            } if reported == "15.0.3"
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn compatibility_probe_accepts_a_stable_patch_release() {
        let (address, server) =
            spawn_version_server("200 OK", r#"{"version":"16.0.2+gitea-1.22.0"}"#);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();

        let version = client.verify_server_version().await.unwrap();

        assert_eq!(version, "16.0.2+gitea-1.22.0");
        server.join().unwrap();
    }

    #[tokio::test]
    async fn compatibility_probe_rejects_a_different_minor_release() {
        let (address, server) = spawn_version_server("200 OK", r#"{"version":"16.1.0"}"#);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();

        assert!(matches!(
            client.verify_server_version().await.unwrap_err(),
            ForgejoError::UnsupportedServerVersion {
                required: "16.0.0",
                reported
            } if reported == "16.1.0"
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn compatibility_probe_rejects_a_prerelease() {
        let (address, server) = spawn_version_server("200 OK", r#"{"version":"16.0.3-rc.1"}"#);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();

        assert!(matches!(
            client.verify_server_version().await.unwrap_err(),
            ForgejoError::UnsupportedServerVersion {
                required: "16.0.0",
                reported
            } if reported == "16.0.3-rc.1"
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn request_timeout_bounds_a_stalled_forgejo_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (release_server, server_release) = std::sync::mpsc::channel();
        let stalled_server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            let _ = server_release.recv_timeout(Duration::from_secs(2));
        });
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_millis(50),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let started = std::time::Instant::now();

        let error = client
            .repository_metadata("token", &target)
            .await
            .unwrap_err();

        assert!(matches!(error, ForgejoError::Request(_)));
        assert!(started.elapsed() < Duration::from_secs(1));
        release_server.send(()).unwrap();
        stalled_server.join().unwrap();
    }

    #[test]
    fn successful_empty_optional_json_is_absent_instead_of_a_decode_failure() {
        assert_eq!(
            decode_optional_json::<serde_json::Value>(b"").unwrap(),
            None
        );
        assert_eq!(
            decode_optional_json::<serde_json::Value>(b" \n\t").unwrap(),
            None
        );
        assert_eq!(
            decode_optional_json::<serde_json::Value>(br#"{"state":"success"}"#).unwrap(),
            Some(serde_json::json!({ "state": "success" }))
        );
        assert!(decode_optional_json::<serde_json::Value>(b"not-json").is_err());
    }

    #[test]
    fn null_zero_count_commit_status_means_no_required_check_gate() {
        let status = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "pending",
            "total_count": 0,
            "statuses": null
        }))
        .unwrap();

        assert!(commit_status_readiness(status, "fallback").is_none());
    }

    #[test]
    fn merge_gate_ignores_advisory_failures_when_no_contexts_are_required() {
        let branch = serde_json::from_value::<ForgejoBranch>(serde_json::json!({
            "name": "main",
            "protected": false,
            "enable_status_check": false,
            "status_check_contexts": []
        }))
        .unwrap();
        let status = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "failure",
            "total_count": 1,
            "statuses": [{"context": "ci/advisory", "status": "failure"}]
        }))
        .unwrap();
        let readiness = commit_status_readiness(status, "fallback").unwrap();

        let required = merge_required_contexts(branch);

        assert!(required.is_empty());
        assert!(blocking_required_contexts(Some(&readiness), &required).is_empty());
    }

    #[test]
    fn merge_gate_blocks_only_configured_required_contexts() {
        let branch = serde_json::from_value::<ForgejoBranch>(serde_json::json!({
            "name": "main",
            "protected": true,
            "enable_status_check": true,
            "status_check_contexts": ["ci/required"]
        }))
        .unwrap();
        let status = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "failure",
            "total_count": 2,
            "statuses": [
                {"context": "ci/required", "status": "success"},
                {"context": "ci/advisory", "status": "failure"}
            ]
        }))
        .unwrap();
        let readiness = commit_status_readiness(status, "fallback").unwrap();

        let required = merge_required_contexts(branch);

        assert_eq!(required, vec!["ci/required"]);
        assert!(blocking_required_contexts(Some(&readiness), &required).is_empty());
    }

    #[test]
    fn merge_gate_reports_missing_required_context() {
        let required = vec!["ci/required".to_string()];

        let blocking = blocking_required_contexts(None, &required);

        assert_eq!(blocking.len(), 1);
        assert!(blocking[0].contains("context=ci/required status=missing"));
    }

    #[test]
    fn skipped_context_is_terminal_and_does_not_block_a_green_commit() {
        let status = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "success",
            "total_count": 3,
            "statuses": [
                {"context": "gate (pull_request)", "status": "success"},
                {"context": "full (pull_request)", "status": "success"},
                {"context": "full (push)", "status": "skipped"}
            ]
        }))
        .unwrap();

        let readiness = commit_status_readiness(status, "fallback").unwrap();
        assert!(readiness.is_success());
        assert!(readiness.failing_contexts.is_empty());
        assert!(readiness.pending_contexts.is_empty());
        assert_eq!(readiness.context_report(), "combined_state=success");
    }

    #[test]
    fn pending_and_failed_contexts_still_block_when_another_context_is_skipped() {
        let pending = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "pending",
            "statuses": [
                {"context": "full (push)", "status": "skipped"},
                {"context": "full (pull_request)", "status": "pending"}
            ]
        }))
        .unwrap();
        let pending = commit_status_readiness(pending, "fallback").unwrap();
        assert!(!pending.is_success());
        assert_eq!(pending.pending_contexts.len(), 1);

        let failed = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "sha": "abc123",
            "state": "failure",
            "statuses": [
                {"context": "full (push)", "status": "skipped"},
                {"context": "full (pull_request)", "status": "failure"}
            ]
        }))
        .unwrap();
        let failed = commit_status_readiness(failed, "fallback").unwrap();
        assert!(!failed.is_success());
        assert_eq!(failed.failing_contexts.len(), 1);
    }

    #[test]
    fn normalizes_supported_pull_request_review_states() {
        assert_eq!(
            normalized_pull_request_review_state("commented").unwrap(),
            "COMMENT"
        );
        assert_eq!(
            normalized_pull_request_review_state("approve").unwrap(),
            "APPROVED"
        );
        assert_eq!(
            normalized_pull_request_review_state("REQUEST_CHANGES_REQUIRED").unwrap(),
            "REQUEST_CHANGES"
        );
        assert!(normalized_pull_request_review_state("dismissed").is_err());
    }

    #[test]
    fn parses_owner_repo_target() {
        let target = RepositoryTarget::parse("rawholding/forgejo-keycloak-rust-mcp").unwrap();
        assert_eq!(target.owner, "rawholding");
        assert_eq!(target.repo, "forgejo-keycloak-rust-mcp");
        let target =
            RepositoryTarget::parse("forgejo://repository/rawholding/forgejo-keycloak-rust-mcp")
                .unwrap();
        assert_eq!(
            target.resource_uri(),
            "forgejo://repository/rawholding/forgejo-keycloak-rust-mcp"
        );
        assert!(RepositoryTarget::parse("rawholding").is_err());
        assert!(RepositoryTarget::parse("rawholding/repo/extra").is_err());
    }

    #[test]
    fn parses_typed_branch_targets_and_rejects_malformed_names() {
        let target = BranchTarget::parse("rawholding/example@feature/branch").unwrap();
        assert_eq!(target.repository.owner, "rawholding");
        assert_eq!(target.repository.repo, "example");
        assert_eq!(target.branch, "feature/branch");
        assert_eq!(
            target.resource_uri(),
            "forgejo://branch/rawholding/example/feature/branch"
        );
        let uri = BranchTarget::parse("forgejo://branch/rawholding/example/main").unwrap();
        assert_eq!(uri.branch, "main");
        for invalid in [
            "rawholding/example",
            "rawholding/example@",
            "rawholding/example@bad name",
            "rawholding/example@bad..name",
            "rawholding/example@bad.lock",
        ] {
            assert!(BranchTarget::parse(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn parses_repository_file_targets_and_bounded_write_options() {
        let target = RepositoryFileTarget::parse("rawholding/example:docs/read me.md").unwrap();
        assert_eq!(target.path, "docs/read me.md");
        assert_eq!(
            target.resource_uri(),
            "forgejo://file/rawholding/example/docs/read me.md"
        );
        let uri =
            RepositoryFileTarget::parse("forgejo://file/rawholding/example/src/lib.rs").unwrap();
        assert_eq!(uri.path, "src/lib.rs");
        assert!(RepositoryFileTarget::parse("rawholding/example:../secret").is_err());
        assert!(RepositoryFileTarget::parse("rawholding/example:").is_err());

        let create = RepositoryFileWriteOptions::from_body(
            Some(r#"{"content":"aGVsbG8=","branch":"main","message":"Create file"}"#),
            false,
        )
        .unwrap();
        assert_eq!(create.branch.as_deref(), Some("main"));
        let staged = RepositoryFileWriteOptions::from_body(
            Some(r#"{"staging_id":"01932f4a-7b6e-7000-8000-000000000001","content_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","sha":"abc123","branch":"main","message":"Update file"}"#),
            true,
        )
        .unwrap();
        assert!(staged.is_staged());
        assert!(staged.content.is_none());
        assert!(
            RepositoryFileWriteOptions::from_body(
                Some(r#"{"content":"aGVsbG8=","sha":"abc"}"#),
                false
            )
            .is_err()
        );
        assert!(
            RepositoryFileWriteOptions::from_body(Some(r#"{"content":"not base64"}"#), false)
                .is_err()
        );
        assert!(UpdateRepositoryOptions::from_body(Some("{}")).is_err());
        assert!(UpdateRepositoryOptions::from_body(Some(r#"{"description":"Updated"}"#)).is_ok());
        assert!(UpdateBranchProtectionOptions::from_body(Some("{}")).is_err());
        assert!(
            UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":1}"#)).is_ok()
        );
        assert!(
            UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":101}"#))
                .is_err()
        );
        assert!(
            UpdateBranchProtectionOptions::from_body(Some(
                r#"{"required_approvals":1,"enable_force_push":true}"#
            ))
            .is_err()
        );

        let small_inline = RepositoryFileWriteOptions::from_body(
            Some(r#"{"content":"aGVsbG8=","branch":"main","sha":"abc123","message":"Small inline update"}"#),
            true,
        )
        .unwrap();
        assert!(!small_inline.is_staged());
        assert!(small_inline.content.is_some());
        let oversized_inline = format!(
            r#"{{"content":"{}","branch":"main","sha":"abc123","message":"Too large"}}"#,
            base64::engine::general_purpose::STANDARD.encode(vec![b'x'; 1_048_577])
        );
        assert!(RepositoryFileWriteOptions::from_body(Some(&oversized_inline), true).is_err());
    }

    fn spawn_collaborator_sequence(
        responses: Vec<(&str, String)>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status.to_string(), body))
            .collect::<Vec<_>>();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, body) in responses {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "missing collaborator request"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(err) => panic!("collaborator accept failed:{err}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut size = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        size = v.trim().parse::<usize>().unwrap();
                    }
                }
                assert!(size <= 1024);
                let mut payload = vec![0; size];
                reader.read_exact(&mut payload).unwrap();
                requests.push(first);
                if status == "DROP" {
                    continue;
                }
                write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
            }
            requests
        });
        (address, handle)
    }

    #[tokio::test]
    async fn collaborator_client_clones_share_admission_before_any_http() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", listener.local_addr().unwrap()),
            Duration::from_millis(10),
            Duration::from_millis(30),
        )
        .unwrap();
        let clone = client.clone();
        assert!(std::sync::Arc::ptr_eq(
            &client.collaborator_gate,
            &clone.collaborator_gate
        ));
        let _guard = client.collaborator_gate.lock().await;
        let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
            r#"{"username":"worker","permission":"read"}"#,
        ))
        .unwrap();
        assert!(
            clone
                .grant_repository_collaborator_access(
                    "mapped-token",
                    &RepositoryTarget::parse("EXAMPLE/REPO").unwrap(),
                    &options,
                    true
                )
                .await
                .is_err()
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    fn collaborator_repository(admin: bool) -> String {
        serde_json::json!({"full_name":"example/repo", "name":"repo", "owner":{"login":"example"},
            "private":true,"permissions":{"admin":admin}})
        .to_string()
    }

    fn collaborator_permission(permission: &str) -> String {
        serde_json::json!({"permission":permission,"user":{"login":"worker"}}).to_string()
    }

    #[tokio::test]
    async fn collaborator_dry_run_reads_current_permission_without_put() {
        for permission in ["none", "admin"] {
            let (address, server) = spawn_collaborator_sequence(vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("200 OK", collaborator_permission(permission)),
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
            )
            .unwrap();
            let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
                r#"{"username":"worker","permission":"write"}"#,
            ))
            .unwrap();
            let (value, _) = client
                .grant_repository_collaborator_access(
                    "mapped-token",
                    &RepositoryTarget::parse("example/repo").unwrap(),
                    &options,
                    true,
                )
                .await
                .unwrap();
            assert_eq!(value["dry_run"], true);
            assert_eq!(value["changed"], false);
            assert_eq!(value["before_permission"], permission);
            assert_eq!(value["would_change"], permission == "none");
            assert!(
                server
                    .join()
                    .unwrap()
                    .iter()
                    .all(|line| line.starts_with("GET "))
            );
        }
    }

    #[tokio::test]
    async fn collaborator_grant_reads_acl_and_confirms_one_put() {
        let (address, server) = spawn_collaborator_sequence(vec![
            ("200 OK", collaborator_repository(true)),
            ("200 OK", r#"{"login":"worker"}"#.into()),
            ("200 OK", collaborator_permission("none")),
            ("204 No Content", String::new()),
            ("200 OK", collaborator_permission("write")),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let target = RepositoryTarget::parse("example/repo").unwrap();
        let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
            r#"{"username":"worker","permission":"write"}"#,
        ))
        .unwrap();
        let (result, status) = client
            .grant_repository_collaborator_access("mapped-token", &target, &options, false)
            .await
            .unwrap();
        assert_eq!(status, 204);
        assert_eq!(result["changed"], true);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 5);
        assert!(requests[3].starts_with("PUT /api/v1/repos/example/repo/collaborators/worker "));
    }

    #[tokio::test]
    async fn collaborator_grant_preserves_observed_stronger_permissions() {
        for permission in ["read", "write", "admin", "owner"] {
            let (address, server) = spawn_collaborator_sequence(vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("200 OK", collaborator_permission(permission)),
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
            )
            .unwrap();
            let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
                r#"{"username":"worker","permission":"read"}"#,
            ))
            .unwrap();
            let (result, _) = client
                .grant_repository_collaborator_access(
                    "mapped-token",
                    &RepositoryTarget::parse("example/repo").unwrap(),
                    &options,
                    false,
                )
                .await
                .unwrap();
            assert_eq!(result["already_satisfied"], true);
            assert_eq!(result["after_permission"], permission);
            assert!(
                server
                    .join()
                    .unwrap()
                    .iter()
                    .all(|request| request.starts_with("GET "))
            );
        }
    }

    #[tokio::test]
    async fn collaborator_grant_refuses_nonadmin_unknown_user_and_ambiguous_permissions() {
        let cases = vec![
            vec![("200 OK", collaborator_repository(false))],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("404 Not Found", "{}".into()),
            ],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"other"}"#.into()),
            ],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("404 Not Found", "{}".into()),
            ],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("403 Forbidden", "{}".into()),
            ],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("200 OK", collaborator_permission("custom")),
            ],
            vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                (
                    "200 OK",
                    r#"{"permission":"none","user":{"login":"other"}}"#.into(),
                ),
            ],
        ];
        for responses in cases {
            let (address, server) = spawn_collaborator_sequence(responses);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
            )
            .unwrap();
            let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
                r#"{"username":"worker","permission":"write"}"#,
            ))
            .unwrap();
            assert!(
                client
                    .grant_repository_collaborator_access(
                        "mapped-token",
                        &RepositoryTarget::parse("example/repo").unwrap(),
                        &options,
                        false
                    )
                    .await
                    .is_err()
            );
            assert!(
                server
                    .join()
                    .unwrap()
                    .iter()
                    .all(|request| request.starts_with("GET "))
            );
        }
    }

    #[tokio::test]
    async fn collaborator_lost_put_response_is_unknown_and_is_not_replayed() {
        let (address, server) = spawn_collaborator_sequence(vec![
            ("200 OK", collaborator_repository(true)),
            ("200 OK", r#"{"login":"worker"}"#.into()),
            ("200 OK", collaborator_permission("none")),
            ("DROP", String::new()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
            r#"{"username":"worker","permission":"write"}"#,
        ))
        .unwrap();
        let error = client
            .grant_repository_collaborator_access(
                "mapped-token",
                &RepositoryTarget::parse("example/repo").unwrap(),
                &options,
                false,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("outcome unknown"));
        assert_eq!(
            server
                .join()
                .unwrap()
                .iter()
                .filter(|request| request.starts_with("PUT "))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn collaborator_grant_readback_failure_never_replays_put() {
        for after in [
            ("404 Not Found", "{}".into()),
            ("200 OK", collaborator_permission("none")),
        ] {
            let (address, server) = spawn_collaborator_sequence(vec![
                ("200 OK", collaborator_repository(true)),
                ("200 OK", r#"{"login":"worker"}"#.into()),
                ("200 OK", collaborator_permission("none")),
                ("204 No Content", String::new()),
                after,
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(2),
            )
            .unwrap();
            let options = GrantRepositoryCollaboratorAccessOptions::from_body(Some(
                r#"{"username":"worker","permission":"write"}"#,
            ))
            .unwrap();
            assert!(
                client
                    .grant_repository_collaborator_access(
                        "mapped-token",
                        &RepositoryTarget::parse("example/repo").unwrap(),
                        &options,
                        false
                    )
                    .await
                    .is_err()
            );
            assert_eq!(
                server
                    .join()
                    .unwrap()
                    .iter()
                    .filter(|request| request.starts_with("PUT "))
                    .count(),
                1
            );
        }
    }

    #[tokio::test]
    async fn executes_governed_file_branch_and_repository_mutations() {
        let file_response = serde_json::json!({"commit":{"sha":"commit123"}}).to_string();
        let repository = serde_json::json!({
            "full_name": "rawholding/example",
            "name": "example",
            "owner": {"login": "rawholding"},
            "private": true,
            "default_branch": "main"
        })
        .to_string();
        let updated_repository = serde_json::json!({
            "full_name": "rawholding/example",
            "name": "example",
            "owner": {"login": "rawholding"},
            "private": true,
            "default_branch": "main",
            "description": "Updated"
        })
        .to_string();
        let branch_protection = serde_json::json!({
            "branch_name": "feature",
            "rule_name": "feature",
            "required_approvals": 1,
            "enable_status_check": true,
            "status_check_contexts": ["ci / rust"]
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("201 Created", file_response.clone()),
            ("200 OK", file_response),
            ("200 OK", repository),
            ("204 No Content", String::new()),
            ("200 OK", branch_protection.clone()),
            ("200 OK", branch_protection.clone()),
            ("200 OK", branch_protection),
            ("200 OK", updated_repository),
            ("204 No Content", String::new()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let file = RepositoryFileTarget::parse("rawholding/example:docs/read me.md").unwrap();
        let create = RepositoryFileWriteOptions::from_body(
            Some(r#"{"content":"aGVsbG8=","branch":"feature"}"#),
            false,
        )
        .unwrap();
        let update = RepositoryFileWriteOptions::from_body(
            Some(r#"{"content":"dXBkYXRlZA==","sha":"blob123","branch":"feature"}"#),
            true,
        )
        .unwrap();
        let branch = BranchTarget::parse("rawholding/example@feature").unwrap();
        let repository_target = RepositoryTarget::parse("rawholding/example").unwrap();
        let repository_update =
            UpdateRepositoryOptions::from_body(Some(r#"{"description":"Updated"}"#)).unwrap();
        let protection_update =
            UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":1}"#)).unwrap();

        assert_eq!(
            client
                .write_repository_file("token", &file, &create, false)
                .await
                .unwrap()
                .0
                .commit_sha
                .as_deref(),
            Some("commit123")
        );
        client
            .write_repository_file("token", &file, &update, true)
            .await
            .unwrap();
        assert_eq!(client.delete_branch("token", &branch).await.unwrap(), 204);
        let protection = client
            .update_branch_protection("token", &branch, &protection_update)
            .await
            .unwrap()
            .0;
        assert_eq!(protection.protection.required_approvals, 1);
        assert_eq!(protection.protection.required_contexts, vec!["ci / rust"]);
        assert_eq!(protection.change.after.required_approvals, 1);
        client
            .update_repository("token", &repository_target, &repository_update)
            .await
            .unwrap();
        assert_eq!(
            client
                .delete_repository("token", &repository_target)
                .await
                .unwrap(),
            204
        );
        assert_eq!(
            server.join().unwrap(),
            vec![
                "POST /api/v1/repos/rawholding/example/contents/docs/read%20me.md HTTP/1.1\r\n",
                "PUT /api/v1/repos/rawholding/example/contents/docs/read%20me.md HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example HTTP/1.1\r\n",
                "DELETE /api/v1/repos/rawholding/example/branches/feature HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/branch_protections/feature HTTP/1.1\r\n",
                "PATCH /api/v1/repos/rawholding/example/branch_protections/feature HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/branch_protections/feature HTTP/1.1\r\n",
                "PATCH /api/v1/repos/rawholding/example HTTP/1.1\r\n",
                "DELETE /api/v1/repos/rawholding/example HTTP/1.1\r\n",
            ]
        );
    }

    fn protected_main_options() -> UpdateBranchProtectionOptions {
        UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":1,"enable_status_check":true,"status_check_contexts":["ci / gates (push)"],"apply_to_admins":true,"create_if_missing":true}"#)).unwrap()
    }

    #[test]
    fn protection_creation_requires_an_exact_main_review_and_ci_policy() {
        let options = protected_main_options();
        assert!(
            options
                .validate_target(&BranchTarget::parse("example/repo@main").unwrap())
                .is_ok()
        );
        assert!(
            options
                .validate_target(&BranchTarget::parse("example/repo@feature").unwrap())
                .is_err()
        );
        let original = serde_json::json!({"required_approvals":1,"enable_status_check":true,
            "status_check_contexts":["ci / gates (push)"],"apply_to_admins":true,"create_if_missing":true});
        for (field, replacement) in [
            ("required_approvals", serde_json::json!(0)),
            ("enable_status_check", serde_json::json!(false)),
            ("status_check_contexts", serde_json::json!([])),
            ("apply_to_admins", serde_json::json!(false)),
            ("status_check_contexts", serde_json::json!(["ci", "ci"])),
            ("status_check_contexts", serde_json::json!(["ci\nforged"])),
            ("status_check_contexts", serde_json::json!([" "])),
            (
                "status_check_contexts",
                serde_json::json!(["x".repeat(256)]),
            ),
            (
                "status_check_contexts",
                serde_json::json!((0..51).map(|n| format!("check-{n}")).collect::<Vec<_>>()),
            ),
        ] {
            let mut body = original.clone();
            body[field] = replacement;
            assert!(
                UpdateBranchProtectionOptions::from_body(Some(&body.to_string())).is_err(),
                "{field}"
            );
        }
        for field in [
            "enable_status_check",
            "status_check_contexts",
            "apply_to_admins",
        ] {
            let mut body = original.clone();
            body.as_object_mut().unwrap().remove(field);
            assert!(
                UpdateBranchProtectionOptions::from_body(Some(&body.to_string())).is_err(),
                "{field}"
            );
        }
    }

    #[derive(Clone, Copy)]
    struct PreflightEntry {
        permission: Option<&'static str>,
    }

    fn default_test_writers() -> Vec<String> {
        [
            "sa1",
            "sa2",
            "sa3",
            "sa4",
            "sa5",
            "sa6",
            "sa7",
            "punch-ceo-agent",
            "kentthoresen",
        ]
        .iter()
        .map(|login| (*login).to_string())
        .collect()
    }

    fn preflight_path(path: &str) -> Option<(&str, bool)> {
        let rest = path.split("/collaborators/").nth(1)?;
        let login = rest.split('/').next().unwrap_or_default();
        if login.is_empty() {
            return None;
        }
        Some((login, rest.ends_with("/permission")))
    }

    fn serve_preflight(
        stream: &mut std::net::TcpStream,
        path: &str,
        entries: &std::collections::HashMap<String, PreflightEntry>,
        writers: &[String],
    ) -> bool {
        if path.ends_with("/assignees") {
            let body = serde_json::Value::Array(
                writers
                    .iter()
                    .map(|login| serde_json::json!({"login": login}))
                    .collect(),
            )
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            return true;
        }
        let Some((login, is_permission)) = preflight_path(path) else {
            return false;
        };
        if !is_permission {
            return false;
        }
        let entry = entries.get(login).copied().unwrap_or(PreflightEntry {
            permission: Some("write"),
        });
        let Some(permission) = entry.permission else {
            let body = r#"{"message":"user does not exist"}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            return true;
        };
        let body = format!(r#"{{"permission":"{permission}","user":{{"login":"{login}"}}}}"#);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        true
    }

    struct ProtectionFixture {
        address: std::net::SocketAddr,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        task: Option<std::thread::JoinHandle<Vec<(String, serde_json::Value)>>>,
    }

    impl ProtectionFixture {
        fn start(responses: Vec<(&str, serde_json::Value)>) -> Self {
            Self::start_with_writers(
                responses,
                std::collections::HashMap::new(),
                default_test_writers(),
            )
        }

        fn start_with_preflight(
            responses: Vec<(&str, serde_json::Value)>,
            entries: std::collections::HashMap<String, PreflightEntry>,
        ) -> Self {
            let mut writers = default_test_writers();
            for login in entries.keys() {
                if !writers
                    .iter()
                    .any(|writer| writer.eq_ignore_ascii_case(login))
                {
                    writers.push(login.clone());
                }
            }
            Self::start_with_writers(responses, entries, writers)
        }

        fn start_with_writers(
            responses: Vec<(&str, serde_json::Value)>,
            entries: std::collections::HashMap<String, PreflightEntry>,
            writers: Vec<String>,
        ) -> Self {
            use std::io::Read;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopped = stop.clone();
            let responses = responses
                .into_iter()
                .map(|(status, body)| (status.to_owned(), body.to_string()))
                .collect::<std::collections::VecDeque<_>>();
            let task = std::thread::spawn(move || {
                let mut requests = Vec::new();
                let mut responses = responses;
                loop {
                    let (mut stream, _) = listener.accept().unwrap();
                    if stopped.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut method = String::new();
                    reader.read_line(&mut method).unwrap();
                    let mut length = 0;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                        if let Some(value) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut bytes = vec![0; length];
                    reader.read_exact(&mut bytes).unwrap();
                    let path = method
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .split('?')
                        .next()
                        .unwrap_or_default();
                    if serve_preflight(&mut stream, path, &entries, &writers) {
                        continue;
                    }
                    let Some((status, body)) = responses.pop_front() else {
                        break;
                    };
                    let request_body = if bytes.is_empty() {
                        serde_json::Value::Null
                    } else {
                        serde_json::from_slice(&bytes).unwrap()
                    };
                    requests.push((method, request_body));
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                    if responses.is_empty() {
                        break;
                    }
                }
                requests
            });
            Self {
                address,
                stop,
                task: Some(task),
            }
        }

        fn finish(mut self) -> Vec<(String, serde_json::Value)> {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.address);
            self.task.take().unwrap().join().unwrap()
        }
    }

    impl Drop for ProtectionFixture {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(task) = self.task.take() {
                let _ = std::net::TcpStream::connect(self.address);
                let joined = task.join();
                if !std::thread::panicking() {
                    joined.expect("protection fixture must settle");
                }
            }
        }
    }

    fn main_protection() -> serde_json::Value {
        serde_json::json!({"branch_name":"main","rule_name":"main","required_approvals":1,
            "enable_status_check":true,"status_check_contexts":["ci / gates (push)"],
            "apply_to_admins":true,"require_signed_commits":true,"block_on_rejected_reviews":true})
    }

    #[tokio::test]
    async fn protection_upsert_creates_only_after_not_found_and_reads_back_the_rule() {
        for create in [false, true] {
            let current = main_protection();
            let mut created = main_protection();
            created["block_on_rejected_reviews"] = serde_json::json!(false);
            let fixture = ProtectionFixture::start(if create {
                vec![
                    ("404 Not Found", serde_json::json!({"message":"missing"})),
                    ("404 Not Found", serde_json::json!({"message":"missing"})),
                    ("201 Created", created.clone()),
                    ("200 OK", created),
                ]
            } else {
                vec![
                    ("200 OK", current.clone()),
                    ("200 OK", current.clone()),
                    ("200 OK", current),
                ]
            });
            let client = ForgejoClient::with_timeouts(
                format!("http://{}", fixture.address),
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap();
            let (result, status) = client
                .update_branch_protection(
                    "fixture-token",
                    &BranchTarget::parse("example/repo@main").unwrap(),
                    &protected_main_options(),
                )
                .await
                .unwrap();
            assert_eq!(status, if create { 201 } else { 200 });
            assert_eq!(result.protection.required_approvals, 1);
            assert!(result.protection.enable_status_check && result.protection.apply_to_admins);
            assert_eq!(
                result.protection.required_contexts,
                vec!["ci / gates (push)"]
            );
            assert_eq!(result.change.after.required_approvals, 1);
            let requests = fixture.finish();
            let expected = serde_json::json!({"required_approvals":1,"enable_status_check":true,
                "status_check_contexts":["ci / gates (push)"],"apply_to_admins":true});
            assert_eq!(
                requests[0].0,
                "GET /api/v1/repos/example/repo/branch_protections/main HTTP/1.1\r\n"
            );
            assert_eq!(requests[0].1, serde_json::Value::Null);
            assert_eq!(
                requests[1].0,
                "PATCH /api/v1/repos/example/repo/branch_protections/main HTTP/1.1\r\n"
            );
            assert_eq!(requests[1].1, expected);
            if create {
                assert_eq!(
                    requests[2].0,
                    "POST /api/v1/repos/example/repo/branch_protections HTTP/1.1\r\n"
                );
                let mut creation = expected;
                creation["rule_name"] = serde_json::json!("main");
                assert_eq!(requests[2].1, creation);
                assert_eq!(
                    requests[3].0,
                    "GET /api/v1/repos/example/repo/branch_protections/main HTTP/1.1\r\n"
                );
            } else {
                assert_eq!(
                    requests[2].0,
                    "GET /api/v1/repos/example/repo/branch_protections/main HTTP/1.1\r\n"
                );
            }
        }
    }

    #[tokio::test]
    async fn protection_upsert_never_creates_after_denial_or_ignored_policy_fields() {
        for status in ["403 Forbidden", "500 Internal Server Error"] {
            let fixture = ProtectionFixture::start(vec![
                ("200 OK", main_protection()),
                (status, serde_json::json!({"message":"denied"})),
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{}", fixture.address),
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap();
            assert!(
                client
                    .update_branch_protection(
                        "fixture-token",
                        &BranchTarget::parse("example/repo@main").unwrap(),
                        &protected_main_options()
                    )
                    .await
                    .is_err()
            );
            assert_eq!(fixture.finish().len(), 2);
        }
        let fixture = ProtectionFixture::start(vec![(
            "404 Not Found",
            serde_json::json!({"message":"missing"}),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let mut options = protected_main_options();
        options.create_if_missing = false;
        assert!(
            client
                .update_branch_protection(
                    "fixture-token",
                    &BranchTarget::parse("example/repo@main").unwrap(),
                    &options,
                )
                .await
                .is_err()
        );
        assert_eq!(fixture.finish().len(), 1);
        for field in [
            "rule_name",
            "required_approvals",
            "enable_status_check",
            "status_check_contexts",
            "apply_to_admins",
        ] {
            let mut response = main_protection();
            response[field] = match field {
                "rule_name" => serde_json::json!("*"),
                "required_approvals" => serde_json::json!(0),
                "status_check_contexts" => serde_json::json!([]),
                _ => serde_json::json!(false),
            };
            let fixture = ProtectionFixture::start(vec![
                ("200 OK", main_protection()),
                ("200 OK", main_protection()),
                ("200 OK", response),
            ]);
            let client = ForgejoClient::with_timeouts(
                format!("http://{}", fixture.address),
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap();
            assert!(
                client
                    .update_branch_protection(
                        "fixture-token",
                        &BranchTarget::parse("example/repo@main").unwrap(),
                        &protected_main_options()
                    )
                    .await
                    .is_err(),
                "{field}"
            );
            assert_eq!(fixture.finish().len(), 3);
        }
    }

    #[tokio::test]
    async fn write_repository_file_succeeds_when_success_response_echoes_large_content() {
        let large_content = base64::engine::general_purpose::STANDARD.encode(vec![
            b'a';
            ForgejoClient::MAX_FILE_WRITE_PARSE_BYTES
                + 1
        ]);
        let response = serde_json::json!({
            "content": {
                "name": "large.bin",
                "path": "large.bin",
                "sha": "blobsha",
                "type": "file",
                "content": large_content,
                "encoding": "base64"
            },
            "commit": {"sha": "commit456"}
        })
        .to_string();
        assert!(response.len() > ForgejoClient::MAX_FILE_WRITE_PARSE_BYTES);
        let (address, server) = spawn_json_sequence(vec![("200 OK", response)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let file = RepositoryFileTarget::parse("rawholding/example:large.bin").unwrap();
        let update = RepositoryFileWriteOptions::from_body(
            Some(r#"{"content":"dXBkYXRlZA==","sha":"blob123","branch":"feature"}"#),
            true,
        )
        .unwrap();
        let (summary, status) = client
            .write_repository_file("token", &file, &update, true)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(summary.commit_sha.as_deref(), Some("commit456"));
        assert_eq!(
            server.join().unwrap(),
            vec!["PUT /api/v1/repos/rawholding/example/contents/large.bin HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn change_repository_files_posts_atomic_manifest_to_contents_endpoint() {
        let (address, server) = spawn_json_sequence(vec![(
            "200 OK",
            r#"{"commit":{"sha":"commit789"}}"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = ChangeFilesOptions {
            branch: Some("main".to_string()),
            new_branch: None,
            message: Some("bulk update".to_string()),
            signoff: None,
            files: vec![
                ChangeFileOperation {
                    expected_prior_mode: None,
                    mode: None,
                    operation: "create".to_string(),
                    path: "docs/a.md".to_string(),
                    content: Some("aGVsbG8=".to_string()),
                    from_path: None,
                    sha: None,
                },
                ChangeFileOperation {
                    expected_prior_mode: None,
                    mode: None,
                    operation: "delete".to_string(),
                    path: "docs/old.md".to_string(),
                    content: None,
                    from_path: None,
                    sha: Some("blob999".to_string()),
                },
            ],
        };
        let (summary, status) = client
            .change_repository_files("token", &repository, &options, None)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(summary.commit_sha.as_deref(), Some("commit789"));
        assert_eq!(summary.file_count, 2);
        assert_eq!(
            server.join().unwrap(),
            vec!["POST /api/v1/repos/rawholding/example/contents HTTP/1.1\r\n"]
        );
    }

    fn spawn_post_timeout_then_sequence(
        stall_ms: u64,
        responses: Vec<(&str, String)>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status.to_string(), body))
            .collect::<Vec<_>>();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let (stream, _) = listener.accept().unwrap();
            let stalled = std::thread::spawn(move || {
                let mut request_line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                reader.read_line(&mut request_line).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(stall_ms));
                request_line
            });
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request_line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                reader.read_line(&mut request_line).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                requests.push(request_line);
            }
            requests.push(stalled.join().unwrap());
            requests
        });
        (address, server)
    }

    fn spawn_post_reset_then_sequence(
        responses: Vec<(&str, String)>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status.to_string(), body))
            .collect::<Vec<_>>();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let (mut stream, _) = listener.accept().unwrap();
            requests.push(read_http_request(&mut stream).0);
            // Close after a request that may have been applied. The client
            // must treat the missing response as ambiguous, not as a refusal.
            drop(stream);
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                requests.push(read_http_request(&mut stream).0);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            requests
        });
        (address, server)
    }

    fn change_files_options(branch: &str, new_branch: Option<&str>) -> ChangeFilesOptions {
        ChangeFilesOptions {
            branch: Some(branch.to_string()),
            new_branch: new_branch.map(str::to_string),
            message: Some("bulk update".to_string()),
            signoff: None,
            files: vec![ChangeFileOperation {
                expected_prior_mode: None,
                mode: None,
                operation: "create".to_string(),
                path: "docs/a.md".to_string(),
                content: Some("aGVsbG8=".to_string()),
                from_path: None,
                sha: None,
            }],
        }
    }

    fn change_files_branch_head(branch: &str, sha: &str) -> String {
        serde_json::json!({
            "name": branch,
            "commit": {"id": sha, "message": "bulk update"}
        })
        .to_string()
    }

    fn change_files_commit_status(sha: &str) -> String {
        serde_json::json!({"sha": sha, "state": "success", "total_count": 0}).to_string()
    }

    fn change_files_commit_body(sha: &str, base: &str) -> String {
        serde_json::json!({
            "sha": sha,
            "parents": [{"sha": base}],
            "files": [{"filename": "docs/a.md", "status": "added"}],
            "commit": {
                "message": "bulk update",
                "tree": {"sha": "1111111111111111111111111111111111111111"}
            }
        })
        .to_string()
    }

    fn change_files_root_tree() -> String {
        serde_json::json!({
            "sha": "1111111111111111111111111111111111111111",
            "page": 1, "total_count": 1, "truncated": false,
            "tree": [
                {"path": "docs", "sha": "2222222222222222222222222222222222222222", "type": "tree", "size": 0}
            ]
        })
        .to_string()
    }

    fn change_files_docs_tree(blob_sha: &str) -> String {
        serde_json::json!({
            "sha": "2222222222222222222222222222222222222222",
            "page": 1, "total_count": 1, "truncated": false,
            "tree": [
                {"path": "a.md", "sha": blob_sha, "type": "blob", "size": 5}
            ]
        })
        .to_string()
    }

    #[tokio::test]
    async fn change_files_timeout_reconciles_when_branch_readback_matches_manifest() {
        let branch_body = serde_json::json!({
            "name": "main",
            "commit": {"id": "newcommit", "message": "bulk update"}
        })
        .to_string();
        let status_body =
            serde_json::json!({"sha": "newcommit", "state": "success", "total_count": 0})
                .to_string();
        let commit_body = serde_json::json!({
            "sha": "newcommit",
            "parents": [{"sha": "base123"}],
            "files": [
                {"filename": "docs/a.md", "status": "added"},
                {"filename": "docs/old.md", "status": "removed"}
            ],
            "commit": {
                "message": "bulk update",
                "tree": {"sha": "1111111111111111111111111111111111111111"}
            }
        })
        .to_string();
        let root_tree = serde_json::json!({
            "sha": "1111111111111111111111111111111111111111",
            "page": 1, "total_count": 1, "truncated": false,
            "tree": [
                {"path": "docs", "sha": "2222222222222222222222222222222222222222", "type": "tree", "size": 0}
            ]
        })
        .to_string();
        let docs_tree = serde_json::json!({
            "sha": "2222222222222222222222222222222222222222",
            "page": 1, "total_count": 1, "truncated": false,
            "tree": [
                {"path": "a.md", "sha": "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0", "type": "blob", "size": 5}
            ]
        })
        .to_string();
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![
                ("200 OK", branch_body),
                ("200 OK", status_body),
                ("200 OK", commit_body),
                ("200 OK", root_tree.clone()),
                ("200 OK", docs_tree.clone()),
                ("200 OK", root_tree),
                ("200 OK", docs_tree),
            ],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = ChangeFilesOptions {
            branch: Some("main".to_string()),
            new_branch: None,
            message: Some("bulk update".to_string()),
            signoff: None,
            files: vec![
                ChangeFileOperation {
                    expected_prior_mode: None,
                    mode: None,
                    operation: "create".to_string(),
                    path: "docs/a.md".to_string(),
                    content: Some("aGVsbG8=".to_string()),
                    from_path: None,
                    sha: None,
                },
                ChangeFileOperation {
                    expected_prior_mode: None,
                    mode: None,
                    operation: "delete".to_string(),
                    path: "docs/old.md".to_string(),
                    content: None,
                    from_path: None,
                    sha: Some("blob999".to_string()),
                },
            ],
        };
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let (summary, status) = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert_eq!(summary.commit_sha.as_deref(), Some("newcommit"));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/branches/main HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/commits/newcommit/status HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/commits/newcommit?stat=false&verification=false&files=true HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/1111111111111111111111111111111111111111?page=1&per_page=100 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/2222222222222222222222222222222222222222?page=1&per_page=100 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/1111111111111111111111111111111111111111?page=1&per_page=100 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/2222222222222222222222222222222222222222?page=1&per_page=100 HTTP/1.1\r\n",
                "POST /api/v1/repos/rawholding/example/contents HTTP/1.1\r\n",
            ]
        );
    }

    #[tokio::test]
    async fn change_files_timeout_unchanged_candidate_head_is_pending() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![
                ("200 OK", change_files_branch_head(branch, "base123")),
                ("200 OK", change_files_commit_status("base123")),
            ],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        match error {
            ForgejoError::ChangeFilesOutcomePending {
                branch: pending_branch,
                reason,
                diagnostic,
                ..
            } => {
                assert_eq!(pending_branch, branch);
                assert_eq!(diagnostic.phase, "reconciliation");
                assert_eq!(diagnostic.candidate_branch, branch);
                assert!(reason.contains("base SHA"), "{reason}");
            }
            other => panic!("expected a pending outcome, got {other:?}"),
        }
        let requests = server.join().unwrap();
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/branches/main"))
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn change_files_new_branch_timeout_reconciles_against_candidate_branch() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![
                ("200 OK", change_files_branch_head(branch, "newcommit")),
                ("200 OK", change_files_commit_status("newcommit")),
                ("200 OK", change_files_commit_body("newcommit", "base123")),
                ("200 OK", change_files_root_tree()),
                (
                    "200 OK",
                    change_files_docs_tree("b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"),
                ),
            ],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let (summary, status) = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert_eq!(summary.commit_sha.as_deref(), Some("newcommit"));
        assert_eq!(summary.branch.as_deref(), Some("main"));
        assert_eq!(summary.new_branch.as_deref(), Some(branch));
        let reconciliation = summary
            .reconciliation
            .expect("a reconciled publication carries diagnostics");
        assert_eq!(reconciliation.outcome, ChangeFilesOutcome::Reconciled);
        assert_eq!(reconciliation.diagnostic.phase, "reconciliation");
        assert_eq!(reconciliation.diagnostic.candidate_branch, branch);
        let requests = server.join().unwrap();
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/branches/main")),
            "reconciliation must not read the base branch when new_branch is set: {requests:?}"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn change_files_new_branch_absent_is_pending_without_replay() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![(
                "404 Not Found",
                r#"{"message":"branch not found"}"#.to_string(),
            )],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        match error {
            ForgejoError::ChangeFilesOutcomePending {
                branch: pending_branch,
                reason,
                diagnostic,
                ..
            } => {
                assert_eq!(pending_branch, branch);
                assert_eq!(diagnostic.phase, "reconciliation");
                assert_eq!(diagnostic.candidate_branch, branch);
                assert!(reason.contains("404"), "{reason}");
            }
            other => panic!("expected a pending outcome, got {other:?}"),
        }
        let requests = server.join().unwrap();
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/branches/main"))
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn change_files_proxy_timeout_status_is_reconciled() {
        let branch = "repair/candidate";
        let (address, server) = spawn_json_sequence(vec![
            ("504 Gateway Timeout", "proxy timeout".to_string()),
            ("200 OK", change_files_branch_head(branch, "newcommit")),
            ("200 OK", change_files_commit_status("newcommit")),
            ("200 OK", change_files_commit_body("newcommit", "base123")),
            ("200 OK", change_files_root_tree()),
            (
                "200 OK",
                change_files_docs_tree("b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"),
            ),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let (summary, status) = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap();
        assert_eq!(status, 201);
        let reconciliation = summary.reconciliation.expect("diagnostics");
        assert_eq!(reconciliation.outcome, ChangeFilesOutcome::Reconciled);
        assert_eq!(reconciliation.diagnostic.upstream_status, Some(504));
        assert_eq!(reconciliation.diagnostic.candidate_branch, branch);
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("POST "));
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/branches/main"))
        );
    }

    #[tokio::test]
    async fn change_files_lost_response_reconciles_against_candidate_branch() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_reset_then_sequence(vec![
            ("200 OK", change_files_branch_head(branch, "newcommit")),
            ("200 OK", change_files_commit_status("newcommit")),
            ("200 OK", change_files_commit_body("newcommit", "base123")),
            ("200 OK", change_files_root_tree()),
            (
                "200 OK",
                change_files_docs_tree("b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"),
            ),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let (summary, status) = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert_eq!(summary.commit_sha.as_deref(), Some("newcommit"));
        let reconciliation = summary.reconciliation.expect("diagnostics");
        assert_eq!(reconciliation.outcome, ChangeFilesOutcome::Reconciled);
        assert_eq!(reconciliation.diagnostic.candidate_branch, branch);
        let requests = server.join().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn change_files_late_completion_is_pending_and_later_readback_confirms() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![
                (
                    "404 Not Found",
                    r#"{"message":"branch not found"}"#.to_string(),
                ),
                ("200 OK", change_files_branch_head(branch, "newcommit")),
                ("200 OK", change_files_commit_status("newcommit")),
            ],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::ChangeFilesOutcomePending { .. }
        ));
        // The operation completed after the gateway's bounded lifecycle. A
        // later authoritative read must observe it, and the gateway must not
        // have replayed the write.
        let branch_target = BranchTarget {
            repository: repository.clone(),
            branch: branch.to_string(),
        };
        let (late, _) = client.branch_status("token", &branch_target).await.unwrap();
        assert_eq!(late.commit_sha.as_deref(), Some("newcommit"));
        let requests = server.join().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }

    #[test]
    fn safe_request_id_keeps_only_a_bounded_printable_identifier() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "x-request-id",
            reqwest::header::HeaderValue::from_static("proxy-request-7"),
        );
        assert_eq!(
            safe_request_id(&headers).as_deref(),
            Some("proxy-request-7")
        );
        headers.insert(
            "x-request-id",
            reqwest::header::HeaderValue::from_static("unsafe value"),
        );
        assert_eq!(safe_request_id(&headers).as_deref(), Some("unsafevalue"));
        headers.insert(
            "x-request-id",
            reqwest::header::HeaderValue::from_static("   "),
        );
        assert_eq!(safe_request_id(&headers), None);
    }

    #[test]
    fn git_blob_oid_matches_git_hash_object() {
        assert_eq!(
            git_blob_oid(b"hello"),
            "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"
        );
    }

    #[test]
    fn transport_error_is_ambiguous_covers_a_connect_failure() {
        let client = reqwest::Client::builder().build().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let err =
            runtime.block_on(async { client.get("http://127.0.0.1:1").send().await.unwrap_err() });
        assert!(err.is_connect());
        assert!(transport_error_is_ambiguous(&err));
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String) {
        use std::io::Read as _;

        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut content_length = 0usize;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header == "\r\n" || header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        (request_line, String::from_utf8(body).unwrap())
    }

    #[tokio::test]
    async fn transport_error_is_ambiguous_covers_a_read_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_millis(100),
        )
        .unwrap();
        let err = client
            .artifact_http
            .get(format!("http://{address}/stalled"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_timeout(), "{err}");
        assert!(transport_error_is_ambiguous(&err));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn main_client_follows_default_limited_redirects_for_a_mutating_request() {
        let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let target = std::thread::spawn(move || {
            let (mut stream, _) = target_listener.accept().unwrap();
            let request = read_http_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .unwrap();
            request
        });
        let redirect_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_address = redirect_listener.local_addr().unwrap();
        let location = format!("http://{target_address}/api/v1/target");
        let redirect = std::thread::spawn(move || {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let request = read_http_request(&mut stream);
            write!(
                stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            request
        });
        let client = ForgejoClient::with_timeouts(
            format!("http://{redirect_address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
        let response = client
            .http
            .post(format!("http://{redirect_address}/api/v1/source"))
            .body("payload")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            redirect.join().unwrap(),
            (
                "POST /api/v1/source HTTP/1.1\r\n".to_string(),
                "payload".to_string()
            )
        );
        assert_eq!(
            target.join().unwrap(),
            (
                "POST /api/v1/target HTTP/1.1\r\n".to_string(),
                "payload".to_string()
            )
        );
    }

    #[tokio::test]
    async fn change_files_wrong_blob_rejects_readback_with_matching_metadata() {
        let branch = "repair/candidate";
        let (address, server) = spawn_post_timeout_then_sequence(
            3000,
            vec![
                ("200 OK", change_files_branch_head(branch, "newcommit")),
                ("200 OK", change_files_commit_status("newcommit")),
                ("200 OK", change_files_commit_body("newcommit", "base123")),
                ("200 OK", change_files_root_tree()),
                (
                    "200 OK",
                    change_files_docs_tree("wrongblob00000000000000000000000000000000"),
                ),
            ],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = change_files_options("main", Some(branch));
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        match error {
            ForgejoError::ChangeFilesReadbackNoMatch {
                branch: actual_branch,
                diagnostic,
                ..
            } => {
                assert_eq!(actual_branch, branch);
                assert_eq!(diagnostic.candidate_branch, branch);
            }
            other => panic!("expected a readback mismatch, got {other:?}"),
        }
        let requests = server.join().unwrap();
        assert!(requests.iter().any(|request| request
            == "GET /api/v1/repos/rawholding/example/branches/repair%2Fcandidate HTTP/1.1\r\n"));
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/branches/main"))
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST "))
                .count(),
            1
        );
    }

    fn spawn_post_reset_connection() -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<String>>)
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut request_line = String::new();
            let mut reader = BufReader::new(stream);
            reader.read_line(&mut request_line).unwrap();
            drop(reader);
            vec![request_line]
        });
        (address, server)
    }

    #[tokio::test]
    async fn change_files_lost_response_is_pending_without_replay() {
        let (address, server) = spawn_post_reset_connection();
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = ChangeFilesOptions {
            branch: Some("main".to_string()),
            new_branch: None,
            message: Some("bulk update".to_string()),
            signoff: None,
            files: vec![ChangeFileOperation {
                expected_prior_mode: None,
                mode: None,
                operation: "create".to_string(),
                path: "docs/a.md".to_string(),
                content: Some("aGVsbG8=".to_string()),
                from_path: None,
                sha: None,
            }],
        };
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        match error {
            ForgejoError::ChangeFilesOutcomePending {
                branch, diagnostic, ..
            } => {
                assert_eq!(branch, "main");
                assert_eq!(diagnostic.phase, "reconciliation");
                assert_eq!(diagnostic.candidate_branch, "main");
            }
            other => panic!("expected a pending outcome, got {other:?}"),
        }
        assert_eq!(
            server.join().unwrap(),
            vec!["POST /api/v1/repos/rawholding/example/contents HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn change_files_client_refusal_does_not_reconcile() {
        let (address, server) =
            spawn_json_sequence(vec![("422 Unprocessable Entity", "stale base".to_string())]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = ChangeFilesOptions {
            branch: Some("main".to_string()),
            new_branch: None,
            message: Some("bulk update".to_string()),
            signoff: None,
            files: vec![ChangeFileOperation {
                expected_prior_mode: None,
                mode: None,
                operation: "create".to_string(),
                path: "docs/a.md".to_string(),
                content: Some("aGVsbG8=".to_string()),
                from_path: None,
                sha: None,
            }],
        };
        let readback = ChangeFilesReadbackExpectation::from_options(
            "base123".to_string(),
            "bulk update".to_string(),
            &options,
        )
        .unwrap();
        let error = client
            .change_repository_files("token", &repository, &options, Some(&readback))
            .await
            .unwrap_err();
        assert!(
            matches!(error, ForgejoError::Api { status, .. } if status.as_u16() == 422),
            "{error:?}"
        );
        assert_eq!(
            server.join().unwrap(),
            vec!["POST /api/v1/repos/rawholding/example/contents HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn metadata_only_repository_file_avoids_content_and_returns_blob_sha() {
        let commit = serde_json::json!({
            "commit": { "tree": { "sha": "1111111111111111111111111111111111111111" } }
        })
        .to_string();
        let root_tree = serde_json::json!({
            "sha": "1111111111111111111111111111111111111111",
            "page": 1, "total_count": 2, "truncated": false,
            "tree": [
                {"path": "docs", "sha": "2222222222222222222222222222222222222222", "type": "tree", "size": 0},
                {"path": "large.bin", "sha": "blob-large", "type": "blob", "size": 2097152}
            ]
        })
        .to_string();
        let docs_tree = serde_json::json!({
            "sha": "2222222222222222222222222222222222222222",
            "page": 1, "total_count": 1, "truncated": false,
            "tree": [
                {"path": "read me.md", "sha": "blob123", "type": "blob", "size": 5}
            ]
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", commit),
            ("200 OK", root_tree),
            ("200 OK", docs_tree),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryFileTarget::parse("rawholding/example:docs/read me.md").unwrap();

        let (file, status) = client
            .repository_file_metadata("token", &target, Some("main"))
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(file.sha, "blob123");
        assert_eq!(file.size, Some(5));
        assert!(file.content.is_none());
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/git/commits/main?stat=false&verification=false&files=false HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/1111111111111111111111111111111111111111?page=1&per_page=100 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/git/trees/2222222222222222222222222222222222222222?page=1&per_page=100 HTTP/1.1\r\n",
            ]
        );
    }

    #[tokio::test]
    async fn reads_one_bounded_repository_file_at_a_ref() {
        let response = serde_json::json!({
            "name": "read me.md",
            "path": "docs/read me.md",
            "sha": "blob123",
            "type": "file",
            "size": 5,
            "encoding": "base64",
            "content": "aGVsbG8=",
            "html_url": "https://forgejo.example/rawholding/example/src/branch/main/docs/read%20me.md"
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", response)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryFileTarget::parse("rawholding/example:docs/read me.md").unwrap();

        let (file, status) = client
            .repository_file("token", &target, Some("main"))
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(file.sha, "blob123");
        assert_eq!(file.content.as_deref(), Some("aGVsbG8="));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/contents/docs/read%20me.md?ref=main HTTP/1.1\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn branch_status_returns_typed_bounded_summary() {
        let branch = serde_json::json!({
            "name": "feature/branch",
            "commit": {"id": "abc123", "message": "ready", "timestamp": "2026-07-17T12:00:00Z"},
            "protected": true,
            "effective_branch_protection_name": "feature/*",
            "enable_status_check": true,
            "required_approvals": 2,
            "status_check_contexts": ["ci/test"],
            "user_can_merge": true,
            "user_can_push": false
        })
        .to_string();
        let combined = serde_json::json!({
            "sha": "abc123",
            "state": "success",
            "total_count": 1,
            "statuses": [{"context": "ci/test", "status": "success", "description": "passed"}]
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", branch), ("200 OK", combined)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("rawholding/example@feature/branch").unwrap();

        let (summary, status) = client.branch_status("token", &target).await.unwrap();

        assert_eq!(status, 200);
        assert_eq!(summary.branch, "feature/branch");
        assert_eq!(summary.commit_sha.as_deref(), Some("abc123"));
        assert_eq!(summary.combined_state.as_deref(), Some("success"));
        assert_eq!(summary.returned_status_count, 1);
        assert!(!summary.statuses_truncated);
        assert_eq!(summary.required_contexts, vec!["ci/test"]);
        let requests = server.join().unwrap();
        assert_eq!(
            requests[0],
            "GET /api/v1/repos/rawholding/example/branches/feature%2Fbranch HTTP/1.1\r\n"
        );
        assert_eq!(
            requests[1],
            "GET /api/v1/repos/rawholding/example/commits/abc123/status HTTP/1.1\r\n"
        );
    }

    #[tokio::test]
    async fn branch_list_is_paginated_bounded_and_uses_repository_target() {
        let branches = serde_json::json!([
            {
                "name": "diagnostics/worker3-lifecycle-one",
                "commit": {"id": "abc123"},
                "protected": false,
                "user_can_merge": true,
                "user_can_push": true
            },
            {"name": "main", "commit": {"id": "def456"}, "protected": true}
        ])
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", branches)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();

        let (page, status) = client
            .list_branches("token", &target, PageRequest { page: 2, limit: 2 })
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].name, "diagnostics/worker3-lifecycle-one");
        assert_eq!(page.items[0].commit_sha.as_deref(), Some("abc123"));
        assert_eq!(page.next_cursor.as_deref(), Some("3"));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/branches?page=2&limit=2 HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn required_checks_returns_only_bounded_branch_protection_contexts() {
        let contexts = (0..55)
            .map(|index| format!("ci/check-{index}"))
            .collect::<Vec<_>>();
        let branch = serde_json::json!({
            "name": "main",
            "protected": true,
            "enable_status_check": true,
            "status_check_contexts": contexts,
            "commit": {"id": "must-not-trigger-a-status-request"}
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", branch)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("rawholding/example@main").unwrap();

        let (summary, status) = client.required_checks("token", &target).await.unwrap();

        assert_eq!(status, 200);
        assert_eq!(summary.branch, "main");
        assert_eq!(summary.protected, Some(true));
        assert_eq!(summary.enable_status_check, Some(true));
        assert_eq!(
            summary.required_contexts.len(),
            ForgejoClient::MAX_BRANCH_CONTEXTS
        );
        assert!(summary.required_contexts_truncated);
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/branches/main HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn pull_request_checks_resolves_head_and_caps_statuses() {
        let pull = serde_json::json!({
            "number": 42,
            "title": "Ready",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        })
        .to_string();
        let statuses = (0..55)
            .map(|index| {
                serde_json::json!({
                    "context": format!("ci/check-{index}"),
                    "status": "success"
                })
            })
            .collect::<Vec<_>>();
        let combined = serde_json::json!({
            "sha": "abc123",
            "state": "success",
            "total_count": 55,
            "statuses": statuses
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", pull), ("200 OK", combined)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();

        let (summary, status) = client.pull_request_checks("token", &target).await.unwrap();

        assert_eq!(status, 200);
        assert_eq!(summary.number, 42);
        assert_eq!(summary.head_sha, "abc123");
        assert_eq!(summary.total_status_count, 55);
        assert_eq!(
            summary.returned_status_count,
            ForgejoClient::MAX_BRANCH_STATUSES
        );
        assert!(summary.statuses_truncated);
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/commits/abc123/status HTTP/1.1\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn pull_request_checks_resolves_ui_run_number_to_api_run_id() {
        let pull = serde_json::json!({
            "number": 42,
            "title": "Ready",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        })
        .to_string();
        let combined = serde_json::json!({
            "sha": "abc123",
            "state": "failure",
            "total_count": 2,
            "statuses": [
                {
                    "context": "Punch validation / source validation",
                    "status": "failure",
                    "target_url": "/Rawholding/Example/actions/runs/5134/jobs/1",
                    "description": "Failing after 7m50s"
                },
                {
                    "context": "Punch validation / validate",
                    "status": "failure",
                    "target_url": "/Rawholding/Example/actions/runs/5134/jobs/0",
                    "description": "Failing after 2s"
                }
            ]
        })
        .to_string();
        let runs = serde_json::json!({
            "total_count": 1,
            "workflow_runs": [{
                "id": 17833,
                "index_in_repo": 5134,
                "commit_sha": "abc123",
                "event": "pull_request",
                "status": "failure"
            }]
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", pull),
            ("200 OK", combined),
            ("200 OK", runs),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();

        let (summary, _) = client.pull_request_checks("token", &target).await.unwrap();

        for status in &summary.statuses {
            assert_eq!(status.run_number, Some(5134));
            assert_eq!(status.run_id, Some(17833));
            assert!(!status.log_unavailable);
        }
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/commits/abc123/status HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/actions/runs?head_sha=abc123&run_number=5134&limit=1 HTTP/1.1\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn pull_request_checks_marks_a_retired_run_as_log_unavailable() {
        let pull = serde_json::json!({
            "number": 42,
            "title": "Ready",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        })
        .to_string();
        let combined = serde_json::json!({
            "sha": "abc123",
            "state": "failure",
            "total_count": 1,
            "statuses": [{
                "context": "Punch validation / source validation",
                "status": "failure",
                "target_url": "/Rawholding/Example/actions/runs/4001/jobs/1",
                "description": "Failing after 7m50s"
            }]
        })
        .to_string();
        let runs = serde_json::json!({"total_count": 0, "workflow_runs": []}).to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", pull),
            ("200 OK", combined),
            ("200 OK", runs),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();

        let (summary, _) = client.pull_request_checks("token", &target).await.unwrap();

        assert_eq!(summary.statuses[0].run_number, Some(4001));
        assert_eq!(summary.statuses[0].run_id, None);
        assert!(summary.statuses[0].log_unavailable);
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn keeps_only_actions_run_numbers_from_target_urls() {
        assert_eq!(
            ui_run_number("/Rawholding/Punch/actions/runs/5134/jobs/1"),
            Some(5134)
        );
        assert_eq!(
            ui_run_number("https://forgejo.example/owner/repo/actions/runs/17/jobs/0/attempt/2"),
            Some(17)
        );
        assert_eq!(
            ui_run_number("/owner/repo/actions/runs/not-a-number/jobs/0"),
            None
        );
        assert_eq!(ui_run_number("/owner/repo/statuses/123"), None);
        assert_eq!(ui_run_number(""), None);
    }

    #[tokio::test]
    async fn action_run_list_is_paginated_bounded_and_omits_event_payloads() {
        let runs = (1..=50)
            .map(|id| {
                serde_json::json!({
                    "id": id,
                    "index_in_repo": id,
                    "title": format!("Run {id}"),
                    "status": "success",
                    "event": "push",
                    "commit_sha": "abc123",
                    "prettyref": "refs/heads/main",
                    "event_payload": "must not be returned",
                    "repository": {"full_name": "rawholding/example"},
                    "trigger_user": {"login": "alice"}
                })
            })
            .collect::<Vec<_>>();
        let response = serde_json::json!({
            "total_count": 75,
            "workflow_runs": runs
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", response)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();

        let (page, status) = client
            .list_action_runs(
                "token",
                &target,
                Some("success"),
                PageRequest { page: 1, limit: 50 },
            )
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(page.items.len(), 50);
        assert_eq!(page.total_count, 75);
        assert_eq!(page.next_cursor.as_deref(), Some("2"));
        let serialized = serde_json::to_string(&page).unwrap();
        assert!(!serialized.contains("event_payload"));
        assert!(!serialized.contains("trigger_user"));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/actions/runs?page=1&limit=50&status=success HTTP/1.1\r\n"
            ]
        );
        assert!(
            client
                .list_action_runs(
                    "token",
                    &target,
                    Some("not-a-status"),
                    PageRequest { page: 1, limit: 50 },
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn action_artifact_list_returns_bounded_metadata_and_gateway_urls() {
        let response = serde_json::json!([{
            "id": 91,
            "run_id": 44,
            "name": "punch-linux-deadbeef",
            "size_in_bytes": 1234,
            "expired": false,
            "created_at": "2026-09-15T00:00:00Z",
            "archive_download_url": "https://forgejo.example/secret-upstream-url"
        }])
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", response)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#44").unwrap();

        let (page, status) = client
            .list_action_run_artifacts(
                "credential-must-not-escape",
                &target,
                PageRequest { page: 1, limit: 10 },
                "https://mcp.example",
            )
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, 91);
        assert_eq!(page.items[0].run_id, 44);
        assert_eq!(
            page.items[0].download_url,
            "https://mcp.example/artifacts/rawholding/example/44/91"
        );
        let serialized = serde_json::to_string(&page).unwrap();
        assert!(!serialized.contains("credential-must-not-escape"));
        assert!(!serialized.contains("secret-upstream-url"));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/actions/runs/44/artifacts?page=1&limit=10 HTTP/1.1\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn artifact_download_rejects_metadata_over_the_configured_limit() {
        let response = serde_json::json!({
            "id": 91,
            "run_id": 44,
            "name": "punch-linux-deadbeef",
            "size_in_bytes": 4097,
            "expired": false
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", response)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();

        let error = client
            .open_action_artifact("token", &repository, 44, 91, 4096)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            ForgejoError::ArtifactTooLarge { limit: 4096 }
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn artifact_download_uses_run_bound_metadata_before_streaming_the_archive() {
        let metadata = serde_json::json!({
            "id": 91,
            "run_id": 44,
            "name": "punch-linux-deadbeef",
            "size_in_bytes": 8,
            "expired": false
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", metadata),
            ("200 OK", "12345678".to_string()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();

        let download = client
            .open_action_artifact("token", &repository, 44, 91, 8)
            .await
            .unwrap();
        assert_eq!(download.size_in_bytes, 8);
        assert_eq!(
            download.response.bytes().await.unwrap().as_ref(),
            b"12345678"
        );
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/actions/artifacts/91 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/actions/artifacts/91/zip HTTP/1.1\r\n",
            ]
        );
    }

    #[test]
    fn repository_segments_reject_path_traversal_and_encoded_separators() {
        for target in [
            "../repo",
            "owner/..",
            "owner/repo/extra",
            "owner%2Frepo/name",
            "owner/name%2Fextra",
        ] {
            assert!(RepositoryTarget::parse(target).is_err(), "{target}");
        }
    }

    #[tokio::test]
    async fn branch_status_reports_downstream_failure_and_byte_limit() {
        let (address, server) = spawn_json_sequence(vec![(
            "502 Bad Gateway",
            r#"{"message":"downstream unavailable"}"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("rawholding/example@main").unwrap();
        assert!(matches!(
            client.branch_status("token", &target).await,
            Err(ForgejoError::Api { status, .. }) if status == StatusCode::BAD_GATEWAY
        ));
        server.join().unwrap();

        let oversized = format!(
            r#"{{"name":"main","padding":"{}"}}"#,
            "x".repeat(ForgejoClient::MAX_BRANCH_RESPONSE_BYTES)
        );
        let (address, server) = spawn_json_sequence(vec![("200 OK", oversized)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client.branch_status("token", &target).await,
            Err(ForgejoError::ResponseTooLarge { .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn branch_status_caps_items_and_string_fields() {
        let target = BranchTarget::parse("rawholding/example@main").unwrap();
        let statuses = (0..55)
            .map(|index| {
                serde_json::json!({
                    "context": format!("check-{index}-{}", "x".repeat(300)),
                    "status": "success",
                    "description": "y".repeat(700)
                })
            })
            .collect::<Vec<_>>();
        let branch = serde_json::from_value::<ForgejoBranch>(serde_json::json!({
            "name": "main",
            "commit": {"id": "abc123", "message": "z".repeat(1500)},
            "status_check_contexts": (0..55).map(|i| format!("required-{i}")).collect::<Vec<_>>()
        }))
        .unwrap();
        let combined = serde_json::from_value::<ForgejoCombinedStatus>(serde_json::json!({
            "state": "success", "total_count": 55, "statuses": statuses
        }))
        .unwrap();

        let summary = BranchStatusSummary::from_forgejo(branch, Some(combined), &target);

        assert_eq!(
            summary.returned_status_count,
            ForgejoClient::MAX_BRANCH_STATUSES
        );
        assert!(summary.statuses_truncated);
        assert_eq!(
            summary.required_contexts.len(),
            ForgejoClient::MAX_BRANCH_CONTEXTS
        );
        assert!(summary.required_contexts_truncated);
        assert!(summary.commit_message.as_ref().unwrap().len() <= 1024);
        assert!(summary.statuses[0].context.as_ref().unwrap().len() <= 256);
        assert!(summary.statuses[0].description.as_ref().unwrap().len() <= 512);
        assert!(
            serde_json::to_vec(&summary).unwrap().len() <= ForgejoClient::MAX_BRANCH_OUTPUT_BYTES
        );
    }

    #[test]
    fn parses_numbered_targets() {
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        assert_eq!(target.repository.owner, "rawholding");
        assert_eq!(target.repository.repo, "example");
        assert_eq!(target.number, 42);

        let target = NumberedTarget::parse("rawholding/example/7").unwrap();
        assert_eq!(target.number, 7);
        let target = NumberedTarget::parse("forgejo://pull/rawholding/example/8").unwrap();
        assert_eq!(target.repository.owner, "rawholding");
        assert_eq!(target.repository.repo, "example");
        assert_eq!(target.number, 8);

        // A pull request shares the issue index, so the explicit pull spelling
        // must resolve to the same numbered target as the plain one.
        let plain = NumberedTarget::parse("rawholding/example#9").unwrap();
        let explicit = NumberedTarget::parse("rawholding/example#pull/9").unwrap();
        assert_eq!(explicit.repository.owner, plain.repository.owner);
        assert_eq!(explicit.repository.repo, plain.repository.repo);
        assert_eq!(explicit.number, plain.number);

        assert!(NumberedTarget::parse("rawholding/example#0").is_err());
        assert!(NumberedTarget::parse("rawholding/example#pull/0").is_err());
        assert!(NumberedTarget::parse("rawholding/example#pull/").is_err());
        assert!(NumberedTarget::parse("rawholding/example/not-a-number").is_err());
    }

    #[test]
    fn caps_page_limits_and_uses_cursor_as_page_token() {
        let request = PageRequest::from_cursor(Some("3"), Some(500), 50).unwrap();
        assert_eq!(request.page, 3);
        assert_eq!(request.limit, 50);
        assert!(PageRequest::from_cursor(Some("0"), None, 50).is_err());
    }

    #[test]
    fn bounds_pull_request_diff_on_a_utf8_boundary() {
        let text = "diff --git a/å b/å\n";
        let bounded = bounded_utf8(text.as_bytes(), 20);

        assert!(bounded.len() <= 20);
        assert!(bounded.is_char_boundary(bounded.len()));
        assert!(text.starts_with(&bounded));
    }

    #[test]
    fn maps_changed_file_without_leaking_unbounded_fields() {
        let file = serde_json::from_value::<ForgejoPullRequestChangedFile>(serde_json::json!({
            "filename": "src/lib.rs",
            "status": "modified",
            "additions": 3,
            "deletions": 2
        }))
        .unwrap();
        let summary = PullRequestChangedFileSummary::from_changed_file(file);

        assert_eq!(summary.filename, "src/lib.rs");
        assert_eq!(summary.changes, 5);
    }

    #[test]
    fn normal_create_pull_request_response_includes_number() {
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let pull = serde_json::from_value::<ForgejoPullRequest>(serde_json::json!({
            "number": 42,
            "url": "https://forgejo.example/api/v1/repos/rawholding/example/pulls/42",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "title": "Add feature",
            "state": "open",
            "mergeable": true,
            "head": { "ref": "feature", "sha": "abc123" },
            "base": { "ref": "main", "sha": "def456" }
        }))
        .unwrap();
        let pull = PullRequestSummary::from_pull_request(pull, &target).unwrap();

        assert_eq!(pull.number, 42);
        assert_eq!(
            pull.html_url.as_deref(),
            Some("https://forgejo.example/rawholding/example/pulls/42")
        );
        assert_eq!(pull.state.as_deref(), Some("open"));
        assert_eq!(
            pull.head.as_ref().and_then(|head| head.ref_name.as_deref()),
            Some("feature")
        );
        assert_eq!(
            pull.base.as_ref().and_then(|base| base.ref_name.as_deref()),
            Some("main")
        );
        assert_eq!(pull.mergeable, Some(true));
    }

    #[test]
    fn empty_create_pull_request_response_readback_finds_pr() {
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = create_pr_options();
        let pull = serde_json::from_value::<ForgejoPullRequest>(serde_json::json!({})).unwrap();
        assert!(PullRequestSummary::from_pull_request(pull, &target).is_none());

        let pull = select_created_pull_request(
            vec![pull_summary(7, "feature", "main", "Add feature")],
            &target,
            &options,
        )
        .unwrap();

        assert_eq!(pull.number, 7);
    }

    #[test]
    fn empty_create_pull_request_response_without_readback_match_fails_loudly() {
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = create_pr_options();
        let err = select_created_pull_request(
            vec![pull_summary(7, "other-feature", "main", "Add feature")],
            &target,
            &options,
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("readback found no open PR"));
        assert!(message.contains("repo=rawholding/example"));
        assert!(message.contains("head=feature"));
        assert!(message.contains("base=main"));
        assert!(message.contains("title=Add feature"));
    }

    #[test]
    fn multiple_create_pull_request_readback_matches_fail_as_ambiguous() {
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = create_pr_options();
        let err = select_created_pull_request(
            vec![
                pull_summary(7, "feature", "main", "Add feature"),
                pull_summary(8, "feature", "main", "Add feature"),
            ],
            &target,
            &options,
        )
        .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("readback is ambiguous"));
        assert!(message.contains("#7 head=feature base=main title=Add feature"));
        assert!(message.contains("#8 head=feature base=main title=Add feature"));
    }

    #[test]
    fn parses_merge_options_from_json_body() {
        let options = MergePullRequestOptions::from_body(Some(
            r#"{"method":"squash","delete_branch_after_merge":true}"#,
        ))
        .unwrap();
        assert_eq!(options.method, "squash");
        assert_eq!(options.delete_branch_after_merge, Some(true));
        assert!(MergePullRequestOptions::from_body(Some("not json")).is_err());
        assert!(
            MergePullRequestOptions {
                method: "invalid".to_string(),
                ..MergePullRequestOptions::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn parses_create_release_options_from_json_body() {
        let options = CreateReleaseOptions::from_body(Some(
            r#"{"tag_name":"v1.2.3","name":"Release 1.2.3","draft":true}"#,
        ))
        .unwrap();
        assert_eq!(options.tag_name, "v1.2.3");
        assert_eq!(options.name.as_deref(), Some("Release 1.2.3"));
        assert_eq!(options.draft, Some(true));

        let payload = options.to_forgejo_payload();
        assert_eq!(payload["tag_name"], "v1.2.3");
        assert_eq!(payload["name"], "Release 1.2.3");
        assert_eq!(payload["draft"], true);

        assert!(CreateReleaseOptions::from_body(Some("not json")).is_err());
        assert!(CreateReleaseOptions::from_body(Some(r#"{"name":"missing tag"}"#)).is_err());
        assert!(CreateReleaseOptions::from_body(None).is_err());
    }

    #[test]
    fn parses_hash_bound_release_asset_options() {
        let options = UploadReleaseAssetOptions::from_body(Some(
            r#"{"name":"punch.tar.zst","staging_id":"0199-test","content_sha256":"abc123","content_type":"application/zstd"}"#,
        ))
        .unwrap();

        assert_eq!(options.name, "punch.tar.zst");
        assert_eq!(options.staging_id, "0199-test");
        assert_eq!(options.content_sha256, "abc123");
        assert!(UploadReleaseAssetOptions::from_body(Some("{}")).is_err());
        assert!(UploadReleaseAssetOptions::from_body(None).is_err());
    }

    #[test]
    fn parses_bounded_pull_request_mutations_and_rejects_empty_or_unknown_fields() {
        let update = UpdatePullRequestOptions::from_body(Some(
            r#"{"title":"Updated","state":"open","labels":[1,2]}"#,
        ))
        .unwrap();
        assert_eq!(update.title.as_deref(), Some("Updated"));
        assert_eq!(
            serde_json::to_value(&update).unwrap(),
            serde_json::json!({"title": "Updated", "state": "open", "labels": [1, 2]})
        );
        assert!(UpdatePullRequestOptions::from_body(Some("{}")).is_err());
        assert!(UpdatePullRequestOptions::from_body(Some(r#"{"unsupported":true}"#)).is_err());
        assert!(UpdatePullRequestOptions::from_body(Some(r#"{"state":"invalid"}"#)).is_err());

        let reviewers = RequestReviewersOptions::from_body(Some(
            r#"{"reviewers":["alice"],"team_reviewers":["core-team"]}"#,
        ))
        .unwrap();
        assert_eq!(reviewers.reviewers, vec!["alice"]);
        assert!(RequestReviewersOptions::from_body(Some("{}")).is_err());
        assert!(RequestReviewersOptions::from_body(Some(r#"{"reviewers":["bad name"]}"#)).is_err());
    }

    #[tokio::test]
    async fn executes_bounded_pull_request_update_and_reviewer_request() {
        let pull = serde_json::json!({
            "number": 42,
            "title": "Updated",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        })
        .to_string();
        let reviewer_pull = serde_json::json!({
            "number": 42,
            "title": "Updated",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"},
            "user": {"login": "bob"}
        })
        .to_string();
        let (address, server) = spawn_json_sequence(vec![
            ("201 Created", pull),
            ("200 OK", reviewer_pull),
            ("201 Created", "[]".to_string()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"title":"Updated"}"#)).unwrap();
        let reviewers =
            RequestReviewersOptions::from_body(Some(r#"{"reviewers":["alice"]}"#)).unwrap();

        let (pull, update_status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();
        let (requested, reviewer_status) = client
            .request_reviewers("token", &target, &reviewers)
            .await
            .unwrap();

        assert_eq!(update_status, 201);
        assert_eq!(pull.title, "Updated");
        assert_eq!(reviewer_status, 201);
        assert_eq!(requested.reviewers, vec!["alice"]);
        assert_eq!(
            server.join().unwrap(),
            vec![
                "PATCH /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "POST /api/v1/repos/rawholding/example/pulls/42/requested_reviewers HTTP/1.1\r\n"
            ]
        );
    }

    fn pull_with_author(author: Option<&str>) -> String {
        let mut pull = serde_json::json!({
            "number": 42,
            "title": "Read author",
            "state": "open",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        });
        if let Some(author) = author {
            pull["user"] = serde_json::json!({"login": author});
        }
        pull.to_string()
    }

    #[tokio::test]
    async fn pull_request_summary_exposes_the_author_login() {
        let (address, server) = spawn_json_sequence(vec![(
            "200 OK",
            format!("[{}]", pull_with_author(Some("alice"))),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let page = client
            .list_pull_requests("token", &target, None, PageRequest { page: 1, limit: 25 })
            .await
            .unwrap()
            .0;
        assert_eq!(page.items[0].author.as_deref(), Some("alice"));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/pulls?page=1&limit=25 HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn reviewer_request_refuses_the_author_and_unknown_authors() {
        let (address, server) =
            spawn_json_sequence(vec![("200 OK", pull_with_author(Some("alice")))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let reviewers =
            RequestReviewersOptions::from_body(Some(r#"{"reviewers":["alice"]}"#)).unwrap();
        let err = client
            .request_reviewers("token", &target, &reviewers)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ForgejoError::ReviewerIsAuthor { number: 42, .. }
        ));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n"]
        );

        let (address, server) = spawn_json_sequence(vec![("200 OK", pull_with_author(None))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let err = client
            .request_reviewers("token", &target, &reviewers)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ForgejoError::ReviewerAuthorUnknown { number: 42 }
        ));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn reviewer_request_names_the_missing_repository_role() {
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", pull_with_author(Some("bob"))),
            (
                "422 Unprocessable Entity",
                r#"{"message":"Doer can't choose reviewer [user_id: 56, repo_id: 137]"}"#
                    .to_string(),
            ),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let reviewers =
            RequestReviewersOptions::from_body(Some(r#"{"reviewers":["alice"]}"#)).unwrap();
        let err = client
            .request_reviewers("token", &target, &reviewers)
            .await
            .unwrap_err();
        assert!(matches!(err, ForgejoError::ReviewerSelectionDenied { .. }));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "POST /api/v1/repos/rawholding/example/pulls/42/requested_reviewers HTTP/1.1\r\n"
            ]
        );
    }

    #[test]
    fn reviewer_denial_predicate_matches_only_the_measured_forgejo_class() {
        // Measured 2026-11-17T20:32Z on Rawholding/Punch#907: Forgejo maps
        // ErrNotValidReviewRequest{Reason: "Doer can't choose reviewer"} to 422.
        assert!(is_reviewer_selection_denial(
            StatusCode::UNPROCESSABLE_ENTITY,
            r#"{"message":"Doer can't choose reviewer [user_id: 56, repo_id: 137]"}"#
        ));
        // A 403 with the same reason text is accepted as a compatibility branch.
        assert!(is_reviewer_selection_denial(
            StatusCode::FORBIDDEN,
            r#"{"message":"Doer can't choose reviewer [user_id: 56, repo_id: 137]"}"#
        ));
        // Any other rejection keeps its own class; a server error must never be
        // reported as a missing reviewer grant.
        assert!(!is_reviewer_selection_denial(
            StatusCode::UNPROCESSABLE_ENTITY,
            r#"{"message":"reviewer is not a collaborator"}"#
        ));
        assert!(!is_reviewer_selection_denial(
            StatusCode::FORBIDDEN,
            r#"{"message":"permission reduction prevented review request change"}"#
        ));
        assert!(!is_reviewer_selection_denial(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Doer can't choose reviewer"
        ));
        assert!(!is_reviewer_selection_denial(
            StatusCode::UNPROCESSABLE_ENTITY,
            ""
        ));
    }

    #[test]
    fn reviewer_denial_message_names_the_real_forgejo_rule() {
        let message = ForgejoError::ReviewerSelectionDenied {
            repository: "Rawholding/Punch".to_string(),
        }
        .to_string();
        assert!(message.contains("Rawholding/Punch"));
        assert!(message.contains("Read on the Pull Requests unit"));
        assert!(!message.contains("repository role"));
    }

    fn pull_response(number: u64, title: &str, draft: bool) -> String {
        serde_json::json!({
            "number": number,
            "title": title,
            "state": "open",
            "html_url": format!("https://forgejo.example/rawholding/example/pulls/{number}"),
            "draft": draft,
            "head": {"ref": "feature", "sha": "abc123"},
            "base": {"ref": "main", "sha": "def456"}
        })
        .to_string()
    }

    #[tokio::test]
    async fn pull_request_draft_false_strips_the_wip_prefix_and_verifies_readback() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "WIP: Ready change", true)),
            ("200 OK", pull_response(42, "Ready change", false)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":false}"#)).unwrap();

        let (pull, status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(pull.title, "Ready change");
        assert_eq!(pull.draft, Some(false));
        let requests = server.join().unwrap();
        assert_eq!(
            requests[0].0,
            "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n"
        );
        assert_eq!(
            requests[1].0,
            "PATCH /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
            serde_json::json!({"title": "Ready change"})
        );
    }

    #[tokio::test]
    async fn pull_request_draft_true_adds_the_wip_prefix_and_verifies_readback() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "Ready change", false)),
            ("200 OK", pull_response(42, "WIP: Ready change", true)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":true}"#)).unwrap();

        let (pull, status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(pull.title, "WIP: Ready change");
        assert_eq!(pull.draft, Some(true));
        let requests = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
            serde_json::json!({"title": "WIP: Ready change"})
        );
    }

    #[tokio::test]
    async fn pull_request_draft_false_rejects_an_unrecognized_prefix_without_mutating() {
        let (address, server) =
            spawn_body_capture_server(vec![("200 OK", pull_response(42, "Ready change", true))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":false}"#)).unwrap();

        let error = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap_err();

        assert!(matches!(error, ForgejoError::PullRequestDraftPrefixUnknown));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pull_request_draft_already_desired_skips_the_mutation() {
        let (address, server) =
            spawn_body_capture_server(vec![("200 OK", pull_response(42, "Ready change", false))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":false}"#)).unwrap();

        let (pull, status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(pull.draft, Some(false));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pull_request_draft_readback_mismatch_fails() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "WIP: Ready change", true)),
            ("200 OK", pull_response(42, "Ready change", true)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":false}"#)).unwrap();

        let error = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            ForgejoError::PullRequestDraftStateMismatch {
                expected: false,
                actual: true
            }
        ));
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pull_request_draft_false_strips_the_bracket_wip_prefix() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "[WIP] Ready change", true)),
            ("200 OK", pull_response(42, "Ready change", false)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update = UpdatePullRequestOptions::from_body(Some(r#"{"draft":false}"#)).unwrap();

        let (pull, status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(pull.title, "Ready change");
        let requests = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
            serde_json::json!({"title": "Ready change"})
        );
    }

    #[tokio::test]
    async fn pull_request_draft_custom_prefix_handles_both_directions() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "Draft: Ready change", true)),
            ("200 OK", pull_response(42, "Ready change", false)),
            ("200 OK", pull_response(42, "Ready change", false)),
            ("200 OK", pull_response(42, "Draft: Ready change", true)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let clear =
            UpdatePullRequestOptions::from_body(Some(r#"{"draft":false,"draft_prefix":"Draft:"}"#))
                .unwrap();
        let mark =
            UpdatePullRequestOptions::from_body(Some(r#"{"draft":true,"draft_prefix":"Draft:"}"#))
                .unwrap();

        let (cleared, clear_status) = client
            .update_pull_request("token", &target, &clear)
            .await
            .unwrap();
        let (marked, mark_status) = client
            .update_pull_request("token", &target, &mark)
            .await
            .unwrap();

        assert_eq!(clear_status, 200);
        assert_eq!(cleared.title, "Ready change");
        assert_eq!(cleared.draft, Some(false));
        assert_eq!(mark_status, 200);
        assert_eq!(marked.title, "Draft: Ready change");
        assert_eq!(marked.draft, Some(true));
        let requests = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
            serde_json::json!({"title": "Ready change"})
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[3].1).unwrap(),
            serde_json::json!({"title": "Draft: Ready change"})
        );
    }

    #[tokio::test]
    async fn pull_request_draft_false_uses_an_explicit_title_to_clear_state() {
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", pull_response(42, "WIP: Old title", true)),
            ("200 OK", pull_response(42, "New title", false)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let update =
            UpdatePullRequestOptions::from_body(Some(r#"{"title":"New title","draft":false}"#))
                .unwrap();

        let (pull, status) = client
            .update_pull_request("token", &target, &update)
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(pull.title, "New title");
        let requests = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
            serde_json::json!({"title": "New title"})
        );
    }

    #[tokio::test]
    async fn issue_comments_are_paginated_bounded_and_marked_truncated() {
        let long = "a".repeat(ForgejoClient::MAX_COMMENT_BODY_BYTES + 10);
        let comments = serde_json::json!([
            {
                "id": 1,
                "body": "first",
                "user": {"login": "alice"},
                "html_url": "https://forgejo.example/rawholding/example/issues/42#issuecomment-1",
                "created_at": "2026-11-01T09:00:00Z",
                "updated_at": "2026-11-01T09:00:00Z"
            },
            {
                "id": 2,
                "body": long,
                "user": {"login": "bob"},
                "html_url": "https://forgejo.example/rawholding/example/issues/42#issuecomment-2",
                "created_at": "2026-11-02T09:00:00Z",
                "updated_at": "2026-11-02T10:00:00Z"
            },
            {"id": 3, "body": "third", "created_at": "2026-11-03T09:00:00Z"}
        ])
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", comments)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();

        let (page, status) = client
            .list_issue_comments(
                "token",
                &target,
                PageRequest { page: 2, limit: 1 },
                ForgejoClient::MAX_COMMENT_RESPONSE_BYTES,
            )
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, 2);
        assert_eq!(page.items[0].author.as_deref(), Some("bob"));
        assert_eq!(
            page.items[0].resource_uri,
            "forgejo://issue-comment/rawholding/example/42/2"
        );
        assert_eq!(
            page.items[0].body_bytes,
            ForgejoClient::MAX_COMMENT_BODY_BYTES + 10
        );
        assert!(page.items[0].body_truncated);
        assert_eq!(
            page.items[0].body.as_ref().unwrap().len(),
            ForgejoClient::MAX_COMMENT_BODY_BYTES
        );
        assert_eq!(page.next_cursor.as_deref(), Some("3"));
        assert_eq!(
            server.join().unwrap(),
            vec!["GET /api/v1/repos/rawholding/example/issues/42/comments HTTP/1.1\r\n"]
        );
    }

    #[tokio::test]
    async fn issue_comments_return_no_cursor_at_the_end_and_an_empty_thread() {
        let comments = serde_json::json!([
            {"id": 1, "body": "only", "user": {"login": "alice"}}
        ])
        .to_string();
        let (address, server) = spawn_json_sequence(vec![("200 OK", comments)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();

        let (page, status) = client
            .list_issue_comments(
                "token",
                &target,
                PageRequest { page: 1, limit: 50 },
                ForgejoClient::MAX_COMMENT_RESPONSE_BYTES,
            )
            .await
            .unwrap();

        assert_eq!(status, 200);
        assert_eq!(page.items.len(), 1);
        assert!(!page.items[0].body_truncated);
        assert_eq!(page.next_cursor, None);
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn parses_create_pull_request_options_from_json_body() {
        let options = CreatePullRequestOptions::from_body(Some(
            r#"{"head":"feature","base":"main","title":"Add feature","body":"details","assignees":["alice"],"reviewers":["bob"],"draft":true}"#,
        ))
        .unwrap();
        assert_eq!(options.head, "feature");
        assert_eq!(options.base, "main");
        assert_eq!(options.title, "Add feature");
        assert_eq!(options.reviewers, vec!["bob"]);

        let payload = options.to_forgejo_payload();
        assert_eq!(payload["head"], "feature");
        assert_eq!(payload["base"], "main");
        assert_eq!(payload["title"], "Add feature");
        assert_eq!(payload["draft"], true);
        assert_eq!(payload["assignees"][0], "alice");
        assert!(payload.get("reviewers").is_none());

        assert!(CreatePullRequestOptions::from_body(Some("not json")).is_err());
        assert!(
            CreatePullRequestOptions::from_body(Some(r#"{"head":"feature","base":"main"}"#))
                .is_err()
        );
        assert!(CreatePullRequestOptions::from_body(None).is_err());
    }

    #[test]
    fn parses_and_validates_create_branch_options() {
        let options = CreateBranchOptions::from_body(Some(
            r#"{"new_branch_name":"loop/entry-verification","old_branch_name":"main"}"#,
        ))
        .unwrap();
        assert_eq!(options.new_branch_name, "loop/entry-verification");
        assert_eq!(options.source_branch(), "main");

        let default_source =
            CreateBranchOptions::from_body(Some(r#"{"new_branch_name":"loop/default"}"#)).unwrap();
        assert_eq!(default_source.source_branch(), "main");

        assert!(CreateBranchOptions::from_body(None).is_err());
        assert!(
            CreateBranchOptions::from_body(Some(r#"{"new_branch_name":"bad branch"}"#)).is_err()
        );
        assert!(
            CreateBranchOptions::from_body(Some(
                r#"{"new_branch_name":"valid","old_branch_name":"bad branch"}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn parses_and_validates_update_pull_request_branch_options() {
        let options = UpdatePullRequestBranchOptions::from_body(Some(
            r#"{"style":"REBASE","head_commit_id":"0123456789012345678901234567890123456789","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#,
        ))
        .unwrap();
        assert_eq!(options.style, "rebase");
        assert_eq!(options.head_commit_id.len(), 40);

        let merge = UpdatePullRequestBranchOptions::from_body(Some(
            r#"{"style":"merge","head_commit_id":"0123456789012345678901234567890123456789","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#,
        ))
        .unwrap();
        assert_eq!(merge.style, "merge");

        assert!(UpdatePullRequestBranchOptions::from_body(None).is_err());
        for body in [
            r#"{"style":"squash","head_commit_id":"0123456789012345678901234567890123456789","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#,
            r#"{"style":"rebase","head_commit_id":"abc","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#,
            r#"{"style":"rebase","head_commit_id":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#,
            r#"{"style":"rebase","head_commit_id":"0123456789012345678901234567890123456789"}"#,
            r#"{"style":"rebase","head_commit_id":"0123456789012345678901234567890123456789","base_commit_id":"abcdefabcdefabcdefabcdefabcdefabcdefabcd","force":true}"#,
        ] {
            assert!(
                UpdatePullRequestBranchOptions::from_body(Some(body)).is_err(),
                "{body}"
            );
        }
    }

    fn branch_update_pull_json(
        head_sha: &str,
        head_ref: &str,
        head_repo_id: i64,
        base_sha: &str,
        base_ref: &str,
        base_repo_id: i64,
    ) -> String {
        serde_json::json!({
            "number": 42,
            "url": "https://forgejo.example/api/v1/repos/rawholding/example/pulls/42",
            "html_url": "https://forgejo.example/rawholding/example/pulls/42",
            "title": "Governed branch update",
            "state": "open",
            "mergeable": true,
            "merged": false,
            "head": {"label": head_ref, "ref": head_ref, "sha": head_sha, "repo_id": head_repo_id},
            "base": {"label": base_ref, "ref": base_ref, "sha": base_sha, "repo_id": base_repo_id}
        })
        .to_string()
    }

    fn branch_update_repository_json(id: i64, default_branch: &str) -> String {
        serde_json::json!({
            "id": id,
            "full_name": "rawholding/example",
            "name": "example",
            "owner": {"login": "rawholding"},
            "private": true,
            "default_branch": default_branch
        })
        .to_string()
    }

    fn branch_update_readback_responses(
        head_sha: &str,
        base_sha: &str,
        head_ref: &str,
        base_ref: &str,
    ) -> Vec<(&'static str, String)> {
        vec![
            (
                "200 OK",
                branch_update_pull_json(head_sha, head_ref, 155, base_sha, base_ref, 155),
            ),
            (
                "200 OK",
                serde_json::json!({"name": head_ref, "commit": {"id": head_sha}}).to_string(),
            ),
            (
                "200 OK",
                serde_json::json!({"sha": head_sha, "state": "success", "total_count": 0, "statuses": []})
                    .to_string(),
            ),
            ("200 OK", serde_json::json!([{"sha": head_sha}]).to_string()),
            ("200 OK", serde_json::json!([{"filename": "docs/readme.md"}]).to_string()),
        ]
    }

    fn branch_update_client(
        responses: Vec<(&'static str, String)>,
    ) -> (
        ForgejoClient,
        std::thread::JoinHandle<Vec<String>>,
        NumberedTarget,
        UpdatePullRequestBranchOptions,
    ) {
        let (address, server) = spawn_json_sequence(responses);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#42").unwrap();
        let options = UpdatePullRequestBranchOptions::from_body(Some(
            r#"{"style":"rebase","head_commit_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","base_commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
        ))
        .unwrap();
        (client, server, target, options)
    }

    #[tokio::test]
    async fn updates_same_repository_pull_request_branch_with_exact_cas() {
        let mut responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "feature",
                    155,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
            ("200 OK", String::new()),
        ];
        responses.extend(branch_update_readback_responses(
            "cccccccccccccccccccccccccccccccccccccccc",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "feature",
            "main",
        ));
        let (client, server, target, options) = branch_update_client(responses);
        let (result, status) = client
            .update_pull_request_branch("token", &target, &options)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.style, "rebase");
        assert!(result.head_moved);
        assert!(!result.already_up_to_date);
        assert!(!result.base_moved_during_update);
        assert_eq!(
            result.pre_state.head_sha,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            result.readback.head_sha.as_deref(),
            Some("cccccccccccccccccccccccccccccccccccccccc")
        );
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example HTTP/1.1\r\n",
                "POST /api/v1/repos/rawholding/example/pulls/42/update?style=rebase HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/branches/feature HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/commits/cccccccccccccccccccccccccccccccccccccccc/status HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/pulls/42/commits?page=1&limit=100&verification=false&files=false HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example/pulls/42/files?page=1&limit=100 HTTP/1.1\r\n",
            ]
        );
    }

    #[tokio::test]
    async fn up_to_date_branch_update_is_reported_as_explicit_noop() {
        let mut responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "feature",
                    155,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
            ("200 OK", String::new()),
        ];
        responses.extend(branch_update_readback_responses(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "feature",
            "main",
        ));
        let (client, server, target, options) = branch_update_client(responses);
        let (result, _) = client
            .update_pull_request_branch("token", &target, &options)
            .await
            .unwrap();
        assert!(!result.head_moved);
        assert!(result.already_up_to_date);
        assert_eq!(
            server.join().unwrap().len(),
            8,
            "one preflight read, repository read, update, and one five-request readback"
        );
    }

    #[tokio::test]
    async fn branch_update_reports_a_base_that_moved_during_the_update() {
        let mut responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "feature",
                    155,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
            ("200 OK", String::new()),
        ];
        responses.extend(branch_update_readback_responses(
            "cccccccccccccccccccccccccccccccccccccccc",
            "ffffffffffffffffffffffffffffffffffffffff",
            "feature",
            "main",
        ));
        let (client, server, target, options) = branch_update_client(responses);
        let (result, _) = client
            .update_pull_request_branch("token", &target, &options)
            .await
            .unwrap();
        assert!(result.head_moved);
        assert!(result.base_moved_during_update);
        assert_eq!(server.join().unwrap().len(), 8);
    }

    #[tokio::test]
    async fn branch_update_refuses_default_branch_without_calling_forgejo() {
        let responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "main",
                    155,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "release",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
        ];
        let (client, server, target, options) = branch_update_client(responses);
        let err = client
            .update_pull_request_branch("token", &target, &options)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ForgejoError::CannotUpdateDefaultBranch { .. }
        ));
        assert_eq!(
            server.join().unwrap(),
            vec![
                "GET /api/v1/repos/rawholding/example/pulls/42 HTTP/1.1\r\n",
                "GET /api/v1/repos/rawholding/example HTTP/1.1\r\n",
            ]
        );
    }

    #[tokio::test]
    async fn branch_update_refuses_cross_repository_and_moved_revisions() {
        // A fork head must be refused before any mutation.
        let responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "feature",
                    999,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
        ];
        let (client, server, target, options) = branch_update_client(responses);
        assert!(matches!(
            client
                .update_pull_request_branch("token", &target, &options)
                .await
                .unwrap_err(),
            ForgejoError::PullRequestBranchUpdateCrossRepository { .. }
        ));
        assert_eq!(server.join().unwrap().len(), 2);

        // A head that moved after approval must be refused before any mutation.
        let responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "dddddddddddddddddddddddddddddddddddddddd",
                    "feature",
                    155,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
        ];
        let (client, server, target, options) = branch_update_client(responses);
        let err = client
            .update_pull_request_branch("token", &target, &options)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ForgejoError::PullRequestBranchHeadMismatch { .. }
        ));
        assert_eq!(server.join().unwrap().len(), 2);

        // A base that moved after approval must also be refused before mutation.
        let responses = vec![
            (
                "200 OK",
                branch_update_pull_json(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "feature",
                    155,
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "main",
                    155,
                ),
            ),
            ("200 OK", branch_update_repository_json(155, "main")),
        ];
        let (client, server, target, options) = branch_update_client(responses);
        assert!(matches!(
            client
                .update_pull_request_branch("token", &target, &options)
                .await
                .unwrap_err(),
            ForgejoError::PullRequestBranchBaseMismatch { .. }
        ));
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn branch_update_propagates_conflict_and_push_denial_without_readback() {
        for (status, body, expected_status) in [
            (
                "409 Conflict",
                r#"{"message":"rebase failed because of conflict"}"#.to_string(),
                409,
            ),
            (
                "403 Forbidden",
                r#"{"message":"user does not have push permission"}"#.to_string(),
                403,
            ),
        ] {
            let responses = vec![
                (
                    "200 OK",
                    branch_update_pull_json(
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "feature",
                        155,
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "main",
                        155,
                    ),
                ),
                ("200 OK", branch_update_repository_json(155, "main")),
                (status, body),
            ];
            let (client, server, target, options) = branch_update_client(responses);
            match client
                .update_pull_request_branch("token", &target, &options)
                .await
                .unwrap_err()
            {
                ForgejoError::Api { status, body } => {
                    assert_eq!(status.as_u16(), expected_status);
                    assert!(!body.is_empty());
                }
                err => panic!("expected Forgejo API rejection, got {err:?}"),
            }
            let requests = server.join().unwrap();
            assert_eq!(requests.len(), 3);
            assert!(requests[2].starts_with("POST "));
        }
    }

    fn create_pr_options() -> CreatePullRequestOptions {
        CreatePullRequestOptions {
            head: "feature".to_string(),
            base: "main".to_string(),
            title: "Add feature".to_string(),
            body: None,
            draft: None,
            assignee: None,
            assignees: Vec::new(),
            reviewers: Vec::new(),
        }
    }

    fn pull_summary(
        number: u64,
        head: impl Into<String>,
        base: impl Into<String>,
        title: impl Into<String>,
    ) -> PullRequestSummary {
        PullRequestSummary {
            resource_uri: format!("forgejo://pull/rawholding/example/{number}"),
            number,
            url: Some(format!(
                "https://forgejo.example/api/v1/repos/rawholding/example/pulls/{number}"
            )),
            author: Some("author".to_string()),
            title: title.into(),
            state: Some("open".to_string()),
            html_url: Some(format!(
                "https://forgejo.example/rawholding/example/pulls/{number}"
            )),
            draft: None,
            mergeable: None,
            merged: Some(false),
            merge_commit_sha: None,
            head: Some(PullRequestBranchSummary {
                ref_name: Some(head.into()),
                sha: Some(format!("head-sha-{number}")),
                label: None,
                repo_id: None,
            }),
            base: Some(PullRequestBranchSummary {
                ref_name: Some(base.into()),
                sha: Some(format!("base-sha-{number}")),
                label: None,
                repo_id: None,
            }),
            created_at: None,
            updated_at: None,
            assignees: Vec::new(),
        }
    }

    #[test]
    fn parses_create_issue_options_from_json_body() {
        let options = CreateIssueOptions::from_body(Some(
            r#"{"title":"Repair adapter","body":"details","assignees":["agent"],"labels":[1,2],"reference":"main"}"#,
        ))
        .unwrap();
        assert_eq!(options.title, "Repair adapter");
        let payload = options.to_forgejo_payload();
        assert_eq!(payload["title"], "Repair adapter");
        assert_eq!(payload["assignees"][0], "agent");
        assert_eq!(payload["labels"][1], 2);
        assert_eq!(payload["ref"], "main");

        assert!(CreateIssueOptions::from_body(Some("not json")).is_err());
        assert!(CreateIssueOptions::from_body(Some(r#"{"body":"missing title"}"#)).is_err());
    }

    #[test]
    fn parses_wiki_page_options_without_decoding_content() {
        let options = WikiPageOptions::from_body(Some(
            r#"{"title":"Agent-Runbook","content_base64":"IyBSdW5ib29rCg==","message":"Publish runbook"}"#,
        ))
        .unwrap();
        let payload = options.to_forgejo_payload();
        assert_eq!(payload["title"], "Agent-Runbook");
        assert_eq!(payload["content_base64"], "IyBSdW5ib29rCg==");
        assert_eq!(payload["message"], "Publish runbook");
        assert_eq!(
            percent_encode_path_segment("Agent Runbook"),
            "Agent%20Runbook"
        );

        assert!(WikiPageOptions::from_body(Some("not json")).is_err());
        assert!(WikiPageOptions::from_body(Some(r#"{"title":"missing content"}"#)).is_err());
    }

    #[test]
    fn maps_forgejo_repository_json_to_bounded_metadata() {
        let repository: ForgejoRepository = serde_json::from_value(serde_json::json!({
            "full_name": "rawholding/example",
            "name": "example",
            "owner": { "login": "rawholding" },
            "private": false,
            "empty": false,
            "archived": false,
            "description": "demo",
            "default_branch": "main",
            "clone_url": "https://forgejo.example/rawholding/example.git",
            "ssh_url": "git@forgejo.example:rawholding/example.git",
            "updated_at": "2026-06-25T10:00:00Z",
            "open_issues_count": 2,
            "permissions": { "admin": false, "push": false, "pull": true },
            "ignored": "not copied"
        }))
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let metadata = RepositoryMetadata::from_repository(repository, &target);
        assert_eq!(
            metadata.resource_uri,
            "forgejo://repository/rawholding/example"
        );
        assert_eq!(metadata.full_name, "rawholding/example");
        assert!(metadata.permissions.unwrap().pull);
    }

    /// Capture both the request line and the JSON body so a test can prove the
    /// exact payload the gateway sent, not only the HTTP verb.
    fn spawn_body_capture_server(
        responses: Vec<(&str, String)>,
    ) -> (
        std::net::SocketAddr,
        std::thread::JoinHandle<Vec<(String, String)>>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let responses = responses
            .into_iter()
            .map(|(status, body)| (status.to_string(), body))
            .collect::<Vec<_>>();
        let server = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut payload = vec![0u8; content_length];
                if content_length > 0 {
                    use std::io::Read;
                    reader.read_exact(&mut payload).unwrap();
                }
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                captured.push((request_line, String::from_utf8(payload).unwrap_or_default()));
            }
            captured
        });
        (address, server)
    }

    fn review_response(id: i64, state: &str, commit_id: &str, official: bool) -> String {
        serde_json::json!({
            "id": id,
            "commit_id": commit_id,
            "state": state,
            "body": "complete exact-head evidence",
            "user": {"login": "review-agent"},
            "official": official,
            "stale": false,
            "submitted_at": "2026-11-18T21:00:00Z",
        })
        .to_string()
    }

    #[tokio::test]
    async fn submit_pull_request_review_posts_event_and_commit_id_in_one_call() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            review_response(17, "APPROVED", head, true),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#4").unwrap();
        let (result, status) = client
            .submit_pull_request_review(
                "token",
                &target,
                "complete exact-head evidence",
                "APPROVED",
                head,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.create_status, 200);
        assert_eq!(result.submit_status, None);
        assert_eq!(result.review.commit_id.as_deref(), Some(head));
        assert_eq!(result.review.state.as_deref(), Some("APPROVED"));
        assert_eq!(result.review.official, Some(true));
        assert_eq!(result.review.stale, Some(false));

        let captured = server.join().unwrap();
        assert_eq!(
            captured[0].0,
            "POST /api/v1/repos/rawholding/example/pulls/4/reviews HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[0].1).unwrap(),
            serde_json::json!({
                "body": "complete exact-head evidence",
                "event": "APPROVED",
                "commit_id": head
            })
        );
    }

    #[tokio::test]
    async fn submit_pull_request_review_rejects_commit_id_mismatch() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let other = "89abcdef0123456789abcdef0123456789abcdef";
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            review_response(18, "COMMENT", other, true),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#4").unwrap();
        let error = client
            .submit_pull_request_review(
                "token",
                &target,
                "complete exact-head evidence",
                "COMMENT",
                head,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::PullRequestReviewCommitIdMismatch { .. }
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn submit_pull_request_review_rejects_missing_or_invalid_commit_id_before_http() {
        let client = ForgejoClient::with_timeouts(
            "http://127.0.0.1:1".to_string(),
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#4").unwrap();
        for invalid in ["", "abc", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
            let error = client
                .submit_pull_request_review(
                    "token",
                    &target,
                    "complete exact-head evidence",
                    "COMMENT",
                    invalid,
                )
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                ForgejoError::InvalidPullRequestReviewCommitId
            ));
        }
    }

    #[tokio::test]
    async fn submit_pull_request_review_pending_fallback_keeps_event_and_commit_id() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let (address, server) = spawn_body_capture_server(vec![
            ("200 OK", review_response(19, "PENDING", head, false)),
            ("200 OK", review_response(19, "REQUEST_CHANGES", head, true)),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#4").unwrap();
        let (result, status) = client
            .submit_pull_request_review(
                "token",
                &target,
                "complete exact-head evidence",
                "REQUEST_CHANGES",
                head,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.submit_status, Some(200));
        assert_eq!(result.review.state.as_deref(), Some("REQUEST_CHANGES"));

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(
            captured[0].0,
            "POST /api/v1/repos/rawholding/example/pulls/4/reviews HTTP/1.1\r\n"
        );
        assert_eq!(
            captured[1].0,
            "POST /api/v1/repos/rawholding/example/pulls/4/reviews/19 HTTP/1.1\r\n"
        );
        for (_, body) in captured {
            let payload = serde_json::from_str::<serde_json::Value>(&body).unwrap();
            assert_eq!(payload["event"], "REQUEST_CHANGES");
            assert_eq!(payload["commit_id"], head);
        }
    }

    fn issue_edit_response(number: u64, state: &str, title: &str) -> String {
        serde_json::json!({
            "number": number,
            "title": title,
            "state": state,
            "html_url": format!("https://forgejo.example/rawholding/example/issues/{number}"),
            "comments": 0,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": "2026-11-10T09:00:00Z",
        })
        .to_string()
    }

    fn issue_edit_response_with_assignees(
        number: u64,
        state: &str,
        title: &str,
        assignees: &[&str],
    ) -> String {
        serde_json::json!({
            "number": number,
            "title": title,
            "state": state,
            "html_url": format!("https://forgejo.example/rawholding/example/issues/{number}"),
            "comments": 0,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": "2026-11-10T09:00:00Z",
            "assignees": assignees
                .iter()
                .map(|login| serde_json::json!({ "login": login }))
                .collect::<Vec<_>>(),
        })
        .to_string()
    }

    #[test]
    fn issue_and_pull_summaries_expose_assignee_logins() {
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let issue = serde_json::from_value::<ForgejoIssue>(serde_json::json!({
            "number": 7,
            "title": "Assignable",
            "state": "open",
            "assignees": [{"login": "sa1"}, {"login": null}],
        }))
        .unwrap();
        let issue = IssueSummary::from_issue(issue, &target);
        assert_eq!(issue.assignees, vec!["sa1"]);

        let pull = serde_json::from_value::<ForgejoPullRequest>(serde_json::json!({
            "number": 8,
            "url": "https://forgejo.example/api/v1/repos/rawholding/example/pulls/8",
            "title": "Assignable pull",
            "state": "open",
            "assignees": [{"login": "sa2"}],
        }))
        .unwrap();
        let pull = PullRequestSummary::from_pull_request(pull, &target).unwrap();
        assert_eq!(pull.assignees, vec!["sa2"]);
    }

    #[tokio::test]
    async fn update_issue_state_closes_an_open_issue_with_exactly_one_governed_edit() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_edit_response(447, "closed", "Retire"),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let options = UpdateIssueStateOptions::from_body(Some(r#"{"state":"closed"}"#)).unwrap();
        let (result, status) = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.requested_state, "closed");
        assert_eq!(result.issue.number, 447);
        assert_eq!(result.issue.state.as_deref(), Some("closed"));
        assert_eq!(
            result.resource_uri,
            "forgejo://issue/rawholding/example/447"
        );

        let captured = server.join().unwrap();
        assert_eq!(
            captured[0].0,
            "PATCH /api/v1/repos/rawholding/example/issues/447 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[0].1).unwrap(),
            serde_json::json!({ "state": "closed" })
        );
    }

    #[tokio::test]
    async fn update_issue_state_sends_and_verifies_the_assignee_replacement() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_edit_response_with_assignees(447, "open", "Assign", &["sa2", "sa3"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let options = UpdateIssueStateOptions::from_body(Some(
            r#"{"state":"open","assignees":["sa2","sa3"]}"#,
        ))
        .unwrap();
        let (result, status) = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.issue.assignees, vec!["sa2", "sa3"]);

        let captured = server.join().unwrap();
        assert_eq!(
            captured[0].0,
            "PATCH /api/v1/repos/rawholding/example/issues/447 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[0].1).unwrap(),
            serde_json::json!({ "state": "open", "assignees": ["sa2", "sa3"] })
        );
    }

    #[tokio::test]
    async fn update_issue_state_clears_assignees_with_an_empty_array() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_edit_response_with_assignees(447, "open", "Clear", &[]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let options =
            UpdateIssueStateOptions::from_body(Some(r#"{"state":"open","assignees":[]}"#)).unwrap();
        let (result, _) = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap();
        assert!(result.issue.assignees.is_empty());

        let captured = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[0].1).unwrap(),
            serde_json::json!({ "state": "open", "assignees": [] })
        );
    }

    #[tokio::test]
    async fn update_issue_state_fails_closed_when_forgejo_drops_assignees() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_edit_response_with_assignees(447, "open", "Assign", &["sa2"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let options = UpdateIssueStateOptions::from_body(Some(
            r#"{"state":"open","assignees":["sa2","sa3"]}"#,
        ))
        .unwrap();
        let error = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::IssueAssigneesMismatch { expected, actual }
                if expected == vec!["sa2".to_string(), "sa3".to_string()]
                    && actual == vec!["sa2".to_string()]
        ));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn update_issue_state_reopens_a_closed_issue_with_exactly_one_governed_edit() {
        let (address, server) =
            spawn_body_capture_server(vec![("200 OK", issue_edit_response(509, "open", "Reopen"))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#509").unwrap();
        let options = UpdateIssueStateOptions::from_body(Some(r#"{"state":"open"}"#)).unwrap();
        let (result, status) = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(result.issue.state.as_deref(), Some("open"));

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].0,
            "PATCH /api/v1/repos/rawholding/example/issues/509 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[0].1).unwrap(),
            serde_json::json!({ "state": "open" })
        );
    }

    #[tokio::test]
    async fn update_issue_state_fails_closed_when_forgejo_reads_back_another_state() {
        let (address, server) =
            spawn_body_capture_server(vec![("200 OK", issue_edit_response(447, "open", "Retire"))]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let options = UpdateIssueStateOptions::from_body(Some(r#"{"state":"closed"}"#)).unwrap();
        let error = client
            .update_issue_state("token", &target, &options)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::IssueStateMismatch { expected, actual }
                if expected == "closed" && actual == "open"
        ));
        server.join().unwrap();
    }

    #[test]
    fn update_issue_state_accepts_only_reviewed_fields_and_states() {
        let options = UpdateIssueStateOptions::from_body(Some(
            r#"{"state":" CLOSED ","title":" Retire #447 ","labels":[3,7],"assignees":["sa2","sa3"]}"#,
        ))
        .unwrap();
        assert_eq!(options.normalized_state().unwrap(), "closed");
        assert_eq!(
            options.to_forgejo_payload().unwrap(),
            serde_json::json!({
                "state": "closed",
                "title": "Retire #447",
                "labels": [3, 7],
                "assignees": ["sa2", "sa3"]
            })
        );

        // An empty reviewed array clears the assignee set; it is not skipped.
        let cleared =
            UpdateIssueStateOptions::from_body(Some(r#"{"state":"open","assignees":[]}"#)).unwrap();
        assert_eq!(
            cleared.to_forgejo_payload().unwrap(),
            serde_json::json!({"state": "open", "assignees": []})
        );

        for body in [
            r#"{"state":"archived"}"#,
            r#"{"state":""}"#,
            r#"{}"#,
            r#"{"title":"Missing state"}"#,
        ] {
            assert!(
                matches!(
                    UpdateIssueStateOptions::from_body(Some(body)),
                    Err(ForgejoError::InvalidIssueStateOptions)
                        | Err(ForgejoError::InvalidIssueState)
                ),
                "body {body} must be rejected"
            );
        }

        // Unreviewed EditIssueOption fields stay disabled.
        for body in [
            r#"{"state":"closed","assignee":"someone"}"#,
            r#"{"state":"closed","due_date":"2026-12-01"}"#,
            r#"{"state":"closed","milestone":4}"#,
        ] {
            assert!(matches!(
                UpdateIssueStateOptions::from_body(Some(body)),
                Err(ForgejoError::InvalidIssueStateOptions)
            ));
        }

        // Malformed or unbounded assignee sets are rejected instead of reaching Forgejo.
        let too_many = serde_json::json!({
            "state": "open",
            "assignees": (0..51).map(|index| format!("agent{index}")).collect::<Vec<_>>()
        });
        for body in [
            too_many.to_string(),
            r#"{"state":"open","assignees":[""]}"#.to_string(),
            r#"{"state":"open","assignees":[" sa2 "]}"#.to_string(),
            r#"{"state":"open","assignees":["bad login"]}"#.to_string(),
            r#"{"state":"open","assignees":["sa2","sa2"]}"#.to_string(),
        ] {
            assert!(
                matches!(
                    UpdateIssueStateOptions::from_body(Some(&body)),
                    Err(ForgejoError::InvalidIssueStateAssignees)
                ),
                "body {body} must be rejected"
            );
        }

        assert!(matches!(
            UpdateIssueStateOptions::from_body(Some(r#"{"state":"closed","title":"   "}"#)),
            Err(ForgejoError::MissingIssueTitle)
        ));
        assert!(matches!(
            UpdateIssueStateOptions::from_body(Some(r#"{"state":"open","assignees":"sa2"}"#)),
            Err(ForgejoError::InvalidIssueStateOptions)
        ));
        assert!(matches!(
            UpdateIssueStateOptions::from_body(None),
            Err(ForgejoError::InvalidIssueState)
        ));
    }

    #[tokio::test]
    async fn list_assignees_returns_bounded_logins_from_the_generated_endpoint() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            r#"[{"login":"sa1"},{"login":"sa2"},{"login":null}]"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let (result, status) = client.list_assignees("token", &target).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            result.resource_uri,
            "forgejo://repository/rawholding/example"
        );
        assert_eq!(result.returned, 2);
        assert!(!result.truncated);
        assert_eq!(result.assignees, vec!["sa1", "sa2"]);

        let captured = server.join().unwrap();
        assert_eq!(
            captured[0].0,
            "GET /api/v1/repos/rawholding/example/assignees HTTP/1.1\r\n"
        );
    }

    #[test]
    fn closes_issue_only_is_true_only_for_the_exact_close_payload() {
        let close = UpdateIssueStateOptions::from_body(Some(r#"{"state":"closed"}"#)).unwrap();
        assert!(close.closes_issue_only());

        for body in [
            r#"{"state":"open"}"#,
            r#"{"state":"closed","title":"Retire"}"#,
            r#"{"state":"closed","labels":[3]}"#,
            r#"{"state":"closed","labels":[]}"#,
            r#"{"state":"closed","assignees":["sa1"]}"#,
        ] {
            let options = UpdateIssueStateOptions::from_body(Some(body)).unwrap();
            assert!(
                !options.closes_issue_only(),
                "{body} must not use the author-closure exemption"
            );
        }
    }

    #[tokio::test]
    async fn list_assignees_truncates_above_the_fifty_login_bound() {
        let users = (0..51)
            .map(|index| serde_json::json!({ "login": format!("agent{index}") }))
            .collect::<Vec<_>>();
        let (address, server) =
            spawn_body_capture_server(vec![("200 OK", serde_json::to_string(&users).unwrap())]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let (result, _) = client.list_assignees("token", &target).await.unwrap();
        assert_eq!(result.returned, 50);
        assert!(result.truncated);
        assert_eq!(result.assignees.len(), 50);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn issue_author_login_reads_the_author_of_the_exact_issue() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            serde_json::json!({
                "number": 447,
                "title": "Retire",
                "state": "open",
                "user": {"login": "review-agent"},
            })
            .to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let author = client.issue_author_login("token", &target).await.unwrap();
        assert_eq!(author.as_deref(), Some("review-agent"));

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].0,
            "GET /api/v1/repos/rawholding/example/issues/447 HTTP/1.1\r\n"
        );
        assert!(captured[0].1.is_empty());
    }

    #[tokio::test]
    async fn issue_author_login_is_absent_when_forgejo_returns_no_user() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            serde_json::json!({"number": 509, "title": "Reopen", "state": "closed"}).to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#509").unwrap();
        let author = client.issue_author_login("token", &target).await.unwrap();
        assert_eq!(author, None);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn issue_author_login_fails_when_forgejo_refuses_the_read() {
        let (address, server) =
            spawn_body_capture_server(vec![("403 Forbidden", "forbidden".to_string())]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#447").unwrap();
        let error = client
            .issue_author_login("token", &target)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::Api { status, .. } if status == reqwest::StatusCode::FORBIDDEN
        ));
        server.join().unwrap();
    }

    fn measured_branch_protection_options() -> UpdateBranchProtectionOptions {
        UpdateBranchProtectionOptions::from_body(Some(
            r#"{
                "required_approvals": 1,
                "enable_push": true,
                "enable_push_whitelist": true,
                "push_whitelist_usernames": [],
                "enable_merge_whitelist": true,
                "merge_whitelist_usernames": ["punch-ceo-agent", "kentthoresen"],
                "dismiss_stale_approvals": true,
                "block_on_rejected_reviews": true
            }"#,
        ))
        .unwrap()
    }

    fn branch_protection_rule() -> serde_json::Value {
        serde_json::json!({
            "branch_name": "main",
            "rule_name": "main",
            "required_approvals": 1,
            "enable_status_check": true,
            "status_check_contexts": ["ci / gates (push)"],
            "apply_to_admins": true,
            "enable_push": true,
            "enable_push_whitelist": true,
            "push_whitelist_usernames": ["sa1"],
            "enable_merge_whitelist": false,
            "merge_whitelist_usernames": [],
            "dismiss_stale_approvals": false,
            "block_on_rejected_reviews": false
        })
    }

    fn measured_branch_protection_after() -> serde_json::Value {
        let mut rule = branch_protection_rule();
        rule["push_whitelist_usernames"] = serde_json::json!([]);
        rule["enable_merge_whitelist"] = serde_json::json!(true);
        rule["merge_whitelist_usernames"] = serde_json::json!(["punch-ceo-agent", "kentthoresen"]);
        rule["dismiss_stale_approvals"] = serde_json::json!(true);
        rule["block_on_rejected_reviews"] = serde_json::json!(true);
        rule
    }

    #[test]
    fn branch_protection_whitelists_are_paired_and_bounded() {
        let parse = |body: serde_json::Value| {
            UpdateBranchProtectionOptions::from_body(Some(&body.to_string()))
        };
        parse(serde_json::json!({
            "required_approvals": 1,
            "enable_push": true,
            "enable_push_whitelist": true,
            "push_whitelist_usernames": []
        }))
        .unwrap();
        parse(serde_json::json!({
            "required_approvals": 1,
            "enable_merge_whitelist": true,
            "merge_whitelist_usernames": ["owner"]
        }))
        .unwrap();
        for refused in [
            serde_json::json!({
                "required_approvals": 1,
                "enable_push_whitelist": true,
                "push_whitelist_usernames": []
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_push": false
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_push": true,
                "enable_push_whitelist": false,
                "push_whitelist_usernames": ["sa1"]
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_merge_whitelist": true,
                "merge_whitelist_usernames": []
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_merge_whitelist": false,
                "merge_whitelist_usernames": ["owner"]
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_merge_whitelist": true,
                "merge_whitelist_usernames": ["owner", "owner"]
            }),
            serde_json::json!({
                "required_approvals": 1,
                "enable_merge_whitelist": true
            }),
            serde_json::json!({
                "required_approvals": 1,
                "merge_whitelist_usernames": ["owner"]
            }),
        ] {
            assert!(matches!(
                parse(refused.clone()),
                Err(ForgejoError::InvalidBranchProtectionUpdate)
            ));
        }
    }

    #[test]
    fn branch_protection_carries_omitted_fields_from_the_current_rule() {
        let current: ForgejoBranchProtection =
            serde_json::from_value(branch_protection_rule()).unwrap();
        let options =
            UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":2}"#)).unwrap();
        let proposed = options.proposed_settings(Some(&current.settings()));
        let expected = current.settings();
        assert_eq!(proposed.required_approvals, 2);
        assert_eq!(
            proposed.push_whitelist_usernames,
            expected.push_whitelist_usernames
        );
        assert_eq!(
            proposed.dismiss_stale_approvals,
            expected.dismiss_stale_approvals
        );
    }

    #[test]
    fn branch_protection_refuses_a_lockout_of_the_enabled_merge_whitelist() {
        let mut current = branch_protection_rule();
        current["enable_merge_whitelist"] = serde_json::json!(true);
        current["merge_whitelist_usernames"] = serde_json::json!(["owner"]);
        let current: ForgejoBranchProtection = serde_json::from_value(current).unwrap();
        let mut emptied = branch_protection_rule();
        emptied["enable_merge_whitelist"] = serde_json::json!(true);
        emptied["merge_whitelist_usernames"] = serde_json::json!([]);
        let emptied: ForgejoBranchProtection = serde_json::from_value(emptied).unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_merge_whitelist":true,"merge_whitelist_usernames":[]}"#,
        ));
        assert!(matches!(
            options,
            Err(ForgejoError::InvalidBranchProtectionUpdate)
        ));
        let untouched =
            UpdateBranchProtectionOptions::from_body(Some(r#"{"required_approvals":2}"#)).unwrap();
        assert!(untouched.change_for(Some(&current)).is_ok());
        assert!(matches!(
            untouched.change_for(Some(&emptied)),
            Err(ForgejoError::BranchProtectionLockoutRisk)
        ));
    }

    #[test]
    fn branch_protection_request_serializes_every_pair_and_never_the_creation_flag() {
        let value = serde_json::to_value(measured_branch_protection_options()).unwrap();
        assert_eq!(value["enable_push"], true);
        assert_eq!(value["enable_push_whitelist"], true);
        assert_eq!(value["push_whitelist_usernames"], serde_json::json!([]));
        assert_eq!(value["enable_merge_whitelist"], true);
        assert_eq!(
            value["merge_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent", "kentthoresen"])
        );
        assert_eq!(value["dismiss_stale_approvals"], true);
        assert_eq!(value["block_on_rejected_reviews"], true);
        assert!(value.get("create_if_missing").is_none());
    }

    #[tokio::test]
    async fn branch_protection_preview_returns_the_diff_and_never_writes() {
        let (address, server) =
            spawn_json_sequence(vec![("200 OK", branch_protection_rule().to_string())]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("Rawholding/Punch@main").unwrap();
        let change = client
            .preview_branch_protection("token", &target, &measured_branch_protection_options())
            .await
            .unwrap();
        assert_eq!(
            change.before.as_ref().unwrap().push_whitelist_usernames,
            vec!["sa1".to_string()]
        );
        assert!(change.after.push_whitelist_usernames.is_empty());
        assert!(change.after.enable_merge_whitelist);
        assert!(change.changes.iter().any(|change| {
            change.field == "dismiss_stale_approvals" && change.after == serde_json::json!(true)
        }));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .starts_with("GET /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn branch_protection_update_reads_the_actual_state_after_the_write() {
        let after = measured_branch_protection_after();
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", branch_protection_rule().to_string()),
            ("200 OK", after.to_string()),
            ("200 OK", after.to_string()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("Rawholding/Punch@main").unwrap();
        let (update, status) = client
            .update_branch_protection("token", &target, &measured_branch_protection_options())
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            update
                .change
                .before
                .as_ref()
                .unwrap()
                .push_whitelist_usernames,
            vec!["sa1".to_string()]
        );
        assert!(update.change.after.push_whitelist_usernames.is_empty());
        assert!(update.change.after.dismiss_stale_approvals);
        assert!(update.change.after.block_on_rejected_reviews);
        assert_eq!(
            update.protection.merge_whitelist_usernames,
            vec!["punch-ceo-agent".to_string(), "kentthoresen".to_string()]
        );
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(
            requests[0]
                .starts_with("GET /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1")
        );
        assert!(
            requests[1].starts_with(
                "PATCH /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1"
            )
        );
        assert!(
            requests[2]
                .starts_with("GET /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn branch_protection_refuses_a_read_only_whitelist_identity_before_any_write() {
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "read-only-agent".to_string(),
            PreflightEntry {
                permission: Some("read"),
            },
        );
        let fixture = ProtectionFixture::start_with_preflight(vec![], entries);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["read-only-agent"]}"#,
        ))
        .unwrap();
        let error = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionIdentityNotWritable { ref login, ref permission, .. }
                if login == "read-only-agent" && permission == "read"
        ));
        let requests = fixture.finish();
        assert!(requests.is_empty(), "{requests:?}");
    }

    #[tokio::test]
    async fn branch_protection_refuses_an_unknown_whitelist_identity_before_any_write() {
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "missing-agent".to_string(),
            PreflightEntry { permission: None },
        );
        let fixture = ProtectionFixture::start_with_preflight(vec![], entries);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["missing-agent"]}"#,
        ))
        .unwrap();
        let error = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionIdentityUnknown { ref login, .. }
                if login == "missing-agent"
        ));
        let requests = fixture.finish();
        assert!(requests.is_empty(), "{requests:?}");
    }

    #[tokio::test]
    async fn branch_protection_refuses_unmanaged_team_and_deploy_key_whitelists() {
        let mut current = branch_protection_rule();
        current["push_whitelist_teams"] = serde_json::json!(["core"]);
        current["push_whitelist_deploy_keys"] = serde_json::json!(true);
        let fixture = ProtectionFixture::start(vec![("200 OK", current)]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["punch-ceo-agent"]}"#,
        ))
        .unwrap();
        let error = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionUnmanagedWhitelistsPresent { ref fields, .. }
                if fields.contains("push_whitelist_teams")
                    && fields.contains("push_whitelist_deploy_keys")
        ));
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("GET "));
        assert!(
            !requests
                .iter()
                .any(|(method, _)| method.starts_with("PATCH "))
        );
    }

    #[tokio::test]
    async fn branch_protection_allows_a_team_only_writer_in_the_reader_projection() {
        let current = branch_protection_rule();
        let mut after = current.clone();
        after["push_whitelist_usernames"] = serde_json::json!(["team-writer"]);
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "team-writer".to_string(),
            PreflightEntry {
                permission: Some("write"),
            },
        );
        let fixture = ProtectionFixture::start_with_writers(
            vec![
                ("200 OK", current),
                ("200 OK", after.clone()),
                ("200 OK", after),
            ],
            entries,
            vec!["team-writer".to_string()],
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["team-writer"]}"#,
        ))
        .unwrap();
        let (update, status) = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            update.change.after.push_whitelist_usernames,
            vec!["team-writer".to_string()]
        );
        // A team-only writer has no collaboration row, but its access row is
        // materialized and GetRepoReaders projects it. It must not be a gap.
        assert!(update.change.projection_gap_identities.is_empty());
        let requests = fixture.finish();
        assert_eq!(
            requests[1].0,
            "PATCH /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1\r\n"
        );
        assert_eq!(
            requests[1].1["push_whitelist_usernames"],
            serde_json::json!(["team-writer"])
        );
    }

    #[tokio::test]
    async fn branch_protection_refuses_apply_for_a_known_projection_gap() {
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "punch-ceo-agent".to_string(),
            PreflightEntry {
                permission: Some("owner"),
            },
        );
        let writers = default_test_writers()
            .into_iter()
            .filter(|login| login != "punch-ceo-agent")
            .collect::<Vec<_>>();
        let fixture = ProtectionFixture::start_with_writers(vec![], entries, writers);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["punch-ceo-agent"]}"#,
        ))
        .unwrap();
        let error = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionProjectionUnverifiable { ref identities, .. }
                if identities.contains("punch-ceo-agent")
        ));
        assert!(
            error.to_string().contains("Apply is refused before PATCH"),
            "{error}"
        );
        let requests = fixture.finish();
        assert!(requests.is_empty(), "{requests:?}");
    }

    #[tokio::test]
    async fn branch_protection_preview_exposes_a_projection_gap_without_patching() {
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "punch-ceo-agent".to_string(),
            PreflightEntry {
                permission: Some("owner"),
            },
        );
        let writers = default_test_writers()
            .into_iter()
            .filter(|login| login != "punch-ceo-agent")
            .collect::<Vec<_>>();
        let fixture = ProtectionFixture::start_with_writers(
            vec![("200 OK", branch_protection_rule())],
            entries,
            writers,
        );
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":1,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["punch-ceo-agent"]}"#,
        ))
        .unwrap();
        let change = client
            .preview_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap();
        assert_eq!(
            change.projection_gap_identities,
            vec!["punch-ceo-agent".to_string()]
        );
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("GET "));
        assert!(
            !requests
                .iter()
                .any(|(method, _)| method.starts_with("PATCH "))
        );
    }

    #[tokio::test]
    async fn branch_protection_updates_a_changed_active_whitelist_with_other_fields() {
        let current = branch_protection_rule();
        let mut after = current.clone();
        after["push_whitelist_usernames"] = serde_json::json!(["sa1", "punch-ceo-agent"]);
        after["required_approvals"] = serde_json::json!(2);
        after["status_check_contexts"] = serde_json::json!(["ci / gates (push)", "ci / extra"]);
        after["enable_merge_whitelist"] = serde_json::json!(true);
        after["merge_whitelist_usernames"] = serde_json::json!(["kentthoresen"]);
        after["dismiss_stale_approvals"] = serde_json::json!(true);
        after["block_on_rejected_reviews"] = serde_json::json!(true);
        let fixture = ProtectionFixture::start(vec![
            ("200 OK", current),
            ("200 OK", after.clone()),
            ("200 OK", after),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let options = UpdateBranchProtectionOptions::from_body(Some(
            r#"{"required_approvals":2,"enable_status_check":true,
                "status_check_contexts":["ci / gates (push)","ci / extra"],
                "apply_to_admins":true,"enable_push":true,"enable_push_whitelist":true,
                "push_whitelist_usernames":["sa1","punch-ceo-agent"],
                "enable_merge_whitelist":true,"merge_whitelist_usernames":["kentthoresen"],
                "dismiss_stale_approvals":true,"block_on_rejected_reviews":true}"#,
        ))
        .unwrap();
        let (update, status) = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &options,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            update.change.after.push_whitelist_usernames,
            vec!["sa1".to_string(), "punch-ceo-agent".to_string()]
        );
        assert_eq!(update.change.after.required_approvals, 2);
        for field in [
            "push_whitelist_usernames",
            "required_approvals",
            "status_check_contexts",
            "enable_merge_whitelist",
            "merge_whitelist_usernames",
            "dismiss_stale_approvals",
            "block_on_rejected_reviews",
        ] {
            assert!(
                update
                    .change
                    .changes
                    .iter()
                    .any(|change| change.field == field),
                "missing {field}"
            );
        }
        let requests = fixture.finish();
        assert_eq!(
            requests[1].0,
            "PATCH /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1\r\n"
        );
        assert_eq!(
            requests[1].1["push_whitelist_usernames"],
            serde_json::json!(["sa1", "punch-ceo-agent"])
        );
        assert_eq!(requests[1].1["required_approvals"], 2);
        assert_eq!(requests[1].1["enable_merge_whitelist"], true);
    }

    #[tokio::test]
    async fn branch_protection_update_payload_pins_direct_push_and_lists() {
        let after = measured_branch_protection_after();
        let fixture = ProtectionFixture::start(vec![
            ("200 OK", branch_protection_rule()),
            ("200 OK", after.clone()),
            ("200 OK", after),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &measured_branch_protection_options(),
            )
            .await
            .unwrap();
        let requests = fixture.finish();
        assert_eq!(
            requests[1].0,
            "PATCH /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1\r\n"
        );
        assert_eq!(requests[1].1["enable_push"], true);
        assert_eq!(requests[1].1["enable_push_whitelist"], true);
        assert_eq!(
            requests[1].1["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(requests[1].1["enable_merge_whitelist"], true);
        assert_eq!(
            requests[1].1["merge_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent", "kentthoresen"])
        );
        assert_eq!(requests[1].1["dismiss_stale_approvals"], true);
        assert_eq!(requests[1].1["block_on_rejected_reviews"], true);
    }

    #[tokio::test]
    async fn branch_protection_update_refuses_a_readback_that_differs_from_the_proposal() {
        let mut divergent = measured_branch_protection_after();
        divergent["dismiss_stale_approvals"] = serde_json::json!(false);
        let (address, server) = spawn_json_sequence(vec![
            ("200 OK", branch_protection_rule().to_string()),
            ("200 OK", measured_branch_protection_after().to_string()),
            ("200 OK", divergent.to_string()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("Rawholding/Punch@main").unwrap();
        let error = client
            .update_branch_protection("token", &target, &measured_branch_protection_options())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionReadbackMismatch {
                field: "stale approval dismissal",
                ..
            }
        ));
        assert!(message.contains("not sufficiently verified"), "{message}");
        assert!(
            message.contains("projects stored identity ids"),
            "{message}"
        );
        assert!(message.contains("team or deploy-key"), "{message}");
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn branch_protection_update_detects_an_out_of_band_direct_push_revert() {
        let mut reverted = measured_branch_protection_after();
        reverted["enable_push"] = serde_json::json!(false);
        let fixture = ProtectionFixture::start(vec![
            ("200 OK", branch_protection_rule()),
            ("200 OK", measured_branch_protection_after()),
            ("200 OK", reverted),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", fixture.address),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        let error = client
            .update_branch_protection(
                "fixture-token",
                &BranchTarget::parse("Rawholding/Punch@main").unwrap(),
                &measured_branch_protection_options(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::BranchProtectionReadbackMismatch {
                field: "direct-push enablement",
                ..
            }
        ));
        assert_eq!(fixture.finish().len(), 3);
    }

    #[tokio::test]
    async fn branch_protection_update_does_not_patch_an_absent_rule_without_creation() {
        let (address, server) = spawn_json_sequence(vec![(
            "404 Not Found",
            r#"{"message":"not found"}"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = BranchTarget::parse("Rawholding/Punch@main").unwrap();
        let error = client
            .update_branch_protection("token", &target, &measured_branch_protection_options())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ForgejoError::Api { status, .. } if status == reqwest::StatusCode::NOT_FOUND
        ));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET "));
    }
    fn milestone_document(
        id: i64,
        title: &str,
        state: &str,
        description: &str,
        due_on: Option<&str>,
        updated_at: &str,
    ) -> String {
        serde_json::json!({
            "id": id,
            "title": title,
            "description": description,
            "state": state,
            "open_issues": 0,
            "closed_issues": 0,
            "due_on": due_on,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": updated_at,
            "closed_at": null,
        })
        .to_string()
    }

    fn milestone_summary(document: &str) -> MilestoneSummary {
        let value = serde_json::from_str::<ForgejoMilestone>(document).unwrap();
        let resource_uri = format!("forgejo://milestone/rawholding/example/{}", value.id);
        MilestoneSummary::from_forgejo(value, resource_uri)
    }

    fn issue_with_milestone(
        number: u64,
        milestone: Option<(i64, &str)>,
        state: &str,
        title: &str,
        labels: &[&str],
        assignees: &[&str],
    ) -> String {
        serde_json::json!({
            "number": number,
            "title": title,
            "state": state,
            "html_url": format!("https://forgejo.example/rawholding/example/issues/{number}"),
            "comments": 0,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": "2026-11-10T09:00:00Z",
            "labels": labels.iter().map(|name| serde_json::json!({"name": name})).collect::<Vec<_>>(),
            "assignees": assignees.iter().map(|login| serde_json::json!({"login": login})).collect::<Vec<_>>(),
            "milestone": milestone.map(|(id, title)| serde_json::json!({
                "id": id,
                "title": title,
                "open_issues": 0,
                "closed_issues": 0,
            })),
        })
        .to_string()
    }

    #[test]
    fn milestone_targets_require_a_positive_numeric_marker() {
        let target = MilestoneTarget::parse("Rawholding/example@milestone/7").unwrap();
        assert_eq!(target.repository.owner, "Rawholding");
        assert_eq!(target.repository.repo, "example");
        assert_eq!(target.id, 7);
        assert_eq!(
            target.resource_uri(),
            "forgejo://milestone/Rawholding/example/7"
        );
        assert_eq!(
            MilestoneTarget::parse("forgejo://milestone/Rawholding/example/7").unwrap(),
            target
        );
        for invalid in [
            "Rawholding/example#7",
            "Rawholding/example",
            "Rawholding/example@7",
            "Rawholding/example@milestone/0",
            "Rawholding/example@milestone/+7",
            "Rawholding/example@milestone/seven",
            "Rawholding/example@milestone/7/8",
            "forgejo://milestone/Rawholding/example",
            "forgejo://milestone//example/7",
        ] {
            assert!(
                MilestoneTarget::parse(invalid).is_err(),
                "{invalid} must not parse as a milestone target"
            );
        }
    }

    #[test]
    fn create_milestone_options_default_open_and_validate_bounds() {
        let options = CreateMilestoneOptions::from_body(Some(
            r#"{"title":"  Ship  ","description":"notes","due_on":"2027-01-15T00:00:00+01:00"}"#,
        ))
        .unwrap();
        let payload = options.to_forgejo_payload();
        assert_eq!(payload["title"], "Ship");
        assert_eq!(payload["description"], "notes");
        assert_eq!(payload["due_on"], "2027-01-15T00:00:00+01:00");
        assert!(payload.get("state").is_none());

        assert!(CreateMilestoneOptions::from_body(Some(r#"{"title":"   "}"#)).is_err());
        assert!(CreateMilestoneOptions::from_body(Some(r#"{"title":"x","state":"all"}"#)).is_err());
        assert!(
            CreateMilestoneOptions::from_body(Some(r#"{"title":"x","due_on":"2027-01-15"}"#))
                .is_err()
        );
        assert!(
            CreateMilestoneOptions::from_body(Some(
                r#"{"title":"x","due_on":"0001-01-01T00:00:00Z"}"#
            ))
            .is_err(),
            "a zero deadline is not a creatable deadline; omit due_on instead"
        );
        assert!(CreateMilestoneOptions::from_body(Some(r#"{"title":"x","extra":1}"#)).is_err());
        assert!(CreateMilestoneOptions::from_body(None).is_err());
    }

    #[test]
    fn update_milestone_options_send_only_supplied_fields_and_refuse_deadline_clear() {
        let options = UpdateMilestoneOptions::from_body(Some(r#"{"state":"closed"}"#)).unwrap();
        assert_eq!(
            options.to_forgejo_payload().unwrap(),
            serde_json::json!({"state":"closed"})
        );
        assert!(UpdateMilestoneOptions::from_body(Some("{}")).is_err());
        assert!(UpdateMilestoneOptions::from_body(Some(r#"{"title":"  "}"#)).is_err());
        assert!(matches!(
            UpdateMilestoneOptions::from_body(Some(r#"{"due_on":null}"#)),
            Err(ForgejoError::MilestoneDeadlineClearUnsupported)
        ));
        assert!(matches!(
            UpdateMilestoneOptions::from_body(Some(r#"{"clear_due_on":true}"#)),
            Err(ForgejoError::MilestoneDeadlineClearUnsupported)
        ));
        assert!(matches!(
            UpdateMilestoneOptions::from_body(Some(r#"{"due_on":"0001-01-01T00:00:00Z"}"#)),
            Err(ForgejoError::MilestoneDeadlineClearUnsupported)
        ));
        assert!(matches!(
            UpdateMilestoneOptions::from_body(Some(
                r#"{"title":"New","expected_updated_at":"not-a-time"}"#
            )),
            Err(ForgejoError::InvalidMilestonePrecondition)
        ));
        assert!(
            UpdateMilestoneOptions::from_body(Some(
                r#"{"title":"New","expected_updated_at":"2026-11-10T09:00:00Z"}"#
            ))
            .is_ok()
        );
        assert!(UpdateMilestoneOptions::from_body(Some(r#"{"unknown":1}"#)).is_err());
    }

    #[tokio::test]
    async fn create_milestone_posts_once_and_verifies_the_returned_document() {
        let (address, server) = spawn_body_capture_server(vec![(
            "201 Created",
            milestone_document(
                12,
                "Ship",
                "open",
                "notes",
                Some("2027-01-15T00:00:00Z"),
                "2026-11-27T10:00:00Z",
            ),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = CreateMilestoneOptions::from_body(Some(
            r#"{"title":"Ship","description":"notes","due_on":"2027-01-15T01:00:00+01:00"}"#,
        ))
        .unwrap();
        let (created, status) = client
            .create_milestone("token", &target, &options)
            .await
            .unwrap();
        assert_eq!(status, 201);
        assert!(created.readback_verified);
        assert_eq!(created.milestone.id, 12);
        assert_eq!(
            created.milestone.resource_uri,
            "forgejo://milestone/rawholding/example/12"
        );
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].0,
            "POST /api/v1/repos/rawholding/example/milestones HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[0].1).unwrap(),
            serde_json::json!({
                "title": "Ship",
                "description": "notes",
                "due_on": "2027-01-15T01:00:00+01:00"
            })
        );
    }

    #[tokio::test]
    async fn create_milestone_rejects_an_unexpected_returned_title_without_retrying() {
        let (address, server) = spawn_body_capture_server(vec![(
            "201 Created",
            milestone_document(12, "Other", "open", "", None, "2026-11-27T10:00:00Z"),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = RepositoryTarget::parse("rawholding/example").unwrap();
        let options = CreateMilestoneOptions::from_body(Some(r#"{"title":"Ship"}"#)).unwrap();
        assert!(matches!(
            client.create_milestone("token", &target, &options).await,
            Err(ForgejoError::MilestoneCreateUnconfirmed)
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn update_milestone_sends_only_supplied_fields_and_compares_instants() {
        let before = milestone_summary(&milestone_document(
            12,
            "Ship",
            "open",
            "old",
            Some("2027-01-15T00:00:00Z"),
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            milestone_document(
                12,
                "Ship",
                "closed",
                "old",
                Some("2027-02-01T00:00:00Z"),
                "2026-11-27T11:00:00Z",
            ),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        let options = UpdateMilestoneOptions::from_body(Some(
            r#"{"state":"closed","due_on":"2027-02-01T01:00:00+01:00"}"#,
        ))
        .unwrap();
        let (updated, status) = client
            .update_milestone("token", &target, &options, before)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(updated.changed_fields, vec!["state", "due_on"]);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].0,
            "PATCH /api/v1/repos/rawholding/example/milestones/12 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[0].1).unwrap(),
            serde_json::json!({"state":"closed","due_on":"2027-02-01T01:00:00+01:00"})
        );
    }

    #[tokio::test]
    async fn update_milestone_refuses_a_stale_precondition_before_any_write() {
        let before = milestone_summary(&milestone_document(
            12,
            "Ship",
            "open",
            "",
            None,
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        let options = UpdateMilestoneOptions::from_body(Some(
            r#"{"title":"New","expected_updated_at":"2026-11-09T00:00:00Z"}"#,
        ))
        .unwrap();
        assert!(matches!(
            client
                .update_milestone("token", &target, &options, before)
                .await,
            Err(ForgejoError::MilestoneStaleUpdate { .. })
        ));
        drop(server);
    }

    #[tokio::test]
    async fn repository_milestone_rejects_a_forgejo_name_fallback_result() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            milestone_document(9, "7", "open", "", None, "2026-11-10T09:00:00Z"),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/7").unwrap();
        assert!(matches!(
            client.repository_milestone("token", &target).await,
            Err(ForgejoError::MilestoneIdMismatch {
                requested: 7,
                actual: 9
            })
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn update_milestone_rejects_a_forgejo_name_fallback_response() {
        let before = milestone_summary(&milestone_document(
            7,
            "Ship",
            "open",
            "",
            None,
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            milestone_document(9, "Ship", "open", "", None, "2026-11-27T11:00:00Z"),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/7").unwrap();
        let options =
            UpdateMilestoneOptions::from_body(Some(r#"{"due_on":"2027-01-15T00:00:00Z"}"#))
                .unwrap();
        assert!(matches!(
            client
                .update_milestone("token", &target, &options, before)
                .await,
            Err(ForgejoError::MilestoneIdMismatch {
                requested: 7,
                actual: 9
            })
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn milestone_in_use_is_unknown_when_the_counts_are_missing() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            r#"{"id":12,"title":"Ship","state":"open","due_on":null}"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        let (summary, _) = client.repository_milestone("token", &target).await.unwrap();
        assert_eq!(summary.in_use(), None);
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn numeric_name_collision_guard_rejects_a_different_milestone_titled_like_the_id() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            r#"[{"id":9,"title":"7"},{"id":7,"title":"Ship"}]"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/7").unwrap();
        assert!(matches!(
            client
                .ensure_milestone_numeric_name_is_unique("token", &target)
                .await,
            Err(ForgejoError::MilestoneNumericNameCollision {
                requested: 7,
                colliding_id: 9
            })
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn numeric_name_collision_guard_allows_the_target_itself_titled_like_the_id() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            r#"[{"id":7,"title":"7"},{"id":9,"title":"Other"}]"#.to_string(),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/7").unwrap();
        client
            .ensure_milestone_numeric_name_is_unique("token", &target)
            .await
            .unwrap();
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn delete_milestone_requires_a_404_readback_after_the_delete() {
        let before = milestone_summary(&milestone_document(
            12,
            "Ship",
            "open",
            "",
            None,
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![
            ("204 No Content", String::new()),
            ("404 Not Found", String::new()),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        let (status, deleted) = client
            .delete_milestone("token", &target, before)
            .await
            .unwrap();
        assert_eq!(status, 204);
        assert_eq!(deleted.id, 12);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].0,
            "DELETE /api/v1/repos/rawholding/example/milestones/12 HTTP/1.1\r\n"
        );
        assert!(requests[1].0.starts_with("GET "));
    }

    #[tokio::test]
    async fn delete_milestone_is_unconfirmed_when_the_milestone_still_reads_back() {
        let before = milestone_summary(&milestone_document(
            12,
            "Ship",
            "open",
            "",
            None,
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![
            ("204 No Content", String::new()),
            (
                "200 OK",
                milestone_document(12, "Ship", "open", "", None, "2026-11-10T09:00:00Z"),
            ),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        assert!(matches!(
            client.delete_milestone("token", &target, before).await,
            Err(ForgejoError::MilestoneDeleteUnconfirmed)
        ));
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn delete_milestone_is_unconfirmed_when_the_confirmation_read_fails() {
        let before = milestone_summary(&milestone_document(
            12,
            "Ship",
            "open",
            "",
            None,
            "2026-11-10T09:00:00Z",
        ));
        let (address, server) = spawn_body_capture_server(vec![
            ("204 No Content", String::new()),
            (
                "403 Forbidden",
                r#"{"message":"token lost access"}"#.to_string(),
            ),
        ]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = MilestoneTarget::parse("rawholding/example@milestone/12").unwrap();
        assert!(matches!(
            client.delete_milestone("token", &target, before).await,
            Err(ForgejoError::MilestoneDeleteUnconfirmed)
        ));
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn issue_milestone_snapshot_reads_the_unrelated_fields() {
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_with_milestone(44, Some((12, "Ship")), "open", "Task", &["bug"], &["sa1"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#44").unwrap();
        let (snapshot, status) = client
            .issue_milestone_snapshot("token", &target)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(snapshot.state.as_deref(), Some("open"));
        assert_eq!(snapshot.title, "Task");
        assert_eq!(snapshot.labels, vec!["bug"]);
        assert_eq!(snapshot.assignees, vec!["sa1"]);
        assert_eq!(snapshot.milestone.as_ref().unwrap().id, 12);
        assert!(!snapshot.is_pull_request);
        assert_eq!(
            server.join().unwrap()[0].0,
            "GET /api/v1/repos/rawholding/example/issues/44 HTTP/1.1\r\n"
        );
    }

    #[tokio::test]
    async fn update_issue_milestone_patches_only_the_milestone_and_verifies_it() {
        let before = IssueMilestoneSnapshot {
            resource_uri: "forgejo://issue/rawholding/example/44".to_string(),
            number: 44,
            title: "Task".to_string(),
            state: Some("open".to_string()),
            assignees: vec!["sa1".to_string()],
            labels: vec!["bug".to_string()],
            milestone: None,
            is_pull_request: false,
        };
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_with_milestone(44, Some((12, "Ship")), "open", "Task", &["bug"], &["sa1"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#44").unwrap();
        let (updated, status) = client
            .update_issue_milestone("token", &target, Some(12), before)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(updated.changed);
        assert_eq!(updated.issue.milestone.as_ref().unwrap().id, 12);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].0,
            "PATCH /api/v1/repos/rawholding/example/issues/44 HTTP/1.1\r\n"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[0].1).unwrap(),
            serde_json::json!({"milestone":12})
        );
    }

    #[tokio::test]
    async fn update_issue_milestone_clears_with_zero_and_detects_side_effects() {
        let before = IssueMilestoneSnapshot {
            resource_uri: "forgejo://issue/rawholding/example/44".to_string(),
            number: 44,
            title: "Task".to_string(),
            state: Some("open".to_string()),
            assignees: vec!["sa1".to_string()],
            labels: vec!["bug".to_string()],
            milestone: Some(MilestoneReference {
                id: 12,
                title: "Ship".to_string(),
            }),
            is_pull_request: false,
        };
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_with_milestone(44, None, "closed", "Task", &["bug"], &["sa1"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#44").unwrap();
        assert!(matches!(
            client
                .update_issue_milestone("token", &target, None, before)
                .await,
            Err(ForgejoError::IssueMilestoneSideEffect { field: "state", .. })
        ));
        let requests = server.join().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[0].1).unwrap(),
            serde_json::json!({"milestone":0})
        );
    }

    #[tokio::test]
    async fn update_issue_milestone_clears_a_linked_milestone_successfully() {
        let before = IssueMilestoneSnapshot {
            resource_uri: "forgejo://issue/rawholding/example/44".to_string(),
            number: 44,
            title: "Task".to_string(),
            state: Some("open".to_string()),
            assignees: vec!["sa1".to_string()],
            labels: vec!["bug".to_string()],
            milestone: Some(MilestoneReference {
                id: 12,
                title: "Ship".to_string(),
            }),
            is_pull_request: false,
        };
        let (address, server) = spawn_body_capture_server(vec![(
            "200 OK",
            issue_with_milestone(44, None, "open", "Task", &["bug"], &["sa1"]),
        )]);
        let client = ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let target = NumberedTarget::parse("rawholding/example#44").unwrap();
        let (updated, status) = client
            .update_issue_milestone("token", &target, None, before)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert!(updated.changed);
        assert_eq!(updated.issue.milestone, None);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&server.join().unwrap()[0].1).unwrap(),
            serde_json::json!({"milestone":0})
        );
    }

    #[test]
    fn issue_milestone_options_require_exactly_one_clear_or_positive_id() {
        assert_eq!(
            UpdateIssueMilestoneOptions::from_body(Some(r#"{"milestone":12}"#))
                .unwrap()
                .requested_milestone()
                .unwrap(),
            Some(Some(12))
        );
        assert_eq!(
            UpdateIssueMilestoneOptions::from_body(Some(r#"{"clear_milestone":true}"#))
                .unwrap()
                .requested_milestone()
                .unwrap(),
            Some(None)
        );
        for invalid in [
            "{}",
            r#"{"milestone":0}"#,
            r#"{"milestone":12,"clear_milestone":true}"#,
            r#"{"clear_milestone":false}"#,
            r#"{"milestone":12,"unknown":1}"#,
        ] {
            assert!(
                UpdateIssueMilestoneOptions::from_body(Some(invalid)).is_err(),
                "{invalid} must be rejected"
            );
        }
    }
}
