// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const FORGEJO_API_SPEC_JSON: &str =
    include_str!("../vendor/forgejo-api/forgejo-17.0.1-swagger.v1.json");
const FORGEJO_API_SPEC_SHA256: &str =
    "dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3";

// `forgejo:pr:review` is the dedicated review scope. It only authorizes
// `submit_pull_request_review`, so a reviewer cannot create approval records,
// merge, push branches, or administer a repository. The older `pr:write` and
// `approval:grant` scopes remain accepted as deprecated compatibility
// alternatives for review submission until a later major release.
pub const PULL_REQUEST_REVIEW_SCOPE: &str = "forgejo:pr:review";
pub const PULL_REQUEST_REVIEW_LEGACY_SCOPE: &str = "forgejo:pr:write";
pub const APPROVAL_GRANT_SCOPE: &str = "forgejo:approval:grant";
pub const ACTION_RUNNER_READ_SCOPE: &str = "forgejo:runner:read";
pub const ACTION_RUNNER_ADMIN_SCOPE: &str = "forgejo:runner:admin";
/// Webhook reads are their own authority: ordinary repository read must not
/// reveal hook inventory, delivery URLs, or event configuration.
pub const WEBHOOK_READ_SCOPE: &str = "forgejo:webhook:read";
/// Webhook writes are a persistent data-egress capability, so they never reuse
/// `forgejo:repo:write`. Create, update, delete, and test deliveries all
/// require this dedicated scope.
pub const WEBHOOK_WRITE_SCOPE: &str = "forgejo:webhook:write";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    ReadPublic,
    ReadPrivate,
    WriteAdditive,
    WriteMutating,
    Destructive,
    NetworkEgress,
    Secret,
    SiteAdmin,
    LongRunning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub name: &'static str,
    pub scope: &'static str,
    pub risk: RiskClass,
    pub approval_required: bool,
    pub description: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointExposure {
    SemanticOverlay,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointTargetType {
    ActivityPub,
    Admin,
    Issue,
    Notification,
    Organization,
    PullRequest,
    Release,
    Repository,
    Settings,
    User,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgejoApiEndpoint {
    pub method: String,
    pub path: String,
    pub operation_id: Option<String>,
    pub tags: Vec<String>,
    pub summary: Option<String>,
    pub target_type: EndpointTargetType,
    pub risk: RiskClass,
    pub approval_required: bool,
    pub exposure: EndpointExposure,
    pub semantic_operation: Option<String>,
    /// Additional reviewed MCP operations reachable through the same endpoint.
    ///
    /// Forgejo has no separate issue-milestone route, so `update_issue_milestone`
    /// shares the reviewed issue PATCH endpoint with `update_issue_state`. The
    /// primary `semantic_operation` stays the one used for endpoint-level risk
    /// and approval classification; this list keeps the operation-to-endpoint
    /// coverage honest without duplicating the endpoint row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_semantic_operations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForgejoApiCatalog {
    pub source_version: String,
    pub source_sha256: &'static str,
    pub endpoint_count: usize,
    pub endpoints: Vec<ForgejoApiEndpoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForgejoApiCoverageSummary {
    pub source_version: String,
    pub source_sha256: &'static str,
    pub endpoint_count: usize,
    pub semantic_overlay_count: usize,
    pub disabled_count: usize,
    pub approval_required_count: usize,
    pub destructive_count: usize,
    pub admin_count: usize,
    pub by_risk: BTreeMap<String, usize>,
    pub by_target_type: BTreeMap<String, usize>,
}

#[derive(Debug, thiserror::Error)]
pub enum ForgejoApiCatalogError {
    #[error("pinned Forgejo API spec could not be parsed: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    pub required_scope: &'static str,
    pub risk: RiskClass,
    pub approval_required: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("unknown operation: {0}")]
    UnknownOperation(String),
    #[error("pull request review state must be COMMENT, REQUEST_CHANGES, or APPROVED")]
    InvalidPullRequestReviewState,
}

#[derive(Debug, Clone)]
pub struct OperationRegistry {
    operations: BTreeMap<&'static str, Operation>,
}

impl OperationRegistry {
    pub fn current() -> Self {
        // Keep the registry explicit: every exposed operation has a required
        // OAuth scope, risk class, and approval flag that clients can test
        // deterministically before any Forgejo request is made.
        let operations = [
            Operation {
                name: "gateway_probe",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Authenticate the caller and return bounded gateway identity metadata.",
            },
            Operation {
                name: "list_repository_metadata",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read repository metadata through mapped Forgejo identity.",
            },
            Operation {
                name: "get_branch_status",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one branch and at most 50 bounded commit-status summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "list_repository_branches",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List one bounded page of repository branch summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "get_required_checks",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one branch and at most 50 required status-check contexts through mapped Forgejo identity.",
            },
            Operation {
                name: "get_pr_checks",
                scope: "forgejo:pr:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one pull-request head and at most 50 bounded check summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "create_branch",
                scope: "forgejo:pr:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Create one repository branch from a named existing branch through mapped Forgejo identity.",
            },
            Operation {
                name: "create_repository_file",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Create one bounded repository file and server-side commit through mapped Forgejo identity.",
            },
            Operation {
                name: "get_repository_file",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one bounded repository file and metadata through mapped Forgejo identity.",
            },
            Operation {
                name: "stage_repository_file_content",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Stage one bounded repository file payload server-side and return a hash-bound staging reference for approval.",
            },
            Operation {
                name: "update_repository_file",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Update one bounded repository file and server-side commit through mapped Forgejo identity.",
            },
            Operation {
                name: "commit_repository_files",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Atomically commit multiple hash-bound staged repository files through the Forgejo change-files API.",
            },
            Operation {
                name: "delete_branch",
                scope: "forgejo:pr:write",
                risk: RiskClass::Destructive,
                approval_required: false,
                description: "Delete one non-default repository branch through mapped Forgejo identity.",
            },
            Operation {
                name: "update_repository",
                scope: "forgejo:org:admin",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Update a bounded set of repository properties after exact-payload approval.",
            },
            Operation {
                name: "update_branch_protection",
                scope: "forgejo:org:admin",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Set branch approval, CI, push/merge whitelist, stale-approval and rejected-review requirements, optionally creating an absent main rule, after independent exact-payload approval.",
            },
            Operation {
                name: "grant_repository_collaborator_access",
                scope: "forgejo:org:admin",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Grant one repository collaborator read or write access after independent approval; preserve observed stronger access. Concurrent external permission writes are not CAS-protected.",
            },
            Operation {
                name: "create_organization_team",
                scope: "forgejo:org:admin",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Create one organization team with explicit unit permissions, after exact-payload approval.",
            },
            Operation {
                name: "list_repository_issues",
                scope: "forgejo:issue:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded issue summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "list_issue_comments",
                scope: "forgejo:issue:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded conversation comments for one issue or pull request through mapped Forgejo identity.",
            },
            Operation {
                name: "create_issue",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Create a bounded Forgejo issue through mapped Forgejo identity.",
            },
            Operation {
                name: "create_issue_comment",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Add an issue or pull-request conversation comment.",
            },
            Operation {
                name: "update_issue_state",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Open or close one issue, optionally with a bounded title, labels or assignees, after independent exact-payload approval.",
            },
            Operation {
                name: "update_issue_milestone",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Set or clear the milestone on one existing issue with a milestone-only edit, after independent exact-payload approval, and verify state, title, labels and assignees are unchanged.",
            },
            Operation {
                name: "create_repository_milestone",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Create one repository milestone with title, description, state, and optional due_on; verify the returned document and never replay an uncertain create.",
            },
            Operation {
                name: "update_repository_milestone",
                scope: "forgejo:issue:write",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "PATCH only supplied milestone fields after independent exact-payload approval, refuse an unsupported deadline clear, and verify each field by readback.",
            },
            Operation {
                name: "delete_repository_milestone",
                scope: "forgejo:issue:write",
                risk: RiskClass::Destructive,
                approval_required: true,
                description: "Delete one repository milestone after independent exact-payload approval; refuse a linked-issue delete without force and confirm the milestone no longer reads back.",
            },
            Operation {
                name: "list_repository_assignees",
                scope: "forgejo:issue:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List at most 50 Forgejo logins that can be assigned to issues in one repository.",
            },
            Operation {
                name: "list_repository_milestones",
                scope: "forgejo:issue:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List one bounded page of repository milestone summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "get_repository_milestone",
                scope: "forgejo:issue:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one repository milestone by its positive Forgejo milestone id through mapped Forgejo identity.",
            },
            Operation {
                name: "list_pull_requests",
                scope: "forgejo:pr:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded pull-request summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "create_pull_request",
                scope: "forgejo:pr:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Create a pull request and optional review requests through mapped Forgejo identity.",
            },
            Operation {
                name: "update_pull_request",
                scope: "forgejo:pr:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Update supported pull-request fields, including draft state translated to the title work-in-progress prefix, through mapped Forgejo identity.",
            },
            Operation {
                name: "update_pull_request_branch",
                scope: "forgejo:pr:merge",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Rebase or merge the current base into one same-repository pull-request head after exact-payload approval that binds the approved head and base commits.",
            },
            Operation {
                name: "request_reviewers",
                scope: "forgejo:pr:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Request bounded user or team reviewers through mapped Forgejo identity.",
            },
            Operation {
                name: "list_pull_request_reviews",
                scope: "forgejo:pr:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded pull-request review summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "submit_pull_request_review",
                scope: PULL_REQUEST_REVIEW_SCOPE,
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Submit an evidence-backed pull-request review pinned to one exact head commit id as the mapped reviewer identity.",
            },
            Operation {
                name: "get_pull_request_diff",
                scope: "forgejo:pr:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read bounded pull-request metadata, changed-file summaries, and diff text through mapped Forgejo identity.",
            },
            Operation {
                name: "list_releases",
                scope: "forgejo:release:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded repository release summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "list_notifications",
                scope: "forgejo:notification:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded notification summaries for the mapped Forgejo principal.",
            },
            Operation {
                name: "list_webhooks",
                scope: WEBHOOK_READ_SCOPE,
                risk: RiskClass::Secret,
                approval_required: false,
                description: "List one bounded page of repository or organization hooks after reducing every hook document to the reviewed redacted allowlist.",
            },
            Operation {
                name: "get_webhook",
                scope: WEBHOOK_READ_SCOPE,
                risk: RiskClass::Secret,
                approval_required: false,
                description: "Read one repository or organization hook by id after reducing the secret-bearing document to the reviewed redacted allowlist.",
            },
            Operation {
                name: "create_webhook",
                scope: WEBHOOK_WRITE_SCOPE,
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Create one repository or organization hook after an independent single-use approval of the exact normalized payload, resolve secret and authorization-header references server-side, enforce the URL allowlist, and verify the redacted readback.",
            },
            Operation {
                name: "update_webhook",
                scope: WEBHOOK_WRITE_SCOPE,
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Replace the named mutable fields of one repository or organization hook after an independent single-use approval of the exact normalized payload, preserving an omitted authorization header, and verify the redacted readback.",
            },
            Operation {
                name: "delete_webhook",
                scope: WEBHOOK_WRITE_SCOPE,
                risk: RiskClass::Destructive,
                approval_required: true,
                description: "Delete one repository or organization hook after an independent single-use approval of the exact hook identity, proving existence before the delete and a 404 readback afterwards.",
            },
            Operation {
                name: "test_webhook",
                scope: WEBHOOK_WRITE_SCOPE,
                risk: RiskClass::NetworkEgress,
                approval_required: false,
                description: "Request one bounded Forgejo test delivery for an existing repository hook after revalidating its stored URL against the current allowlist. Accepts no caller payload, URL, events, or organization target.",
            },
            Operation {
                name: "dispatch_workflow",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Start one named workflow on an exact revision and return its verified run identity or an explicit uncertain outcome.",
            },
            Operation {
                name: "rerun_action_run",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Rerun the same terminal Forgejo run after exact revision and real job-attempt verification. Acceptance is not green CI; uncertain submissions require reconciliation before retry. Requires Forgejo 17.0.1 or a later stable 17.0.x patch.",
            },
            Operation {
                name: "rerun_failed_action_job",
                scope: "forgejo:repo:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Retry one failed job and dependent jobs, including successful dependents, in a failed, fully terminal run of a current open same-repository pull request. Invalidates ALL artifacts of that run; requires allow_run_artifact_reset:true. Refuses cancelled jobs and stale PR heads. Verify real attempts afterward; uncertain submissions must not replay. Requires Forgejo 17.0.1 or a later stable 17.0.x patch.",
            },
            Operation {
                name: "list_action_runs",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List a bounded page of repository action-run summaries through mapped Forgejo identity.",
            },
            Operation {
                name: "list_action_runners",
                scope: ACTION_RUNNER_READ_SCOPE,
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded action-runner registrations for a repository or organization, or for the instance when the admin target additionally holds forgejo:runner:admin. Returns stable id, uuid, name, labels, status, and a derived busy flag.",
            },
            Operation {
                name: "get_action_runner_registration_token",
                scope: ACTION_RUNNER_ADMIN_SCOPE,
                risk: RiskClass::Secret,
                approval_required: false,
                description: "Obtain one short-lived action-runner registration token and stage it server-side. Returns only an opaque reference and a host-only consume path; the token value never enters an MCP response.",
            },
            Operation {
                name: "delete_action_runner",
                scope: ACTION_RUNNER_ADMIN_SCOPE,
                risk: RiskClass::Destructive,
                approval_required: true,
                description: "Delete one exact action-runner registration by id and uuid after independent exact-payload approval, making re-registration idempotent.",
            },
            Operation {
                name: "list_action_run_artifacts",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded artifact metadata for one action run and return credential-safe gateway download URLs.",
            },
            Operation {
                name: "download_action_artifact",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Stream one identified action artifact through the authenticated gateway HTTP endpoint.",
            },
            Operation {
                name: "list_wiki_pages",
                scope: "forgejo:wiki:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded wiki page metadata through mapped Forgejo identity.",
            },
            Operation {
                name: "get_wiki_page",
                scope: "forgejo:wiki:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one bounded wiki page through mapped Forgejo identity.",
            },
            Operation {
                name: "create_wiki_page",
                scope: "forgejo:wiki:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Create a Forgejo wiki page through mapped Forgejo identity.",
            },
            Operation {
                name: "update_wiki_page",
                scope: "forgejo:wiki:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Update a Forgejo wiki page through mapped Forgejo identity.",
            },
            Operation {
                name: "credential_reference_status",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Report mapped identity and downstream credential-reference presence without exposing secret values.",
            },
            Operation {
                name: "forgejo_api_coverage",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Return bounded generated Forgejo API endpoint classification and coverage metadata.",
            },
            Operation {
                name: "create_approval",
                scope: "forgejo:approval:grant",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Create a short-lived approval record bound to one exact high-risk operation payload.",
            },
            Operation {
                name: "create_release",
                scope: "forgejo:release:write",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Create or publish a repository release through mapped Forgejo identity.",
            },
            Operation {
                name: "list_action_run_jobs",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "List bounded API job identities and attempts bound to one exact candidate run.",
            },
            Operation {
                name: "get_action_job_logs",
                scope: "forgejo:repo:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read bounded redacted terminal job logs with exact repository, run, candidate and attempt verification.",
            },
            Operation {
                name: "upload_release_asset",
                scope: "forgejo:release:write",
                risk: RiskClass::WriteAdditive,
                approval_required: false,
                description: "Upload one bounded hash-verified staged binary asset to a repository release through mapped Forgejo identity.",
            },
            Operation {
                name: "merge_pull_request",
                scope: "forgejo:pr:merge",
                risk: RiskClass::WriteMutating,
                approval_required: true,
                description: "Merge a pull request after policy and Forgejo ACL checks.",
            },
            Operation {
                name: "get_pull_request_operation_receipt",
                scope: "forgejo:pr:read",
                risk: RiskClass::ReadPrivate,
                approval_required: false,
                description: "Read one gateway-owned durable pull-request operation receipt and reconcile only from authoritative Forgejo readback.",
            },
            Operation {
                name: "release_pull_request_operation",
                scope: "forgejo:pr:merge",
                risk: RiskClass::WriteMutating,
                approval_required: false,
                description: "Release a recorded pull-request operation only when it was never dispatched; a dispatched or unknown operation is refused.",
            },
            Operation {
                name: "delete_repository",
                scope: "forgejo:org:admin",
                risk: RiskClass::Destructive,
                approval_required: true,
                description: "High-risk repository deletion with exact-argument-bound approval.",
            },
        ]
        .into_iter()
        .map(|operation| (operation.name, operation))
        .collect();
        Self { operations }
    }

    pub fn phase0() -> Self {
        Self::current()
    }

    pub fn operation(&self, name: &str) -> Result<&Operation, PolicyError> {
        self.operations
            .get(name)
            .ok_or_else(|| PolicyError::UnknownOperation(name.to_string()))
    }

    pub fn operations(&self) -> impl Iterator<Item = &Operation> {
        self.operations.values()
    }

    pub fn decide(
        &self,
        name: &str,
        scopes: &BTreeSet<String>,
    ) -> Result<PolicyDecision, PolicyError> {
        let operation = self.operation(name)?;
        let allowed = scopes.contains(operation.scope);
        let reason = if allowed {
            "required scope present".to_string()
        } else {
            format!("missing required scope {}", operation.scope)
        };
        Ok(PolicyDecision {
            allowed,
            reason,
            required_scope: operation.scope,
            risk: operation.risk,
            approval_required: operation.approval_required,
        })
    }

    pub fn decide_pull_request_review(
        &self,
        state: &str,
        scopes: &BTreeSet<String>,
    ) -> Result<PolicyDecision, PolicyError> {
        let operation = self.operation("submit_pull_request_review")?;
        let normalized = normalize_pull_request_review_state(state)?;
        let (allowed, required_scope, reason) = if scopes.contains(PULL_REQUEST_REVIEW_SCOPE) {
            (
                true,
                PULL_REQUEST_REVIEW_SCOPE,
                format!("required scope present for {normalized} review"),
            )
        } else if normalized == "APPROVED" && scopes.contains(APPROVAL_GRANT_SCOPE) {
            (
                true,
                APPROVAL_GRANT_SCOPE,
                format!("legacy approval-grant scope present for {normalized} review"),
            )
        } else if normalized != "APPROVED" && scopes.contains(PULL_REQUEST_REVIEW_LEGACY_SCOPE) {
            (
                true,
                PULL_REQUEST_REVIEW_LEGACY_SCOPE,
                format!("legacy PR-write scope present for {normalized} review"),
            )
        } else {
            (
                false,
                PULL_REQUEST_REVIEW_SCOPE,
                format!(
                    "missing required scope {PULL_REQUEST_REVIEW_SCOPE} for {normalized} review"
                ),
            )
        };
        Ok(PolicyDecision {
            allowed,
            reason,
            required_scope,
            risk: operation.risk,
            approval_required: operation.approval_required,
        })
    }

    /// Admin-scoped runner inventory is instance-wide and requires the admin
    /// scope; repository- and organization-scoped inventory only needs read.
    pub fn decide_action_runner_list(
        &self,
        admin_scope: bool,
        scopes: &BTreeSet<String>,
    ) -> Result<PolicyDecision, PolicyError> {
        let operation = self.operation("list_action_runners")?;
        let required_scope = if admin_scope {
            ACTION_RUNNER_ADMIN_SCOPE
        } else {
            ACTION_RUNNER_READ_SCOPE
        };
        let allowed = scopes.contains(required_scope);
        let reason = if allowed {
            "required scope present".to_string()
        } else {
            format!("missing required scope {required_scope}")
        };
        Ok(PolicyDecision {
            allowed,
            reason,
            required_scope,
            risk: operation.risk,
            approval_required: operation.approval_required,
        })
    }
}

pub fn normalize_pull_request_review_state(state: &str) -> Result<&'static str, PolicyError> {
    match state.trim().to_ascii_uppercase().as_str() {
        "COMMENT" | "COMMENTED" => Ok("COMMENT"),
        "REQUEST_CHANGES" | "REQUEST_CHANGES_REQUIRED" => Ok("REQUEST_CHANGES"),
        "APPROVED" | "APPROVE" => Ok("APPROVED"),
        _ => Err(PolicyError::InvalidPullRequestReviewState),
    }
}

impl ForgejoApiCatalog {
    pub fn current() -> Result<Self, ForgejoApiCatalogError> {
        let spec: serde_json::Value = serde_json::from_str(FORGEJO_API_SPEC_JSON)
            .map_err(|err| ForgejoApiCatalogError::Parse(err.to_string()))?;
        let source_version = spec
            .get("info")
            .and_then(|info| info.get("version"))
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        let mut endpoints = Vec::new();
        let Some(paths) = spec.get("paths").and_then(|paths| paths.as_object()) else {
            return Err(ForgejoApiCatalogError::Parse(
                "OpenAPI spec has no paths object".to_string(),
            ));
        };
        for (path, item) in paths {
            let Some(methods) = item.as_object() else {
                continue;
            };
            for (method, operation) in methods {
                if !is_http_method(method) {
                    continue;
                }
                endpoints.push(classify_endpoint(method, path, operation));
            }
        }
        endpoints.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.method.cmp(&right.method))
        });
        Ok(Self {
            source_version,
            source_sha256: FORGEJO_API_SPEC_SHA256,
            endpoint_count: endpoints.len(),
            endpoints,
        })
    }

    pub fn summary(&self) -> ForgejoApiCoverageSummary {
        let mut by_risk = BTreeMap::new();
        let mut by_target_type = BTreeMap::new();
        for endpoint in &self.endpoints {
            *by_risk
                .entry(format!("{:?}", endpoint.risk).to_ascii_lowercase())
                .or_insert(0) += 1;
            *by_target_type
                .entry(format!("{:?}", endpoint.target_type).to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        ForgejoApiCoverageSummary {
            source_version: self.source_version.clone(),
            source_sha256: self.source_sha256,
            endpoint_count: self.endpoint_count,
            semantic_overlay_count: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.exposure == EndpointExposure::SemanticOverlay)
                .count(),
            disabled_count: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.exposure == EndpointExposure::Disabled)
                .count(),
            approval_required_count: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.approval_required)
                .count(),
            destructive_count: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.risk == RiskClass::Destructive)
                .count(),
            admin_count: self
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.target_type == EndpointTargetType::Admin)
                .count(),
            by_risk,
            by_target_type,
        }
    }

    pub fn filtered_endpoints(
        &self,
        filter: Option<&str>,
        query: Option<&str>,
    ) -> Vec<ForgejoApiEndpoint> {
        let filter = filter.map(str::trim).filter(|value| !value.is_empty());
        let query = query
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase);
        self.endpoints
            .iter()
            .filter(|endpoint| match filter {
                Some("semantic_overlay") => endpoint.exposure == EndpointExposure::SemanticOverlay,
                Some("disabled") => endpoint.exposure == EndpointExposure::Disabled,
                Some("approval_required") => endpoint.approval_required,
                Some("destructive") => endpoint.risk == RiskClass::Destructive,
                Some("admin") => endpoint.target_type == EndpointTargetType::Admin,
                Some(value) => risk_name(endpoint.risk) == value,
                None => true,
            })
            .filter(|endpoint| {
                let Some(query) = &query else {
                    return true;
                };
                endpoint.path.to_ascii_lowercase().contains(query)
                    || endpoint.method.to_ascii_lowercase().contains(query)
                    || endpoint
                        .operation_id
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(query)
                    || endpoint
                        .semantic_operation
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(query)
            })
            .cloned()
            .collect()
    }
}

fn is_http_method(method: &str) -> bool {
    matches!(method, "get" | "post" | "put" | "patch" | "delete" | "head")
}

fn classify_endpoint(
    method: &str,
    path: &str,
    operation: &serde_json::Value,
) -> ForgejoApiEndpoint {
    let method = method.to_ascii_uppercase();
    let operation_id = operation
        .get("operationId")
        .and_then(|value| value.as_str())
        .map(ToString::to_string);
    let tags = operation
        .get("tags")
        .and_then(|value| value.as_array())
        .map(|tags| {
            tags.iter()
                .filter_map(|tag| tag.as_str().map(ToString::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let summary = operation
        .get("summary")
        .or_else(|| operation.get("description"))
        .and_then(|value| value.as_str())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let target_type = classify_target_type(path, &tags);
    let semantic_operation = semantic_operation(&method, path).map(ToString::to_string);
    let additional_semantic_operations = additional_semantic_operations(&method, path)
        .iter()
        .map(|operation| (*operation).to_string())
        .collect::<Vec<_>>();
    // The generated classifier treats every `/hooks` path as secret-bearing,
    // which is right for reads and for the credential fields. The reviewed
    // write contract names a different risk for the mutating operations, so
    // the semantic surface keeps coverage metadata aligned with the operation
    // registry instead of reporting a write as a secret read.
    let risk = match semantic_operation.as_deref() {
        Some("create_webhook" | "update_webhook") => RiskClass::WriteMutating,
        Some("test_webhook") => RiskClass::NetworkEgress,
        Some("create_repository_milestone") => RiskClass::WriteAdditive,
        _ => classify_risk(&method, path, operation_id.as_deref(), target_type),
    };
    let approval_required = !matches!(
        semantic_operation.as_deref(),
        Some(
            "dispatch_workflow"
                | "rerun_action_run"
                | "rerun_failed_action_job"
                | "list_action_runners"
                | "get_action_runner_registration_token"
                | "list_webhooks"
                | "get_webhook"
                | "test_webhook"
        )
    ) && matches!(
        risk,
        RiskClass::WriteMutating
            | RiskClass::Destructive
            | RiskClass::NetworkEgress
            | RiskClass::Secret
            | RiskClass::SiteAdmin
            | RiskClass::LongRunning
    );
    ForgejoApiEndpoint {
        method,
        path: path.to_string(),
        operation_id,
        tags,
        summary,
        target_type,
        risk,
        approval_required,
        exposure: if semantic_operation.is_some() {
            EndpointExposure::SemanticOverlay
        } else {
            EndpointExposure::Disabled
        },
        semantic_operation,
        additional_semantic_operations,
    }
}

fn classify_target_type(path: &str, tags: &[String]) -> EndpointTargetType {
    if path.contains("/admin") || tags.iter().any(|tag| tag == "admin") {
        EndpointTargetType::Admin
    } else if tags.iter().any(|tag| tag == "activitypub") || path.starts_with("/activitypub") {
        EndpointTargetType::ActivityPub
    } else if path.contains("/pulls") {
        EndpointTargetType::PullRequest
    } else if path.contains("/issues") {
        EndpointTargetType::Issue
    } else if path.contains("/releases") {
        EndpointTargetType::Release
    } else if path.contains("/notifications") {
        EndpointTargetType::Notification
    } else if path.contains("/orgs") {
        EndpointTargetType::Organization
    } else if path.contains("/repos") || tags.iter().any(|tag| tag == "repository") {
        EndpointTargetType::Repository
    } else if path.contains("/settings") {
        EndpointTargetType::Settings
    } else if path.contains("/user") || path.contains("/users") {
        EndpointTargetType::User
    } else {
        EndpointTargetType::Unknown
    }
}

fn classify_risk(
    method: &str,
    path: &str,
    operation_id: Option<&str>,
    target_type: EndpointTargetType,
) -> RiskClass {
    let operation_id = operation_id.unwrap_or_default().to_ascii_lowercase();
    let path_lower = path.to_ascii_lowercase();
    if target_type == EndpointTargetType::Admin || path_lower.contains("/sudo") {
        RiskClass::SiteAdmin
    } else if method == "DELETE"
        || operation_id.starts_with("delete")
        || operation_id.contains("delete")
        || operation_id.contains("purge")
    {
        RiskClass::Destructive
    } else if path_lower.contains("token")
        || path_lower.contains("secret")
        || path_lower.contains("/keys")
        || path_lower.contains("/hooks")
        || path_lower.contains("/oauth2")
    {
        RiskClass::Secret
    } else if target_type == EndpointTargetType::ActivityPub && method != "GET" {
        RiskClass::NetworkEgress
    } else if method == "GET" || method == "HEAD" {
        RiskClass::ReadPrivate
    } else if path_lower.contains("/comments") || operation_id.contains("comment") {
        RiskClass::WriteAdditive
    } else {
        RiskClass::WriteMutating
    }
}

/// Reviewed MCP operations that share one Forgejo endpoint with another
/// semantic operation. The primary operation owns endpoint risk/approval
/// metadata; these are still reviewed and covered.
fn additional_semantic_operations(method: &str, path: &str) -> &'static [&'static str] {
    match (method, path) {
        ("PATCH", "/repos/{owner}/{repo}/issues/{index}") => &["update_issue_milestone"],
        _ => &[],
    }
}

fn semantic_operation(method: &str, path: &str) -> Option<&'static str> {
    match (method, path) {
        ("GET", "/repos/{owner}/{repo}") => Some("list_repository_metadata"),
        ("GET", "/repos/{owner}/{repo}/branches/{branch}") => Some("get_branch_status"),
        ("GET", "/repos/{owner}/{repo}/branches") => Some("list_repository_branches"),
        ("POST", "/repos/{owner}/{repo}/branches") => Some("create_branch"),
        ("DELETE", "/repos/{owner}/{repo}/branches/{branch}") => Some("delete_branch"),
        ("POST", "/repos/{owner}/{repo}/contents/{filepath}") => Some("create_repository_file"),
        ("POST", "/repos/{owner}/{repo}/contents") => Some("commit_repository_files"),
        ("GET", "/repos/{owner}/{repo}/contents/{filepath}") => Some("get_repository_file"),
        ("PUT", "/repos/{owner}/{repo}/contents/{filepath}") => Some("update_repository_file"),
        ("PATCH", "/repos/{owner}/{repo}") => Some("update_repository"),
        ("PATCH", "/repos/{owner}/{repo}/branch_protections/{name}") => {
            Some("update_branch_protection")
        }
        ("POST", "/repos/{owner}/{repo}/branch_protections") => Some("update_branch_protection"),
        ("PUT", "/repos/{owner}/{repo}/collaborators/{collaborator}") => {
            Some("grant_repository_collaborator_access")
        }
        ("POST", "/orgs/{org}/teams") => Some("create_organization_team"),
        ("DELETE", "/repos/{owner}/{repo}") => Some("delete_repository"),
        ("GET", "/repos/{owner}/{repo}/commits/{ref}/status") => Some("get_branch_status"),
        ("GET", "/repos/{owner}/{repo}/issues") => Some("list_repository_issues"),
        ("GET", "/repos/{owner}/{repo}/assignees") => Some("list_repository_assignees"),
        ("GET", "/repos/{owner}/{repo}/milestones") => Some("list_repository_milestones"),
        ("GET", "/repos/{owner}/{repo}/milestones/{id}") => Some("get_repository_milestone"),
        ("POST", "/repos/{owner}/{repo}/issues") => Some("create_issue"),
        ("POST", "/repos/{owner}/{repo}/issues/{index}/comments") => Some("create_issue_comment"),
        ("GET", "/repos/{owner}/{repo}/issues/{index}/comments") => Some("list_issue_comments"),
        ("PATCH", "/repos/{owner}/{repo}/issues/{index}") => Some("update_issue_state"),
        ("POST", "/repos/{owner}/{repo}/milestones") => Some("create_repository_milestone"),
        ("PATCH", "/repos/{owner}/{repo}/milestones/{id}") => Some("update_repository_milestone"),
        ("DELETE", "/repos/{owner}/{repo}/milestones/{id}") => Some("delete_repository_milestone"),
        ("GET", "/repos/{owner}/{repo}/pulls") => Some("list_pull_requests"),
        ("POST", "/repos/{owner}/{repo}/pulls") => Some("create_pull_request"),
        ("PATCH", "/repos/{owner}/{repo}/pulls/{index}") => Some("update_pull_request"),
        ("POST", "/repos/{owner}/{repo}/pulls/{index}/update") => {
            Some("update_pull_request_branch")
        }
        ("POST", "/repos/{owner}/{repo}/pulls/{index}/requested_reviewers") => {
            Some("request_reviewers")
        }
        ("GET", "/repos/{owner}/{repo}/pulls/{index}/reviews") => Some("list_pull_request_reviews"),
        ("POST", "/repos/{owner}/{repo}/pulls/{index}/reviews") => {
            Some("submit_pull_request_review")
        }
        ("POST", "/repos/{owner}/{repo}/pulls/{index}/reviews/{id}") => {
            Some("submit_pull_request_review")
        }
        ("GET", "/repos/{owner}/{repo}/pulls/{index}.{diffType}") => Some("get_pull_request_diff"),
        ("GET", "/repos/{owner}/{repo}/releases") => Some("list_releases"),
        ("POST", "/repos/{owner}/{repo}/actions/workflows/{workflowfilename}/dispatches") => {
            Some("dispatch_workflow")
        }
        ("GET", "/repos/{owner}/{repo}/actions/runs") => Some("list_action_runs"),
        ("POST", "/repos/{owner}/{repo}/actions/runs/{run_id}/rerun") => Some("rerun_action_run"),
        ("POST", "/repos/{owner}/{repo}/actions/jobs/{job_id}/rerun") => {
            Some("rerun_failed_action_job")
        }
        ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}") => Some("list_action_run_jobs"),
        ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/jobs") => Some("list_action_run_jobs"),
        ("GET", "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs") => Some("get_action_job_logs"),
        ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts") => {
            Some("list_action_run_artifacts")
        }
        ("GET", "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}") => {
            Some("download_action_artifact")
        }
        ("GET", "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip") => {
            Some("download_action_artifact")
        }
        ("GET", "/repos/{owner}/{repo}/actions/runners") => Some("list_action_runners"),
        ("GET", "/orgs/{org}/actions/runners") => Some("list_action_runners"),
        ("GET", "/admin/actions/runners") => Some("list_action_runners"),
        ("GET", "/repos/{owner}/{repo}/actions/runners/registration-token") => {
            Some("get_action_runner_registration_token")
        }
        ("GET", "/orgs/{org}/actions/runners/registration-token") => {
            Some("get_action_runner_registration_token")
        }
        ("GET", "/admin/actions/runners/registration-token") => {
            Some("get_action_runner_registration_token")
        }
        ("DELETE", "/repos/{owner}/{repo}/actions/runners/{runner_id}") => {
            Some("delete_action_runner")
        }
        ("DELETE", "/orgs/{org}/actions/runners/{runner_id}") => Some("delete_action_runner"),
        ("DELETE", "/admin/actions/runners/{runner_id}") => Some("delete_action_runner"),
        ("POST", "/repos/{owner}/{repo}/releases") => Some("create_release"),
        ("POST", "/repos/{owner}/{repo}/releases/{id}/assets") => Some("upload_release_asset"),
        ("GET", "/repos/{owner}/{repo}/wiki/pages") => Some("list_wiki_pages"),
        ("GET", "/repos/{owner}/{repo}/wiki/page/{pageName}") => Some("get_wiki_page"),
        ("POST", "/repos/{owner}/{repo}/wiki/new") => Some("create_wiki_page"),
        ("PATCH", "/repos/{owner}/{repo}/wiki/page/{pageName}") => Some("update_wiki_page"),
        ("GET", "/notifications") => Some("list_notifications"),
        ("GET", "/repos/{owner}/{repo}/hooks") => Some("list_webhooks"),
        ("GET", "/repos/{owner}/{repo}/hooks/{id}") => Some("get_webhook"),
        ("POST", "/repos/{owner}/{repo}/hooks") => Some("create_webhook"),
        ("PATCH", "/repos/{owner}/{repo}/hooks/{id}") => Some("update_webhook"),
        ("DELETE", "/repos/{owner}/{repo}/hooks/{id}") => Some("delete_webhook"),
        ("POST", "/repos/{owner}/{repo}/hooks/{id}/tests") => Some("test_webhook"),
        ("GET", "/orgs/{org}/hooks") => Some("list_webhooks"),
        ("GET", "/orgs/{org}/hooks/{id}") => Some("get_webhook"),
        ("POST", "/orgs/{org}/hooks") => Some("create_webhook"),
        ("PATCH", "/orgs/{org}/hooks/{id}") => Some("update_webhook"),
        ("DELETE", "/orgs/{org}/hooks/{id}") => Some("delete_webhook"),
        ("POST", "/repos/{owner}/{repo}/pulls/{index}/merge") => Some("merge_pull_request"),
        _ => None,
    }
}

fn risk_name(risk: RiskClass) -> &'static str {
    match risk {
        RiskClass::ReadPublic => "read_public",
        RiskClass::ReadPrivate => "read_private",
        RiskClass::WriteAdditive => "write_additive",
        RiskClass::WriteMutating => "write_mutating",
        RiskClass::Destructive => "destructive",
        RiskClass::NetworkEgress => "network_egress",
        RiskClass::Secret => "secret",
        RiskClass::SiteAdmin => "site_admin",
        RiskClass::LongRunning => "long_running",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_requires_repo_read_scope() {
        let registry = OperationRegistry::phase0();
        let mut scopes = BTreeSet::new();
        assert!(!registry.decide("gateway_probe", &scopes).unwrap().allowed);
        scopes.insert("forgejo:repo:read".to_string());
        assert!(registry.decide("gateway_probe", &scopes).unwrap().allowed);
    }

    #[test]
    fn pull_request_review_submission_uses_the_dedicated_scope_for_every_state() {
        let registry = OperationRegistry::current();
        assert_eq!(PULL_REQUEST_REVIEW_SCOPE, "forgejo:pr:review");
        assert_eq!(PULL_REQUEST_REVIEW_LEGACY_SCOPE, "forgejo:pr:write");
        let review_scopes = BTreeSet::from([PULL_REQUEST_REVIEW_SCOPE.to_string()]);

        for state in [
            "COMMENT",
            "commented",
            "REQUEST_CHANGES",
            "APPROVED",
            "approve",
        ] {
            let decision = registry
                .decide_pull_request_review(state, &review_scopes)
                .unwrap();
            assert!(decision.allowed);
            assert_eq!(decision.required_scope, PULL_REQUEST_REVIEW_SCOPE);
            assert!(!decision.approval_required);
        }
    }

    #[test]
    fn legacy_review_scopes_remain_accepted_and_state_specific() {
        let registry = OperationRegistry::current();
        let legacy_pr_write = BTreeSet::from([PULL_REQUEST_REVIEW_LEGACY_SCOPE.to_string()]);
        let legacy_approval = BTreeSet::from([APPROVAL_GRANT_SCOPE.to_string()]);

        for state in ["COMMENT", "REQUEST_CHANGES"] {
            let decision = registry
                .decide_pull_request_review(state, &legacy_pr_write)
                .unwrap();
            assert!(decision.allowed);
            assert_eq!(decision.required_scope, PULL_REQUEST_REVIEW_LEGACY_SCOPE);
        }
        let approved_with_pr_write = registry
            .decide_pull_request_review("APPROVED", &legacy_pr_write)
            .unwrap();
        assert!(!approved_with_pr_write.allowed);
        assert_eq!(
            approved_with_pr_write.required_scope,
            PULL_REQUEST_REVIEW_SCOPE
        );

        let approved_with_approval = registry
            .decide_pull_request_review("APPROVED", &legacy_approval)
            .unwrap();
        assert!(approved_with_approval.allowed);
        assert_eq!(approved_with_approval.required_scope, APPROVAL_GRANT_SCOPE);
        for state in ["COMMENT", "REQUEST_CHANGES"] {
            assert!(
                !registry
                    .decide_pull_request_review(state, &legacy_approval)
                    .unwrap()
                    .allowed
            );
        }
        assert!(
            registry
                .decide_pull_request_review("dismissed", &legacy_pr_write)
                .is_err()
        );
    }

    #[test]
    fn review_scope_does_not_authorize_any_other_operation() {
        let registry = OperationRegistry::current();
        let review_scopes = BTreeSet::from([PULL_REQUEST_REVIEW_SCOPE.to_string()]);
        for operation in registry
            .operations()
            .filter(|operation| operation.name != "submit_pull_request_review")
        {
            let decision = registry.decide(operation.name, &review_scopes).unwrap();
            assert!(
                !decision.allowed,
                "{PULL_REQUEST_REVIEW_SCOPE} must not authorize {}",
                operation.name
            );
            assert_ne!(decision.required_scope, PULL_REQUEST_REVIEW_SCOPE);
        }

        let create_approval = registry
            .decide(
                "create_approval",
                &BTreeSet::from([APPROVAL_GRANT_SCOPE.to_string()]),
            )
            .unwrap();
        assert!(create_approval.allowed);
        assert_eq!(create_approval.required_scope, APPROVAL_GRANT_SCOPE);
    }

    #[test]
    fn branch_status_is_repo_read_scoped_and_never_requires_approval() {
        let registry = OperationRegistry::current();
        let denied = registry
            .decide("get_branch_status", &BTreeSet::new())
            .unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.required_scope, "forgejo:repo:read");

        let scopes = BTreeSet::from(["forgejo:repo:read".to_string()]);
        let allowed = registry.decide("get_branch_status", &scopes).unwrap();
        assert!(allowed.allowed);
        assert_eq!(allowed.risk, RiskClass::ReadPrivate);
        assert!(!allowed.approval_required);
    }

    #[test]
    fn every_current_operation_has_enforced_scope_and_approval_policy() {
        let registry = OperationRegistry::current();
        for operation in registry.operations() {
            let empty_scopes = BTreeSet::new();
            let denied = registry.decide(operation.name, &empty_scopes).unwrap();
            assert!(
                !denied.allowed,
                "{} should deny missing scope",
                operation.name
            );
            assert_eq!(denied.required_scope, operation.scope);

            let mut granted_scopes = BTreeSet::new();
            granted_scopes.insert(operation.scope.to_string());
            let allowed = registry.decide(operation.name, &granted_scopes).unwrap();
            assert!(
                allowed.allowed,
                "{} should allow required scope",
                operation.name
            );
            assert_eq!(allowed.approval_required, operation.approval_required);
        }
    }

    #[test]
    fn action_artifact_reads_require_repository_read_scope_without_approval() {
        let registry = OperationRegistry::current();
        for operation_name in ["list_action_run_artifacts", "download_action_artifact"] {
            let operation = registry.operation(operation_name).unwrap();
            assert_eq!(operation.scope, "forgejo:repo:read");
            assert!(!operation.approval_required);
            assert!(
                !registry
                    .decide(operation_name, &BTreeSet::new())
                    .unwrap()
                    .allowed
            );
            assert!(
                registry
                    .decide(
                        operation_name,
                        &BTreeSet::from(["forgejo:repo:read".to_string()]),
                    )
                    .unwrap()
                    .allowed
            );
        }
    }

    #[test]
    fn update_issue_state_requires_issue_write_and_independent_approval() {
        let registry = OperationRegistry::current();
        let operation = registry.operation("update_issue_state").unwrap();
        assert_eq!(operation.scope, "forgejo:issue:write");
        assert_eq!(operation.risk, RiskClass::WriteMutating);
        assert!(operation.approval_required);

        let denied = registry
            .decide("update_issue_state", &BTreeSet::new())
            .unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.required_scope, "forgejo:issue:write");
        assert!(denied.approval_required);

        // Repository, pull-request, or read-only issue authority never opens the
        // issue state transition.
        for scope in [
            "forgejo:repo:write",
            "forgejo:pr:write",
            "forgejo:issue:read",
        ] {
            assert!(
                !registry
                    .decide("update_issue_state", &BTreeSet::from([scope.to_string()]))
                    .unwrap()
                    .allowed,
                "{scope} must not authorize update_issue_state"
            );
        }

        let allowed = registry
            .decide(
                "update_issue_state",
                &BTreeSet::from(["forgejo:issue:write".to_string()]),
            )
            .unwrap();
        assert!(allowed.allowed);
        assert!(allowed.approval_required);
    }

    #[test]
    fn issue_edit_endpoint_maps_to_the_reviewed_issue_state_overlay() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let endpoint = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "PATCH"
                    && endpoint.path == "/repos/{owner}/{repo}/issues/{index}"
            })
            .unwrap();
        assert_eq!(endpoint.operation_id.as_deref(), Some("issueEditIssue"));
        assert_eq!(endpoint.target_type, EndpointTargetType::Issue);
        assert_eq!(endpoint.risk, RiskClass::WriteMutating);
        assert!(endpoint.approval_required);
        assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
        assert_eq!(
            endpoint.semantic_operation.as_deref(),
            Some("update_issue_state")
        );
    }

    #[test]
    fn assignee_endpoint_maps_to_the_reviewed_read_overlay() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let endpoint = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "GET" && endpoint.path == "/repos/{owner}/{repo}/assignees"
            })
            .unwrap();
        assert_eq!(endpoint.operation_id.as_deref(), Some("repoGetAssignees"));
        assert_eq!(endpoint.risk, RiskClass::ReadPrivate);
        assert!(!endpoint.approval_required);
        assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
        assert_eq!(
            endpoint.semantic_operation.as_deref(),
            Some("list_repository_assignees")
        );

        let registry = OperationRegistry::current();
        let operation = registry
            .operation("list_repository_assignees")
            .expect("assignee list must be registered");
        assert_eq!(operation.scope, "forgejo:issue:read");
        assert!(!operation.approval_required);
        assert!(
            !registry
                .decide("list_repository_assignees", &BTreeSet::new())
                .unwrap()
                .allowed
        );
        assert!(
            registry
                .decide(
                    "list_repository_assignees",
                    &BTreeSet::from(["forgejo:issue:read".to_string()])
                )
                .unwrap()
                .allowed
        );
    }

    #[test]
    fn repository_milestone_reads_are_issue_scoped_semantic_overlays() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        for (path, operation) in [
            (
                "/repos/{owner}/{repo}/milestones",
                "list_repository_milestones",
            ),
            (
                "/repos/{owner}/{repo}/milestones/{id}",
                "get_repository_milestone",
            ),
        ] {
            let endpoint = catalog
                .endpoints
                .iter()
                .find(|endpoint| endpoint.method == "GET" && endpoint.path == path)
                .unwrap_or_else(|| panic!("{path} must exist in the pinned catalog"));
            assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
            assert_eq!(endpoint.risk, RiskClass::ReadPrivate);
            assert!(!endpoint.approval_required);
            assert_eq!(endpoint.semantic_operation.as_deref(), Some(operation));
        }

        let registry = OperationRegistry::current();
        let read = BTreeSet::from(["forgejo:issue:read".to_string()]);
        for operation in ["list_repository_milestones", "get_repository_milestone"] {
            let registered = registry.operation(operation).expect("registered");
            assert_eq!(registered.scope, "forgejo:issue:read");
            assert_eq!(registered.risk, RiskClass::ReadPrivate);
            assert!(!registered.approval_required);
            assert!(registry.decide(operation, &read).unwrap().allowed);
            assert!(
                !registry
                    .decide(operation, &BTreeSet::new())
                    .unwrap()
                    .allowed
            );
        }
    }

    #[test]
    fn pinned_forgejo_api_catalog_classifies_every_operation() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        assert_eq!(catalog.source_version, "17.0.1");
        assert_eq!(catalog.endpoint_count, 512);
        assert_eq!(catalog.endpoints.len(), catalog.endpoint_count);
        assert!(
            catalog
                .endpoints
                .iter()
                .all(|endpoint| !endpoint.path.is_empty())
        );
    }

    #[test]
    fn forgejo_16_refresh_endpoints_are_disabled_except_reviewed_artifact_and_diagnostic_reads() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let added = [
            ("GET", "/actions/run"),
            ("GET", "/admin/users/{username}/tokens"),
            ("POST", "/admin/users/{username}/tokens"),
            ("DELETE", "/admin/users/{username}/tokens/{token}"),
            ("GET", "/repos/{owner}/{repo}/actions/artifacts"),
            (
                "DELETE",
                "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}",
            ),
            (
                "GET",
                "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}",
            ),
            (
                "GET",
                "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip",
            ),
            ("GET", "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs"),
            ("DELETE", "/repos/{owner}/{repo}/actions/runs/{run_id}"),
            (
                "GET",
                "/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts",
            ),
            ("POST", "/repos/{owner}/{repo}/actions/runs/{run_id}/cancel"),
            ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/jobs"),
            ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/logs"),
            ("POST", "/user/activitypub/follow"),
        ];

        let mut approval_required = 0;
        for (method, path) in added {
            let endpoint = catalog
                .endpoints
                .iter()
                .find(|endpoint| endpoint.method == method && endpoint.path == path)
                .unwrap_or_else(|| panic!("missing reviewed Forgejo 16 endpoint: {method} {path}"));
            if path == "/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts" && method == "GET" {
                assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
                assert_eq!(
                    endpoint.semantic_operation.as_deref(),
                    Some("list_action_run_artifacts")
                );
            } else if matches!(
                path,
                "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}"
                    | "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip"
            ) && method == "GET"
            {
                assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
                assert_eq!(
                    endpoint.semantic_operation.as_deref(),
                    Some("download_action_artifact")
                );
            } else if path == "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs" && method == "GET"
            {
                assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
                assert_eq!(
                    endpoint.semantic_operation.as_deref(),
                    Some("get_action_job_logs")
                );
            } else if path == "/repos/{owner}/{repo}/actions/runs/{run_id}/jobs" && method == "GET"
            {
                assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
                assert_eq!(
                    endpoint.semantic_operation.as_deref(),
                    Some("list_action_run_jobs")
                );
            } else {
                assert_eq!(endpoint.exposure, EndpointExposure::Disabled);
                assert!(endpoint.semantic_operation.is_none());
            }
            approval_required += usize::from(endpoint.approval_required);
        }
        assert_eq!(approval_required, 7);
    }

    #[test]
    fn collaborator_grants_require_exact_admin_approval_and_only_one_overlay() {
        let registry = OperationRegistry::current();
        let operation = registry
            .operation("grant_repository_collaborator_access")
            .unwrap();
        assert_eq!(operation.scope, "forgejo:org:admin");
        assert_eq!(operation.risk, RiskClass::WriteMutating);
        assert!(operation.approval_required);
        let catalog = ForgejoApiCatalog::current().unwrap();
        for endpoint in catalog
            .endpoints
            .iter()
            .filter(|entry| entry.path.contains("/collaborators"))
        {
            if endpoint.method == "PUT"
                && endpoint.path == "/repos/{owner}/{repo}/collaborators/{collaborator}"
            {
                assert_eq!(
                    endpoint.semantic_operation.as_deref(),
                    Some("grant_repository_collaborator_access")
                );
                assert!(endpoint.approval_required);
            } else {
                assert_eq!(endpoint.exposure, EndpointExposure::Disabled);
            }
        }
    }

    #[test]
    fn unknown_generated_endpoints_are_disabled_until_reviewed() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let semantic = catalog
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.exposure == EndpointExposure::SemanticOverlay)
            .count();
        // 72 reviewed overlays after the merged milestone reads, plus the three
        // milestone write routes added by Milestones B.
        assert_eq!(semantic, 75);
        assert!(
            catalog
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.exposure == EndpointExposure::Disabled)
                .all(|endpoint| endpoint.semantic_operation.is_none())
        );
    }

    #[test]
    fn destructive_and_admin_endpoints_require_approval() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let delete_repo = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "DELETE" && endpoint.path == "/repos/{owner}/{repo}"
            })
            .unwrap();
        assert_eq!(delete_repo.risk, RiskClass::Destructive);
        assert!(delete_repo.approval_required);
        assert_eq!(delete_repo.exposure, EndpointExposure::SemanticOverlay);
        assert_eq!(
            delete_repo.semantic_operation.as_deref(),
            Some("delete_repository")
        );

        assert!(
            catalog
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.target_type == EndpointTargetType::Admin)
                .filter(|endpoint| {
                    !matches!(
                        (endpoint.method.as_str(), endpoint.path.as_str()),
                        ("GET", "/admin/actions/runners")
                            | ("GET", "/admin/actions/runners/registration-token")
                            | ("DELETE", "/admin/actions/runners/{runner_id}")
                    )
                })
                .all(|endpoint| endpoint.approval_required
                    && endpoint.exposure == EndpointExposure::Disabled)
        );

        let admin_runners = catalog
            .endpoints
            .iter()
            .find(|endpoint| endpoint.method == "GET" && endpoint.path == "/admin/actions/runners")
            .unwrap();
        assert_eq!(admin_runners.risk, RiskClass::SiteAdmin);
        assert!(!admin_runners.approval_required);
        assert_eq!(admin_runners.exposure, EndpointExposure::SemanticOverlay);
        assert_eq!(
            admin_runners.semantic_operation.as_deref(),
            Some("list_action_runners")
        );

        let registration_token = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "GET"
                    && endpoint.path == "/orgs/{org}/actions/runners/registration-token"
            })
            .unwrap();
        assert_eq!(registration_token.risk, RiskClass::Secret);
        assert!(!registration_token.approval_required);
        assert_eq!(
            registration_token.semantic_operation.as_deref(),
            Some("get_action_runner_registration_token")
        );

        let delete_runner = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "DELETE"
                    && endpoint.path == "/repos/{owner}/{repo}/actions/runners/{runner_id}"
            })
            .unwrap();
        assert_eq!(delete_runner.risk, RiskClass::Destructive);
        assert!(delete_runner.approval_required);
        assert_eq!(
            delete_runner.semantic_operation.as_deref(),
            Some("delete_action_runner")
        );
    }

    #[test]
    fn ordinary_development_lifecycle_never_requires_second_principal() {
        let registry = OperationRegistry::current();
        for operation in [
            "create_repository_file",
            "update_repository_file",
            "commit_repository_files",
            "create_pull_request",
            "update_pull_request",
            "request_reviewers",
            "delete_branch",
            "create_wiki_page",
            "update_wiki_page",
            "create_release",
            "upload_release_asset",
            "list_action_runners",
            "get_action_runner_registration_token",
        ] {
            assert!(!registry.operation(operation).unwrap().approval_required);
        }
        for operation in [
            "merge_pull_request",
            "update_issue_state",
            "update_repository",
            "update_branch_protection",
            "delete_repository",
            "update_pull_request_branch",
            "delete_action_runner",
        ] {
            assert!(registry.operation(operation).unwrap().approval_required);
        }
    }

    #[test]
    fn runner_list_requires_admin_scope_only_for_admin_targets() {
        let registry = OperationRegistry::current();
        let read = BTreeSet::from([ACTION_RUNNER_READ_SCOPE.to_string()]);
        let admin = BTreeSet::from([ACTION_RUNNER_ADMIN_SCOPE.to_string()]);

        let repository = registry.decide_action_runner_list(false, &read).unwrap();
        assert!(repository.allowed);
        assert_eq!(repository.required_scope, ACTION_RUNNER_READ_SCOPE);
        assert!(!repository.approval_required);

        let organization = registry.decide_action_runner_list(false, &read).unwrap();
        assert!(organization.allowed);
        assert_eq!(organization.required_scope, ACTION_RUNNER_READ_SCOPE);
        assert!(
            !registry
                .decide_action_runner_list(false, &admin)
                .unwrap()
                .allowed
        );

        let admin_target = registry.decide_action_runner_list(true, &read).unwrap();
        assert!(!admin_target.allowed);
        assert_eq!(admin_target.required_scope, ACTION_RUNNER_ADMIN_SCOPE);

        assert!(
            registry
                .decide_action_runner_list(true, &admin)
                .unwrap()
                .allowed
        );

        let delete = registry.operation("delete_action_runner").unwrap();
        assert_eq!(delete.scope, ACTION_RUNNER_ADMIN_SCOPE);
        assert_eq!(delete.risk, RiskClass::Destructive);
        assert!(delete.approval_required);

        let token = registry
            .operation("get_action_runner_registration_token")
            .unwrap();
        assert_eq!(token.scope, ACTION_RUNNER_ADMIN_SCOPE);
        assert_eq!(token.risk, RiskClass::Secret);
        assert!(!token.approval_required);
    }

    #[test]
    fn branch_protection_changes_only_use_the_explicit_approval_gated_operation() {
        assert_eq!(
            semantic_operation("PATCH", "/repos/{owner}/{repo}/branch_protections/{name}"),
            Some("update_branch_protection")
        );
        let registry = OperationRegistry::current();
        let operation = registry.operation("update_branch_protection").unwrap();
        assert_eq!(operation.scope, "forgejo:org:admin");
        assert!(operation.approval_required);
        let catalog = ForgejoApiCatalog::current().unwrap();
        let endpoint = catalog
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.method == "PATCH"
                    && endpoint.path == "/repos/{owner}/{repo}/branch_protections/{name}"
            })
            .expect("the branch-protection PATCH endpoint is catalogued");
        assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
    }

    #[test]
    fn semantic_overlay_matches_current_registry_operations() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let registry = OperationRegistry::current();
        for endpoint in catalog
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.exposure == EndpointExposure::SemanticOverlay)
        {
            let operation = endpoint.semantic_operation.as_deref().unwrap();
            assert!(
                registry.operation(operation).is_ok(),
                "{operation} must be a registered policy operation"
            );
            for additional in &endpoint.additional_semantic_operations {
                assert!(
                    registry.operation(additional).is_ok(),
                    "{additional} must be a registered policy operation"
                );
            }
        }
    }

    #[test]
    fn webhook_reads_require_the_dedicated_scope_and_keep_other_hook_routes_disabled() {
        let registry = OperationRegistry::current();
        for name in ["list_webhooks", "get_webhook"] {
            let operation = registry.operation(name).unwrap();
            assert_eq!(operation.scope, WEBHOOK_READ_SCOPE);
            assert_eq!(operation.risk, RiskClass::Secret);
            assert!(!operation.approval_required);
            let decision = registry
                .decide(
                    name,
                    &BTreeSet::from([
                        "forgejo:repo:read".to_string(),
                        "forgejo:repo:write".to_string(),
                        "forgejo:org:admin".to_string(),
                        "forgejo:approval:grant".to_string(),
                    ]),
                )
                .unwrap();
            assert!(
                !decision.allowed,
                "{name} must not accept repository scopes"
            );
            assert_eq!(decision.required_scope, WEBHOOK_READ_SCOPE);
        }

        let catalog = ForgejoApiCatalog::current().unwrap();
        for (method, path, operation) in [
            ("GET", "/repos/{owner}/{repo}/hooks", "list_webhooks"),
            ("GET", "/repos/{owner}/{repo}/hooks/{id}", "get_webhook"),
            ("GET", "/orgs/{org}/hooks", "list_webhooks"),
            ("GET", "/orgs/{org}/hooks/{id}", "get_webhook"),
        ] {
            let endpoint = catalog
                .endpoints
                .iter()
                .find(|endpoint| endpoint.method == method && endpoint.path == path)
                .unwrap();
            assert_eq!(endpoint.risk, RiskClass::Secret);
            assert!(!endpoint.approval_required);
            assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
            assert_eq!(endpoint.semantic_operation.as_deref(), Some(operation));
        }

        for (method, path, operation, risk, approval) in [
            (
                "POST",
                "/repos/{owner}/{repo}/hooks",
                "create_webhook",
                RiskClass::WriteMutating,
                true,
            ),
            (
                "PATCH",
                "/repos/{owner}/{repo}/hooks/{id}",
                "update_webhook",
                RiskClass::WriteMutating,
                true,
            ),
            (
                "DELETE",
                "/repos/{owner}/{repo}/hooks/{id}",
                "delete_webhook",
                RiskClass::Destructive,
                true,
            ),
            (
                "POST",
                "/repos/{owner}/{repo}/hooks/{id}/tests",
                "test_webhook",
                RiskClass::NetworkEgress,
                false,
            ),
            (
                "POST",
                "/orgs/{org}/hooks",
                "create_webhook",
                RiskClass::WriteMutating,
                true,
            ),
            (
                "PATCH",
                "/orgs/{org}/hooks/{id}",
                "update_webhook",
                RiskClass::WriteMutating,
                true,
            ),
            (
                "DELETE",
                "/orgs/{org}/hooks/{id}",
                "delete_webhook",
                RiskClass::Destructive,
                true,
            ),
        ] {
            let endpoint = catalog
                .endpoints
                .iter()
                .find(|endpoint| endpoint.method == method && endpoint.path == path)
                .unwrap();
            assert_eq!(endpoint.exposure, EndpointExposure::SemanticOverlay);
            assert_eq!(endpoint.semantic_operation.as_deref(), Some(operation));
            assert_eq!(endpoint.risk, risk);
            assert_eq!(endpoint.approval_required, approval);
        }

        for (method, path) in [
            ("GET", "/user/hooks"),
            ("GET", "/admin/hooks"),
            ("GET", "/repos/{owner}/{repo}/hooks/git"),
            ("PATCH", "/repos/{owner}/{repo}/hooks/git/{id}"),
        ] {
            let endpoint = catalog
                .endpoints
                .iter()
                .find(|endpoint| endpoint.method == method && endpoint.path == path)
                .unwrap();
            assert_eq!(endpoint.exposure, EndpointExposure::Disabled);
            assert!(endpoint.semantic_operation.is_none());
        }
    }

    #[test]
    fn webhook_writes_require_the_dedicated_write_scope_and_approval() {
        let registry = OperationRegistry::current();
        for (name, risk, approval) in [
            ("create_webhook", RiskClass::WriteMutating, true),
            ("update_webhook", RiskClass::WriteMutating, true),
            ("delete_webhook", RiskClass::Destructive, true),
            ("test_webhook", RiskClass::NetworkEgress, false),
        ] {
            let operation = registry.operation(name).unwrap();
            assert_eq!(operation.scope, WEBHOOK_WRITE_SCOPE);
            assert_eq!(operation.risk, risk);
            assert_eq!(operation.approval_required, approval);
            let decision = registry
                .decide(
                    name,
                    &BTreeSet::from([
                        "forgejo:repo:read".to_string(),
                        "forgejo:repo:write".to_string(),
                        "forgejo:org:admin".to_string(),
                        "forgejo:approval:grant".to_string(),
                        WEBHOOK_READ_SCOPE.to_string(),
                    ]),
                )
                .unwrap();
            assert!(!decision.allowed, "{name} must not accept other scopes");
            assert_eq!(decision.required_scope, WEBHOOK_WRITE_SCOPE);
            assert!(
                registry
                    .decide(name, &BTreeSet::from([WEBHOOK_WRITE_SCOPE.to_string()]))
                    .unwrap()
                    .allowed
            );
        }
        assert!(
            registry
                .decide(
                    "create_webhook",
                    &BTreeSet::from([WEBHOOK_WRITE_SCOPE.to_string()])
                )
                .unwrap()
                .approval_required
        );
    }

    #[test]
    fn forgejo_17_contract_covers_every_existing_semantic_operation() {
        let catalog = ForgejoApiCatalog::current().unwrap();
        let actual = catalog
            .endpoints
            .iter()
            .flat_map(|endpoint| {
                endpoint
                    .semantic_operation
                    .iter()
                    .chain(endpoint.additional_semantic_operations.iter())
                    .map(String::as_str)
            })
            .collect::<BTreeSet<_>>();
        let expected = BTreeSet::from([
            "grant_repository_collaborator_access",
            "create_organization_team",
            "commit_repository_files",
            "create_branch",
            "create_issue",
            "create_issue_comment",
            "create_repository_milestone",
            "create_pull_request",
            "create_release",
            "create_repository_file",
            "create_webhook",
            "create_wiki_page",
            "delete_branch",
            "delete_action_runner",
            "delete_repository",
            "delete_repository_milestone",
            "delete_webhook",
            "download_action_artifact",
            "dispatch_workflow",
            "rerun_action_run",
            "rerun_failed_action_job",
            "get_action_runner_registration_token",
            "get_pull_request_diff",
            "get_repository_file",
            "get_repository_milestone",
            "get_branch_status",
            "get_wiki_page",
            "get_webhook",
            "list_notifications",
            "list_action_run_artifacts",
            "list_action_runs",
            "list_action_runners",
            "list_action_run_jobs",
            "get_action_job_logs",
            "list_pull_request_reviews",
            "list_pull_requests",
            "list_releases",
            "list_repository_issues",
            "list_repository_milestones",
            "list_issue_comments",
            "list_repository_branches",
            "list_repository_assignees",
            "list_repository_metadata",
            "list_webhooks",
            "list_wiki_pages",
            "merge_pull_request",
            "request_reviewers",
            "submit_pull_request_review",
            "test_webhook",
            "update_pull_request",
            "update_pull_request_branch",
            "update_issue_state",
            "update_issue_milestone",
            "update_repository_milestone",
            "update_branch_protection",
            "update_repository",
            "update_repository_file",
            "update_webhook",
            "update_wiki_page",
            "upload_release_asset",
        ]);

        assert_eq!(actual, expected);
    }

    #[test]
    fn forgejo_17_preserves_16_semantic_routes_and_keeps_other_additions_disabled() {
        fn collect_refs(value: &serde_json::Value, refs: &mut BTreeSet<String>) {
            match value {
                serde_json::Value::Object(fields) => {
                    for (name, value) in fields {
                        if name == "$ref" {
                            refs.insert(value.as_str().unwrap().to_string());
                        } else {
                            collect_refs(value, refs);
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    for item in items {
                        collect_refs(item, refs);
                    }
                }
                _ => {}
            }
        }
        let old: serde_json::Value = serde_json::from_str(include_str!(
            "../vendor/forgejo-api/forgejo-16.0.0-swagger.v1.json"
        ))
        .unwrap();
        let new: serde_json::Value = serde_json::from_str(FORGEJO_API_SPEC_JSON).unwrap();
        let old_paths = old["paths"].as_object().unwrap();
        let mut refs = BTreeSet::new();
        for (path, item) in old_paths {
            for (method, operation) in item.as_object().unwrap() {
                if !is_http_method(method)
                    || semantic_operation(&method.to_uppercase(), path).is_none()
                {
                    continue;
                }
                let successor = &new["paths"][path][method];
                collect_refs(operation, &mut refs);
                assert_eq!(
                    successor["operationId"], operation["operationId"],
                    "{method} {path}"
                );
                for parameter in operation["parameters"].as_array().into_iter().flatten() {
                    let next = successor["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|next| {
                            next["name"] == parameter["name"] && next["in"] == parameter["in"]
                        })
                        .unwrap();
                    for field in ["type", "format", "required", "schema"] {
                        assert_eq!(next[field], parameter[field], "{method} {path}: {field}");
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        while let Some(reference) = refs.difference(&seen).next().cloned() {
            seen.insert(reference.clone());
            let pointer = reference.strip_prefix('#').unwrap();
            let prior = old.pointer(pointer).unwrap();
            let successor = new.pointer(pointer).unwrap();
            collect_refs(prior, &mut refs);
            for (name, property) in prior["properties"].as_object().into_iter().flatten() {
                let next = successor["properties"].get(name).unwrap();
                for field in ["type", "format", "$ref", "items"] {
                    assert_eq!(next[field], property[field], "{reference}.{name}: {field}");
                }
            }
        }
        // The reviewed webhook reads add the `Hook` schema graph and the
        // reviewed webhook writes add the create and edit option schemas to the
        // 16.0.0-to-17.0.1 comparison; the merged repository-milestone reads add
        // the `Milestone` and `MilestoneList` graphs, and the milestone writes
        // add `CreateMilestoneOption` and `EditMilestoneOption`. Every
        // referenced field is checked above.
        assert_eq!(seen.len(), 139);
        let catalog = ForgejoApiCatalog::current().unwrap();
        let mut added = 0;
        for endpoint in &catalog.endpoints {
            if old_paths
                .get(&endpoint.path)
                .and_then(|item| item.get(endpoint.method.to_lowercase()))
                .is_some()
            {
                continue;
            }
            added += 1;
            assert_eq!(
                endpoint.exposure,
                if matches!(
                    endpoint.operation_id.as_deref(),
                    Some("RerunActionRun" | "orgCreateTeam" | "repoRerunActionJob")
                ) {
                    EndpointExposure::SemanticOverlay
                } else {
                    EndpointExposure::Disabled
                }
            );
        }
        assert_eq!(added, 6);
    }
}
