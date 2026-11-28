// SPDX-License-Identifier: AGPL-3.0-or-later

use anyhow::{Context, ensure};
use approval::{ApprovalCheck, ApprovalError, ApprovalStore, ApprovalValidation};
use audit::{AuditDecision, AuditEvent, CallPath, JsonlAuditSink, PrincipalType, now_epoch_ms};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use base64::Engine;
use clap::Parser;
use content_staging::{ContentStagingError, ContentStagingStore};
use forgejo::{
    ActionLogError, ActionLogLimits, ActionLogRequest, ActionRunJobsRequest, BranchTarget,
    CreateBranchOptions, CreateIssueOptions, CreateMilestoneOptions, CreateOrganizationTeamOptions,
    CreatePullRequestOptions, CreateReleaseOptions, DeleteActionRunnerOptions,
    DeleteMilestoneOptions, ForgejoClient, ForgejoError, GrantRepositoryCollaboratorAccessOptions,
    MergePullRequestOptions, MilestoneTarget, NumberedTarget, PageRequest, PullRequestReadback,
    REQUIRED_FORGEJO_VERSION, REVIEWER_SELECTION_RULE, RepositoryFileTarget,
    RepositoryFileWriteOptions, RepositoryMetadata, RepositoryTarget, RequestReviewersOptions,
    RunnerScopeTarget, UpdateBranchProtectionOptions, UpdateIssueMilestoneOptions,
    UpdateIssueStateOptions, UpdateMilestoneOptions, UpdatePullRequestBranchOptions,
    UpdatePullRequestOptions, UpdateRepositoryOptions, UploadReleaseAssetOptions,
    WebhookHookOptions, WebhookTarget, WikiPageOptions, blocking_required_contexts_for_checks,
};
use identity::JwtValidator;
use lifecycle::{ServiceLifecycle, ShutdownOutcome, serve_gateway};
use operation_receipt::{
    OperationLease, OperationReceipt, OperationReceiptStore, ReceiptError, ReceiptEvidence,
    ReceiptPrincipal, ReceiptReadback, ReceiptStatus,
};
use policy::OperationRegistry;
use pr_queue::{AdmissionAttempt, AdmissionReceipt, PrQueueStore, QueueError, QueueLease};
use principal::{DelegatedHeader, PrincipalMapper, PrincipalMapping, TrustedHeaderConfig};
use serde::de::Deserializer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{info, warn};
use uuid::Uuid;

static AUDIT_SINK: OnceLock<JsonlAuditSink> = OnceLock::new();

const MODERN_MCP_PROTOCOL_VERSION: &str = "2026-07-28";
const LEGACY_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MCP_DISCOVERY_TTL_MS: u64 = 300_000;
const MAX_TRACE_METADATA_BYTES: usize = 8_192;
/// Issues one pull-request body may require a state read for.
const MAX_CLOSE_KEYWORD_ISSUE_READS: usize = 32;

mod action_rerun_route;
mod approval;
mod close_keyword;
mod commit_manifest;
mod content_staging;
mod forgejo;
mod hex;
mod lifecycle;
mod operation_receipt;
#[cfg(test)]
mod operation_receipt_tests;
mod pr_queue;
#[cfg(test)]
mod pr_queue_tests;
mod principal;
mod rate_limit;
#[cfg(test)]
mod reqwest_tls_tests;
mod runner_tokens;
#[cfg(test)]
mod shutdown_tests;
mod webhook_write;
mod workflow_dispatch_route;

use rate_limit::{AgentRateLimiter, RateLimitDecision};
use runner_tokens::RunnerTokenStore;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, env = "FORGEJO_MCPD_ISSUER")]
    issuer: String,
    #[arg(long, env = "FORGEJO_MCPD_DISCOVERY_URL")]
    discovery_url: Option<String>,
    #[arg(long, env = "FORGEJO_MCPD_AUDIENCE")]
    audience: String,
    #[arg(long, env = "FORGEJO_MCPD_RESOURCE")]
    resource: String,
    #[arg(long, env = "FORGEJO_MCPD_BIND", default_value = "127.0.0.1:7080")]
    bind: SocketAddr,
    #[arg(long, env = "FORGEJO_MCPD_PRINCIPAL_MAP")]
    principal_map: Option<PathBuf>,
    #[arg(long, env = "FORGEJO_MCPD_FORGEJO_URL")]
    forgejo_url: Option<String>,
    #[arg(
        long,
        env = "FORGEJO_MCPD_FORGEJO_CONNECT_TIMEOUT_SECONDS",
        default_value_t = ForgejoClient::default_connect_timeout_seconds()
    )]
    forgejo_connect_timeout_seconds: u64,
    #[arg(
        long,
        env = "FORGEJO_MCPD_FORGEJO_REQUEST_TIMEOUT_SECONDS",
        default_value_t = ForgejoClient::default_request_timeout_seconds()
    )]
    forgejo_request_timeout_seconds: u64,
    /// Enable only after the Forgejo diffpatch adapter enforces exact SHA CAS.
    #[arg(
        long,
        env = "FORGEJO_MCPD_STRICT_DIFFPATCH_CAS",
        default_value_t = false
    )]
    strict_diffpatch_cas: bool,
    #[arg(long, env = "FORGEJO_MCPD_MODE_PATCH_BYTES", default_value_t = 96 * 1024 * 1024)]
    mode_patch_bytes: usize,
    #[arg(long, env = "FORGEJO_MCPD_COMMIT_FILES", default_value_t = content_staging::DEFAULT_COMMIT_FILES)]
    commit_files: usize,
    #[arg(long, env = "FORGEJO_MCPD_COMMIT_SOURCE_BYTES", default_value_t = content_staging::DEFAULT_COMMIT_SOURCE_BYTES)]
    commit_source_bytes: usize,
    #[arg(long, alias = "ssl", env = "FORGEJO_MCPD_TLS", default_value_t = false)]
    tls: bool,
    #[arg(
        long,
        env = "FORGEJO_MCPD_TRUSTED_USER_HEADER",
        default_value = "X-WEBAUTH-USER"
    )]
    trusted_user_header: String,
    #[arg(long, env = "FORGEJO_MCPD_TRUSTED_EMAIL_HEADER")]
    trusted_email_header: Option<String>,
    #[arg(long, env = "FORGEJO_MCPD_TRUSTED_FULL_NAME_HEADER")]
    trusted_full_name_header: Option<String>,
    #[arg(long, env = "FORGEJO_MCPD_MAX_PAGE_LIMIT", default_value_t = 50)]
    max_page_limit: u32,
    #[arg(long, env = "FORGEJO_MCPD_MAX_DIFF_BYTES", default_value_t = 65_536)]
    max_diff_bytes: usize,
    #[arg(
        long,
        env = "FORGEJO_MCPD_MAX_PR_DIAGNOSTIC_INPUT_BYTES",
        default_value_t = 262_144
    )]
    max_pr_diagnostic_input_bytes: usize,
    #[arg(
        long,
        env = "FORGEJO_MCPD_MAX_ARTIFACT_BYTES",
        default_value_t = 2_147_483_648
    )]
    max_artifact_bytes: u64,
    #[arg(
        long,
        env = "FORGEJO_MCPD_MAX_ACTION_LOG_INPUT_BYTES",
        default_value_t = 8_388_608
    )]
    max_action_log_input_bytes: usize,
    #[arg(
        long,
        env = "FORGEJO_MCPD_MAX_ACTION_LOG_OUTPUT_BYTES",
        default_value_t = 65_536
    )]
    max_action_log_output_bytes: usize,
    #[arg(
        long,
        env = "FORGEJO_MCPD_MAX_REQUEST_BYTES",
        default_value_t = 2_097_152
    )]
    max_request_bytes: usize,
    #[arg(
        long,
        env = "FORGEJO_MCPD_ACTION_LOG_TIMEOUT_SECONDS",
        default_value_t = 30
    )]
    action_log_timeout_seconds: u64,
    #[arg(long, env = "FORGEJO_MCPD_APPROVAL_STORE")]
    approval_store: Option<PathBuf>,
    #[arg(long, env = "FORGEJO_MCPD_AUDIT_LOG")]
    audit_log: Option<PathBuf>,
    #[arg(
        long,
        env = "FORGEJO_MCPD_APPROVAL_TTL_SECONDS",
        default_value_t = ApprovalStore::default_ttl_seconds()
    )]
    approval_ttl_seconds: u64,
    /// Require one atomic per-pull-request merge reservation, admitted only
    /// after the ordered pre-merge checks. Deployment-owned: an unconfigured
    /// gateway keeps the pre-reservation approval behavior.
    #[arg(long, env = "FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION")]
    require_merge_reservation: bool,
    /// Admit a merge from an existing independent `APPROVED` review at the exact
    /// head plus non-blocking required checks in the same call. The approval
    /// record is attributed to the independent reviewer, never to the executor,
    /// so the approver/executor separation is preserved without waking a
    /// separate approver session per merge. Requires the governed merge
    /// reservation and an approval store.
    #[arg(long, env = "FORGEJO_MCPD_STANDING_MERGE_APPROVAL")]
    standing_merge_approval: bool,
    #[arg(long, env = "FORGEJO_MCPD_CONTENT_STAGING_DIR")]
    content_staging_dir: Option<PathBuf>,
    #[arg(long, env = "FORGEJO_MCPD_RUNNER_TOKEN_DIR")]
    runner_token_dir: Option<PathBuf>,
    #[arg(
        long,
        env = "FORGEJO_MCPD_RUNNER_TOKEN_TTL_SECONDS",
        default_value_t = runner_tokens::DEFAULT_RUNNER_TOKEN_TTL_SECONDS
    )]
    runner_token_ttl_seconds: u64,
    #[arg(long, env = "FORGEJO_MCPD_PR_QUEUE_DIR")]
    pr_queue_dir: Option<PathBuf>,
    #[arg(long, env = "FORGEJO_MCPD_PR_QUEUE_LIMITS", value_delimiter = ',')]
    pr_queue_limit: Vec<String>,
    /// Durable directory for gateway-owned operation receipts. When unset the
    /// receipt provider is disabled and every receipt-bearing call fails
    /// closed rather than executing without durable evidence.
    #[arg(long, env = "FORGEJO_MCPD_OPERATION_RECEIPT_DIR")]
    operation_receipt_dir: Option<PathBuf>,
    /// Identity this gateway records as the authoritative observer of a
    /// terminal operation receipt. It is deployment-owned and never a caller
    /// argument.
    #[arg(
        long,
        env = "FORGEJO_MCPD_OPERATION_OBSERVER_ID",
        default_value = "forgejo-mcpd-gateway"
    )]
    operation_observer_id: String,
    /// Maximum seconds after SIGTERM to drain accepted handlers and detached
    /// operations to durable outcomes. Keep this below the service manager's
    /// stop timeout. On expiry the process exits non-zero and any dispatched
    /// receipt stays ambiguous for restart reconciliation.
    #[arg(
        long,
        env = "FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS",
        default_value_t = 75
    )]
    shutdown_drain_timeout_seconds: u64,
    #[arg(
        long,
        env = "FORGEJO_MCPD_AGENT_RATE_LIMIT_REQUESTS",
        default_value_t = 600
    )]
    agent_rate_limit_requests: u32,
    #[arg(
        long,
        env = "FORGEJO_MCPD_AGENT_RATE_LIMIT_WINDOW_SECONDS",
        default_value_t = 60
    )]
    agent_rate_limit_window_seconds: u64,
    #[arg(
        long,
        env = "FORGEJO_MCPD_AGENT_RATE_LIMIT_MAX_AGENTS",
        default_value_t = 10_000
    )]
    agent_rate_limit_max_agents: usize,
    /// Deployment-owned webhook destination allowlist. Entries are `host`,
    /// `host:port`, or `[ipv6]:port`; there is no default entry, so an
    /// unconfigured gateway accepts no webhook destination at all.
    #[arg(
        long,
        env = "FORGEJO_MCPD_WEBHOOK_URL_ALLOWLIST",
        value_delimiter = ','
    )]
    webhook_url_allowlist: Vec<String>,
    /// Directory for `file:` webhook secret and authorization-header
    /// references. `env:` references do not need it.
    #[arg(long, env = "FORGEJO_MCPD_WEBHOOK_SECRET_DIR")]
    webhook_secret_dir: Option<PathBuf>,
    #[arg(
        long,
        env = "FORGEJO_MCPD_WEBHOOK_TEST_LIMIT_REQUESTS",
        default_value_t = 3
    )]
    webhook_test_limit_requests: u32,
    #[arg(
        long,
        env = "FORGEJO_MCPD_WEBHOOK_TEST_LIMIT_WINDOW_SECONDS",
        default_value_t = 60
    )]
    webhook_test_limit_window_seconds: u64,
    /// OAuth client IDs that identify the model-facing wrapper, so a call that
    /// arrives through it is recorded as `call_path: wrapper` even before the
    /// wrapper sends `X-Punch-Call-Path`. Entries are exact Keycloak client IDs
    /// (`azp`/`client_id`), or one prefix followed by a trailing `*`. There is
    /// no default entry. This is attribution only and never authorizes
    /// anything.
    #[arg(
        long,
        env = "FORGEJO_MCPD_WRAPPER_OAUTH_CLIENTS",
        value_delimiter = ','
    )]
    wrapper_oauth_clients: Vec<String>,
}

#[derive(Clone)]
struct AppState {
    validator: Arc<JwtValidator>,
    registry: OperationRegistry,
    issuer: String,
    resource: String,
    principal_mapper: Option<Arc<PrincipalMapper>>,
    forgejo: Option<ForgejoClient>,
    forgejo_server_version: Option<String>,
    trusted_headers: TrustedHeaderConfig,
    max_page_limit: u32,
    max_diff_bytes: usize,
    max_artifact_bytes: u64,
    action_log_limits: ActionLogLimits,
    action_audit_recorder: ArtifactAuditRecorder,
    max_pr_diagnostic_input_bytes: usize,
    approval_store: Option<ApprovalStore>,
    require_merge_reservation: bool,
    standing_merge_approval: bool,
    content_staging_store: Option<ContentStagingStore>,
    runner_token_store: Option<RunnerTokenStore>,
    pr_queue: PrQueueStore,
    operation_receipts: OperationReceiptStore,
    lifecycle: ServiceLifecycle,
    shutdown_drain_timeout_seconds: u64,
    agent_rate_limiter: AgentRateLimiter,
    webhook_write: webhook_write::WebhookWriteConfig,
    /// Authenticated OAuth client IDs that name the model-facing wrapper,
    /// normalized at startup. Used for `call_path` attribution only.
    wrapper_oauth_clients: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Health {
    service: &'static str,
    status: &'static str,
    version: &'static str,
    build_commit: Option<&'static str>,
    build_tree: Option<&'static str>,
    operation_receipts: &'static str,
    shutdown_drain_timeout_seconds: u64,
    required_forgejo_version: &'static str,
    verified_forgejo_version: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<&'static str>,
    resource_signing_alg_values_supported: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct Capabilities {
    /// Availability is checked against the backend, never inferred from its version.
    structured_commit_modes: &'static str,
    operations: Vec<policy::Operation>,
    disabled_but_planned: Vec<PlannedOperation>,
}

#[derive(Debug, Serialize)]
struct PlannedOperation {
    name: &'static str,
    scope: &'static str,
    risk: &'static str,
    approval_required: bool,
    reason: &'static str,
}

#[derive(Debug, Clone, Deserialize)]
struct McpProbeRequest {
    #[serde(default = "default_operation")]
    operation: String,
    #[serde(default)]
    requested_operation: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_body")]
    body: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
    /// Exact broker lease and stable operation identity for the durable
    /// gateway receipt. It is never accepted from a model-visible JSON field:
    /// the maintained governance layer injects it through the
    /// `X-Punch-Operation-Lease` HTTP header after real admission, and the
    /// gateway refuses the operation unless it can persist the receipt before
    /// dispatch.
    #[serde(skip)]
    operation_lease: Option<OperationLease>,
    /// The sanctioned path this request arrived on, established once at the
    /// HTTP boundary from the `X-Punch-Call-Path` header and the authenticated
    /// OAuth client. Like `operation_lease` it is never accepted from a
    /// model-visible JSON field: the body is not authoritative for attribution,
    /// and a `call_path` body key remains an unknown field. It is recorded,
    /// never enforced.
    #[serde(skip)]
    call_path: CallPath,
    /// Explicit justification required to take over an active merge reservation
    /// for the same pull request. It is recorded on the approval record and is
    /// never part of the approved operation body.
    #[serde(default)]
    takeover_reason: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

const OPERATION_LEASE_HEADER: &str = "x-punch-operation-lease";
const MAX_OPERATION_LEASE_HEADER_BYTES: usize = 4_096;

fn operation_lease_from_headers(headers: &HeaderMap) -> Result<Option<OperationLease>, String> {
    let Some(value) = headers.get(OPERATION_LEASE_HEADER) else {
        return Ok(None);
    };
    let raw = value
        .to_str()
        .map_err(|_| "X-Punch-Operation-Lease must be valid ASCII".to_string())?;
    if raw.len() > MAX_OPERATION_LEASE_HEADER_BYTES {
        return Err("X-Punch-Operation-Lease is too large".to_string());
    }
    let lease: OperationLease = serde_json::from_str(raw)
        .map_err(|err| format!("invalid X-Punch-Operation-Lease: {err}"))?;
    lease
        .validate()
        .map_err(|err| format!("invalid X-Punch-Operation-Lease: {err}"))?;
    Ok(Some(lease))
}

fn operation_lease_model_argument_error() -> &'static str {
    "operation_lease is not a model argument; maintained governance injects X-Punch-Operation-Lease after real admission"
}

/// Request-path attribution header set by the model-facing wrapper.
const CALL_PATH_HEADER: &str = "x-punch-call-path";

const MAX_WRAPPER_OAUTH_CLIENTS: usize = 32;
const MAX_WRAPPER_OAUTH_CLIENT_BYTES: usize = 128;

/// Normalize the configured wrapper OAuth clients. An entry is an exact
/// Keycloak client ID, or one prefix followed by a trailing `*`. The setting is
/// bounded and rejects a bare `*`, which would classify every caller as the
/// wrapper and make the attribution meaningless.
fn validate_wrapper_oauth_clients(clients: &[String]) -> anyhow::Result<Vec<String>> {
    ensure!(
        clients.len() <= MAX_WRAPPER_OAUTH_CLIENTS,
        "--wrapper-oauth-clients accepts at most {MAX_WRAPPER_OAUTH_CLIENTS} entries"
    );
    let mut normalized = Vec::with_capacity(clients.len());
    for client in clients {
        let value = client.trim().to_ascii_lowercase();
        ensure!(
            !value.is_empty(),
            "--wrapper-oauth-clients entries must not be empty"
        );
        ensure!(
            value.len() <= MAX_WRAPPER_OAUTH_CLIENT_BYTES,
            "--wrapper-oauth-clients entries must be at most {MAX_WRAPPER_OAUTH_CLIENT_BYTES} bytes"
        );
        ensure!(
            value != "*",
            "--wrapper-oauth-clients must not be a bare '*'"
        );
        ensure!(
            value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '*')),
            "--wrapper-oauth-clients entries may contain only ASCII letters, digits, '-', '_', '.', ':' and a trailing '*'"
        );
        ensure!(
            !value.trim_end_matches('*').contains('*'),
            "--wrapper-oauth-clients '*' is only allowed as the last character"
        );
        normalized.push(value);
    }
    Ok(normalized)
}

/// An explicit `X-Punch-Call-Path` value, when the caller declared one.
/// Anything other than `wrapper` or `direct` is ignored rather than treated as
/// a refusal: attribution never changes whether a call is allowed.
fn explicit_call_path(headers: &HeaderMap) -> Option<CallPath> {
    let value = headers
        .get(CALL_PATH_HEADER)
        .and_then(|value| value.to_str().ok())?
        .trim();
    if value.eq_ignore_ascii_case("wrapper") {
        Some(CallPath::Wrapper)
    } else if value.eq_ignore_ascii_case("direct") {
        Some(CallPath::Direct)
    } else {
        None
    }
}

fn wrapper_client_matches(oauth_client: &str, wrapper_clients: &[String]) -> bool {
    let oauth_client = oauth_client.trim();
    if oauth_client.is_empty() {
        return false;
    }
    wrapper_clients
        .iter()
        .any(|entry| match entry.strip_suffix('*') {
            Some(prefix) => oauth_client
                .get(..prefix.len())
                .is_some_and(|value| value.eq_ignore_ascii_case(prefix)),
            None => oauth_client.eq_ignore_ascii_case(entry),
        })
}

/// Resolve the recorded call path, in this order: an explicit header, then the
/// authenticated OAuth client that identifies the model-facing wrapper, then
/// `direct`. The client comes from the validated token, so the wrapper is
/// recognized even before it sends the header. The result is recorded for
/// attribution and is never read by an allow or deny decision.
fn resolve_call_path(
    headers: &HeaderMap,
    oauth_client: Option<&str>,
    wrapper_clients: &[String],
) -> CallPath {
    if let Some(explicit) = explicit_call_path(headers) {
        return explicit;
    }
    match oauth_client {
        Some(client) if wrapper_client_matches(client, wrapper_clients) => CallPath::Wrapper,
        _ => CallPath::Direct,
    }
}

fn canonical_json_string(value: serde_json::Value) -> Result<String, serde_json::Error> {
    serde_json::to_string(&value)
}

fn deserialize_optional_body<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<serde_json::Value>::deserialize(deserializer)?
        .map(|value| match value {
            serde_json::Value::String(value) => Ok(value),
            value => canonical_json_string(value).map_err(serde::de::Error::custom),
        })
        .transpose()
}

#[derive(Debug, Serialize)]
struct McpResponse {
    request_id: Uuid,
    subject: String,
    oauth_client: Option<String>,
    preferred_username: Option<String>,
    forgejo_login: Option<String>,
    /// Attribution only: `wrapper` when the request arrived through the
    /// model-facing wrapper, otherwise `direct`. It never changes the decision
    /// or the authority of the call.
    call_path: CallPath,
    forgejo_user_id: Option<i64>,
    trusted_delegation_headers: Vec<DelegatedHeader>,
    operation: String,
    allowed: bool,
    reason: String,
    required_scope: String,
    approval_required: bool,
    target: Option<String>,
    repository: Option<RepositoryMetadata>,
    result: Option<serde_json::Value>,
    limit: Option<u32>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<serde_json::Value>,
    method: String,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

#[derive(Debug, PartialEq, Eq)]
struct ModernProtocolError {
    code: i64,
    message: String,
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ToolsCallParams {
    name: String,
    #[serde(default)]
    arguments: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone)]
struct ForgejoAccess {
    mapping: PrincipalMapping,
    forgejo: ForgejoClient,
    token: String,
}

fn default_operation() -> String {
    "gateway_probe".to_string()
}

fn content_staging_store_from_args(
    content_staging_dir: Option<&PathBuf>,
    approval_store: Option<&PathBuf>,
) -> Option<ContentStagingStore> {
    if let Some(path) = content_staging_dir {
        return Some(ContentStagingStore::new(path.clone()));
    }
    approval_store.and_then(|approval_path| {
        approval_path
            .parent()
            .map(|parent| ContentStagingStore::new(parent.join("content-staging")))
    })
}

fn runner_token_store_from_args(
    runner_token_dir: Option<&PathBuf>,
    approval_store: Option<&PathBuf>,
    ttl_seconds: u64,
) -> Option<RunnerTokenStore> {
    if let Some(path) = runner_token_dir {
        return Some(RunnerTokenStore::new(path.clone(), ttl_seconds));
    }
    approval_store.and_then(|approval_path| {
        approval_path
            .parent()
            .map(|parent| RunnerTokenStore::new(parent.join("runner-tokens"), ttl_seconds))
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let pr_queue = PrQueueStore::new(args.pr_queue_dir.clone(), &args.pr_queue_limit)
        .context("failed to configure PR queue admission")?;
    if let Some(path) = args.audit_log.as_ref() {
        let sink = JsonlAuditSink::open(path)
            .with_context(|| format!("failed to open audit log {}", path.display()))?;
        AUDIT_SINK
            .set(sink)
            .map_err(|_| anyhow::anyhow!("audit log was already configured"))?;
    }
    validate_tls_urls(args.tls, &args.resource, args.forgejo_url.as_deref())?;
    validate_rate_limit_config(
        args.agent_rate_limit_requests,
        args.agent_rate_limit_window_seconds,
        args.agent_rate_limit_max_agents,
    )?;
    validate_forgejo_timeout_config(
        args.forgejo_connect_timeout_seconds,
        args.forgejo_request_timeout_seconds,
    )?;
    validate_artifact_config(args.max_artifact_bytes)?;
    ensure!(
        (1..=3_600).contains(&args.shutdown_drain_timeout_seconds),
        "--shutdown-drain-timeout-seconds must be between 1 and 3600"
    );
    let action_log_limits = ActionLogLimits {
        input_bytes: args.max_action_log_input_bytes,
        output_bytes: args.max_action_log_output_bytes,
        max_jobs: args.max_page_limit as usize,
        timeout: Duration::from_secs(args.action_log_timeout_seconds),
    };
    ensure!(
        action_log_limits.validate(),
        "Actions diagnostic limits must be positive and output bytes must not exceed input bytes"
    );
    ensure!(
        args.max_pr_diagnostic_input_bytes > 0,
        "Pull-request diagnostic input limit must be positive"
    );
    ensure!(
        (runner_tokens::MIN_RUNNER_TOKEN_TTL_SECONDS..=runner_tokens::MAX_RUNNER_TOKEN_TTL_SECONDS)
            .contains(&args.runner_token_ttl_seconds),
        "runner registration-token TTL must be between {} and {} seconds",
        runner_tokens::MIN_RUNNER_TOKEN_TTL_SECONDS,
        runner_tokens::MAX_RUNNER_TOKEN_TTL_SECONDS
    );
    ensure!(
        !args.standing_merge_approval || args.require_merge_reservation,
        "--standing-merge-approval requires --require-merge-reservation; the standing rule is an admission path for the governed merge reservation"
    );
    ensure!(
        !args.standing_merge_approval || args.approval_store.is_some(),
        "--standing-merge-approval requires --approval-store; the admitted merge must persist one approval record"
    );
    let discovery_url = args.discovery_url.clone().unwrap_or_else(|| {
        format!(
            "{}/.well-known/openid-configuration",
            args.issuer.trim_end_matches('/')
        )
    });
    let validator = JwtValidator::discover_with_url(&args.issuer, discovery_url, &args.audience)
        .await
        .with_context(|| format!("failed to discover OIDC metadata from {}", args.issuer))?;
    let principal_mapper = args
        .principal_map
        .as_ref()
        .map(PrincipalMapper::load)
        .transpose()
        .context("failed to load principal map")?
        .map(Arc::new);
    let (forgejo, forgejo_server_version) = if let Some(url) = args.forgejo_url.as_ref() {
        let client = ForgejoClient::with_timeouts(
            url,
            Duration::from_secs(args.forgejo_connect_timeout_seconds),
            Duration::from_secs(args.forgejo_request_timeout_seconds),
        )
        .context("failed to configure Forgejo HTTP client")?
        .with_strict_diffpatch_cas(args.strict_diffpatch_cas)
        .with_mode_patch_limit(args.mode_patch_bytes)?
        .with_commit_limits(args.commit_files, args.commit_source_bytes)?;
        let version = client
            .verify_server_version()
            .await
            .with_context(|| format!("Forgejo compatibility check failed for {url}"))?;
        info!(
            forgejo_version = %version,
            required_forgejo_version = REQUIRED_FORGEJO_VERSION,
            "verified Forgejo server compatibility"
        );
        (Some(client), Some(version))
    } else {
        (None, None)
    };
    let content_staging_store = content_staging_store_from_args(
        args.content_staging_dir.as_ref(),
        args.approval_store.as_ref(),
    );
    let runner_token_store = runner_token_store_from_args(
        args.runner_token_dir.as_ref(),
        args.approval_store.as_ref(),
        args.runner_token_ttl_seconds,
    );
    let state = AppState {
        validator: Arc::new(validator),
        registry: OperationRegistry::current(),
        issuer: args.issuer,
        resource: args.resource,
        principal_mapper,
        forgejo,
        forgejo_server_version,
        trusted_headers: TrustedHeaderConfig::new(
            args.trusted_user_header,
            args.trusted_email_header,
            args.trusted_full_name_header,
        ),
        max_page_limit: args.max_page_limit.max(1),
        max_diff_bytes: args.max_diff_bytes.max(1),
        max_artifact_bytes: args.max_artifact_bytes,
        action_log_limits,
        action_audit_recorder: Arc::new(record_audit),
        max_pr_diagnostic_input_bytes: args.max_pr_diagnostic_input_bytes,
        approval_store: args
            .approval_store
            .as_ref()
            .map(|path| ApprovalStore::new(path.clone(), args.approval_ttl_seconds)),
        require_merge_reservation: args.require_merge_reservation,
        standing_merge_approval: args.standing_merge_approval,
        content_staging_store,
        runner_token_store,
        pr_queue,
        operation_receipts: OperationReceiptStore::new(
            args.operation_receipt_dir.clone(),
            &args.operation_observer_id,
        )
        .context("failed to configure the operation receipt store")?,
        lifecycle: ServiceLifecycle::new(),
        shutdown_drain_timeout_seconds: args.shutdown_drain_timeout_seconds,
        agent_rate_limiter: AgentRateLimiter::new(
            args.agent_rate_limit_requests,
            Duration::from_secs(args.agent_rate_limit_window_seconds),
            args.agent_rate_limit_max_agents,
        ),
        webhook_write: webhook_write::WebhookWriteConfig::new(
            &args.webhook_url_allowlist,
            args.webhook_secret_dir.clone(),
            args.webhook_test_limit_requests,
            args.webhook_test_limit_window_seconds,
        )
        .map_err(anyhow::Error::msg)
        .context("failed to configure webhook write policy")?,
        wrapper_oauth_clients: validate_wrapper_oauth_clients(&args.wrapper_oauth_clients)?,
    };
    let lifecycle = state.lifecycle.clone();
    let app = gateway_router(state, args.max_request_bytes);
    let drain_timeout = Duration::from_secs(args.shutdown_drain_timeout_seconds);

    let listener = TcpListener::bind(args.bind).await?;
    info!(
        addr = %args.bind,
        drain_timeout_seconds = drain_timeout.as_secs(),
        "forgejo-mcpd listening"
    );
    match serve_gateway(listener, app, lifecycle, drain_timeout, shutdown_signal()).await? {
        ShutdownOutcome::Drained => {
            info!("graceful shutdown complete");
            Ok(())
        }
        ShutdownOutcome::ForcedTimeout => {
            warn!(
                "shutdown drain deadline expired; exiting without claiming terminal completion for unfinished operations"
            );
            std::process::exit(1);
        }
    }
}

fn gateway_router(state: AppState, max_request_bytes: usize) -> Router {
    Router::new()
        .route("/health", get(health))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource),
        )
        .route("/capabilities", get(capabilities))
        .route(
            "/artifacts/{owner}/{repo}/{run_id}/{artifact_id}",
            get(download_action_artifact),
        )
        .route("/mcp", post(mcp_handler))
        .layer(DefaultBodyLimit::max(max_request_bytes))
        .with_state(state)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(error) => {
                warn!(error = %error, "could not install SIGTERM handler");
                std::future::pending::<()>().await;
                return;
            }
        };
        let mut interrupt = match signal(SignalKind::interrupt()) {
            Ok(signal) => signal,
            Err(error) => {
                warn!(error = %error, "could not install SIGINT handler");
                std::future::pending::<()>().await;
                return;
            }
        };
        tokio::select! {
            _ = terminate.recv() => info!("received SIGTERM"),
            _ = interrupt.recv() => info!("received SIGINT"),
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            warn!(error = %error, "could not wait for Ctrl-C");
            std::future::pending::<()>().await;
        }
    }
}

fn validate_tls_urls(
    tls_enabled: bool,
    resource: &str,
    forgejo_url: Option<&str>,
) -> anyhow::Result<()> {
    if !tls_enabled {
        return Ok(());
    }

    ensure!(
        has_https_scheme(resource),
        "--tls requires --resource to use an https:// public MCP URL"
    );
    if let Some(forgejo_url) = forgejo_url {
        ensure!(
            has_https_scheme(forgejo_url),
            "--tls requires --forgejo-url to use an https:// Forgejo URL"
        );
    }
    Ok(())
}

fn validate_rate_limit_config(
    requests: u32,
    window_seconds: u64,
    max_agents: usize,
) -> anyhow::Result<()> {
    ensure!(requests > 0, "--agent-rate-limit-requests must be positive");
    ensure!(
        window_seconds > 0,
        "--agent-rate-limit-window-seconds must be positive"
    );
    ensure!(
        max_agents > 0,
        "--agent-rate-limit-max-agents must be positive"
    );
    Ok(())
}

fn validate_artifact_config(max_bytes: u64) -> anyhow::Result<()> {
    ensure!(max_bytes > 0, "--max-artifact-bytes must be positive");
    Ok(())
}

fn validate_forgejo_timeout_config(
    connect_timeout_seconds: u64,
    request_timeout_seconds: u64,
) -> anyhow::Result<()> {
    ensure!(
        connect_timeout_seconds > 0,
        "--forgejo-connect-timeout-seconds must be positive"
    );
    ensure!(
        request_timeout_seconds > 0,
        "--forgejo-request-timeout-seconds must be positive"
    );
    Ok(())
}

fn has_https_scheme(value: &str) -> bool {
    value
        .trim_start()
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

async fn health(State(state): State<AppState>) -> Json<Health> {
    Json(Health {
        service: "forgejo-mcpd",
        status: if state.lifecycle.is_draining() {
            "draining"
        } else {
            "ok"
        },
        version: env!("CARGO_PKG_VERSION"),
        build_commit: option_env!("FORGEJO_MCPD_BUILD_COMMIT"),
        build_tree: option_env!("FORGEJO_MCPD_BUILD_TREE"),
        operation_receipts: if state.operation_receipts.enabled() {
            "configured"
        } else {
            "disabled"
        },
        shutdown_drain_timeout_seconds: state.shutdown_drain_timeout_seconds,
        required_forgejo_version: REQUIRED_FORGEJO_VERSION,
        verified_forgejo_version: state.forgejo_server_version,
    })
}

async fn protected_resource(State(state): State<AppState>) -> Json<ProtectedResourceMetadata> {
    let scopes = state
        .registry
        .operations()
        .map(|operation| operation.scope)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    Json(ProtectedResourceMetadata {
        resource: state.resource.clone(),
        authorization_servers: vec![state.issuer.clone()],
        bearer_methods_supported: vec!["header"],
        scopes_supported: scopes,
        resource_signing_alg_values_supported: vec!["RS256"],
    })
}

async fn capabilities(State(state): State<AppState>) -> Json<Capabilities> {
    let structured_commit_modes = match state.forgejo.as_ref() {
        Some(client) if client.verify_mode_backend().await.is_ok() => "commit-sha-v1",
        _ => "unavailable",
    };
    Json(Capabilities {
        structured_commit_modes,
        operations: state
            .registry
            .operations()
            .filter(|operation| {
                operation_available_on_server(
                    operation.name,
                    state.forgejo_server_version.as_deref(),
                )
            })
            .cloned()
            .collect(),
        disabled_but_planned: Vec::new(),
    })
}

async fn mcp_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if let Err(message) = validate_origin(&state.resource, &headers) {
        return json_rpc_error(None, StatusCode::FORBIDDEN, -32600, message);
    }
    if body.get("jsonrpc").is_some() || body.get("method").is_some() {
        return json_rpc_handler(state, headers, body).await;
    }
    if body.get("operation_lease").is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            Uuid::now_v7(),
            operation_lease_model_argument_error(),
        );
    }
    let body = match serde_json::from_value::<McpProbeRequest>(body) {
        Ok(body) => body,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                Uuid::now_v7(),
                &format!("invalid legacy MCP operation request: {err}"),
            );
        }
    };
    let lifecycle = state.lifecycle.clone();
    let Some(handle) = lifecycle.spawn(execute_mcp_operation(state, headers, body)) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            Uuid::now_v7(),
            "gateway is shutting down; no new work is accepted",
        );
    };
    await_tracked_operation(handle).await
}

/// Await one tracked operation. Dropping this future (for example because the
/// caller disconnected) does not abort the operation task; shutdown still
/// waits for it through the lifecycle tracker.
async fn await_tracked_operation(handle: tokio::task::JoinHandle<Response>) -> Response {
    match handle.await {
        Ok(response) => response,
        Err(error) => {
            let request_id = Uuid::now_v7();
            warn!(request_id = %request_id, error = %error, "accepted operation task failed");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                request_id,
                "the accepted operation task failed before returning a response",
            )
        }
    }
}

async fn json_rpc_handler(
    state: AppState,
    headers: HeaderMap,
    body: serde_json::Value,
) -> Response {
    let request = match serde_json::from_value::<JsonRpcRequest>(body.clone()) {
        Ok(request) => request,
        Err(err) => {
            return json_rpc_error(
                None,
                StatusCode::BAD_REQUEST,
                -32600,
                format!("invalid JSON-RPC request: {err}"),
            );
        }
    };
    if request.jsonrpc != "2.0" {
        return json_rpc_error(
            request.id,
            StatusCode::BAD_REQUEST,
            -32600,
            "jsonrpc must be 2.0",
        );
    }
    let request_id = Uuid::now_v7();
    let principal = match authenticate_mcp_request(&state, &headers, request_id) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    json_rpc_handler_for_principal(state, headers, body, request, principal).await
}

async fn json_rpc_handler_for_principal(
    state: AppState,
    headers: HeaderMap,
    body: serde_json::Value,
    request: JsonRpcRequest,
    principal: identity::Principal,
) -> Response {
    let modern = is_modern_request(&headers, &body);
    if modern && let Err(error) = validate_modern_http_request(&headers, &body, &request) {
        return modern_protocol_error(request.id, error);
    }
    if !modern && request.method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = request.id;
    match request.method.as_str() {
        "initialize" if !modern => json_rpc_result(
            id,
            serde_json::json!({
                "protocolVersion": LEGACY_MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "forgejo-keycloak-rust-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "server/discover" if modern => modern_json_rpc_result(
            id,
            serde_json::json!({
                "supportedVersions": [MODERN_MCP_PROTOCOL_VERSION, LEGACY_MCP_PROTOCOL_VERSION],
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "instructions": "Authenticated, policy-governed Forgejo operations. Tool availability is filtered to the caller's Keycloak scopes; Forgejo remains the final repository authorization authority.",
                "ttlMs": MCP_DISCOVERY_TTL_MS,
                "cacheScope": "private"
            }),
        ),
        "ping" if modern => modern_json_rpc_result(id, serde_json::json!({})),
        "ping" => json_rpc_result(id, serde_json::json!({})),
        "tools/list" if modern => modern_json_rpc_result(
            id,
            serde_json::json!({
                "tools": available_mcp_tools(&state, &principal.scopes).await,
                "ttlMs": MCP_DISCOVERY_TTL_MS,
                "cacheScope": "private"
            }),
        ),
        "tools/list" => json_rpc_result(
            id,
            serde_json::json!({
                "tools": available_mcp_tools(&state, &principal.scopes).await
            }),
        ),
        "tools/call" => {
            let params = match serde_json::from_value::<ToolsCallParams>(
                request.params.unwrap_or_else(|| serde_json::json!({})),
            ) {
                Ok(params) => params,
                Err(err) => {
                    return json_rpc_error(
                        id,
                        StatusCode::OK,
                        -32602,
                        format!("invalid tools/call parameters: {err}"),
                    );
                }
            };
            if params.arguments.contains_key("operation_lease") {
                return json_rpc_error(
                    id,
                    StatusCode::OK,
                    -32602,
                    operation_lease_model_argument_error(),
                );
            }
            let operation = match mcp_operation_from_tool_call(params) {
                Ok(operation) => operation,
                Err(err) => return json_rpc_error(id, StatusCode::OK, -32602, err),
            };
            let lifecycle = state.lifecycle.clone();
            let Some(handle) = lifecycle.spawn(execute_mcp_operation(state, headers, operation))
            else {
                return json_rpc_error(
                    id,
                    StatusCode::SERVICE_UNAVAILABLE,
                    -32000,
                    "gateway is shutting down; no new work is accepted",
                );
            };
            let response = await_tracked_operation(handle).await;
            wrap_operation_response(id, response, modern).await
        }
        _ => json_rpc_error(
            id,
            if modern {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            },
            -32601,
            format!("method not found: {}", request.method),
        ),
    }
}

fn validate_origin(resource: &str, headers: &HeaderMap) -> Result<(), String> {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let origin = origin
        .to_str()
        .map_err(|_| "Origin header must be valid ASCII".to_string())?;
    let resource_url = reqwest::Url::parse(resource)
        .map_err(|_| "configured MCP resource URL is invalid".to_string())?;
    let origin_url = reqwest::Url::parse(origin)
        .map_err(|_| "Origin header is not a valid origin URL".to_string())?;
    if origin_url.username().is_empty()
        && origin_url.password().is_none()
        && origin_url.path() == "/"
        && origin_url.query().is_none()
        && origin_url.fragment().is_none()
        && origin_url.origin() == resource_url.origin()
    {
        Ok(())
    } else {
        Err("Origin header is not allowed for this MCP resource".to_string())
    }
}

fn is_modern_request(headers: &HeaderMap, body: &serde_json::Value) -> bool {
    let has_modern_meta = body
        .pointer("/params/_meta")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|meta| {
            meta.contains_key("io.modelcontextprotocol/protocolVersion")
                || meta.contains_key("io.modelcontextprotocol/clientCapabilities")
                || meta.contains_key("io.modelcontextprotocol/clientInfo")
        });
    let protocol_selects_modern = headers
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|version| version != LEGACY_MCP_PROTOCOL_VERSION);
    has_modern_meta || headers.contains_key("mcp-method") || protocol_selects_modern
}

fn validate_modern_http_request(
    headers: &HeaderMap,
    body: &serde_json::Value,
    request: &JsonRpcRequest,
) -> Result<(), ModernProtocolError> {
    let invalid_params = |message: &str| ModernProtocolError {
        code: -32602,
        message: message.to_string(),
        data: None,
    };
    let header_mismatch = |message: String| ModernProtocolError {
        code: -32020,
        message,
        data: None,
    };
    let invalid_request = |message: String| ModernProtocolError {
        code: -32600,
        message,
        data: None,
    };

    if !request
        .id
        .as_ref()
        .is_some_and(|id| id.is_string() || id.is_number())
    {
        return Err(invalid_request(
            "modern MCP requests require a string or number JSON-RPC id".to_string(),
        ));
    }

    let accept = required_header(headers, header::ACCEPT.as_str()).map_err(&invalid_request)?;
    if !accept_includes_media_type(accept, "application/json")
        || !accept_includes_media_type(accept, "text/event-stream")
    {
        return Err(invalid_request(
            "Accept header must include application/json and text/event-stream".to_string(),
        ));
    }

    let meta = body
        .pointer("/params/_meta")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| invalid_params("modern MCP requests require params._meta"))?;
    let protocol_version = meta
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            invalid_params("params._meta.io.modelcontextprotocol/protocolVersion must be a string")
        })?;
    if !meta
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(serde_json::Value::is_object)
    {
        return Err(invalid_params(
            "params._meta.io.modelcontextprotocol/clientCapabilities must be an object",
        ));
    }
    if let Some(client_info) = meta.get("io.modelcontextprotocol/clientInfo") {
        let valid = client_info.as_object().is_some_and(|info| {
            info.get("name")
                .and_then(serde_json::Value::as_str)
                .is_some()
                && info
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
        });
        if !valid {
            return Err(invalid_params(
                "params._meta.io.modelcontextprotocol/clientInfo must contain string name and version fields",
            ));
        }
    }
    for key in ["traceparent", "tracestate", "baggage"] {
        if let Some(value) = meta.get(key) {
            let Some(value) = value.as_str() else {
                return Err(invalid_params("trace context metadata must be a string"));
            };
            if value.len() > MAX_TRACE_METADATA_BYTES {
                return Err(invalid_params(
                    "trace context metadata exceeds the server bound",
                ));
            }
        }
    }

    let protocol_header =
        required_header(headers, "mcp-protocol-version").map_err(&header_mismatch)?;
    if protocol_header != protocol_version {
        return Err(header_mismatch(format!(
            "Header mismatch: MCP-Protocol-Version header value '{protocol_header}' does not match body value '{protocol_version}'"
        )));
    }
    if protocol_version != MODERN_MCP_PROTOCOL_VERSION {
        return Err(ModernProtocolError {
            code: -32022,
            message: "Unsupported protocol version".to_string(),
            data: Some(serde_json::json!({
                "supported": [MODERN_MCP_PROTOCOL_VERSION, LEGACY_MCP_PROTOCOL_VERSION],
                "requested": protocol_version
            })),
        });
    }

    let method_header = required_header(headers, "mcp-method").map_err(&header_mismatch)?;
    if method_header != request.method {
        return Err(header_mismatch(format!(
            "Header mismatch: Mcp-Method header value '{method_header}' does not match body value '{}'",
            request.method
        )));
    }

    let name_pointer = match request.method.as_str() {
        "tools/call" | "prompts/get" => Some("/params/name"),
        "resources/read" => Some("/params/uri"),
        _ => None,
    };
    if let Some(pointer) = name_pointer {
        let body_name = body
            .pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid_params("request name or URI must be a string"))?;
        let encoded_header = required_header(headers, "mcp-name").map_err(&header_mismatch)?;
        let header_name = decode_mcp_header_value(encoded_header).map_err(&header_mismatch)?;
        if header_name != body_name {
            return Err(header_mismatch(format!(
                "Header mismatch: Mcp-Name header value '{header_name}' does not match body value '{body_name}'"
            )));
        }
    }
    Ok(())
}

fn accept_includes_media_type(accept: &str, expected: &str) -> bool {
    accept.split(',').any(|media_range| {
        media_range
            .split(';')
            .next()
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(expected))
    })
}

fn required_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, String> {
    headers
        .get(name)
        .ok_or_else(|| format!("required {name} header is missing"))?
        .to_str()
        .map_err(|_| format!("{name} header is not valid ASCII"))
}

fn decode_mcp_header_value(value: &str) -> Result<String, String> {
    if let Some(encoded) = value
        .strip_prefix("=?base64?")
        .and_then(|value| value.strip_suffix("?="))
    {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| "Mcp-Name header contains invalid Base64 sentinel data".to_string())?;
        String::from_utf8(decoded)
            .map_err(|_| "Mcp-Name header Base64 data is not UTF-8".to_string())
    } else {
        Ok(value.to_string())
    }
}

fn modern_protocol_error(id: Option<serde_json::Value>, error: ModernProtocolError) -> Response {
    let mut error_value = serde_json::json!({
        "code": error.code,
        "message": error.message
    });
    if let Some(data) = error.data {
        error_value["data"] = data;
    }
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": error_value
        })),
    )
        .into_response()
}

fn authenticate_mcp_request(
    state: &AppState,
    headers: &HeaderMap,
    request_id: Uuid,
) -> Result<identity::Principal, Box<Response>> {
    if let Some(header) = state.trusted_headers.spoofed_header(headers) {
        warn!(
            request_id = %request_id,
            header = header,
            "request denied because it supplied a trusted identity header"
        );
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "trusted identity headers must be generated by the gateway, not supplied by callers",
        )));
    }
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    state
        .validator
        .validate_authorization_header(authorization)
        .map_err(|err| {
            warn!(request_id = %request_id, error = %err, "authentication denied");
            Box::new(
                (
                    StatusCode::UNAUTHORIZED,
                    [(
                        axum::http::header::WWW_AUTHENTICATE,
                        format!(
                            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
                            state.resource.trim_end_matches("/mcp")
                        ),
                    )],
                    Json(serde_json::json!({ "request_id": request_id, "error": err.to_string() })),
                )
                    .into_response(),
            )
        })
}

fn operation_available_on_server(operation: &str, version: Option<&str>) -> bool {
    !matches!(operation, "rerun_action_run" | "rerun_failed_action_job")
        || version.is_some_and(forgejo::supports_action_rerun)
}

async fn available_mcp_tools(
    state: &AppState,
    scopes: &BTreeSet<String>,
) -> Vec<serde_json::Value> {
    let modes_available = match state.forgejo.as_ref() {
        Some(client) => client.verify_mode_backend().await.is_ok(),
        None => false,
    };
    mcp_tool_descriptors(&state.registry, scopes)
        .into_iter()
        .filter(|tool| {
            tool["name"].as_str().is_some_and(|name| {
                operation_available_on_server(name, state.forgejo_server_version.as_deref())
            })
        })
        .map(|mut tool| {
            if !modes_available
                && tool["name"] == "commit_repository_files"
                && let Some(properties) = tool
                    .pointer_mut("/inputSchema/properties/body/properties/files/items/properties")
                    .and_then(serde_json::Value::as_object_mut)
            {
                properties.remove("mode");
                properties.remove("expected_prior_mode");
            }
            tool
        })
        .collect()
}

fn mcp_tool_descriptors(
    registry: &OperationRegistry,
    scopes: &BTreeSet<String>,
) -> Vec<serde_json::Value> {
    registry
        .operations()
        .filter(|operation| operation.name != "download_action_artifact")
        .filter(|operation| {
            scopes.contains(operation.scope)
                || (operation.name == "submit_pull_request_review"
                    && (scopes.contains(policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE)
                        || scopes.contains(policy::APPROVAL_GRANT_SCOPE)))
                || (operation.name == "list_action_runners"
                    && scopes.contains(policy::ACTION_RUNNER_ADMIN_SCOPE))
        })
        .map(|operation| {
            let mut descriptor = serde_json::json!({
                "name": operation.name,
                "description": operation.description,
                "inputSchema": mcp_operation_input_schema(operation.name),
                "_meta": {
                    "forgejo/requiredScope": operation.scope,
                    "forgejo/risk": operation.risk,
                    "forgejo/approvalRequired": operation.approval_required
                }
            });
            if operation.name == "submit_pull_request_review" {
                descriptor["_meta"]["forgejo/reviewStateScopes"] = serde_json::json!({
                    "COMMENT": policy::PULL_REQUEST_REVIEW_SCOPE,
                    "REQUEST_CHANGES": policy::PULL_REQUEST_REVIEW_SCOPE,
                    "APPROVED": policy::PULL_REQUEST_REVIEW_SCOPE
                });
                descriptor["_meta"]["forgejo/reviewStateLegacyScopes"] = serde_json::json!({
                    "COMMENT": [policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE],
                    "REQUEST_CHANGES": [policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE],
                    "APPROVED": [policy::APPROVAL_GRANT_SCOPE]
                });
            }
            if operation.name == "list_action_runners" {
                descriptor["_meta"]["forgejo/targetScopes"] = serde_json::json!({
                    "repository": policy::ACTION_RUNNER_READ_SCOPE,
                    "organization": policy::ACTION_RUNNER_READ_SCOPE,
                    "admin": policy::ACTION_RUNNER_ADMIN_SCOPE
                });
            }
            if matches!(
                operation.name,
                "rerun_action_run" | "rerun_failed_action_job"
            ) {
                descriptor["_meta"]["forgejo/minimumVersion"] = serde_json::json!("17.0.1");
            }
            descriptor
        })
        .collect()
}

fn body_object_schema(properties: serde_json::Value, required: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

fn structured_body_schema(operation: &str) -> Option<serde_json::Value> {
    let string = || serde_json::json!({"type": "string"});
    let boolean = || serde_json::json!({"type": "boolean"});
    let strings = || serde_json::json!({"type": "array", "items": {"type": "string"}});
    let integers = || serde_json::json!({"type": "array", "items": {"type": "integer"}});
    match operation {
        "rerun_failed_action_job" => Some(body_object_schema(
            serde_json::json!({
                "expected_head_sha": {"type":"string","description":"Full commit ID of the observed failed PR run and current open PR head.","pattern":"^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$"},
                "expected_attempt": {"type":"integer","minimum":1,"description":"Actual attempt of the selected failed job from list_action_run_jobs; not the maximum run attempt."},
                "job_id": {"type":"integer","minimum":1,"description":"Selected failed API job ID from the exact run; not a UI index."},
                "allow_run_artifact_reset": {"type":"boolean","const":true,"description":"Authorize invalidation of ALL artifacts in this failed PR run and rerunning dependent jobs, including successful dependents."}
            }),
            &[
                "expected_head_sha",
                "expected_attempt",
                "job_id",
                "allow_run_artifact_reset",
            ],
        )),
        "rerun_action_run" => Some(body_object_schema(
            serde_json::json!({
                "expected_head_sha": {"type":"string","description":"Full commit ID from the exact observed run.","pattern":"^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$"},
                "expected_attempt": {"type":"integer","minimum":1,"description":"Maximum actual job attempt from list_action_run_jobs for this run; RunDTO has no attempt."},
                "expected_status": {"type":"string","enum":["success","failure","cancelled","skipped"],"description":"Observed terminal status of the same run, not a job status or UI label."}
            }),
            &["expected_head_sha", "expected_attempt", "expected_status"],
        )),
        "list_action_run_jobs" => Some(body_object_schema(
            serde_json::json!({"expected_head_sha": {"type": "string", "pattern": "^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$"}}),
            &["expected_head_sha"],
        )),
        "get_action_job_logs" => Some(body_object_schema(
            serde_json::json!({
                "expected_head_sha": {"type": "string", "pattern": "^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$"},
                "job_id": {"type": "integer", "minimum": 1, "description": "API job id returned by list_action_run_jobs for this run."},
                "attempt": {"type": "integer", "minimum": 1, "description": "Actual attempt returned with that job by list_action_run_jobs."},
                "max_bytes": {"type": "integer", "minimum": 1},
                "tail": {"type": "boolean"}
            }),
            &["expected_head_sha", "job_id", "attempt"],
        )),
        "stage_repository_file_content" => Some(body_object_schema(
            serde_json::json!({
                "content": string(), "content_sha256": string(), "content_encoding": string()
            }),
            &["content"],
        )),
        "delete_action_runner" => Some(body_object_schema(
            serde_json::json!({
                "runner_id": {"type": "integer", "minimum": 1,
                    "description": "Exact API runner id from list_action_runners."},
                "expected_uuid": {"type": "string", "minLength": 36, "maxLength": 36,
                    "description": "Exact runner uuid from list_action_runners; the delete is refused when the id now names a different registration."}
            }),
            &["runner_id", "expected_uuid"],
        )),
        "get_webhook" => Some(body_object_schema(
            serde_json::json!({
                "hook_id": {"type": "integer", "minimum": 1,
                    "description": "Positive hook id from list_webhooks for the same target."}
            }),
            &["hook_id"],
        )),
        "create_webhook" => Some(body_object_schema(
            serde_json::json!({
                "type": {"type": "string", "const": "forgejo"},
                "url": {"type": "string", "maxLength": 2048,
                    "description": "Absolute http or https destination; it must match the deployment webhook URL allowlist."},
                "content_type": {"type": "string", "enum": ["json", "form"], "default": "json"},
                "events": {"type": "array", "minItems": 1, "maxItems": 50, "uniqueItems": true,
                    "items": {"type": "string", "enum": [
                        "create","delete","fork","push","issues","issue_assign","issue_label",
                        "issue_milestone","issue_comment","pull_request","pull_request_assign",
                        "pull_request_label","pull_request_milestone","pull_request_comment",
                        "pull_request_review","pull_request_sync","pull_request_review_request",
                        "wiki","repository","release","package","action_run_failure",
                        "action_run_success","workflow_run_blocked","workflow_run_cancelled",
                        "workflow_run_failure","workflow_run_running","workflow_run_skipped",
                        "workflow_run_success","workflow_run_waiting","workflow_job_blocked",
                        "workflow_job_cancelled","workflow_job_failure","workflow_job_running",
                        "workflow_job_skipped","workflow_job_success","workflow_job_waiting"]}},
                "branch_filter": {"type": "string", "maxLength": 255},
                "active": {"type": "boolean"},
                "secret_ref": {"type": "string",
                    "description": "env:NAME or file:NAME only; a raw secret value is rejected."},
                "authorization_header_ref": {"type": "string",
                    "description": "env:NAME or file:NAME only; a raw header value is rejected."}
            }),
            &["url", "events", "active"],
        )),
        "update_webhook" => Some(body_object_schema(
            serde_json::json!({
                "hook_id": {"type": "integer", "minimum": 1},
                "url": {"type": "string", "maxLength": 2048,
                    "description": "Absolute http or https destination revalidated against the current allowlist."},
                "content_type": {"type": "string", "enum": ["json", "form"], "default": "json"},
                "events": {"type": "array", "minItems": 1, "maxItems": 50, "uniqueItems": true,
                    "items": {"type": "string"}},
                "branch_filter": {"type": "string", "maxLength": 255,
                    "description": "Required; an empty string clears the stored filter."},
                "active": {"type": "boolean"},
                "authorization_header_ref": {"type": "string",
                    "description": "Omitted means preserve the current header; env:NAME or file:NAME only."},
                "clear_authorization_header": {"type": "boolean", "default": false}
            }),
            &["hook_id", "url", "events", "branch_filter", "active"],
        )),
        "delete_webhook" => Some(body_object_schema(
            serde_json::json!({
                "hook_id": {"type": "integer", "minimum": 1}
            }),
            &["hook_id"],
        )),
        "test_webhook" => Some(body_object_schema(
            serde_json::json!({
                "hook_id": {"type": "integer", "minimum": 1,
                    "description": "Existing repository hook id. No caller payload, URL, or events are accepted."}
            }),
            &["hook_id"],
        )),
        "dispatch_workflow" => Some(body_object_schema(
            serde_json::json!({
                "workflow": {"type":"string","description":"Workflow filename without a directory, ending in .yml or .yaml.","maxLength":255,"pattern":"^[A-Za-z0-9_-][A-Za-z0-9_.-]*[.]ya?ml$"},
                "ref": {"type":"string","description":"Source branch, tag or commit that must currently resolve to expected_head_sha.","minLength":1,"maxLength":255},
                "expected_head_sha": {"type":"string","description":"Full commit ID to execute, preserved even if the source ref moves.","pattern":"^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$"},
                "inputs": {"type":"object","maxProperties":10,"propertyNames":{"pattern":"^[A-Za-z0-9_-]{1,100}$"},
                    "additionalProperties":{"type":"string","maxLength":4096}}
            }),
            &["workflow", "ref", "expected_head_sha"],
        )),
        "create_branch" => Some(body_object_schema(
            serde_json::json!({"new_branch_name": string(), "old_branch_name": string()}),
            &["new_branch_name"],
        )),
        "create_issue" => Some(body_object_schema(
            serde_json::json!({
                "title": string(), "body": string(), "assignee": string(),
                "assignees": strings(), "labels": integers(), "milestone": {"type": "integer"},
                "due_date": string(), "reference": string()
            }),
            &["title"],
        )),
        "update_issue_state" => Some(body_object_schema(
            serde_json::json!({
                "state": {"type": "string", "enum": ["open", "closed"]},
                "title": string(), "labels": integers(),
                "assignees": {"type": "array", "items": {"type": "string"}, "maxItems": 50, "uniqueItems": true}
            }),
            &["state"],
        )),
        "update_issue_milestone" => Some(body_object_schema(
            serde_json::json!({
                "milestone": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Positive Forgejo milestone id in the target issue's repository. The PATCH carries this field only."
                },
                "clear_milestone": {
                    "type": "boolean",
                    "description": "Set true to detach the current milestone. Exactly one of milestone or clear_milestone=true is required."
                }
            }),
            &[],
        )),
        "create_repository_milestone" => Some(body_object_schema(
            serde_json::json!({
                "title": string(),
                "description": string(),
                "state": {"type": "string", "enum": ["open", "closed"], "default": "open"},
                "due_on": {
                    "type": "string",
                    "description": "RFC3339 timestamp with a timezone. Omit for no deadline."
                }
            }),
            &["title"],
        )),
        "update_repository_milestone" => Some(body_object_schema(
            serde_json::json!({
                "title": string(),
                "description": string(),
                "state": {"type": "string", "enum": ["open", "closed"]},
                "due_on": {
                    "type": ["string", "null"],
                    "description": "RFC3339 timestamp replacing the deadline. null is refused as unsupported because Forgejo 17.0.1 cannot clear a deadline."
                },
                "clear_due_on": {
                    "type": "boolean",
                    "description": "Explicit deadline-clear request. Refused as unsupported because Forgejo 17.0.1 ignores a null/zero deadline."
                },
                "expected_updated_at": {
                    "type": "string",
                    "description": "Optional exact RFC3339 updated_at from a prior readback. A mismatch is a 409 without a write; omission is reported as last-writer-wins."
                }
            }),
            &[],
        )),
        "delete_repository_milestone" => Some(body_object_schema(
            serde_json::json!({
                "force": {
                    "type": "boolean",
                    "default": false,
                    "description": "Required to delete a milestone that still has linked issues; Forgejo detaches them silently."
                }
            }),
            &[],
        )),
        "create_pull_request" => Some(body_object_schema(
            serde_json::json!({
                "head": string(), "base": string(), "title": string(), "body": string(),
                "draft": boolean(), "assignee": string(), "assignees": strings(),
                "reviewers": strings()
            }),
            &["head", "base", "title"],
        )),
        "update_pull_request" => Some(body_object_schema(
            serde_json::json!({
                "title": string(), "body": string(), "base": string(), "state": string(),
                "allow_maintainer_edit": boolean(), "assignee": string(), "assignees": strings(),
                "labels": integers(), "milestone": {"type": "integer"}, "due_date": string(),
                "unset_due_date": boolean(),
                "draft": {
                    "type": "boolean",
                    "description": "Set draft state. Forgejo derives it from the configured work-in-progress title prefix; the gateway adds or strips that prefix and verifies the returned state."
                },
                "draft_prefix": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 32,
                    "description": "Optional configured work-in-progress prefix when the instance overrides the default WIP: / [WIP] pair."
                }
            }),
            &[],
        )),
        "request_reviewers" => Some(body_object_schema(
            serde_json::json!({"reviewers": strings(), "team_reviewers": strings()}),
            &[],
        )),
        "create_release" => Some(body_object_schema(
            serde_json::json!({
                "tag_name": string(), "target_commitish": string(), "name": string(),
                "body": string(), "draft": boolean(), "prerelease": boolean(),
                "hide_archive_links": boolean()
            }),
            &["tag_name"],
        )),
        "upload_release_asset" => Some(body_object_schema(
            serde_json::json!({
                "name": string(), "staging_id": string(), "content_sha256": string(),
                "content_type": string()
            }),
            &["name", "staging_id", "content_sha256"],
        )),
        "create_wiki_page" | "update_wiki_page" => Some(serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "title": string(), "content": string(), "content_base64": string(), "message": string()
            },
            "required": ["title"],
            "anyOf": [{"required": ["content"]}, {"required": ["content_base64"]}]
        })),
        "create_repository_file" | "update_repository_file" => Some(serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "content": string(), "content_sha256": string(), "staging_id": string(),
                "sha": string(), "branch": string(), "new_branch": string(),
                "message": string(), "signoff": boolean()
            },
            "anyOf": [{"required": ["content"]}, {"required": ["staging_id", "content_sha256"]}]
        })),
        "commit_repository_files" => Some(body_object_schema(
            serde_json::json!({
                "branch": string(), "sha": string(), "message": string(),
                "new_branch": string(), "signoff": boolean(),
                "files": {
                    "type": "array", "minItems": 1,
                    "items": {
                        "type": "object", "additionalProperties": false,
                        "properties": {
                            "operation": {
                                "type": "string", "enum": ["create", "update", "delete"]
                            },
                            "path": string(), "sha": string(),
                            "mode": {"type": "string", "enum": ["100644", "100755", "120000"]},
                            "expected_prior_mode": {"type": "string", "enum": ["100644", "100755", "120000"]},
                            "staging_id": string(), "content_sha256": string()
                        },
                        "oneOf": [
                            {
                                "properties": {"operation": {"const": "create"}},
                                "required": ["operation", "path", "staging_id", "content_sha256"],
                                "not": {"required": ["sha"]}
                            },
                            {
                                "properties": {"operation": {"const": "update"}},
                                "required": ["operation", "path", "sha", "staging_id", "content_sha256"]
                            },
                            {
                                "properties": {"operation": {"const": "delete"}},
                                "required": ["operation", "path", "sha"],
                                "not": {
                                    "anyOf": [
                                        {"required": ["staging_id"]},
                                        {"required": ["content_sha256"]}
                                    ]
                                }
                            }
                        ]
                    }
                }
            }),
            &["branch", "sha", "message", "files"],
        )),
        "grant_repository_collaborator_access" => Some(body_object_schema(
            serde_json::json!({
                "username": {"type": "string", "minLength": 1, "maxLength": 40,
                    "pattern": "^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$"},
                "permission": {"type": "string", "enum": ["read", "write"]}
            }),
            &["username", "permission"],
        )),
        "create_organization_team" => Some(body_object_schema(
            serde_json::json!({
                "name": {"type": "string", "minLength": 1, "maxLength": 100},
                "permission": {"type": "string", "enum": ["read", "write", "admin"]},
                "includes_all_repositories": {"type": "boolean", "const": false,
                    "description": "Always false: a new team must list its repositories explicitly."},
                "can_create_org_repo": {"type": "boolean"},
                "units_map": {"type": "object", "minProperties": 1,
                    "description": "Unit grants such as repo.code.",
                    "additionalProperties": {"type": "string", "enum": ["read", "write", "admin"]}}
            }),
            &["name", "units_map"],
        )),
        "update_branch_protection" => Some(body_object_schema(
            serde_json::json!({
                "required_approvals": {"type": "integer", "minimum": 0, "maximum": 100},
                "enable_status_check": {"type": "boolean", "const": true, "description": "Enable required checks; supply status_check_contexts together."},
                "status_check_contexts": {"type": "array", "minItems": 1, "maxItems": 50, "uniqueItems": true,
                    "description": "Exact check names, each at most 255 UTF-8 bytes without surrounding whitespace or control characters; supply enable_status_check=true together.",
                    "items": {"type": "string", "minLength": 1, "maxLength": 255}},
                "apply_to_admins": {"type": "boolean", "const": true},
                "enable_push": {"type": "boolean", "const": true, "description": "Pin direct pushes on while the push whitelist is governed; disabling direct pushes is not exposed. Supply with either push whitelist field."},
                "enable_push_whitelist": {"type": "boolean", "description": "Enable the direct-push whitelist; supply push_whitelist_usernames together. An enabled empty list removes direct pushes from every identity outside the whitelist, subject to Forgejo ACL evaluation."},
                "push_whitelist_usernames": {"type": "array", "maxItems": 50, "uniqueItems": true,
                    "description": "Forgejo logins allowed to push directly, each at most 100 UTF-8 bytes without surrounding whitespace or control characters; supply enable_push_whitelist together. May be empty only when the whitelist is enabled.",
                    "items": {"type": "string", "minLength": 1, "maxLength": 100}},
                "enable_merge_whitelist": {"type": "boolean", "description": "Restrict merging to merge_whitelist_usernames; supply merge_whitelist_usernames together. The update is refused when this would leave no merge-authorized identity."},
                "merge_whitelist_usernames": {"type": "array", "maxItems": 50, "uniqueItems": true,
                    "description": "Forgejo logins allowed to merge, each at most 100 UTF-8 bytes without surrounding whitespace or control characters; nonempty when enable_merge_whitelist=true and empty when it is false.",
                    "items": {"type": "string", "minLength": 1, "maxLength": 100}},
                "dismiss_stale_approvals": {"type": "boolean", "description": "A newer push invalidates an earlier approval."},
                "block_on_rejected_reviews": {"type": "boolean", "description": "A standing REQUEST_CHANGES review blocks merging."},
                "create_if_missing": {"type": "boolean", "description": "Create an absent exact main rule only with at least one approval, enabled nonempty status contexts and apply_to_admins=true."}
            }),
            &["required_approvals"],
        )),
        "update_repository" => Some(body_object_schema(
            serde_json::json!({
                "name": string(), "description": string(), "website": string(),
                "private": boolean(), "archived": boolean(), "default_branch": string(),
                "has_issues": boolean(), "has_wiki": boolean(),
                "has_pull_requests": boolean(), "has_actions": boolean()
            }),
            &[],
        )),
        "merge_pull_request" => Some(body_object_schema(
            serde_json::json!({
                "method": string(), "message": string(), "title": string(),
                "delete_branch_after_merge": boolean(), "force_merge": boolean(),
                "head_commit_id": string(), "status_check_wait_seconds": {"type": "integer"},
                "status_check_poll_seconds": {"type": "integer"}
            }),
            &[],
        )),
        "update_pull_request_branch" => Some(body_object_schema(
            serde_json::json!({
                "style": {"type": "string", "enum": ["rebase", "merge"],
                    "description": "How Forgejo updates the pull-request head: rebase it onto the current base, or merge the current base into it."},
                "head_commit_id": {"type": "string",
                    "pattern": "^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$",
                    "description": "Exact current pull-request head approved for this update; the operation is refused if the live head differs."},
                "base_commit_id": {"type": "string",
                    "pattern": "^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$",
                    "description": "Exact current base commit approved for this update; the operation is refused if the live base differs."}
            }),
            &["style", "head_commit_id", "base_commit_id"],
        )),
        _ => None,
    }
}

fn mcp_operation_input_schema(operation: &str) -> serde_json::Value {
    let mut properties = serde_json::Map::new();
    let mut required: Vec<&str> = Vec::new();
    let add = |properties: &mut serde_json::Map<String, serde_json::Value>,
               name: &str,
               value: serde_json::Value| {
        properties.insert(name.to_string(), value);
    };
    let target_operations = [
        "grant_repository_collaborator_access",
        "dispatch_workflow",
        "rerun_action_run",
        "rerun_failed_action_job",
        "list_repository_metadata",
        "list_repository_branches",
        "get_branch_status",
        "get_required_checks",
        "get_repository_file",
        "get_pr_checks",
        "create_branch",
        "create_repository_file",
        "stage_repository_file_content",
        "update_repository_file",
        "commit_repository_files",
        "delete_branch",
        "update_repository",
        "update_branch_protection",
        "delete_repository",
        "list_repository_issues",
        "list_repository_assignees",
        "list_repository_milestones",
        "get_repository_milestone",
        "list_issue_comments",
        "create_issue",
        "create_issue_comment",
        "update_issue_state",
        "update_issue_milestone",
        "create_repository_milestone",
        "update_repository_milestone",
        "delete_repository_milestone",
        "list_pull_requests",
        "create_pull_request",
        "update_pull_request",
        "update_pull_request_branch",
        "request_reviewers",
        "list_pull_request_reviews",
        "submit_pull_request_review",
        "get_pull_request_diff",
        "list_releases",
        "list_action_runs",
        "list_action_runners",
        "get_action_runner_registration_token",
        "delete_action_runner",
        "list_action_run_jobs",
        "get_action_job_logs",
        "list_action_run_artifacts",
        "list_wiki_pages",
        "get_wiki_page",
        "create_wiki_page",
        "update_wiki_page",
        "create_release",
        "upload_release_asset",
        "merge_pull_request",
        "get_pull_request_operation_receipt",
        "release_pull_request_operation",
        "list_webhooks",
        "get_webhook",
        "create_webhook",
        "update_webhook",
        "delete_webhook",
        "test_webhook",
    ];
    if target_operations.contains(&operation) {
        let description = match operation {
            "list_action_run_jobs"
            | "get_action_job_logs"
            | "list_action_run_artifacts"
            | "rerun_action_run"
            | "rerun_failed_action_job" => {
                "owner/repository#<API run id> using list_action_runs id, not the PR number or index_in_repo shown in UI URLs."
            }
            // A pull request shares the issue index, so one numbered target form
            // addresses both conversations; name the pull-request spelling here so
            // a caller never has to guess it from an error message.
            "create_issue_comment" => {
                "Conversation target: owner/repository#number (an issue and a pull request share one index), owner/repository#pull/<number>, or forgejo://pull/owner/repository/<number>."
            }
            "update_issue_milestone" => {
                "Issue target: owner/repository#number or forgejo://issue/owner/repository/<number>. The milestone is bound in body, never in the target."
            }
            "create_repository_milestone" => {
                "owner/repository or forgejo://repository/owner/repository."
            }
            "update_repository_milestone" | "delete_repository_milestone" => {
                "owner/repository@milestone/<id> or forgejo://milestone/owner/repository/<id>; the milestone/ marker keeps a milestone id distinct from an issue number."
            }
            "list_action_runners"
            | "get_action_runner_registration_token"
            | "delete_action_runner" => {
                "owner/repository or forgejo://repository/owner/repository for repository scope, a bare organization name or forgejo://organization/<name> for organization scope, or forgejo://admin for instance-wide scope. A bare name is never admin."
            }
            "list_webhooks" | "get_webhook" | "create_webhook" | "update_webhook"
            | "delete_webhook" | "test_webhook" => {
                "owner/repository or forgejo://repository/owner/repository for repository hooks; a bare organization name or forgejo://organization/<name> for organization hooks. A bare name is never a repository. test_webhook accepts only a repository target."
            }
            "list_repository_milestones" => {
                "owner/repository or forgejo://repository/owner/repository. This read is repository-scoped and takes no milestone id."
            }
            "get_repository_milestone" => {
                "owner/repository@milestone/<id> or forgejo://milestone/owner/repository/<id>; the id is the positive Forgejo milestone id returned by list_repository_milestones, never an issue number or pull-request index."
            }
            _ => "Typed Forgejo target for this operation.",
        };
        add(
            &mut properties,
            "target",
            serde_json::json!({
                "type": "string", "description": description
            }),
        );
        required.push("target");
    }
    if matches!(operation, "gateway_probe" | "create_approval") {
        add(
            &mut properties,
            "requested_operation",
            serde_json::json!({
                "type": "string", "description": "Exact governed operation to inspect or approve."
            }),
        );
        if operation == "create_approval" {
            required.push("requested_operation");
        }
    }
    if operation == "create_approval" {
        add(
            &mut properties,
            "target",
            serde_json::json!({"type": "string"}),
        );
        add(
            &mut properties,
            "state",
            serde_json::json!({
                "type": "string",
                "description": "Exact state only when the approved operation's own input schema exposes state; otherwise omit it."
            }),
        );
        add(
            &mut properties,
            "body",
            serde_json::json!({
                "description": "Exact payload for the approved operation; objects are canonicalized before hashing.",
                "oneOf": [{"type": "object"}, {"type": "array"}, {"type": "string"}]
            }),
        );
        add(
            &mut properties,
            "takeover_reason",
            serde_json::json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 500,
                "description": "Explicit justification to take over an active merge reservation for the same pull request. Recorded on the approval record and never part of the approved operation body; needed only when the existing reservation has not expired."
            }),
        );
    }
    if matches!(
        operation,
        "forgejo_api_coverage" | "list_repository_issues" | "list_pull_requests"
    ) {
        add(
            &mut properties,
            "query",
            serde_json::json!({"type": "string"}),
        );
    }
    if operation == "get_repository_file" {
        add(
            &mut properties,
            "query",
            serde_json::json!({
                "type": "string", "description": "Optional branch, tag, or commit reference."
            }),
        );
    }
    if operation == "get_wiki_page" {
        add(
            &mut properties,
            "query",
            serde_json::json!({"type": "string"}),
        );
        required.push("query");
    }
    let paged = [
        "forgejo_api_coverage",
        "list_repository_branches",
        "list_repository_issues",
        "list_issue_comments",
        "list_repository_milestones",
        "list_pull_requests",
        "list_pull_request_reviews",
        "list_releases",
        "list_action_runs",
        "list_action_runners",
        "list_action_run_artifacts",
        "list_notifications",
        "list_wiki_pages",
        "list_webhooks",
    ];
    if paged.contains(&operation) {
        add(
            &mut properties,
            "limit",
            serde_json::json!({"type": "integer", "minimum": 1}),
        );
        add(
            &mut properties,
            "cursor",
            serde_json::json!({"type": "string"}),
        );
    }
    if matches!(
        operation,
        "list_repository_issues"
            | "list_pull_requests"
            | "list_action_runs"
            | "list_notifications"
            | "submit_pull_request_review"
    ) {
        add(
            &mut properties,
            "state",
            serde_json::json!({"type": "string"}),
        );
    }
    if operation == "list_repository_milestones" {
        add(
            &mut properties,
            "state",
            serde_json::json!({
                "type": "string",
                "enum": ["open", "closed", "all"],
                "default": "open",
                "description": "Milestone state filter; defaults to open. An empty list is a real empty page."
            }),
        );
    }
    if matches!(
        operation,
        "create_issue_comment" | "submit_pull_request_review"
    ) {
        add(
            &mut properties,
            "body",
            serde_json::json!({
                "type": "string", "description": "Bounded comment or review text."
            }),
        );
        required.push("body");
    } else if let Some(body_schema) = structured_body_schema(operation) {
        add(&mut properties, "body", body_schema);
        required.push("body");
    }
    if operation == "submit_pull_request_review" {
        add(
            &mut properties,
            "commit_id",
            serde_json::json!({
                "type": "string",
                "pattern": "^[0-9a-fA-F]{40}$",
                "description": "Exact 40-character pull-request head commit id the review must be pinned to."
            }),
        );
        required.push("commit_id");
    }
    // `operation_lease` is deliberately not advertised in the model-visible
    // schema. The maintained Punch governance layer injects it below model
    // tool arguments after real broker admission; the gateway accepts it in the
    // request struct but never presents it as a model-controlled field.
    let approval_operations = [
        "grant_repository_collaborator_access",
        "update_repository",
        "update_branch_protection",
        "delete_repository",
        "merge_pull_request",
        "update_pull_request_branch",
        "update_issue_state",
        "update_issue_milestone",
        "update_repository_milestone",
        "delete_repository_milestone",
        "create_organization_team",
        "delete_action_runner",
        "create_webhook",
        "update_webhook",
        "delete_webhook",
    ];
    if approval_operations.contains(&operation) {
        add(
            &mut properties,
            "approval_id",
            serde_json::json!({"type": "string"}),
        );
    }
    let dry_run_operations = [
        "grant_repository_collaborator_access",
        "dispatch_workflow",
        "rerun_action_run",
        "rerun_failed_action_job",
        "create_branch",
        "submit_pull_request_review",
        "create_release",
        "create_wiki_page",
        "update_wiki_page",
        "create_pull_request",
        "update_pull_request",
        "request_reviewers",
        "create_repository_file",
        "update_repository_file",
        "commit_repository_files",
        "delete_branch",
        "update_repository",
        "update_branch_protection",
        "delete_repository",
        "merge_pull_request",
        "update_pull_request_branch",
        "update_issue_state",
        "update_issue_milestone",
        "create_repository_milestone",
        "update_repository_milestone",
        "delete_repository_milestone",
        "create_organization_team",
        "delete_action_runner",
        "create_webhook",
        "update_webhook",
        "delete_webhook",
    ];
    if dry_run_operations.contains(&operation) {
        add(
            &mut properties,
            "dry_run",
            serde_json::json!({"type": "boolean", "default": false}),
        );
    }
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

fn validate_approval_state_field(
    requested_operation: &str,
    state: Option<&str>,
) -> Result<(), String> {
    if state.is_none() {
        return Ok(());
    }
    let schema = mcp_operation_input_schema(requested_operation);
    let accepts_state = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|properties| properties.contains_key("state"));
    if accepts_state {
        return Ok(());
    }
    Err(format!(
        "state is not accepted by {requested_operation}; omit state and bind supported preconditions in the exact operation body"
    ))
}

fn policy_decision_for_request(
    registry: &OperationRegistry,
    body: &McpProbeRequest,
    scopes: &BTreeSet<String>,
) -> Result<policy::PolicyDecision, policy::PolicyError> {
    if body.operation == "submit_pull_request_review" {
        registry.decide_pull_request_review(body.state.as_deref().unwrap_or("COMMENT"), scopes)
    } else if body.operation == "list_action_runners" {
        let admin_scope = body
            .target
            .as_deref()
            .and_then(|target| RunnerScopeTarget::parse(target).ok())
            .is_some_and(|target| target.is_admin());
        registry.decide_action_runner_list(admin_scope, scopes)
    } else {
        registry.decide(&body.operation, scopes)
    }
}

fn mcp_operation_from_tool_call(params: ToolsCallParams) -> Result<McpProbeRequest, String> {
    if params.arguments.contains_key("operation") {
        return Err(
            "tools/call arguments must not contain operation; the MCP tool name selects it"
                .to_string(),
        );
    }
    let mut operation = params.arguments;
    operation.insert(
        "operation".to_string(),
        serde_json::Value::String(params.name),
    );
    serde_json::from_value(serde_json::Value::Object(operation))
        .map_err(|err| format!("invalid tool arguments: {err}"))
}

async fn wrap_operation_response(
    id: Option<serde_json::Value>,
    response: Response,
    modern: bool,
) -> Response {
    let status = response.status();
    let body = match to_bytes(response.into_body(), 1_048_576).await {
        Ok(body) => body,
        Err(err) => {
            return json_rpc_error(
                id,
                StatusCode::OK,
                -32603,
                format!("failed to read operation response: {err}"),
            );
        }
    };
    let payload = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_else(|_| {
        serde_json::json!({
            "error": String::from_utf8_lossy(&body),
            "status": status.as_u16()
        })
    });
    if status == StatusCode::UNAUTHORIZED {
        return (
            status,
            Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32001,
                    "message": "authentication required",
                    "data": payload
                }
            })),
        )
            .into_response();
    }
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let result = serde_json::json!({
        "content": [{
            "type": "text",
            "text": text
        }],
        "structuredContent": payload,
        "isError": !status.is_success()
    });
    if modern {
        modern_json_rpc_result(id, result)
    } else {
        json_rpc_result(id, result)
    }
}

fn modern_json_rpc_result(
    id: Option<serde_json::Value>,
    mut result: serde_json::Value,
) -> Response<Body> {
    if let Some(result) = result.as_object_mut() {
        result
            .entry("resultType")
            .or_insert_with(|| serde_json::Value::String("complete".to_string()));
        let meta = result
            .entry("_meta")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert(
                "io.modelcontextprotocol/serverInfo".to_string(),
                serde_json::json!({
                    "name": "forgejo-keycloak-rust-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }),
            );
        }
    }
    json_rpc_result(id, result)
}

fn json_rpc_result(id: Option<serde_json::Value>, result: serde_json::Value) -> Response<Body> {
    Json(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .into_response()
}

fn json_rpc_error(
    id: Option<serde_json::Value>,
    status: StatusCode,
    code: i64,
    message: impl Into<String>,
) -> Response<Body> {
    (
        status,
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message.into()
            }
        })),
    )
        .into_response()
}

async fn execute_mcp_operation(
    state: AppState,
    headers: HeaderMap,
    body: McpProbeRequest,
) -> Response {
    let request_id = Uuid::now_v7();
    if let Some(header) = state.trusted_headers.spoofed_header(&headers) {
        warn!(
            request_id = %request_id,
            header = header,
            "request denied because it supplied a trusted identity header"
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "trusted identity headers must be generated by the gateway, not supplied by callers",
        );
    }
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let principal = match state.validator.validate_authorization_header(authorization) {
        Ok(principal) => principal,
        Err(err) => {
            warn!(request_id = %request_id, error = %err, "authentication denied");
            return (
                StatusCode::UNAUTHORIZED,
                [(
                    axum::http::header::WWW_AUTHENTICATE,
                    format!(
                        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
                        state.resource.trim_end_matches("/mcp")
                    ),
                )],
                Json(serde_json::json!({ "request_id": request_id, "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let mut body = body;
    body.call_path = resolve_call_path(
        &headers,
        principal.oauth_client.as_deref(),
        &state.wrapper_oauth_clients,
    );
    match operation_lease_from_headers(&headers) {
        Ok(lease) => body.operation_lease = lease,
        Err(message) => return error_response(StatusCode::BAD_REQUEST, request_id, &message),
    }
    execute_mcp_operation_for_principal(request_id, state, principal, body).await
}

async fn download_action_artifact(
    State(state): State<AppState>,
    Path((owner, repo, run_id, artifact_id)): Path<(String, String, u64, u64)>,
    headers: HeaderMap,
) -> Response {
    let request_id = Uuid::now_v7();
    if state.trusted_headers.spoofed_header(&headers).is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "trusted identity headers must be generated by the gateway, not supplied by callers",
        );
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let principal = match state.validator.validate_authorization_header(authorization) {
        Ok(principal) => principal,
        Err(err) => {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer")],
                Json(serde_json::json!({ "request_id": request_id, "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let operation = "download_action_artifact";
    let target_text = artifact_download_target(&owner, &repo, run_id, artifact_id);
    let body = McpProbeRequest {
        operation: operation.to_string(),
        requested_operation: None,
        target: Some(target_text.clone()),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        commit_id: None,
        body: None,
        approval_id: None,
        operation_lease: None,
        call_path: resolve_call_path(
            &headers,
            principal.oauth_client.as_deref(),
            &state.wrapper_oauth_clients,
        ),
        takeover_reason: None,
        dry_run: false,
        unknown_fields: BTreeMap::new(),
    };
    let decision = match state.registry.decide(operation, &principal.scopes) {
        Ok(decision) => decision,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if !decision.allowed {
        audit_decision(
            request_id,
            &principal,
            None,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::FORBIDDEN, request_id, &decision.reason);
    }
    if run_id == 0 || artifact_id == 0 {
        audit_decision(
            request_id,
            &principal,
            None,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &ForgejoError::InvalidArtifactId.to_string(),
        );
    }
    let repository = match RepositoryTarget::parse(&format!("{owner}/{repo}")) {
        Ok(repository) => repository,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if matches!(
        access.mapping.principal_type,
        principal::PrincipalKind::Agent
    ) && let RateLimitDecision::Limited {
        retry_after_seconds,
    } = state
        .agent_rate_limiter
        .check(&principal.issuer, &principal.subject)
    {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after_seconds.to_string())],
            Json(serde_json::json!({
                "request_id": request_id,
                "error": "per-agent rate limit exceeded",
                "retry_after_seconds": retry_after_seconds
            })),
        )
            .into_response();
    }
    let download = match access
        .forgejo
        .open_action_artifact(
            &access.token,
            &repository,
            run_id,
            artifact_id,
            state.max_artifact_bytes,
        )
        .await
    {
        Ok(download) => download,
        Err(ForgejoError::ArtifactTooLarge { .. }) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                request_id,
                "artifact exceeds the configured download limit",
            );
        }
        Err(ForgejoError::ArtifactExpired | ForgejoError::ArtifactNotInRun) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(StatusCode::NOT_FOUND, request_id, "artifact is unavailable");
        }
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                None,
            );
            return forgejo_error_response(request_id, "Forgejo artifact download failed", err);
        }
    };
    let forgejo_status = download.response.status().as_u16();
    let audit = ArtifactTerminalAudit::new(
        AuditEvent {
            request_id,
            timestamp_epoch_ms: now_epoch_ms(),
            issuer: principal.issuer,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            principal_type: PrincipalType::from(access.mapping.principal_type),
            forgejo_user_id: access.mapping.forgejo_user_id,
            forgejo_login: Some(access.mapping.forgejo_login),
            call_path: body.call_path,
            tool: body.operation,
            target: body.target,
            resource_uri: None,
            url: None,
            risk: decision.risk,
            decision: AuditDecision::DownstreamFailure,
            approval_id: None,
            forgejo_status: Some(forgejo_status),
            duration_ms: 0,
            response_bytes: 0,
            details: None,
        },
        Arc::new(record_audit),
    );
    let disposition = format!("attachment; filename=\"artifact-{artifact_id}.zip\"");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("x-punch-artifact-size", download.size_in_bytes)
        .body(bounded_artifact_body(
            download.response,
            state.max_artifact_bytes,
            request_id,
            audit,
        ))
        .unwrap_or_else(|_| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                request_id,
                "failed to construct artifact response",
            )
        })
}

fn artifact_download_target(owner: &str, repo: &str, run_id: u64, artifact_id: u64) -> String {
    format!("forgejo://action-artifact/{owner}/{repo}/{run_id}/{artifact_id}")
}

type ArtifactAuditRecorder = Arc<dyn Fn(&AuditEvent) + Send + Sync>;

struct ArtifactTerminalAudit {
    event: Option<AuditEvent>,
    recorder: ArtifactAuditRecorder,
    transferred: u64,
}

impl ArtifactTerminalAudit {
    fn new(event: AuditEvent, recorder: ArtifactAuditRecorder) -> Self {
        Self {
            event: Some(event),
            recorder,
            transferred: 0,
        }
    }

    fn finish(&mut self, decision: AuditDecision) {
        if let Some(mut event) = self.event.take() {
            event.decision = decision;
            event.response_bytes = usize::try_from(self.transferred).unwrap_or(usize::MAX);
            (self.recorder)(&event);
        }
    }
}

impl Drop for ArtifactTerminalAudit {
    fn drop(&mut self) {
        // A body dropped before EOF, including a disconnected client, has no
        // proven complete transfer and is recorded as one downstream failure.
        self.finish(AuditDecision::DownstreamFailure);
    }
}

struct ArtifactStreamState {
    response: reqwest::Response,
    max_bytes: u64,
    request_id: Uuid,
    audit: ArtifactTerminalAudit,
}

fn bounded_artifact_body(
    response: reqwest::Response,
    max_bytes: u64,
    request_id: Uuid,
    audit: ArtifactTerminalAudit,
) -> Body {
    let stream = futures_util::stream::try_unfold(
        ArtifactStreamState {
            response,
            max_bytes,
            request_id,
            audit,
        },
        |mut state| async move {
            match state.response.chunk().await {
                Ok(Some(chunk)) => {
                    state.audit.transferred =
                        state.audit.transferred.saturating_add(chunk.len() as u64);
                    if state.audit.transferred > state.max_bytes {
                        warn!(
                            request_id = %state.request_id,
                            transferred = state.audit.transferred,
                            max_bytes = state.max_bytes,
                            "artifact stream stopped at configured byte limit"
                        );
                        state.audit.finish(AuditDecision::DownstreamFailure);
                        return Err(std::io::Error::other(
                            "artifact stream exceeded configured byte limit",
                        ));
                    }
                    Ok(Some((chunk, state)))
                }
                Ok(None) => {
                    state.audit.finish(AuditDecision::Allow);
                    Ok(None)
                }
                Err(err) => {
                    state.audit.finish(AuditDecision::DownstreamFailure);
                    Err(std::io::Error::other(format!(
                        "Forgejo artifact stream failed: {err}"
                    )))
                }
            }
        },
    );
    Body::from_stream(stream)
}

async fn execute_mcp_operation_for_principal(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
) -> Response {
    if body.operation_lease.is_some()
        && !matches!(
            body.operation.as_str(),
            "merge_pull_request"
                | "get_pull_request_operation_receipt"
                | "release_pull_request_operation"
        )
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation_lease is only accepted by merge_pull_request, get_pull_request_operation_receipt, and release_pull_request_operation",
        );
    }
    let decision = match policy_decision_for_request(&state.registry, &body, &principal.scopes) {
        Ok(decision) => decision,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "request_id": request_id, "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let status = if decision.allowed {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    if mapping
        .as_ref()
        .is_some_and(|mapping| matches!(mapping.principal_type, principal::PrincipalKind::Agent))
        && let RateLimitDecision::Limited {
            retry_after_seconds,
        } = state
            .agent_rate_limiter
            .check(&principal.issuer, &principal.subject)
    {
        warn!(
            request_id = %request_id,
            issuer = %principal.issuer,
            subject = %principal.subject,
            retry_after_seconds,
            "agent request rate limited"
        );
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after_seconds.to_string())],
            Json(serde_json::json!({
                "request_id": request_id,
                "error": "per-agent rate limit exceeded",
                "retry_after_seconds": retry_after_seconds
            })),
        )
            .into_response();
    }
    info!(
        request_id = %request_id,
        operation = %body.operation,
        actor = %principal.preferred_username.as_deref().unwrap_or(&principal.subject),
        target = ?body.target,
        pr_number = ?body.target.as_deref().and_then(pr_number_from_target),
        dry_run = body.dry_run,
        "mcp gateway request"
    );
    if decision.allowed {
        match body.operation.as_str() {
            "create_release" => {
                return create_release_response(request_id, state, principal, body, decision).await;
            }
            "upload_release_asset" => {
                return upload_release_asset_response(request_id, state, principal, body, decision)
                    .await;
            }
            "create_wiki_page" | "update_wiki_page" => {
                return write_wiki_page_response(request_id, state, principal, body, decision)
                    .await;
            }
            "create_pull_request" => {
                return create_pull_request_response(request_id, state, principal, body, decision)
                    .await;
            }
            "update_pull_request" | "request_reviewers" => {
                return pull_request_mutation_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "create_repository_file"
            | "update_repository_file"
            | "commit_repository_files"
            | "delete_branch"
            | "update_branch_protection"
            | "update_repository"
            | "delete_repository"
            | "grant_repository_collaborator_access"
            | "create_organization_team"
            | "delete_action_runner" => {
                return repository_mutation_response(request_id, state, principal, body, decision)
                    .await;
            }
            "merge_pull_request" => {
                return merge_pull_request_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_pull_request_operation_receipt" => {
                return operation_receipt_response(request_id, state, principal, body, decision)
                    .await;
            }
            "release_pull_request_operation" => {
                return release_operation_response(request_id, state, principal, body, decision)
                    .await;
            }
            "update_pull_request_branch" => {
                return update_pull_request_branch_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "update_issue_state" => {
                return update_issue_state_response(request_id, state, principal, body, decision)
                    .await;
            }
            "update_issue_milestone" => {
                return update_issue_milestone_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "create_repository_milestone"
            | "update_repository_milestone"
            | "delete_repository_milestone" => {
                return repository_milestone_write_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "create_webhook" | "update_webhook" | "delete_webhook" | "test_webhook" => {
                return webhook_write::webhook_write_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            _ => {}
        }
    }
    if decision.allowed && decision.approval_required {
        return approval_required_response(
            request_id,
            state,
            principal,
            body,
            decision,
            mapping.as_ref(),
        );
    }
    if decision.allowed {
        match body.operation.as_str() {
            "create_approval" => {
                return create_approval_response(request_id, state, principal, body, decision)
                    .await;
            }
            "forgejo_api_coverage" => {
                return forgejo_api_coverage_response(request_id, state, principal, body, decision);
            }
            "list_repository_metadata" => {
                return repository_metadata_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_branch_status" => {
                return branch_status_response(request_id, state, principal, body, decision).await;
            }
            "get_required_checks" => {
                return required_checks_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_repository_file" => {
                return repository_file_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_pr_checks" => {
                return pull_request_checks_response(request_id, state, principal, body, decision)
                    .await;
            }
            "list_action_run_jobs" | "get_action_job_logs" => {
                return action_diagnostic_response(request_id, state, principal, body, decision)
                    .await;
            }
            "list_action_runners" => {
                return list_action_runners_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_action_runner_registration_token" => {
                return runner_registration_token_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "dispatch_workflow" => {
                return workflow_dispatch_route::dispatch_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "rerun_action_run" | "rerun_failed_action_job" => {
                return action_rerun_route::rerun_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "create_branch" => {
                return create_branch_response(request_id, state, principal, body, decision).await;
            }
            "credential_reference_status" => {
                return credential_reference_status_response(
                    request_id, state, principal, body, decision,
                );
            }
            "stage_repository_file_content" => {
                return stage_repository_file_content_response(
                    request_id, state, principal, body, decision,
                );
            }
            "list_repository_issues" | "list_repository_assignees" => {
                return phase2_list_response(request_id, state, principal, body, decision).await;
            }
            "list_repository_branches" => {
                return phase2_list_response(request_id, state, principal, body, decision).await;
            }
            "create_issue" => {
                return create_issue_response(request_id, state, principal, body, decision).await;
            }
            "create_issue_comment" => {
                return create_issue_comment_response(request_id, state, principal, body, decision)
                    .await;
            }
            "list_pull_requests"
            | "list_pull_request_reviews"
            | "list_issue_comments"
            | "list_repository_milestones"
            | "list_releases"
            | "list_action_runs"
            | "list_action_run_artifacts"
            | "list_notifications"
            | "list_wiki_pages" => {
                return phase2_list_response(request_id, state, principal, body, decision).await;
            }
            "get_repository_milestone" => {
                return repository_milestone_response(request_id, state, principal, body, decision)
                    .await;
            }
            "get_pull_request_diff" => {
                return pull_request_diff_response(request_id, state, principal, body, decision)
                    .await;
            }
            "submit_pull_request_review" => {
                return submit_pull_request_review_response(
                    request_id, state, principal, body, decision,
                )
                .await;
            }
            "get_wiki_page" => {
                return get_wiki_page_response(request_id, state, principal, body, decision).await;
            }
            "list_webhooks" | "get_webhook" => {
                return webhook_read_response(request_id, state, principal, body, decision).await;
            }
            _ => {}
        }
    }
    // Audit records intentionally include identity and policy metadata only.
    // Raw bearer tokens and downstream service credentials must never be logged.
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: mapping
            .as_ref()
            .map(|mapping| PrincipalType::from(mapping.principal_type))
            .unwrap_or(PrincipalType::Unknown),
        forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
        forgejo_login: mapping
            .as_ref()
            .map(|mapping| mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: if decision.allowed {
            AuditDecision::Allow
        } else {
            AuditDecision::Deny
        },
        approval_id: None,
        forgejo_status: None,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    (
        status,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation.clone(),
            allowed: decision.allowed,
            reason: decision.reason,
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: None,
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn begin_pr_admission(
    state: &AppState,
    access: &ForgejoAccess,
    repository: &RepositoryTarget,
    existing: Option<&NumberedTarget>,
    request_id: Uuid,
    principal: &identity::Principal,
    body: &McpProbeRequest,
) -> Result<(Option<QueueLease>, Option<AdmissionReceipt>), QueueError> {
    let Some(mut lease) = state.pr_queue.acquire(repository)? else {
        return Ok((None, None));
    };
    if let Some(existing) = existing {
        let (pull, _) = access
            .forgejo
            .get_pull_request(&access.token, existing)
            .await?;
        match pull.state.as_deref() {
            Some("open") => return Ok((Some(lease), None)),
            Some("closed") => {}
            _ => {
                return Err(QueueError::Forgejo(ForgejoError::Request(
                    "unknown PR state; cannot admit reopen".into(),
                )));
            }
        }
    }
    let receipt = lease
        .admit(
            &access.forgejo,
            &access.token,
            repository,
            AdmissionAttempt {
                request_id,
                issuer: &principal.issuer,
                subject: &principal.subject,
                operation: &body.operation,
                target: body.target.as_deref().unwrap_or_default(),
                payload: body.body.as_deref().expect("validated PR mutation payload"),
                forgejo_login: Some(&access.mapping.forgejo_login),
            },
        )
        .await?;
    Ok((Some(lease), Some(receipt)))
}

fn queue_error_response(request_id: Uuid, err: QueueError) -> Response {
    let status = match &err {
        QueueError::Busy
        | QueueError::Full { .. }
        | QueueError::ReconciliationUnavailable { .. } => StatusCode::CONFLICT,
        QueueError::Forgejo(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    };
    error_response(status, request_id, &err.to_string())
}

fn settle_pr_admission(lease: &mut Option<QueueLease>) -> Result<(), QueueError> {
    if let Some(lease) = lease {
        lease.settle()?;
    }
    Ok(())
}

fn pr_mutation_definitively_rejected(err: &ForgejoError) -> bool {
    matches!(err, ForgejoError::PullRequestRejected { status, .. }
        if status.is_client_error() && *status != StatusCode::REQUEST_TIMEOUT)
        || matches!(
            err,
            ForgejoError::PullRequestDraftPrefixUnknown | ForgejoError::PullRequestDraftTitleEmpty
        )
}

/// A complete `500 Internal Server Error` reply means the gateway received a
/// completed application failure rather than a timeout or disconnect, so a
/// later complete repository scan may prove non-application. Proxy or upstream
/// availability statuses (502, 503, 504), timeouts, transport failures and
/// incomplete readbacks stay unknown because the upstream may still be
/// processing. A creation that committed before the error is found by the scan
/// and retained instead of being called non-applied.
fn pr_mutation_definitive_backend_error(err: &ForgejoError) -> bool {
    matches!(
        err,
        ForgejoError::PullRequestRejected { status, .. }
            if *status == StatusCode::INTERNAL_SERVER_ERROR
    )
}

fn record_pr_admission_definitive_error(lease: &mut Option<QueueLease>) -> Result<(), QueueError> {
    if let Some(lease) = lease {
        lease.record_definitive_error()?;
    }
    Ok(())
}

/// A refused close-keyword decision and the HTTP status it reports.
struct BodyGateFailure {
    status: StatusCode,
    message: String,
}

/// Enforce the explicit close-keyword contract before a pull-request write.
///
/// Every open issue the body names must be closed by a native keyword or marked
/// informational, and every issue the title names as completed must be closed by
/// the body. A closed issue, a pull request and an absent issue need no marker.
/// Returns the model-facing refusal naming both remedies, or the read failure when
/// an issue state cannot be resolved.
async fn enforce_pull_request_body(
    access: &ForgejoAccess,
    target: &RepositoryTarget,
    title: &str,
    body: &str,
) -> Result<(), BodyGateFailure> {
    let parsed = close_keyword::classify(title, body, Some(&target.full_name()));
    let mut facts = BTreeMap::new();
    let resolve = close_keyword::issues_to_resolve(&parsed);
    if resolve.len() > MAX_CLOSE_KEYWORD_ISSUE_READS {
        return Err(BodyGateFailure {
            status: StatusCode::BAD_REQUEST,
            message: format!(
                "the body names {} issues that need a state read; keep the delivery and its references to at most {} issues. The pull request was not created.",
                resolve.len(),
                MAX_CLOSE_KEYWORD_ISSUE_READS
            ),
        });
    }
    for number in resolve {
        match access
            .forgejo
            .get_issue_facts(&access.token, target, number)
            .await
        {
            Ok(Some(found)) => {
                facts.insert(number, found);
            }
            Ok(None) => {}
            Err(err) => {
                return Err(BodyGateFailure {
                    status: StatusCode::BAD_GATEWAY,
                    message: format!(
                        "the close-keyword check could not read issue #{number}: {err}; the pull request was not created"
                    ),
                });
            }
        }
    }
    close_keyword::enforce(&parsed, &facts).map_err(|refusal| BodyGateFailure {
        status: StatusCode::BAD_REQUEST,
        message: format!("{refusal}. The pull request was not created."),
    })
}

async fn create_pull_request_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match CreatePullRequestOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return create_pull_request_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if let Err(failure) = enforce_pull_request_body(
        &access,
        &target,
        &options.title,
        options.body.as_deref().unwrap_or(""),
    )
    .await
    {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(failure.status, request_id, &failure.message);
    }
    if let Some(reviewer) = options
        .reviewers
        .iter()
        .find(|reviewer| reviewer.eq_ignore_ascii_case(&access.mapping.forgejo_login))
    {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &format!(
                "create_pull_request cannot request the mapped principal {reviewer} as the new pull request's own reviewer; choose an independent reviewer"
            ),
        );
    }
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let (mut queue_lease, queue_admission) = match begin_pr_admission(
        &state, &access, &target, None, request_id, &principal, &body,
    )
    .await
    {
        Ok(admission) => admission,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return queue_error_response(request_id, err);
        }
    };
    let (pull_request_result, forgejo_status) = match access
        .forgejo
        .create_pull_request(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            if pr_mutation_definitively_rejected(&err) {
                if let Err(error) = settle_pr_admission(&mut queue_lease) {
                    audit_decision(
                        request_id,
                        &principal,
                        Some(&access.mapping),
                        &body,
                        &decision,
                        AuditDecision::DownstreamFailure,
                        None,
                    );
                    return queue_error_response(request_id, error);
                }
            } else if pr_mutation_definitive_backend_error(&err)
                && let Err(error) = record_pr_admission_definitive_error(&mut queue_lease)
            {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::DownstreamFailure,
                    None,
                );
                return queue_error_response(request_id, error);
            }
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return forgejo_error_response(request_id, "Forgejo pull-request creation failed", err);
        }
    };
    if let Err(error) = settle_pr_admission(&mut queue_lease) {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::DownstreamFailure,
            None,
        );
        return queue_error_response(request_id, error);
    }
    let reconciliation_details = queue_admission
        .as_ref()
        .and_then(|admission| admission.reconciliation.as_ref())
        .map(|report| serde_json::json!({"pr_queue_reconciliation": report}));
    audit_success_with_details(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
        reconciliation_details,
    );
    let result = serde_json::json!({
        "approval": approval,
        "queue_admission": queue_admission,
        "pull_request": pull_request_result.pull_request,
        "readback": pull_request_result.readback,
        "resource_uri": pull_request_result.resource_uri,
        "requested_reviewers": pull_request_result.requested_reviewers,
        "reviewer_request_status": pull_request_result.reviewer_request_status,
        "reviewer_request_error": pull_request_result.reviewer_request_error,
    });
    log_gateway_readback(
        request_id,
        &body.operation,
        body.target.as_deref(),
        result
            .get("pull_request")
            .and_then(|pull| pull.get("number"))
            .and_then(|number| number.as_u64()),
        "create_pull_request",
        result.get("readback"),
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation.clone(),
            allowed: true,
            reason: "required scope present and pull request created by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

enum PullRequestMutation {
    Update(UpdatePullRequestOptions),
    Reviewers(RequestReviewersOptions),
}

#[derive(Clone)]
enum RepositoryMutation {
    CreateFile(RepositoryFileTarget, RepositoryFileWriteOptions),
    UpdateFile(RepositoryFileTarget, RepositoryFileWriteOptions),
    CommitFiles(RepositoryTarget, commit_manifest::RepositoryCommitManifest),
    DeleteBranch(BranchTarget),
    UpdateBranchProtection(BranchTarget, UpdateBranchProtectionOptions),
    UpdateRepository(RepositoryTarget, UpdateRepositoryOptions),
    GrantCollaboratorAccess(RepositoryTarget, GrantRepositoryCollaboratorAccessOptions),
    DeleteRepository(RepositoryTarget),
    CreateOrganizationTeam(String, CreateOrganizationTeamOptions),
    DeleteActionRunner(RunnerScopeTarget, DeleteActionRunnerOptions),
}

fn resolve_repository_mutation_staging(
    state: &AppState,
    mutation: &RepositoryMutation,
    body: &McpProbeRequest,
) -> Result<RepositoryMutation, String> {
    match mutation {
        RepositoryMutation::CreateFile(target, options) => {
            let options = resolve_staged_repository_options(state, target, options, body)?;
            Ok(RepositoryMutation::CreateFile(target.clone(), options))
        }
        RepositoryMutation::UpdateFile(target, options) => {
            let options = resolve_staged_repository_options(state, target, options, body)?;
            Ok(RepositoryMutation::UpdateFile(target.clone(), options))
        }
        _ => Ok(mutation.clone()),
    }
}

fn resolve_staged_repository_options(
    state: &AppState,
    target: &RepositoryFileTarget,
    options: &RepositoryFileWriteOptions,
    body: &McpProbeRequest,
) -> Result<RepositoryFileWriteOptions, String> {
    if !options.is_staged() {
        return Ok(options.clone());
    }
    let Some(store) = state.content_staging_store.as_ref() else {
        return Err(ContentStagingError::NotConfigured.to_string());
    };
    let staging_id = options
        .staging_id
        .as_deref()
        .ok_or_else(|| ContentStagingError::MissingStagingId.to_string())?;
    let content_sha256 = options
        .content_sha256
        .as_deref()
        .ok_or_else(|| ContentStagingError::HashMismatch.to_string())?;
    let request_target = body
        .target
        .as_deref()
        .ok_or_else(|| ContentStagingError::MissingTarget.to_string())?;
    let resolved = store
        .resolve(staging_id, request_target, content_sha256)
        .map_err(|err| err.to_string())?;
    let mut resolved_options = options.clone();
    resolved_options
        .apply_resolved_content(
            &resolved.staging_id.to_string(),
            &resolved.content_sha256,
            &resolved.content_base64,
        )
        .map_err(|_| ForgejoError::InvalidRepositoryFileOptions.to_string())?;
    if resolved_options.content.is_none() {
        return Err(ForgejoError::InvalidRepositoryFileOptions.to_string());
    }
    let _ = target;
    Ok(resolved_options)
}

fn stage_repository_file_content_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let Some(target) = body.target.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "repository file target is required",
        );
    };
    if RepositoryFileTarget::parse(target).is_err() && NumberedTarget::parse(target).is_err() {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "staging target must be a repository file or owner/repository#number release target",
        );
    }
    let Some(store) = state.content_staging_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ContentStagingError::NotConfigured.to_string(),
        );
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let payload = match body.body.as_deref() {
        Some(body) => body,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "staging body must contain bounded base64 content",
            );
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(payload) {
        Ok(value) => value,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "staging body must be JSON with bounded base64 content",
            );
        }
    };
    let content = parsed
        .get("content")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let expected_sha256 = parsed
        .get("content_sha256")
        .and_then(|value| value.as_str());
    let content_encoding = parsed
        .get("content_encoding")
        .and_then(|value| value.as_str());
    let grant = match store.stage_encoded(
        target,
        content,
        content_encoding,
        expected_sha256,
        &principal,
        &access.mapping,
    ) {
        Ok(grant) => grant,
        Err(err) => {
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "repository file content staged for hash-bound approval".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(grant).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn repository_mutation_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mutation = match body.operation.as_str() {
        "create_repository_file" | "update_repository_file" => {
            let Some(target) = body.target.as_deref() else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "repository file target is required",
                );
            };
            let target = match RepositoryFileTarget::parse(target) {
                Ok(target) => target,
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            };
            let update = body.operation == "update_repository_file";
            match RepositoryFileWriteOptions::from_body(body.body.as_deref(), update) {
                Ok(options) if update => RepositoryMutation::UpdateFile(target, options),
                Ok(options) => RepositoryMutation::CreateFile(target, options),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "commit_repository_files" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match commit_manifest::RepositoryCommitManifest::from_body(body.body.as_deref()) {
                Ok(manifest) => RepositoryMutation::CommitFiles(target, manifest),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "delete_branch" => {
            let Some(target) = body.target.as_deref() else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "branch target is required",
                );
            };
            match BranchTarget::parse(target) {
                Ok(target) => RepositoryMutation::DeleteBranch(target),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "update_branch_protection" => {
            let Some(target) = body.target.as_deref() else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "branch target is required",
                );
            };
            let target = match BranchTarget::parse(target) {
                Ok(target) => target,
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            };
            match UpdateBranchProtectionOptions::from_body(body.body.as_deref()) {
                Ok(options) => {
                    if let Err(err) = options.validate_target(&target) {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            request_id,
                            &err.to_string(),
                        );
                    }
                    RepositoryMutation::UpdateBranchProtection(target, options)
                }
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "update_repository" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match UpdateRepositoryOptions::from_body(body.body.as_deref()) {
                Ok(options) => RepositoryMutation::UpdateRepository(target, options),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "grant_repository_collaborator_access" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match GrantRepositoryCollaboratorAccessOptions::from_body(body.body.as_deref()) {
                Ok(options) => RepositoryMutation::GrantCollaboratorAccess(target, options),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        "create_organization_team" => {
            let Some(target) = body.target.as_deref() else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "organization target is required",
                );
            };
            let organization = target.trim().trim_end_matches('/').to_string();
            if organization.is_empty() || organization.contains('/') {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "organization target must be a bare organization name",
                );
            }
            match CreateOrganizationTeamOptions::from_body(body.body.as_deref()) {
                Ok(options) => RepositoryMutation::CreateOrganizationTeam(organization, options),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err);
                }
            }
        }
        "delete_repository" => match parse_repository_target(&body, request_id) {
            Ok(target) => RepositoryMutation::DeleteRepository(target),
            Err(response) => return response,
        },
        "delete_action_runner" => {
            if let Some(error) = delete_action_runner_request_error(&body) {
                return error_response(StatusCode::BAD_REQUEST, request_id, error);
            }
            let Some(target) = body.target.as_deref() else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    "runner target is required",
                );
            };
            let target = match RunnerScopeTarget::parse(target) {
                Ok(target) => target,
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            };
            match DeleteActionRunnerOptions::from_body(body.body.as_deref()) {
                Ok(options) => RepositoryMutation::DeleteActionRunner(target, options),
                Err(err) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
                }
            }
        }
        _ => unreachable!("only registered repository mutations call this handler"),
    };
    if body.dry_run && body.operation != "grant_repository_collaborator_access" {
        if let RepositoryMutation::UpdateBranchProtection(target, options) = &mutation {
            return branch_protection_preview_response(
                request_id, &state, &principal, &body, &decision, target, options,
            )
            .await;
        }
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: decision.approval_required,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": body.operation,
                    "approval_required": decision.approval_required,
                    "approval_store_configured": state.approval_store.is_some(),
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let approval = if body.dry_run && body.operation == "grant_repository_collaborator_access" {
        None
    } else {
        match consume_approval_when_required(
            request_id,
            &state,
            &principal,
            &access.mapping,
            &body,
            &decision,
        ) {
            Ok(approval) => approval,
            Err(response) => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return response;
            }
        }
    };
    let mutation = match resolve_repository_mutation_staging(&state, &mutation, &body) {
        Ok(mutation) => mutation,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(StatusCode::FORBIDDEN, request_id, &err.to_string());
        }
    };
    let executed = match mutation {
        RepositoryMutation::CreateFile(target, options) => access
            .forgejo
            .write_repository_file(&access.token, &target, &options, false)
            .await
            .map(|(summary, status)| (serde_json::json!({"file": summary}), status)),
        RepositoryMutation::UpdateFile(target, options) => access
            .forgejo
            .write_repository_file(&access.token, &target, &options, true)
            .await
            .map(|(summary, status)| (serde_json::json!({"file": summary}), status)),
        RepositoryMutation::CommitFiles(target, manifest) => {
            let Some(store) = state.content_staging_store.as_ref() else {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    request_id,
                    &ContentStagingError::NotConfigured.to_string(),
                );
            };
            let resolved = match manifest.inspect_staged_files_limited(
                store,
                &target,
                access.forgejo.commit_limits().0,
                access.forgejo.commit_limits().1,
            ) {
                Ok(resolved) => resolved,
                Err(err) => {
                    let budget = matches!(err, ContentStagingError::BatchBudgetExceeded { .. });
                    audit_decision(
                        request_id,
                        &principal,
                        Some(&access.mapping),
                        &body,
                        &decision,
                        if budget {
                            AuditDecision::DownstreamFailure
                        } else {
                            AuditDecision::Deny
                        },
                        None,
                    );
                    return error_response(
                        if budget {
                            StatusCode::PAYLOAD_TOO_LARGE
                        } else {
                            StatusCode::FORBIDDEN
                        },
                        request_id,
                        &err.to_string(),
                    );
                }
            };
            let options = manifest.build_change_files_options(resolved);
            let readback = match forgejo::ChangeFilesReadbackExpectation::from_options(
                manifest.sha.clone(),
                manifest.message.clone(),
                &options,
            ) {
                Ok(readback) => readback,
                Err(err) => {
                    audit_decision(
                        request_id,
                        &principal,
                        Some(&access.mapping),
                        &body,
                        &decision,
                        AuditDecision::Deny,
                        None,
                    );
                    return error_response(StatusCode::FORBIDDEN, request_id, &err.to_string());
                }
            };
            match access
                .forgejo
                .change_repository_files(&access.token, &target, &options, Some(&readback))
                .await
            {
                Ok((summary, status)) => {
                    if let Err(err) = manifest.consume_staged_files(store, &target) {
                        audit_decision(
                            request_id,
                            &principal,
                            Some(&access.mapping),
                            &body,
                            &decision,
                            AuditDecision::DownstreamFailure,
                            None,
                        );
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            request_id,
                            &err.to_string(),
                        );
                    }
                    let _ = manifest.purge_staged_blobs(store);
                    Ok((serde_json::json!({"commit": summary}), status))
                }
                Err(err) => Err(err),
            }
        }
        RepositoryMutation::DeleteBranch(target) => access
            .forgejo
            .delete_branch(&access.token, &target)
            .await
            .map(|status| (serde_json::json!({"deleted": true}), status)),
        RepositoryMutation::UpdateBranchProtection(target, options) => access
            .forgejo
            .update_branch_protection(&access.token, &target, &options)
            .await
            .map(|(update, status)| {
                (
                    serde_json::json!({
                        "branch_protection": update.protection,
                        "branch_protection_change": update.change,
                    }),
                    status,
                )
            }),
        RepositoryMutation::UpdateRepository(target, options) => access
            .forgejo
            .update_repository(&access.token, &target, &options)
            .await
            .map(|(repository, status)| (serde_json::json!({"repository": repository}), status)),
        RepositoryMutation::GrantCollaboratorAccess(target, options) => {
            access
                .forgejo
                .grant_repository_collaborator_access(
                    &access.token,
                    &target,
                    &options,
                    body.dry_run,
                )
                .await
        }
        RepositoryMutation::CreateOrganizationTeam(organization, options) => access
            .forgejo
            .create_organization_team(&access.token, organization.as_str(), &options)
            .await
            .map(|(team, status)| (serde_json::json!({"team": team}), status)),
        RepositoryMutation::DeleteRepository(target) => access
            .forgejo
            .delete_repository(&access.token, &target)
            .await
            .map(|status| (serde_json::json!({"deleted": true}), status)),
        RepositoryMutation::DeleteActionRunner(target, options) => access
            .forgejo
            .delete_action_runner(&access.token, &target, &options)
            .await
            .map(|(result, status)| (serde_json::to_value(result).unwrap_or_default(), status)),
    };
    let (result, forgejo_status) = match executed {
        Ok(result) => result,
        Err(err @ ForgejoError::ChangeFilesOutcomePending { .. }) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return change_files_pending_response(request_id, err);
        }
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo repository mutation failed", err);
        }
    };
    let audit_details = branch_protection_audit_details(&body, &result);
    audit_success_with_details(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
        audit_details,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: if body.dry_run {
                "mapped Forgejo permission preview completed; no mutation executed"
            } else {
                "required scope present and governed Forgejo repository mutation completed"
            }
            .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({"approval": approval, "result": result})),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

/// Dry-run preview for a branch-protection update. It reads the current rule
/// and returns the diff, but never writes to Forgejo and never consumes an
/// approval.
#[allow(clippy::too_many_arguments)]
async fn branch_protection_preview_response(
    request_id: Uuid,
    state: &AppState,
    principal: &identity::Principal,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    target: &BranchTarget,
    options: &UpdateBranchProtectionOptions,
) -> axum::response::Response {
    let access = match forgejo_access(state, principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let change = match access
        .forgejo
        .preview_branch_protection(&access.token, target, options)
        .await
    {
        Ok(change) => change,
        Err(err) => {
            audit_decision_with_details(
                request_id,
                principal,
                Some(&access.mapping),
                body,
                decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
                None,
            );
            return forgejo_error_response(
                request_id,
                "Forgejo branch-protection preview failed",
                err,
            );
        }
    };
    let apply_allowed = change.projection_gap_identities.is_empty();
    let preview = serde_json::json!({
        "dry_run": true,
        "would_execute": false,
        "apply_allowed": apply_allowed,
        "operation": body.operation,
        "resource_uri": format!(
            "forgejo://branch-protection/{}/{}/{}",
            target.repository.owner, target.repository.repo, target.branch
        ),
        "before": change.before,
        "proposed": change.after,
        "changes": change.changes,
        "projection_gap_identities": change.projection_gap_identities,
        "approval_required": decision.approval_required,
        "approval_store_configured": state.approval_store.is_some(),
    });
    audit_decision_with_details(
        request_id,
        principal,
        Some(&access.mapping),
        body,
        decision,
        AuditDecision::Allow,
        None,
        Some(preview.clone()),
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject.clone(),
            oauth_client: principal.oauth_client.clone(),
            preferred_username: principal.preferred_username.clone(),
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation.clone(),
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target.clone(),
            repository: None,
            result: Some(preview),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn pull_request_mutation_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let mutation = match body.operation.as_str() {
        "update_pull_request" => UpdatePullRequestOptions::from_body(body.body.as_deref())
            .map(PullRequestMutation::Update),
        "request_reviewers" => RequestReviewersOptions::from_body(body.body.as_deref())
            .map(PullRequestMutation::Reviewers),
        _ => unreachable!("only registered pull-request mutations call this handler"),
    };
    let mutation = match mutation {
        Ok(mutation) => mutation,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        let preview = match &mutation {
            PullRequestMutation::Update(options) => {
                serde_json::json!({"update_options": options})
            }
            PullRequestMutation::Reviewers(options) => {
                serde_json::json!({"reviewer_options": options})
            }
        };
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: decision.approval_required,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": body.operation,
                    "resource_uri": format!(
                        "forgejo://pull/{}/{}/{}",
                        target.repository.owner, target.repository.repo, target.number
                    ),
                    "mutation": preview,
                    "approval_required": decision.approval_required,
                    "approval_store_configured": state.approval_store.is_some(),
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let operation = body.operation.clone();
    let (mut queue_lease, queue_admission) = if matches!(&mutation,
        PullRequestMutation::Update(options) if options.state.as_deref() == Some("open"))
    {
        match begin_pr_admission(
            &state,
            &access,
            &target.repository,
            Some(&target),
            request_id,
            &principal,
            &body,
        )
        .await
        {
            Ok(admission) => admission,
            Err(err) => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return queue_error_response(request_id, err);
            }
        }
    } else {
        (None, None)
    };
    let mutation_result = match mutation {
        PullRequestMutation::Update(options) => access
            .forgejo
            .update_pull_request(&access.token, &target, &options)
            .await
            .map(|(pull_request, status)| {
                (
                    serde_json::json!({"pull_request": pull_request}),
                    status,
                    "required scope present and pull request updated by Forgejo",
                )
            }),
        PullRequestMutation::Reviewers(options) => access
            .forgejo
            .request_reviewers(&access.token, &target, &options)
            .await
            .map(|(reviewers, status)| {
                (
                    serde_json::json!({"requested_reviewers": reviewers}),
                    status,
                    "required scope present and reviewers requested through Forgejo",
                )
            }),
    };
    let (result, forgejo_status, reason) = match mutation_result {
        Ok(result) => result,
        Err(err) => {
            if pr_mutation_definitively_rejected(&err) {
                if let Err(error) = settle_pr_admission(&mut queue_lease) {
                    audit_decision(
                        request_id,
                        &principal,
                        Some(&access.mapping),
                        &body,
                        &decision,
                        AuditDecision::DownstreamFailure,
                        None,
                    );
                    return queue_error_response(request_id, error);
                }
            } else if pr_mutation_definitive_backend_error(&err)
                && let Err(error) = record_pr_admission_definitive_error(&mut queue_lease)
            {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::DownstreamFailure,
                    None,
                );
                return queue_error_response(request_id, error);
            }
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            if let ForgejoError::ReviewerSelectionDenied { repository } = &err {
                return error_response(
                    StatusCode::FORBIDDEN,
                    request_id,
                    &reviewer_selection_denied_message(&access.mapping.forgejo_login, repository),
                );
            }
            if matches!(
                &err,
                ForgejoError::ReviewerIsAuthor { .. } | ForgejoError::ReviewerAuthorUnknown { .. }
            ) {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    &format!("Forgejo pull-request mutation failed: {err}"),
                );
            }
            return forgejo_error_response(request_id, "Forgejo pull-request mutation failed", err);
        }
    };
    if let Err(error) = settle_pr_admission(&mut queue_lease) {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::DownstreamFailure,
            None,
        );
        return queue_error_response(request_id, error);
    }
    let reconciliation_details = queue_admission
        .as_ref()
        .and_then(|admission| admission.reconciliation.as_ref())
        .map(|report| serde_json::json!({"pr_queue_reconciliation": report}));
    audit_success_with_details(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
        reconciliation_details,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation,
            allowed: true,
            reason: reason.to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "approval": approval,
                "result": result,
                "queue_admission": queue_admission,
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn create_branch_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match CreateBranchOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: false,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": "create_branch",
                    "resource_uri": target.resource_uri(),
                    "branch_options": options,
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (branch, forgejo_status) = match access
        .forgejo
        .create_branch(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo branch creation failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and Forgejo branch created".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(branch).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn create_pull_request_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: RepositoryTarget,
    options: CreatePullRequestOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation.clone(),
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": "create_pull_request",
                "queue_admission": {
                    "configured_limit": state.pr_queue.limit(&target),
                    "reserved": false,
                    "capacity_checked": false,
                },
                "resource_uri": target.resource_uri(),
                "pull_request_options": options,
                "approval_required": decision.approval_required,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn merge_pull_request_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    mut body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match MergePullRequestOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return merge_pull_request_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let receipt_lease = body.operation_lease.clone();
    let receipt_identity = match receipt_lease.as_ref() {
        Some(lease) => {
            let operation_digest = match merge_request_digest(body.body.as_deref()) {
                Ok(digest) => digest,
                Err(message) => {
                    return error_response(StatusCode::BAD_REQUEST, request_id, &message);
                }
            };
            if !state.operation_receipts.enabled() {
                return receipt_error_response(request_id, ReceiptError::NotConfigured);
            }
            let receipt_principal = receipt_principal(&principal);
            match state.operation_receipts.get_bound(
                lease,
                &receipt_principal,
                "merge_pull_request",
                &receipt_target(&target),
            ) {
                Ok(receipt) if receipt.status != ReceiptStatus::Recorded => {
                    if receipt.operation_digest != operation_digest {
                        let mapping = state
                            .principal_mapper
                            .as_ref()
                            .and_then(|mapper| mapper.resolve(&principal).ok());
                        audit_decision(
                            request_id,
                            &principal,
                            mapping,
                            &body,
                            &decision,
                            AuditDecision::Deny,
                            None,
                        );
                        return error_response(
                            StatusCode::CONFLICT,
                            request_id,
                            "the existing operation receipt is bound to a different gateway operation payload; start a new operation_id for a changed merge body",
                        );
                    }
                    return existing_merge_receipt_response(
                        request_id, &state, principal, body, &decision, receipt,
                    );
                }
                Ok(_) | Err(ReceiptError::NotFound) => {}
                Err(err) => return receipt_error_response(request_id, err),
            }
            Some((operation_digest, receipt_principal))
        }
        None => None,
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let Some(store) = state.approval_store.as_ref() else {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    if state.require_merge_reservation
        && state.standing_merge_approval
        && body.approval_id.is_none()
    {
        let target_text = body.target.clone().unwrap_or_default();
        match admit_standing_merge_approval(
            request_id,
            &state,
            &principal,
            &body,
            &decision,
            &access.mapping,
            &target_text,
            &target,
            &access,
            store,
        )
        .await
        {
            Ok(StandingMergeAdmission::Admitted(approval_id)) => {
                body.approval_id = Some(approval_id.to_string());
            }
            Ok(StandingMergeAdmission::AlreadyMerged(readback)) => {
                let result = serde_json::json!({
                    "already_merged": true,
                    "merged": false,
                    "standing_approval": {"admitted": false},
                    "readback": readback,
                });
                return merge_success_response(
                    request_id,
                    &state,
                    principal,
                    body,
                    &decision,
                    &access.mapping,
                    result,
                    "the pull request was already merged by another party; no approval record was created and no merge was executed",
                );
            }
            Err(response) => return response,
        }
    }
    let claimed_approval_id = body
        .approval_id
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok());
    if state.require_merge_reservation {
        match store.active_merge_record(&merge_reservation_key(&target), body.target.as_deref()) {
            Ok(Some(active)) if Some(active.approval_id) != claimed_approval_id => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return error_response(
                    StatusCode::CONFLICT,
                    request_id,
                    &format!(
                        "the merge reservation for {} is held by {} until epoch {}; this caller's approval record is not that reservation",
                        body.target.as_deref().unwrap_or_default(),
                        active.forgejo_login,
                        active.expires_at_epoch
                    ),
                );
            }
            Ok(None) if claimed_approval_id.is_some() => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return error_response(
                    StatusCode::CONFLICT,
                    request_id,
                    "no active merge reservation exists for this pull request; request the approval through create_approval so the pre-merge checks and reservation are admitted atomically",
                );
            }
            Ok(_) => {}
            Err(err) => {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    request_id,
                    &err.to_string(),
                );
            }
        }
    }
    // Without the reservation flag `create_approval` mints a legacy record that
    // declares no reservation, so the claim must not require the record to be
    // the newest one for the pull request; that refusal is what made a duplicate
    // confirmation wedge every merge presenting the earlier record.
    let claimed = if state.require_merge_reservation {
        store.begin_attempt(&body, &principal, &access.mapping)
    } else {
        store.begin_attempt_without_merge_reservation(&body, &principal, &access.mapping)
    };
    if let Err(err) = claimed {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::FORBIDDEN, request_id, &err.to_string());
    }
    let (pre_merge_readback, _) = match access
        .forgejo
        .pull_request_readback(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            let released = store.release_attempt(&body, &principal, &access.mapping);
            return merge_failed_after_claim(
                request_id,
                "Forgejo pull-request readback failed",
                err.to_string(),
                forgejo_error_status(&err),
                released,
            );
        }
    };
    if state.require_merge_reservation
        && let Ok(Some(record)) =
            store.active_merge_record(&merge_reservation_key(&target), body.target.as_deref())
    {
        let Some(reserved_head) = record.head.as_deref() else {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            let _ = store.revoke(
                record.approval_id,
                "approval predates the governed merge reservation",
            );
            return error_response(
                StatusCode::CONFLICT,
                request_id,
                "the approval record predates the governed merge reservation and binds no exact head; it was revoked, and a new approval must be requested through create_approval",
            );
        };
        if let Some(live_head) = pre_merge_readback.head_sha.as_deref()
            && !reserved_head.eq_ignore_ascii_case(live_head)
        {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            let released = store.release_attempt(&body, &principal, &access.mapping);
            return merge_failed_after_claim(
                request_id,
                "merge reservation revision mismatch",
                format!(
                    "the reservation is bound to exact head {reserved_head} but the pull request head is {live_head}; a new approval is required"
                ),
                StatusCode::CONFLICT,
                released,
            );
        }
        if let Some(reserved_base) = record.base.as_deref()
            && let Some(live_base) = pre_merge_readback
                .pull_request
                .base
                .as_ref()
                .and_then(|base| base.ref_name.as_deref())
            && reserved_base != live_base
        {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            let released = store.release_attempt(&body, &principal, &access.mapping);
            return merge_failed_after_claim(
                request_id,
                "merge reservation base mismatch",
                format!(
                    "the reservation is bound to base {reserved_base} but the pull request base is {live_base}; a new approval is required"
                ),
                StatusCode::CONFLICT,
                released,
            );
        }
    }
    if pre_merge_readback.merged == Some(true) {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        if state.require_merge_reservation {
            let keep = claimed_approval_id.unwrap_or_else(Uuid::nil);
            let mut cleaned = Vec::new();
            if let Some(id) = claimed_approval_id {
                match store.revoke(id, "pull request was already merged by another party") {
                    Ok(()) => cleaned.push(id),
                    Err(err) => warn!(
                        request_id = %request_id,
                        error = %err,
                        "merge reservation cleanup failed for an already merged pull request"
                    ),
                }
            }
            match store.revoke_other_merge_records(
                &merge_reservation_key(&target),
                body.target.as_deref(),
                keep,
                "pull request was already merged by another party",
            ) {
                Ok(ids) => cleaned.extend(ids),
                Err(err) => warn!(
                    request_id = %request_id,
                    error = %err,
                    "unused merge approval cleanup failed for an already merged pull request"
                ),
            }
            let result = serde_json::json!({
                "already_merged": true,
                "merged": false,
                "cleaned_approval_ids": cleaned,
                "readback": pre_merge_readback,
            });
            return merge_success_response(
                request_id,
                &state,
                principal,
                body,
                &decision,
                &access.mapping,
                result,
                "the pull request was already merged by another party; no merge was executed and the unused approval record was revoked",
            );
        }
        let released = store.release_attempt(&body, &principal, &access.mapping);
        return merge_already_merged_response(request_id, &target, released);
    }
    if receipt_lease.is_some()
        && pre_merge_readback.stale.is_stale
        && pre_merge_readback.state.as_deref() == Some("open")
    {
        let released = store.release_attempt(&body, &principal, &access.mapping);
        return merge_failed_after_claim(
            request_id,
            "receipt-bearing merge refused",
            "a receipt-bearing merge does not implicitly close a stale pull request; resolve the pull request explicitly and start a new operation identity".to_string(),
            StatusCode::CONFLICT,
            released,
        );
    }
    if pre_merge_readback.stale.is_stale && pre_merge_readback.state.as_deref() == Some("open") {
        let (closed_readback, forgejo_status) = match access
            .forgejo
            .close_stale_pull_request(&access.token, &target)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                let released = store.release_attempt(&body, &principal, &access.mapping);
                return merge_failed_after_claim(
                    request_id,
                    "Forgejo stale pull-request close failed",
                    err.to_string(),
                    forgejo_error_status(&err),
                    released,
                );
            }
        };
        let approval = match store.complete_attempt(&body, &principal, &access.mapping) {
            Ok(approval) => approval,
            Err(err) => {
                audit_success(
                    request_id,
                    &principal,
                    &access.mapping,
                    &body,
                    &decision,
                    forgejo_status,
                );
                return merge_succeeded_without_record(request_id, &err);
            }
        };
        audit_success(
            request_id,
            &principal,
            &access.mapping,
            &body,
            &decision,
            forgejo_status,
        );
        let result = serde_json::json!({
            "approval": approval,
            "stale_closed": true,
            "readback": closed_readback,
        });
        log_gateway_readback(
            request_id,
            &body.operation,
            body.target.as_deref(),
            Some(target.number),
            "close_stale_pull_request",
            result.get("readback"),
        );
        return merge_success_response(
            request_id,
            &state,
            principal,
            body,
            &decision,
            &access.mapping,
            result,
            "approval consumed and stale pull request closed because it has no diff ahead of base",
        );
    }
    let dispatch_receipt = match (receipt_lease.as_ref(), receipt_identity.as_ref()) {
        (Some(lease), Some((digest, receipt_principal))) => {
            let receipt_store = state.operation_receipts.clone();
            let receipt = match receipt_store.record_intent(
                lease,
                receipt_principal,
                "merge_pull_request",
                &receipt_target(&target),
                digest,
            ) {
                Ok(receipt) => receipt,
                Err(err) => {
                    let status = receipt_error_status(&err);
                    let released = store.release_attempt(&body, &principal, &access.mapping);
                    return merge_failed_after_claim(
                        request_id,
                        "durable operation receipt could not be recorded",
                        err.to_string(),
                        status,
                        released,
                    );
                }
            };
            if receipt.status != ReceiptStatus::Recorded {
                if let Err(response) = settle_existing_receipt_attempt(
                    request_id,
                    store,
                    &principal,
                    &body,
                    &decision,
                    &access.mapping,
                    &receipt,
                ) {
                    return response;
                }
                return existing_merge_receipt_response(
                    request_id, &state, principal, body, &decision, receipt,
                );
            }
            match receipt_store.claim_dispatch(&lease.operation_id, receipt_principal) {
                Ok(receipt) => Some((
                    receipt_store,
                    receipt_principal.clone(),
                    receipt.operation_id,
                )),
                Err(err) => {
                    let status = receipt_error_status(&err);
                    let released = store.release_attempt(&body, &principal, &access.mapping);
                    return merge_failed_after_claim(
                        request_id,
                        "durable operation dispatch claim failed",
                        err.to_string(),
                        status,
                        released,
                    );
                }
            }
        }
        _ => None,
    };
    let mut operation_receipt_record: Option<OperationReceipt> = None;
    let (merge_result, forgejo_status) = match access
        .forgejo
        .merge_pull_request_with_readback(&access.token, &target, &options, &pre_merge_readback)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            if merge_error_has_unknown_outcome(&err) {
                let reconciled = access
                    .forgejo
                    .pull_request_readback(&access.token, &target)
                    .await
                    .ok()
                    .filter(|(readback, _)| readback.merged == Some(true));
                if let Some((readback, _)) = reconciled {
                    if let Some((receipt_store, receipt_principal, operation_id)) =
                        dispatch_receipt.as_ref()
                    {
                        // A readback after an error may reflect another actor's
                        // merge. Record it as resolution evidence, never as this
                        // operation's success.
                        if let Err(receipt_err) = receipt_store.record_unknown(
                            operation_id,
                            receipt_principal,
                            Some(receipt_readback(&target, &readback)),
                            "the upstream call returned an error and a later readback shows the pull request merged; the gateway cannot attribute that merge to this exact operation",
                        ) {
                            audit_decision(
                                request_id,
                                &principal,
                                Some(&access.mapping),
                                &body,
                                &decision,
                                AuditDecision::Deny,
                                None,
                            );
                            return error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                request_id,
                                &format!(
                                    "the merge outcome is unknown and the durable resolution evidence could not be recorded: {receipt_err}; read the operation receipt before retrying"
                                ),
                            );
                        }
                        let failed =
                            store.record_failed_attempt(&body, &principal, &access.mapping);
                        return merge_outcome_unknown_response(request_id, &err, failed);
                    }
                    let approval = match store.complete_attempt(&body, &principal, &access.mapping)
                    {
                        Ok(approval) => approval,
                        Err(record_err) => {
                            audit_success(
                                request_id,
                                &principal,
                                &access.mapping,
                                &body,
                                &decision,
                                forgejo_status_of_merge_error(&err),
                            );
                            return merge_succeeded_without_record(request_id, &record_err);
                        }
                    };
                    audit_success(
                        request_id,
                        &principal,
                        &access.mapping,
                        &body,
                        &decision,
                        forgejo_status_of_merge_error(&err),
                    );
                    let mut result = serde_json::json!({
                        "approval": approval,
                        "pre_merge_readback": pre_merge_readback,
                        "merge": {
                            "reconciled_after_error": true,
                            "upstream_error": err.to_string(),
                            "readback": readback,
                        },
                    });
                    if let Some(receipt) = operation_receipt_record.as_ref() {
                        result["operation_receipt"] = serde_json::json!(receipt);
                    }
                    log_gateway_readback(
                        request_id,
                        &body.operation,
                        body.target.as_deref(),
                        Some(target.number),
                        "merge_pull_request_reconciled",
                        result.get("merge").and_then(|merge| merge.get("readback")),
                    );
                    return merge_success_response(
                        request_id,
                        &state,
                        principal,
                        body,
                        &decision,
                        &access.mapping,
                        result,
                        "approval consumed and pull request merge confirmed by readback after an uncertain Forgejo response",
                    );
                }
                if let Some((receipt_store, receipt_principal, operation_id)) =
                    dispatch_receipt.as_ref()
                    && let Err(receipt_err) = receipt_store.record_unknown(
                        operation_id,
                        receipt_principal,
                        None,
                        &format!("Forgejo merge outcome is unknown: {err}"),
                    )
                {
                    warn!(
                        request_id = %request_id,
                        error = %receipt_err,
                        "failed to record an unknown merge operation receipt"
                    );
                }
                let failed = store.record_failed_attempt(&body, &principal, &access.mapping);
                return merge_outcome_unknown_response(request_id, &err, failed);
            }
            let reason = resolve_merge_refusal_reason(&access, &target, &err).await;
            if let Some((receipt_store, receipt_principal, operation_id)) =
                dispatch_receipt.as_ref()
                && let Err(receipt_err) =
                    receipt_store.record_refused(operation_id, receipt_principal, &reason)
            {
                warn!(
                    request_id = %request_id,
                    error = %receipt_err,
                    "failed to record a refused merge operation receipt"
                );
            }
            let released = store.release_attempt(&body, &principal, &access.mapping);
            return merge_failed_after_claim(
                request_id,
                "Forgejo pull-request merge failed",
                reason,
                forgejo_error_status(&err),
                released,
            );
        }
    };
    if let Some((receipt_store, receipt_principal, operation_id)) = dispatch_receipt.as_ref() {
        match receipt_store.record_success(
            operation_id,
            receipt_principal,
            receipt_readback(&target, &merge_result.readback),
            ReceiptEvidence::GatewayUpstreamCall {
                upstream_status: forgejo_status,
            },
        ) {
            Ok(receipt) => operation_receipt_record = Some(receipt),
            Err(receipt_err) => {
                audit_success(
                    request_id,
                    &principal,
                    &access.mapping,
                    &body,
                    &decision,
                    forgejo_status,
                );
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    request_id,
                    &format!(
                        "the pull request merge completed but the durable operation receipt could not be finalized: {receipt_err}; read the operation receipt before retrying the merge"
                    ),
                );
            }
        }
    }
    let approval = match store.complete_attempt(&body, &principal, &access.mapping) {
        Ok(approval) => approval,
        Err(err) => {
            audit_success(
                request_id,
                &principal,
                &access.mapping,
                &body,
                &decision,
                forgejo_status,
            );
            return merge_succeeded_without_record(request_id, &err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let cleaned = if state.require_merge_reservation {
        store
            .revoke_other_merge_records(
                &merge_reservation_key(&target),
                body.target.as_deref(),
                claimed_approval_id.unwrap_or_else(Uuid::nil),
                "merge operation completed",
            )
            .unwrap_or_else(|err| {
                warn!(
                    request_id = %request_id,
                    error = %err,
                    "merge reservation cleanup failed after a successful merge"
                );
                Vec::new()
            })
    } else {
        Vec::new()
    };
    let mut result = serde_json::json!({
        "approval": approval,
        "pre_merge_readback": pre_merge_readback,
        "merge": merge_result,
        "cleaned_approval_ids": cleaned,
    });
    if let Some(receipt) = operation_receipt_record.as_ref() {
        result["operation_receipt"] = serde_json::json!(receipt);
    }
    log_gateway_readback(
        request_id,
        &body.operation,
        body.target.as_deref(),
        Some(target.number),
        "merge_pull_request",
        result.get("merge").and_then(|merge| merge.get("readback")),
    );
    merge_success_response(
        request_id,
        &state,
        principal,
        body,
        &decision,
        &access.mapping,
        result,
        "approval consumed and pull request merged by Forgejo",
    )
}

fn receipt_principal(principal: &identity::Principal) -> ReceiptPrincipal {
    ReceiptPrincipal::from_principal(principal)
}

fn receipt_target(target: &NumberedTarget) -> String {
    format!(
        "forgejo://pull/{}/{}/{}",
        target.repository.owner, target.repository.repo, target.number
    )
}

/// Canonical merge payload digest. The body is the exact merge options object
/// the gateway forwards; JSON key order and whitespace do not change it.
fn merge_request_digest(body: Option<&str>) -> Result<String, String> {
    let payload = match body {
        None | Some("") => serde_json::json!({}),
        Some(text) => serde_json::from_str::<serde_json::Value>(text)
            .map_err(|err| format!("merge body is not valid JSON: {err}"))?,
    };
    if !payload.is_object() {
        return Err("merge body must be a JSON object".into());
    }
    Ok(operation_receipt::payload_digest(&payload))
}

fn receipt_readback(target: &NumberedTarget, readback: &PullRequestReadback) -> ReceiptReadback {
    let resource = receipt_target(target);
    let merged = readback.merged == Some(true);
    let readback_ref = if merged {
        match readback.merge_commit_sha.as_deref() {
            Some(sha) => format!("{resource}?merged=true&merge_commit={sha}"),
            None => format!("{resource}?merged=true"),
        }
    } else {
        format!(
            "{resource}?merged=false&state={}&head={}",
            readback.state.as_deref().unwrap_or("unknown"),
            readback.head_sha.as_deref().unwrap_or("unknown")
        )
    };
    ReceiptReadback {
        resource,
        merged,
        state: readback.state.clone(),
        head_sha: readback.head_sha.clone(),
        merge_commit_sha: readback.merge_commit_sha.clone(),
        readback_ref,
    }
}

fn receipt_error_status(err: &ReceiptError) -> StatusCode {
    match err {
        ReceiptError::NotConfigured | ReceiptError::Storage(_) => StatusCode::SERVICE_UNAVAILABLE,
        ReceiptError::Busy => StatusCode::CONFLICT,
        ReceiptError::Invalid(_) => StatusCode::BAD_REQUEST,
        ReceiptError::NotFound | ReceiptError::ForeignPrincipal => StatusCode::NOT_FOUND,
        ReceiptError::Binding(_) | ReceiptError::ReleaseRefused { .. } => StatusCode::CONFLICT,
    }
}

fn receipt_error_response(request_id: Uuid, err: ReceiptError) -> axum::response::Response {
    let status = receipt_error_status(&err);
    let message = match &err {
        // A different principal must not learn whether the operation id exists.
        ReceiptError::ForeignPrincipal => ReceiptError::NotFound.to_string(),
        other => other.to_string(),
    };
    error_response(status, request_id, &message)
}

fn receipt_only_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.state.is_some()
        || body.commit_id.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.takeover_reason.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("this operation accepts only operation, target, and operation_lease fields")
}

fn receipt_result(receipt: &OperationReceipt, reconciled: bool) -> serde_json::Value {
    serde_json::json!({
        "operation_receipt": receipt,
        "terminal": receipt.status.is_terminal(),
        "reconciled": reconciled,
    })
}

/// Read one gateway-owned receipt for the exact authenticated owner. A
/// non-terminal dispatched operation is reconciled through authoritative
/// Forgejo readback; a readback that still shows no merge stays `unknown` and
/// never authorises a lease release.
async fn operation_receipt_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    if let Some(message) = receipt_only_request_error(&body) {
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, message);
    }
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(lease) = body.operation_lease.as_ref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation_lease is required to read a durable operation receipt",
        );
    };
    if !state.operation_receipts.enabled() {
        return receipt_error_response(request_id, ReceiptError::NotConfigured);
    }
    let receipt_principal = receipt_principal(&principal);
    let resource = receipt_target(&target);
    let record = match state.operation_receipts.get_bound(
        lease,
        &receipt_principal,
        "merge_pull_request",
        &resource,
    ) {
        Ok(record) => record,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                mapping.as_ref(),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return receipt_error_response(request_id, err);
        }
    };
    let (record, reconciled) = match record.status {
        ReceiptStatus::Dispatched | ReceiptStatus::Unknown => {
            let access = match forgejo_access(&state, &principal, request_id) {
                Ok(access) => access,
                Err(response) => return response,
            };
            match access
                .forgejo
                .pull_request_readback(&access.token, &target)
                .await
            {
                Ok((readback, _)) => {
                    match state.operation_receipts.record_unknown(
                        &record.operation_id,
                        &receipt_principal,
                        Some(receipt_readback(&target, &readback)),
                        "authoritative readback recorded for resolution; a readback alone does not attribute the effect to this exact operation",
                    ) {
                        Ok(record) => (record, true),
                        Err(err) => {
                            audit_decision(
                                request_id,
                                &principal,
                                mapping.as_ref(),
                                &body,
                                &decision,
                                AuditDecision::Deny,
                                None,
                            );
                            return receipt_error_response(request_id, err);
                        }
                    }
                }
                Err(_) => (record, false),
            }
        }
        _ => (record, false),
    };
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation.clone(),
            allowed: true,
            reason: if record.status.is_terminal() {
                "durable operation receipt is terminal".to_string()
            } else {
                "durable operation receipt is not terminal; release is refused".to_string()
            },
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(receipt_result(&record, reconciled)),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

/// Release one recorded intent that was never dispatched. Any dispatched,
/// unknown or terminal operation is refused so a caller cannot drop a live
/// remote mutation.
async fn release_operation_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    if let Some(message) = receipt_only_request_error(&body) {
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, message);
    }
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(lease) = body.operation_lease.as_ref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation_lease is required to release a durable operation",
        );
    };
    if !state.operation_receipts.enabled() {
        return receipt_error_response(request_id, ReceiptError::NotConfigured);
    }
    let receipt_principal = receipt_principal(&principal);
    let resource = receipt_target(&target);
    if let Err(err) = state.operation_receipts.get_bound(
        lease,
        &receipt_principal,
        "merge_pull_request",
        &resource,
    ) {
        return receipt_error_response(request_id, err);
    }
    let released = match state
        .operation_receipts
        .release(&lease.operation_id, &receipt_principal)
    {
        Ok(record) => record,
        Err(err) => return receipt_error_response(request_id, err),
    };
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation.clone(),
            allowed: true,
            reason: "recorded operation was released before upstream dispatch".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(receipt_result(&released, false)),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

/// An existing receipt for the exact operation identity: a completed
/// operation is returned idempotently, and a dispatched or terminal operation
/// is never dispatched a second time.
fn existing_merge_receipt_response(
    request_id: Uuid,
    state: &AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: &policy::PolicyDecision,
    receipt: OperationReceipt,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    if receipt.status == ReceiptStatus::Succeeded {
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping.as_ref().map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "operation already succeeded; the stored durable receipt was returned with no second dispatch"
                    .to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: decision.approval_required,
                target: body.target,
                repository: None,
                result: Some(receipt_result(&receipt, false)),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        decision,
        AuditDecision::Deny,
        None,
    );
    let message = match receipt.status {
        ReceiptStatus::Dispatched | ReceiptStatus::Unknown => format!(
            "operation {} was already dispatched with status {}; no second dispatch is allowed. Read get_pull_request_operation_receipt to reconcile it",
            receipt.operation_id,
            receipt.status.as_str()
        ),
        _ => format!(
            "operation {} is already {}; start a new operation_id for a new mutation",
            receipt.operation_id,
            receipt.status.as_str()
        ),
    };
    error_response(StatusCode::CONFLICT, request_id, &message)
}

/// Settle the locally claimed approval after a concurrent writer made the
/// durable receipt authoritative. A release failure is surfaced, and the
/// receipt is never rewritten or the broker holding cleared here.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
fn settle_existing_receipt_attempt(
    request_id: Uuid,
    store: &ApprovalStore,
    principal: &identity::Principal,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    mapping: &PrincipalMapping,
    receipt: &OperationReceipt,
) -> Result<(), axum::response::Response> {
    match store.release_attempt(body, principal, mapping) {
        Ok(_) => Ok(()),
        Err(err) => {
            audit_decision(
                request_id,
                principal,
                Some(mapping),
                body,
                decision,
                AuditDecision::Deny,
                None,
            );
            Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                request_id,
                &format!(
                    "the durable receipt is {} while the locally claimed approval could not be settled: {err}; reconcile the receipt and the approval before retrying",
                    receipt.status.as_str()
                ),
            ))
        }
    }
}

/// A merge refusal is definitive only when Forgejo answered with a client
/// error or rejected the request before dispatch. Transport failures and 5xx
/// responses leave the outcome unknown.
fn merge_error_has_unknown_outcome(err: &ForgejoError) -> bool {
    match err {
        ForgejoError::Api { status, .. } => status.is_server_error(),
        ForgejoError::Request(_) => true,
        ForgejoError::MergeReadbackFailed { .. } => true,
        _ => false,
    }
}

fn forgejo_error_status(err: &ForgejoError) -> StatusCode {
    match err {
        ForgejoError::Api { status, .. } | ForgejoError::PullRequestRejected { status, .. } => {
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
        }
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn forgejo_status_of_merge_error(err: &ForgejoError) -> u16 {
    match err {
        ForgejoError::Api { status, .. } | ForgejoError::PullRequestRejected { status, .. } => {
            status.as_u16()
        }
        _ => StatusCode::BAD_GATEWAY.as_u16(),
    }
}

/// An empty upstream error body is indistinguishable from a policy refusal, a
/// conflict and a permission failure. Read the target state so the caller gets
/// a definite reason without spending the approval on a guess.
async fn resolve_merge_refusal_reason(
    access: &ForgejoAccess,
    target: &NumberedTarget,
    err: &ForgejoError,
) -> String {
    let ForgejoError::Api { status, body } = err else {
        return err.to_string();
    };
    if !body.trim().is_empty() {
        return err.to_string();
    }
    let state = match access
        .forgejo
        .pull_request_readback(&access.token, target)
        .await
    {
        Ok((readback, _)) if readback.merged == Some(true) => "the pull request is already merged",
        Ok((readback, _)) => match readback.state.as_deref() {
            Some("open") => "the pull request is still open and not merged",
            Some(_) => "the pull request is not open and not merged",
            None => "the pull request state is unknown but no merge is recorded",
        },
        Err(_) => "the pull request state could not be read back",
    };
    format!("Forgejo returned {status} with an empty message; {state}")
}

fn merge_failed_after_claim(
    request_id: Uuid,
    prefix: &str,
    reason: String,
    status: StatusCode,
    released: Result<ApprovalValidation, ApprovalError>,
) -> axum::response::Response {
    let release_note = match released {
        Ok(_) => {
            "the approval was not consumed and may be retried with the same record".to_string()
        }
        Err(err) => {
            format!("the approval could not be released and may require a new record: {err}")
        }
    };
    error_response(
        status,
        request_id,
        &format!("{prefix}: {reason}; {release_note}"),
    )
}

fn merge_already_merged_response(
    request_id: Uuid,
    target: &NumberedTarget,
    released: Result<ApprovalValidation, ApprovalError>,
) -> axum::response::Response {
    let release_note = match released {
        Ok(_) => "the approval was not consumed".to_string(),
        Err(err) => {
            format!("the approval could not be released and may require a new record: {err}")
        }
    };
    error_response(
        StatusCode::CONFLICT,
        request_id,
        &format!(
            "pull request {}/{}#{} is already merged; no merge was executed and {release_note}",
            target.repository.owner, target.repository.repo, target.number
        ),
    )
}

fn merge_outcome_unknown_response(
    request_id: Uuid,
    err: &ForgejoError,
    recorded: Result<ApprovalValidation, ApprovalError>,
) -> axum::response::Response {
    let record_note = match recorded {
        Ok(_) => "the approval was not consumed and one retry is allowed against the same payload"
            .to_string(),
        Err(err) => {
            format!("the approval could not be recorded and a new record may be required: {err}")
        }
    };
    error_response(
        StatusCode::BAD_GATEWAY,
        request_id,
        &format!(
            "Forgejo pull-request merge outcome is unknown: {err}; no merge is confirmed; {record_note}"
        ),
    )
}

fn merge_succeeded_without_record(
    request_id: Uuid,
    err: &ApprovalError,
) -> axum::response::Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        request_id,
        &format!(
            "the pull request operation completed but the approval record could not be finalized: {err}; do not retry until the record is reconciled"
        ),
    )
}

#[allow(clippy::too_many_arguments)]
fn merge_success_response(
    request_id: Uuid,
    state: &AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: &policy::PolicyDecision,
    mapping: &PrincipalMapping,
    result: serde_json::Value,
    reason: &str,
) -> axum::response::Response {
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(mapping),
            operation: body.operation.clone(),
            allowed: true,
            reason: reason.to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn merge_pull_request_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: NumberedTarget,
    options: MergePullRequestOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": "merge_pull_request",
                "resource_uri": format!(
                    "forgejo://pull/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                "merge_options": options,
                "approval_required": true,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn update_pull_request_branch_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match UpdatePullRequestBranchOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return update_pull_request_branch_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let (update_result, forgejo_status) = match access
        .forgejo
        .update_pull_request_branch(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            let downstream = matches!(
                err,
                ForgejoError::Api { .. }
                    | ForgejoError::Request(_)
                    | ForgejoError::ResponseTooLarge { .. }
            );
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                if downstream {
                    AuditDecision::DownstreamFailure
                } else {
                    AuditDecision::Deny
                },
                forgejo_status_from_error(&err),
            );
            return pull_request_branch_update_error_response(request_id, err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let result = serde_json::json!({
        "approval": approval,
        "update": update_result,
    });
    log_gateway_readback(
        request_id,
        &body.operation,
        body.target.as_deref(),
        Some(target.number),
        "update_pull_request_branch",
        result
            .get("update")
            .and_then(|update| update.get("readback")),
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "approval consumed and pull-request branch updated by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn pull_request_branch_update_error_response(
    request_id: Uuid,
    err: ForgejoError,
) -> axum::response::Response {
    match err {
        ForgejoError::PullRequestBranchHeadMismatch { .. }
        | ForgejoError::PullRequestBranchBaseMismatch { .. } => {
            error_response(StatusCode::CONFLICT, request_id, &err.to_string())
        }
        ForgejoError::PullRequestBranchUpdateNotOpen { .. }
        | ForgejoError::PullRequestBranchUpdateCrossRepository { .. }
        | ForgejoError::CannotUpdateDefaultBranch { .. } => {
            error_response(StatusCode::FORBIDDEN, request_id, &err.to_string())
        }
        err => forgejo_error_response(request_id, "Forgejo pull-request branch update failed", err),
    }
}

fn update_pull_request_branch_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: NumberedTarget,
    options: UpdatePullRequestBranchOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": "update_pull_request_branch",
                "resource_uri": format!(
                    "forgejo://pull/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                "update_options": options,
                "approval_required": true,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn create_release_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match CreateReleaseOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return create_release_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let (release_result, forgejo_status) = match access
        .forgejo
        .create_release(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return forgejo_error_response(request_id, "Forgejo release creation failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and release created by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "approval": approval,
                "release": release_result,
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn upload_release_asset_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match UploadReleaseAssetOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let Some(store) = state.content_staging_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ContentStagingError::NotConfigured.to_string(),
        );
    };
    let request_target = body.target.as_deref().unwrap_or_default();
    let resolved = match store.inspect(&options.staging_id, request_target, &options.content_sha256)
    {
        Ok(resolved) => resolved,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let content = match base64::engine::general_purpose::STANDARD
        .decode(resolved.content_base64.as_bytes())
    {
        Ok(content) => content,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                request_id,
                "staged release asset could not be decoded",
            );
        }
    };
    if body.dry_run {
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: None,
                call_path: body.call_path,
                forgejo_user_id: None,
                trusted_delegation_headers: Vec::new(),
                operation: body.operation,
                allowed: true,
                reason: "dry-run preview only; no release asset uploaded".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: false,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "name": options.name,
                    "byte_length": resolved.byte_length,
                    "content_sha256": resolved.content_sha256,
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (asset, forgejo_status) = match access
        .forgejo
        .upload_release_asset(&access.token, &target, &options, content)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo release asset upload failed", err);
        }
    };
    if let Err(err) = store.consume(&options.staging_id, request_target, &options.content_sha256) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            request_id,
            &err.to_string(),
        );
    }
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and release asset uploaded by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(asset).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn create_release_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: RepositoryTarget,
    options: CreateReleaseOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": "create_release",
                "resource_uri": format!(
                    "forgejo://release/{}/{}/{}",
                    target.owner, target.repo, options.tag_name
                ),
                "release_options": options,
                "approval_required": decision.approval_required,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn create_issue_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match CreateIssueOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (issue_result, forgejo_status) = match access
        .forgejo
        .create_issue(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo issue creation failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and issue created by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(issue_result).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn repository_milestone_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_milestone_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (milestone, forgejo_status) = match access
        .forgejo
        .repository_milestone(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo milestone lookup failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and Forgejo milestone returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(milestone).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn get_wiki_page_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(page_name) = body.query.as_deref().or(body.state.as_deref()) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "query is required as the wiki page name for get_wiki_page",
        );
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (page, forgejo_status) = match access
        .forgejo
        .get_wiki_page(&access.token, &target, page_name)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo wiki page lookup failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and Forgejo wiki page returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(page).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn write_wiki_page_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match WikiPageOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return write_wiki_page_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let write_result = if body.operation == "create_wiki_page" {
        access
            .forgejo
            .create_wiki_page(&access.token, &target, &options)
            .await
    } else {
        access
            .forgejo
            .update_wiki_page(&access.token, &target, &options)
            .await
    };
    let (page, forgejo_status) = match write_result {
        Ok(result) => result,
        Err(err) => return forgejo_error_response(request_id, "Forgejo wiki write failed", err),
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and wiki page written by Forgejo".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "approval": approval,
                "wiki_page": page,
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn write_wiki_page_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: RepositoryTarget,
    options: WikiPageOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation.clone(),
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": body.operation,
                "resource_uri": format!("forgejo://wiki-page/{}/{}/{}", target.owner, target.repo, options.title),
                "wiki_page": {
                    "title": options.title,
                    "has_content_base64": true,
                    "message": options.message,
                },
                "approval_required": decision.approval_required,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn credential_reference_status_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = match principal_mapping(&state, &principal, request_id) {
        Ok(mapping) => mapping,
        Err(response) => return response,
    };
    let token_env = mapping.api_token_env.clone();
    let token_env_present = token_env
        .as_deref()
        .and_then(|name| std::env::var(name).ok())
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    audit_decision(
        request_id,
        &principal,
        Some(&mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&mapping),
            operation: body.operation,
            allowed: true,
            reason: "mapped credential reference status returned without secret values".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "issuer": mapping.issuer,
                "subject": mapping.subject,
                "principal_type": mapping.principal_type,
                "forgejo_login": mapping.forgejo_login,
                "forgejo_user_id": mapping.forgejo_user_id,
                "api_token_env": token_env,
                "api_token_env_present": token_env_present,
                "secret_value_returned": false,
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn repository_metadata_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target_text = match body.target.as_deref() {
        Some(target) => target,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "target is required for list_repository_metadata",
            );
        }
    };
    let target = match RepositoryTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (repository, forgejo_status) = match access
        .forgejo
        .repository_metadata(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo metadata lookup failed", err);
        }
    };
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(access.mapping.principal_type),
        forgejo_user_id: access.mapping.forgejo_user_id,
        forgejo_login: Some(access.mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: None,
        forgejo_status: Some(forgejo_status),
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and Forgejo metadata returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: Some(repository),
            result: None,
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn list_action_runners_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    if let Some(error) = runner_list_request_error(&body) {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, error);
    }
    let page =
        match PageRequest::from_cursor(body.cursor.as_deref(), body.limit, state.max_page_limit) {
            Ok(page) => page,
            Err(err) => {
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        };
    let Some(target_text) = body.target.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "runner target is required",
        );
    };
    let target = match RunnerScopeTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (page, forgejo_status) = match access
        .forgejo
        .list_action_runners(&access.token, &target, page)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo runner list failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let limit = page.limit;
    let next_cursor = page.next_cursor.clone();
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and bounded Forgejo runner list returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(&page).unwrap_or_default()),
            limit: Some(limit),
            next_cursor,
        }),
    )
        .into_response()
}

async fn runner_registration_token_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    if let Some(error) = runner_token_request_error(&body) {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, error);
    }
    let Some(target_text) = body.target.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "runner target is required",
        );
    };
    let target = match RunnerScopeTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let Some(store) = state.runner_token_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &runner_tokens::RunnerTokenError::NotConfigured.to_string(),
        );
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (token, forgejo_status) = match access
        .forgejo
        .get_action_runner_registration_token(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(
                request_id,
                "Forgejo runner registration-token request failed",
                err,
            );
        }
    };
    let grant = match store.stage(&token) {
        Ok(grant) => grant,
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                request_id,
                &err.to_string(),
            );
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason:
                "registration token staged server-side; only a host-consumable reference is returned"
                    .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "scope": target.resource_uri(),
                "scope_kind": target.kind(),
                "registration_token_reference": grant.registration_token_reference,
                "consume_path": grant.consume_path,
                "expires_at_epoch": grant.expires_at_epoch,
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn branch_status_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    if let Some(error) = branch_status_request_error(&body) {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, error);
    }
    let target_text = match body.target.as_deref() {
        Some(target) => target,
        None => {
            audit_decision(
                request_id,
                &principal,
                mapping,
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "target is required for get_branch_status",
            );
        }
    };
    let target = match BranchTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                mapping,
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (summary, forgejo_status) = match access.forgejo.branch_status(&access.token, &target).await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo branch status lookup failed", err);
        }
    };
    let result = serde_json::to_value(summary).unwrap_or_default();
    let response_bytes = serde_json::to_vec(&result).map_or(0, |value| value.len());
    if response_bytes > ForgejoClient::MAX_BRANCH_OUTPUT_BYTES {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::DownstreamFailure,
            Some(forgejo_status),
        );
        return error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            "bounded branch status output exceeded the operation limit",
        );
    }
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(access.mapping.principal_type),
        forgejo_user_id: access.mapping.forgejo_user_id,
        forgejo_login: Some(access.mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: None,
        forgejo_status: Some(forgejo_status),
        duration_ms: 0,
        response_bytes,
        details: None,
    };
    record_audit(&event);
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and bounded Forgejo branch status returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: Some(ForgejoClient::MAX_BRANCH_STATUSES as u32),
            next_cursor: None,
        }),
    )
        .into_response()
}

fn branch_status_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.state.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("get_branch_status accepts only operation and target fields")
}

async fn required_checks_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    if branch_status_request_error(&body).is_some() {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "get_required_checks accepts only operation and target fields",
        );
    }
    let Some(target_text) = body.target.as_deref() else {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target is required for get_required_checks",
        );
    };
    let target = match BranchTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                mapping,
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (summary, forgejo_status) = match access
        .forgejo
        .required_checks(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo required-check lookup failed", err);
        }
    };
    let result = serde_json::to_value(summary).unwrap_or_default();
    let response_bytes = serde_json::to_vec(&result).map_or(0, |value| value.len());
    if response_bytes > ForgejoClient::MAX_BRANCH_OUTPUT_BYTES {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::DownstreamFailure,
            Some(forgejo_status),
        );
        return error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            "bounded required-check output exceeded the operation limit",
        );
    }
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and bounded Forgejo required checks returned"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: Some(ForgejoClient::MAX_BRANCH_CONTEXTS as u32),
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn repository_file_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let metadata_only = match body.state.as_deref() {
        None => false,
        Some("metadata") => true,
        Some(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "get_repository_file accepts operation, target, optional query, and optional state=metadata",
            );
        }
    };
    if body.requested_operation.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty()
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "get_repository_file accepts operation, target, optional query, and optional state=metadata",
        );
    }
    let Some(target_text) = body.target.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "repository file target is required",
        );
    };
    let target = match RepositoryFileTarget::parse(target_text) {
        Ok(target) => target,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (summary, forgejo_status) = if metadata_only {
        match access
            .forgejo
            .repository_file_metadata(&access.token, &target, body.query.as_deref())
            .await
        {
            Ok(result) => result,
            Err(err) => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::DownstreamFailure,
                    forgejo_status_from_error(&err),
                );
                return forgejo_error_response(
                    request_id,
                    "Forgejo repository file metadata read failed",
                    err,
                );
            }
        }
    } else {
        match access
            .forgejo
            .repository_file(&access.token, &target, body.query.as_deref())
            .await
        {
            Ok(result) => result,
            Err(err) => {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::DownstreamFailure,
                    forgejo_status_from_error(&err),
                );
                return forgejo_error_response(
                    request_id,
                    "Forgejo repository file read failed",
                    err,
                );
            }
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: if metadata_only {
                "required scope present and bounded Forgejo repository file metadata returned"
                    .to_string()
            } else {
                "required scope present and bounded Forgejo repository file returned".to_string()
            },
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(summary).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn pull_request_checks_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    if branch_status_request_error(&body).is_some() {
        audit_decision(
            request_id,
            &principal,
            mapping,
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "get_pr_checks accepts only operation and target fields",
        );
    }
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                mapping,
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (summary, forgejo_status) = match access
        .forgejo
        .pull_request_checks(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(
                request_id,
                "Forgejo pull-request check lookup failed",
                err,
            );
        }
    };
    let result = serde_json::to_value(summary).unwrap_or_default();
    let response_bytes = serde_json::to_vec(&result).map_or(0, |value| value.len());
    if response_bytes > ForgejoClient::MAX_BRANCH_OUTPUT_BYTES {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::DownstreamFailure,
            Some(forgejo_status),
        );
        return error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            "bounded pull-request check output exceeded the operation limit",
        );
    }
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and bounded Forgejo pull-request checks returned"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: Some(ForgejoClient::MAX_BRANCH_STATUSES as u32),
            next_cursor: None,
        }),
    )
        .into_response()
}

fn forgejo_status_from_error(error: &ForgejoError) -> Option<u16> {
    match error {
        ForgejoError::Api { status, .. } | ForgejoError::PullRequestRejected { status, .. } => {
            Some(status.as_u16())
        }
        ForgejoError::WebhookUpstream { status }
        | ForgejoError::WebhookMutationUpstream { status } => Some(status.as_u16()),
        ForgejoError::WebhookNotFound { .. } => Some(StatusCode::NOT_FOUND.as_u16()),
        ForgejoError::BranchProtectionIdentityUnknown { .. }
        | ForgejoError::BranchProtectionIdentityNotWritable { .. }
        | ForgejoError::BranchProtectionIdentityUnverifiable { .. }
        | ForgejoError::BranchProtectionProjectionUnverifiable { .. }
        | ForgejoError::BranchProtectionUnmanagedWhitelistsPresent { .. } => {
            Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16())
        }
        ForgejoError::BranchProtectionReadbackMismatch { .. }
        | ForgejoError::BranchProtectionWriterProjectionUnverifiable { .. } => {
            Some(StatusCode::BAD_GATEWAY.as_u16())
        }
        ForgejoError::PullRequestDraftPrefixUnknown | ForgejoError::PullRequestDraftTitleEmpty => {
            Some(StatusCode::UNPROCESSABLE_ENTITY.as_u16())
        }
        ForgejoError::ChangeFilesOutcomePending { diagnostic, .. } => diagnostic.upstream_status,
        _ => None,
    }
}

fn forgejo_api_coverage_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let page =
        match PageRequest::from_cursor(body.cursor.as_deref(), body.limit, state.max_page_limit) {
            Ok(page) => page,
            Err(err) => {
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        };
    let catalog = match policy::ForgejoApiCatalog::current() {
        Ok(catalog) => catalog,
        Err(err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                request_id,
                &err.to_string(),
            );
        }
    };
    let query_ref = body.query.as_deref().or(body.target.as_deref());
    let filtered = catalog.filtered_endpoints(body.state.as_deref(), query_ref);
    let start = ((page.page - 1) * page.limit) as usize;
    let end = start
        .saturating_add(page.limit as usize)
        .min(filtered.len());
    let endpoints = if start < filtered.len() {
        filtered[start..end].to_vec()
    } else {
        Vec::new()
    };
    let next_cursor = if end < filtered.len() {
        Some((page.page + 1).to_string())
    } else {
        None
    };
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let filter = body.state.clone();
    let query = body.query.clone().or_else(|| body.target.clone());
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: true,
            reason: "generated Forgejo API coverage returned; disabled endpoints are metadata only"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "summary": catalog.summary(),
                "filter": filter,
                "query": query,
                "endpoints": endpoints,
            })),
            limit: Some(page.limit),
            next_cursor,
        }),
    )
        .into_response()
}

async fn phase2_list_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let page =
        match PageRequest::from_cursor(body.cursor.as_deref(), body.limit, state.max_page_limit) {
            Ok(page) => page,
            Err(err) => {
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let response = match body.operation.as_str() {
        "list_repository_branches" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_branches(&access.token, &target, page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(request_id, "Forgejo branch list failed", err);
                }
            }
        }
        "list_repository_issues" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_issues(&access.token, &target, body.state.as_deref(), page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(request_id, "Forgejo issue list failed", err);
                }
            }
        }
        "list_repository_assignees" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access.forgejo.list_assignees(&access.token, &target).await {
                Ok((assignees, status)) => {
                    (serde_json::to_value(&assignees).unwrap_or_default(), status)
                }
                Err(err) => {
                    return forgejo_error_response(request_id, "Forgejo assignee list failed", err);
                }
            }
        }
        "list_repository_milestones" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_milestones(&access.token, &target, body.state.as_deref(), page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo milestone list failed",
                        err,
                    );
                }
            }
        }
        "list_pull_requests" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_pull_requests(&access.token, &target, body.state.as_deref(), page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo pull-request list failed",
                        err,
                    );
                }
            }
        }
        "list_pull_request_reviews" => {
            let target = match parse_numbered_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            info!(%request_id, operation = "list_pull_request_reviews", phase = "upstream-start", "Forgejo diagnostic progress");
            match access
                .forgejo
                .list_pull_request_reviews(
                    &access.token,
                    &target,
                    page,
                    state.max_pr_diagnostic_input_bytes,
                )
                .await
            {
                Ok((page, status)) => {
                    info!(%request_id, operation = "list_pull_request_reviews", phase = "upstream-complete", status, "Forgejo diagnostic progress");
                    (serde_json::to_value(&page).unwrap_or_default(), status)
                }
                Err(err) => {
                    info!(%request_id, operation = "list_pull_request_reviews", phase = "upstream-failed", "Forgejo diagnostic progress");
                    audit_decision(
                        request_id,
                        &principal,
                        Some(&access.mapping),
                        &body,
                        &decision,
                        AuditDecision::DownstreamFailure,
                        None,
                    );
                    return forgejo_error_response(request_id, "Forgejo review list failed", err);
                }
            }
        }
        "list_issue_comments" => {
            let target = match parse_numbered_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_issue_comments(
                    &access.token,
                    &target,
                    page,
                    ForgejoClient::MAX_COMMENT_RESPONSE_BYTES,
                )
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo issue-comment list failed",
                        err,
                    );
                }
            }
        }
        "list_releases" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_releases(&access.token, &target, page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(request_id, "Forgejo release list failed", err);
                }
            }
        }
        "list_action_runs" => {
            if let Some(error) = action_runs_request_error(&body) {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return error_response(StatusCode::BAD_REQUEST, request_id, error);
            }
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_action_runs(&access.token, &target, body.state.as_deref(), page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo action-run list failed",
                        err,
                    );
                }
            }
        }
        "list_action_run_artifacts" => {
            if let Some(error) = action_artifacts_request_error(&body) {
                audit_decision(
                    request_id,
                    &principal,
                    Some(&access.mapping),
                    &body,
                    &decision,
                    AuditDecision::Deny,
                    None,
                );
                return error_response(StatusCode::BAD_REQUEST, request_id, error);
            }
            let target = match parse_numbered_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            let gateway_base_url = state.resource.trim_end_matches("/mcp");
            match access
                .forgejo
                .list_action_run_artifacts(&access.token, &target, page, gateway_base_url)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo action artifact list failed",
                        err,
                    );
                }
            }
        }
        "list_wiki_pages" => {
            let target = match parse_repository_target(&body, request_id) {
                Ok(target) => target,
                Err(response) => return response,
            };
            match access
                .forgejo
                .list_wiki_pages(&access.token, &target, page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    return forgejo_error_response(
                        request_id,
                        "Forgejo wiki page list failed",
                        err,
                    );
                }
            }
        }
        "list_notifications" => match access
            .forgejo
            .list_notifications(&access.token, body.state.as_deref(), page)
            .await
        {
            Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
            Err(err) => {
                return forgejo_error_response(request_id, "Forgejo notification list failed", err);
            }
        },
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "operation is not a Phase 2 list operation",
            );
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        response.1,
    );
    let next_cursor = response
        .0
        .get("next_cursor")
        .and_then(|value| value.as_str())
        .map(ToString::to_string);
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and Forgejo list returned".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(response.0),
            limit: Some(page.limit),
            next_cursor,
        }),
    )
        .into_response()
}

fn webhook_read_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    if body.operation == "list_webhooks" {
        (body.requested_operation.is_some()
            || body.query.is_some()
            || body.state.is_some()
            || body.commit_id.is_some()
            || body.body.is_some()
            || body.approval_id.is_some()
            || body.takeover_reason.is_some()
            || body.dry_run
            || !body.unknown_fields.is_empty())
        .then_some("list_webhooks accepts only operation, target, limit, and cursor")
    } else {
        (body.requested_operation.is_some()
            || body.query.is_some()
            || body.limit.is_some()
            || body.cursor.is_some()
            || body.state.is_some()
            || body.commit_id.is_some()
            || body.approval_id.is_some()
            || body.takeover_reason.is_some()
            || body.dry_run
            || !body.unknown_fields.is_empty())
        .then_some("get_webhook accepts only operation, target, and a hook_id body")
    }
}

/// Read one bounded page or one hook. Both branches rebuild the response from
/// the closed allowlist and use a bounded error that never forwards the
/// secret-bearing upstream hook document.
async fn webhook_read_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok());
    let record_decision =
        |mapping: Option<&PrincipalMapping>, body: &McpProbeRequest, verdict, upstream| {
            (state.action_audit_recorder)(&decision_audit_event(
                request_id, &principal, mapping, body, &decision, verdict, upstream, None,
            ));
        };
    if let Some(message) = webhook_read_request_error(&body) {
        record_decision(mapping, &body, AuditDecision::Deny, None);
        return error_response(StatusCode::BAD_REQUEST, request_id, message);
    }
    let target = match body
        .target
        .as_deref()
        .ok_or(ForgejoError::InvalidWebhookTarget)
        .and_then(WebhookTarget::parse)
    {
        Ok(target) => target,
        Err(err) => {
            record_decision(mapping, &body, AuditDecision::Deny, None);
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    let page =
        match PageRequest::from_cursor(body.cursor.as_deref(), body.limit, state.max_page_limit) {
            Ok(page) => page,
            Err(err) => {
                record_decision(mapping, &body, AuditDecision::Deny, None);
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        };
    let hook_options = if body.operation == "get_webhook" {
        match WebhookHookOptions::from_body(body.body.as_deref()) {
            Ok(options) => Some(options),
            Err(err) => {
                record_decision(mapping, &body, AuditDecision::Deny, None);
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        }
    } else {
        None
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (result, status) = match body.operation.as_str() {
        "list_webhooks" => {
            match access
                .forgejo
                .list_webhooks(&access.token, &target, page)
                .await
            {
                Ok((page, status)) => (serde_json::to_value(&page).unwrap_or_default(), status),
                Err(err) => {
                    record_decision(
                        Some(&access.mapping),
                        &body,
                        AuditDecision::DownstreamFailure,
                        forgejo_status_from_error(&err),
                    );
                    return webhook_error_response(request_id, "Forgejo webhook list failed", err);
                }
            }
        }
        "get_webhook" => {
            let hook_id = hook_options
                .as_ref()
                .map(|options| options.hook_id)
                .unwrap_or(0);
            match access
                .forgejo
                .get_webhook(&access.token, &target, hook_id)
                .await
            {
                Ok((hook, status)) => (serde_json::to_value(&hook).unwrap_or_default(), status),
                Err(err) => {
                    record_decision(
                        Some(&access.mapping),
                        &body,
                        AuditDecision::DownstreamFailure,
                        forgejo_status_from_error(&err),
                    );
                    return webhook_error_response(request_id, "Forgejo webhook read failed", err);
                }
            }
        }
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "operation is not a webhook read",
            );
        }
    };
    record_decision(
        Some(&access.mapping),
        &body,
        AuditDecision::Allow,
        Some(status),
    );
    let next_cursor = result
        .get("next_cursor")
        .and_then(|value| value.as_str())
        .map(ToString::to_string);
    let (limit, reason) = if body.operation == "list_webhooks" {
        (
            Some(page.limit),
            "required scope present and redacted Forgejo webhook list returned",
        )
    } else {
        (
            None,
            "required scope present and redacted Forgejo webhook returned",
        )
    };
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: reason.to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit,
            next_cursor,
        }),
    )
        .into_response()
}

async fn action_diagnostic_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> Response {
    let mut audit_body = body.clone();
    audit_body.target = None;
    audit_body.approval_id = None;
    let record_decision =
        |mapping: Option<&PrincipalMapping>, audit_body: &McpProbeRequest, verdict, upstream| {
            (state.action_audit_recorder)(&decision_audit_event(
                request_id, &principal, mapping, audit_body, &decision, verdict, upstream, None,
            ));
        };
    let parsed = (|| {
        if body.requested_operation.is_some()
            || body.query.is_some()
            || body.state.is_some()
            || body.limit.is_some()
            || body.cursor.is_some()
            || body.approval_id.is_some()
            || body.dry_run
            || !body.unknown_fields.is_empty()
        {
            return Err(ActionLogError::InvalidRequest);
        }
        let target = NumberedTarget::parse(
            body.target
                .as_deref()
                .ok_or(ActionLogError::InvalidRequest)?,
        )
        .map_err(|_| ActionLogError::InvalidRequest)?;
        let value = body.body.as_deref().ok_or(ActionLogError::InvalidRequest)?;
        Ok((target, value))
    })();
    let (target, value) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            record_decision(None, &audit_body, AuditDecision::Deny, None);
            return error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string());
        }
    };
    audit_body.target = Some(format!(
        "{}/{}#{}",
        target.repository.owner, target.repository.repo, target.number
    ));
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let mut envelope = McpResponse {
        request_id,
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        preferred_username: principal.preferred_username.clone(),
        forgejo_login: Some(access.mapping.forgejo_login.clone()),
        call_path: body.call_path,
        forgejo_user_id: access.mapping.forgejo_user_id,
        trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
        operation: body.operation.clone(),
        allowed: true,
        reason: "exact-candidate bounded Actions diagnostic returned".to_string(),
        required_scope: decision.required_scope.to_string(),
        approval_required: false,
        target: body.target.clone(),
        repository: None,
        result: Some(serde_json::Value::Null),
        limit: None,
        next_cursor: None,
    };
    let envelope_bytes = serde_json::to_vec(&envelope)
        .expect("typed diagnostic envelope serializes")
        .len()
        - 4;
    let mut limits = state.action_log_limits;
    limits.output_bytes = limits.output_bytes.saturating_sub(envelope_bytes);
    if limits.output_bytes == 0 {
        record_decision(
            Some(&access.mapping),
            &audit_body,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "Actions diagnostic identity envelope exceeds configured output bytes",
        );
    }
    let result = if body.operation == "list_action_run_jobs" {
        match serde_json::from_str::<ActionRunJobsRequest>(value) {
            Ok(mut request)
                if forgejo::canonical_action_head(&request.expected_head_sha).is_some() =>
            {
                request.expected_head_sha =
                    forgejo::canonical_action_head(&request.expected_head_sha)
                        .expect("validated candidate ID");
                audit_body.target = Some(format!(
                    "forgejo://action-run-jobs/{}/{}/{}?head={}",
                    target.repository.owner,
                    target.repository.repo,
                    target.number,
                    request.expected_head_sha
                ));
                access
                    .forgejo
                    .list_action_run_jobs(&access.token, &target, &request, limits)
                    .await
                    .and_then(|summary| {
                        serde_json::to_value(summary).map_err(|_| ActionLogError::InvalidResponse)
                    })
            }
            _ => Err(ActionLogError::InvalidRequest),
        }
    } else {
        match serde_json::from_str::<ActionLogRequest>(value) {
            Ok(mut request)
                if forgejo::canonical_action_head(&request.expected_head_sha).is_some()
                    && request.job_id > 0
                    && request.attempt > 0 =>
            {
                request.expected_head_sha =
                    forgejo::canonical_action_head(&request.expected_head_sha)
                        .expect("validated candidate ID");
                if request
                    .max_bytes
                    .is_some_and(|size| size == 0 || size > state.action_log_limits.output_bytes)
                {
                    record_decision(
                        Some(&access.mapping),
                        &audit_body,
                        AuditDecision::Deny,
                        None,
                    );
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        request_id,
                        "Actions diagnostic max_bytes exceeds configured output bytes",
                    );
                }
                request.max_bytes = request.max_bytes.map(|size| size.min(limits.output_bytes));
                // Audit the exact job/attempt/head, without logging diagnostic content.
                audit_body.target = Some(format!(
                    "forgejo://action-job-log/{}/{}/{}/{}/{}?head={}",
                    target.repository.owner,
                    target.repository.repo,
                    target.number,
                    request.job_id,
                    request.attempt,
                    request.expected_head_sha
                ));
                access
                    .forgejo
                    .get_action_job_logs(&access.token, &target, &request, limits)
                    .await
                    .and_then(|summary| {
                        serde_json::to_value(summary).map_err(|_| ActionLogError::InvalidResponse)
                    })
            }
            _ => Err(ActionLogError::InvalidRequest),
        }
    };
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            record_decision(
                Some(&access.mapping),
                &audit_body,
                if error == ActionLogError::InvalidRequest {
                    AuditDecision::Deny
                } else {
                    AuditDecision::DownstreamFailure
                },
                error.upstream_status(),
            );
            let status = match error {
                ActionLogError::InvalidRequest => StatusCode::BAD_REQUEST,
                ActionLogError::StaleIdentity | ActionLogError::Nonterminal => StatusCode::CONFLICT,
                ActionLogError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                ActionLogError::Upstream { status: Some(401) } => StatusCode::UNAUTHORIZED,
                ActionLogError::Upstream { status: Some(403) } => StatusCode::FORBIDDEN,
                ActionLogError::Upstream { status: Some(404) } => StatusCode::NOT_FOUND,
                _ => StatusCode::BAD_GATEWAY,
            };
            let detail = match error {
                ActionLogError::Upstream { status: Some(404) } | ActionLogError::StaleIdentity => {
                    format!(
                        "{error}; resolve owner/repository#<API run id> from list_action_runs id (not a PR number or index_in_repo), then use list_action_run_jobs job id and attempt"
                    )
                }
                _ => error.to_string(),
            };
            return error_response(status, request_id, &detail);
        }
    };
    record_decision(
        Some(&access.mapping),
        &audit_body,
        AuditDecision::Allow,
        Some(200),
    );
    envelope.result = Some(result);
    (StatusCode::OK, Json(envelope)).into_response()
}

fn action_runs_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("list_action_runs accepts only operation, target, state, limit, and cursor fields")
}

fn action_artifacts_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.state.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("list_action_run_artifacts accepts only operation, target, limit, and cursor fields")
}

fn runner_list_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.state.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("list_action_runners accepts only operation, target, limit, and cursor fields")
}

fn runner_token_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.state.is_some()
        || body.body.is_some()
        || body.approval_id.is_some()
        || body.dry_run
        || !body.unknown_fields.is_empty())
    .then_some("get_action_runner_registration_token accepts only operation and target fields")
}

fn delete_action_runner_request_error(body: &McpProbeRequest) -> Option<&'static str> {
    (body.requested_operation.is_some()
        || body.query.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.state.is_some()
        || !body.unknown_fields.is_empty())
    .then_some(
        "delete_action_runner accepts only operation, target, body, approval_id, and dry_run fields",
    )
}

async fn pull_request_diff_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let max_files = body
        .limit
        .unwrap_or(state.max_page_limit)
        .clamp(1, state.max_page_limit);
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    info!(%request_id, operation = "get_pull_request_diff", phase = "upstream-start", "Forgejo diagnostic progress");
    let (diff, forgejo_status) = match access
        .forgejo
        .get_pull_request_diff(
            &access.token,
            &target,
            max_files,
            state.max_diff_bytes,
            state.max_pr_diagnostic_input_bytes,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => {
            info!(%request_id, operation = "get_pull_request_diff", phase = "upstream-failed", "Forgejo diagnostic progress");
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                None,
            );
            return forgejo_error_response(request_id, "Forgejo pull-request diff failed", err);
        }
    };
    info!(%request_id, operation = "get_pull_request_diff", phase = "upstream-complete", status = forgejo_status, "Forgejo diagnostic progress");
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and bounded Forgejo pull-request diff returned"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(diff).unwrap_or_default()),
            limit: Some(max_files),
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn submit_pull_request_review_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(review_body) = body.body.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &ForgejoError::MissingPullRequestReviewBody.to_string(),
        );
    };
    if review_body.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &ForgejoError::MissingPullRequestReviewBody.to_string(),
        );
    }
    let review_state = match policy::normalize_pull_request_review_state(
        body.state.as_deref().unwrap_or("COMMENT"),
    ) {
        Ok(review_state) => review_state,
        Err(err) => {
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    let commit_id = match body.commit_id.as_deref() {
        Some(value) => match crate::forgejo::normalize_review_commit_id(value) {
            Ok(value) => value,
            Err(err) => {
                return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
            }
        },
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                &ForgejoError::MissingPullRequestReviewCommitId.to_string(),
            );
        }
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo review submitted".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: false,
                target: body.target,
                repository: None,
                result: Some(pull_request_review_preview(
                    &target,
                    review_state,
                    &commit_id,
                )),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (review, forgejo_status) = match access
        .forgejo
        .submit_pull_request_review(
            &access.token,
            &target,
            review_body,
            review_state,
            &commit_id,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => {
            return forgejo_error_response(request_id, "Forgejo review submission failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and pull-request review submitted".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(review).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn pull_request_review_preview(
    target: &NumberedTarget,
    review_state: &str,
    commit_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "dry_run": true,
        "would_execute": false,
        "review_state": review_state,
        "commit_id": commit_id,
        "resource_uri": format!(
            "forgejo://pull/{}/{}/{}",
            target.repository.owner,
            target.repository.repo,
            target.number
        ),
    })
}

async fn create_issue_comment_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let Some(comment_body) = body.body.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &ForgejoError::MissingCommentBody.to_string(),
        );
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (comment, forgejo_status) = match access
        .forgejo
        .create_issue_comment(&access.token, &target, comment_body)
        .await
    {
        Ok(result) => result,
        Err(err) => return forgejo_error_response(request_id, "Forgejo issue comment failed", err),
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and issue comment created".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(comment).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn update_issue_state_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    mut decision: policy::PolicyDecision,
) -> axum::response::Response {
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match UpdateIssueStateOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        return update_issue_state_preview_response(
            request_id, state, principal, body, decision, target, options,
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    // An author may close the exact issue it wrote. Ownership is read from
    // Forgejo, never inferred from the request body; an unreadable author or any
    // edit beyond `{"state":"closed"}` keeps the independent approval gate.
    if decision.approval_required && body.approval_id.is_none() && options.closes_issue_only() {
        match access
            .forgejo
            .issue_author_login(&access.token, &target)
            .await
        {
            Ok(author)
                if issue_close_is_author_exempt(
                    &options,
                    author.as_deref(),
                    &access.mapping.forgejo_login,
                ) =>
            {
                decision.approval_required = false;
                info!(
                    request_id = %request_id,
                    issue = %target.number,
                    author = author.as_deref().unwrap_or_default(),
                    "issue author closes own issue without a second principal"
                );
            }
            Ok(_) => {}
            Err(err) => {
                warn!(
                    request_id = %request_id,
                    issue = %target.number,
                    error = %err,
                    "issue author lookup failed; keeping the approval gate"
                );
            }
        }
    }
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let (update_result, forgejo_status) = match access
        .forgejo
        .update_issue_state(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return forgejo_error_response(request_id, "Forgejo issue state update failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let result = serde_json::json!({
        "approval": approval,
        "update": update_result,
    });
    log_gateway_readback(
        request_id,
        &body.operation,
        body.target.as_deref(),
        Some(target.number),
        "update_issue_state",
        result.get("update").and_then(|update| update.get("issue")),
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: if decision.approval_required {
                "approval consumed and issue state changed by Forgejo"
            } else {
                "issue author closed its own issue; issue state changed by Forgejo"
            }
            .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

/// The narrow ownership exemption for closing an issue.
///
/// Forgejo's issue author must equal the mapped caller login and the payload
/// must be the exact close-only transition. Nothing else is exempt: a reopen,
/// title, or label edit still needs an independent exact-payload approval, and
/// the merge gate is untouched.
fn issue_close_is_author_exempt(
    options: &UpdateIssueStateOptions,
    author_login: Option<&str>,
    principal_login: &str,
) -> bool {
    options.closes_issue_only()
        && author_login.is_some_and(|author| author.eq_ignore_ascii_case(principal_login))
}

fn update_issue_state_preview_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: NumberedTarget,
    options: UpdateIssueStateOptions,
) -> axum::response::Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
    audit_decision(
        request_id,
        &principal,
        mapping.as_ref(),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping
                .as_ref()
                .map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .as_ref()
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": "update_issue_state",
                "resource_uri": format!(
                    "forgejo://issue/{}/{}/{}",
                    target.repository.owner, target.repository.repo, target.number
                ),
                "requested_state": options.normalized_state().ok(),
                "issue_options": options,
                "approval_required": true,
                "approval_store_configured": state.approval_store.is_some(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn reject_extra_milestone_fields(
    body: &McpProbeRequest,
    request_id: Uuid,
) -> Option<axum::response::Response> {
    let unexpected = !body.unknown_fields.is_empty()
        || body.query.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.commit_id.is_some()
        || body.state.is_some()
        || body.requested_operation.is_some()
        || body.takeover_reason.is_some();
    unexpected.then(|| {
        error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation accepts only operation, target, body, approval_id, and dry_run",
        )
    })
}

/// A transport timeout or a 5xx after a write may still have applied upstream.
fn milestone_write_is_uncertain(err: &ForgejoError) -> bool {
    match err {
        ForgejoError::Request(_) => true,
        ForgejoError::Api { status, .. } => status.is_server_error(),
        ForgejoError::ResponseTooLarge { .. }
        | ForgejoError::MilestoneCreateUnconfirmed
        | ForgejoError::MilestoneDeleteUnconfirmed
        | ForgejoError::MilestoneReadbackMismatch { .. }
        | ForgejoError::IssueMilestoneMismatch { .. }
        | ForgejoError::IssueMilestoneSideEffect { .. } => true,
        _ => false,
    }
}

fn milestone_uncertain_response(
    request_id: Uuid,
    operation: &str,
    target: &str,
    receipt: serde_json::Value,
    err: ForgejoError,
) -> axum::response::Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(serde_json::json!({
            "request_id": request_id,
            "error": err.to_string(),
            "outcome": "uncertain",
            "operation": operation,
            "target": target,
            "receipt": receipt,
            "note": "The gateway issued at most one upstream write and did not replay it. Read the target state before deciding whether to retry.",
        })),
    )
        .into_response()
}

async fn repository_milestone_write_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    match body.operation.as_str() {
        "create_repository_milestone" => {
            create_repository_milestone_response(request_id, state, principal, body, decision).await
        }
        "update_repository_milestone" => {
            update_repository_milestone_response(request_id, state, principal, body, decision).await
        }
        "delete_repository_milestone" => {
            delete_repository_milestone_response(request_id, state, principal, body, decision).await
        }
        _ => error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation is not a repository milestone write",
        ),
    }
}

fn milestone_options_error_response(
    request_id: Uuid,
    err: ForgejoError,
) -> axum::response::Response {
    let status = if matches!(err, ForgejoError::MilestoneDeadlineClearUnsupported) {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::BAD_REQUEST
    };
    error_response(status, request_id, &err.to_string())
}

async fn create_repository_milestone_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    if let Some(response) = reject_extra_milestone_fields(&body, request_id) {
        return response;
    }
    let target = match parse_repository_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match CreateMilestoneOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return milestone_options_error_response(request_id, err),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: false,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": "create_repository_milestone",
                    "resource_uri": target.resource_uri(),
                    "milestone_options": options,
                    "approval_required": false,
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let receipt = serde_json::json!({
        "operation": "create_repository_milestone",
        "target": body.target,
        "requested": options,
        "reconcile_with": format!(
            "GET /api/v1/repos/{}/{}/milestones?state=all and compare title, description, state, and due_on",
            target.owner, target.repo
        ),
    });
    let (created, forgejo_status) = match access
        .forgejo
        .create_milestone(&access.token, &target, &options)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            if milestone_write_is_uncertain(&err) {
                return milestone_uncertain_response(
                    request_id,
                    &body.operation,
                    body.target.as_deref().unwrap_or_default(),
                    receipt,
                    err,
                );
            }
            return forgejo_error_response(request_id, "Forgejo milestone creation failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "required scope present and milestone created and read back by Forgejo"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(created).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn update_repository_milestone_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    if let Some(response) = reject_extra_milestone_fields(&body, request_id) {
        return response;
    }
    let target = match parse_milestone_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match UpdateMilestoneOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return milestone_options_error_response(request_id, err),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: true,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": "update_repository_milestone",
                    "resource_uri": target.resource_uri(),
                    "milestone_options": options,
                    "approval_required": true,
                    "approval_store_configured": state.approval_store.is_some(),
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (before, _) = match access
        .forgejo
        .repository_milestone(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo milestone read failed", err);
        }
    };
    if let Some(expected) = options.expected_updated_at.as_deref() {
        let actual = before.updated_at.as_deref().unwrap_or_default();
        if expected != actual {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return error_response(
                StatusCode::CONFLICT,
                request_id,
                &ForgejoError::MilestoneStaleUpdate {
                    expected: expected.to_string(),
                    actual: actual.to_string(),
                }
                .to_string(),
            );
        }
    }
    if options.changed_fields(&before).is_empty() {
        audit_success(
            request_id,
            &principal,
            &access.mapping,
            &body,
            &decision,
            200,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: Some(access.mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: access.mapping.forgejo_user_id,
                trusted_delegation_headers: state
                    .trusted_headers
                    .delegated_headers(&access.mapping),
                operation: body.operation,
                allowed: true,
                reason: "requested fields already match the observed milestone; no write and no approval consumed"
                    .to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: decision.approval_required,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "approval": serde_json::Value::Null,
                    "update": {
                        "resource_uri": before.resource_uri.clone(),
                        "before": before.clone(),
                        "milestone": before.clone(),
                        "changed_fields": [],
                        "concurrency": if options.expected_updated_at.is_some() {
                            "conditional"
                        } else {
                            "last-writer-wins"
                        },
                    }
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    // Forgejo resolves the numeric milestone path by exact name when the id is
    // absent. Refuse a write when another milestone is titled exactly like the
    // requested id, so a concurrent id disappearance cannot edit it.
    if let Err(err) = access
        .forgejo
        .ensure_milestone_numeric_name_is_unique(&access.token, &target)
        .await
    {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return forgejo_error_response(
            request_id,
            "Forgejo milestone name-collision preflight failed",
            err,
        );
    }
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let receipt = serde_json::json!({
        "operation": "update_repository_milestone",
        "target": body.target,
        "requested": options,
        "before": before.clone(),
        "reconcile_with": "GET the milestone by id and compare title, description, state, and due_on",
    });
    let (updated, forgejo_status) = match access
        .forgejo
        .update_milestone(&access.token, &target, &options, before)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            if milestone_write_is_uncertain(&err) {
                return milestone_uncertain_response(
                    request_id,
                    &body.operation,
                    body.target.as_deref().unwrap_or_default(),
                    receipt,
                    err,
                );
            }
            return forgejo_error_response(request_id, "Forgejo milestone update failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let result = serde_json::json!({
        "approval": approval,
        "update": updated,
    });
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "approval consumed and milestone fields verified by readback".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn delete_repository_milestone_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    if let Some(response) = reject_extra_milestone_fields(&body, request_id) {
        return response;
    }
    let target = match parse_milestone_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match DeleteMilestoneOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return milestone_options_error_response(request_id, err),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: true,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": "delete_repository_milestone",
                    "resource_uri": target.resource_uri(),
                    "force": options.force,
                    "approval_required": true,
                    "approval_store_configured": state.approval_store.is_some(),
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let (before, _) = match access
        .forgejo
        .repository_milestone(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo milestone read failed", err);
        }
    };
    let Some(linked) = before.in_use() else {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            "milestone read did not include both in-use counts; refusing to delete without them",
        );
    };
    if linked > 0 && !options.force {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::CONFLICT,
            request_id,
            &ForgejoError::MilestoneInUse { in_use: linked }.to_string(),
        );
    }
    // Forgejo resolves the numeric milestone path by exact name when the id is
    // absent. Refuse a delete when another milestone is titled exactly like the
    // requested id, so a concurrent id disappearance cannot delete it.
    if let Err(err) = access
        .forgejo
        .ensure_milestone_numeric_name_is_unique(&access.token, &target)
        .await
    {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return forgejo_error_response(
            request_id,
            "Forgejo milestone name-collision preflight failed",
            err,
        );
    }
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    // Re-read immediately before DELETE. The in-use guard is a preflight
    // observation, not an upstream CAS; this narrows the window and the
    // reported detached count is the latest observation.
    let (before, _) = match access
        .forgejo
        .repository_milestone(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(
                request_id,
                "Forgejo milestone re-read before delete failed",
                err,
            );
        }
    };
    let Some(latest_linked) = before.in_use() else {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            "milestone re-read did not include both in-use counts; refusing to delete without them",
        );
    };
    if latest_linked > 0 && !options.force {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::CONFLICT,
            request_id,
            &ForgejoError::MilestoneInUse {
                in_use: latest_linked,
            }
            .to_string(),
        );
    }
    let receipt = serde_json::json!({
        "operation": "delete_repository_milestone",
        "target": body.target,
        "force": options.force,
        "before": before.clone(),
        "reconcile_with": "GET the milestone by id; a 404 confirms the delete",
    });
    let (forgejo_status, milestone) = match access
        .forgejo
        .delete_milestone(&access.token, &target, before)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            if milestone_write_is_uncertain(&err) {
                return milestone_uncertain_response(
                    request_id,
                    &body.operation,
                    body.target.as_deref().unwrap_or_default(),
                    receipt,
                    err,
                );
            }
            return forgejo_error_response(request_id, "Forgejo milestone delete failed", err);
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let detached_issues = milestone.in_use();
    let result = serde_json::json!({
        "approval": approval,
        "delete": {
            "resource_uri": milestone.resource_uri,
            "deleted": true,
            "milestone": milestone,
            "detached_issues": detached_issues,
            "forced": options.force,
        },
    });
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "approval consumed, milestone deleted, and absent readback confirmed"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn update_issue_milestone_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    if let Some(response) = reject_extra_milestone_fields(&body, request_id) {
        return response;
    }
    let target = match parse_numbered_target(&body, request_id) {
        Ok(target) => target,
        Err(response) => return response,
    };
    let options = match UpdateIssueMilestoneOptions::from_body(body.body.as_deref()) {
        Ok(options) => options,
        Err(err) => return milestone_options_error_response(request_id, err),
    };
    let requested: Option<Option<u64>> = match options.requested_milestone() {
        Ok(requested) => requested,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if body.dry_run {
        let mapping = state
            .principal_mapper
            .as_ref()
            .and_then(|mapper| mapper.resolve(&principal).ok().cloned());
        audit_decision(
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Allow,
            None,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: mapping
                    .as_ref()
                    .map(|mapping| mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: mapping.as_ref().and_then(|mapping| mapping.forgejo_user_id),
                trusted_delegation_headers: mapping
                    .as_ref()
                    .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                    .unwrap_or_default(),
                operation: body.operation.clone(),
                allowed: true,
                reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: true,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "dry_run": true,
                    "would_execute": false,
                    "operation": "update_issue_milestone",
                    "resource_uri": format!(
                        "forgejo://issue/{}/{}/{}",
                        target.repository.owner, target.repository.repo, target.number
                    ),
                    "milestone": requested.map(|id| serde_json::json!(id)),
                    "clear_milestone": options.clears_milestone(),
                    "approval_required": true,
                    "approval_store_configured": state.approval_store.is_some(),
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if let Some(milestone_id) = requested.flatten() {
        let milestone_target = MilestoneTarget {
            repository: target.repository.clone(),
            id: milestone_id,
        };
        if let Err(err) = access
            .forgejo
            .repository_milestone(&access.token, &milestone_target)
            .await
        {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return match &err {
                ForgejoError::Api { status, .. } if status.as_u16() == 404 => error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    &format!(
                        "milestone {milestone_id} does not resolve in {}/{}",
                        target.repository.owner, target.repository.repo
                    ),
                ),
                ForgejoError::MilestoneIdMismatch { .. } => error_response(
                    StatusCode::BAD_REQUEST,
                    request_id,
                    &format!(
                        "milestone {milestone_id} did not resolve to that exact id in {}/{}",
                        target.repository.owner, target.repository.repo
                    ),
                ),
                _ => forgejo_error_response(request_id, "Forgejo milestone read failed", err),
            };
        }
    }
    let (before, _) = match access
        .forgejo
        .issue_milestone_snapshot(&access.token, &target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            return forgejo_error_response(request_id, "Forgejo issue read failed", err);
        }
    };
    if before.is_pull_request {
        audit_decision(
            request_id,
            &principal,
            Some(&access.mapping),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target resolves to a pull request; update_issue_milestone changes issues only",
        );
    }
    let before_id = before
        .milestone
        .as_ref()
        .and_then(|milestone| u64::try_from(milestone.id).ok());
    if before_id == requested.flatten() {
        audit_success(
            request_id,
            &principal,
            &access.mapping,
            &body,
            &decision,
            200,
        );
        return (
            StatusCode::OK,
            Json(McpResponse {
                request_id,
                subject: principal.subject,
                oauth_client: principal.oauth_client,
                preferred_username: principal.preferred_username,
                forgejo_login: Some(access.mapping.forgejo_login.clone()),
                call_path: body.call_path,
                forgejo_user_id: access.mapping.forgejo_user_id,
                trusted_delegation_headers: state
                    .trusted_headers
                    .delegated_headers(&access.mapping),
                operation: body.operation,
                allowed: true,
                reason:
                    "issue already has the requested milestone; no write and no approval consumed"
                        .to_string(),
                required_scope: decision.required_scope.to_string(),
                approval_required: decision.approval_required,
                target: body.target,
                repository: None,
                result: Some(serde_json::json!({
                    "approval": serde_json::Value::Null,
                    "milestone_change": {
                        "resource_uri": before.resource_uri.clone(),
                        "before": before.clone(),
                        "issue": before.clone(),
                        "changed": false,
                    }
                })),
                limit: None,
                next_cursor: None,
            }),
        )
            .into_response();
    }
    audit_decision(
        request_id,
        &principal,
        Some(&access.mapping),
        &body,
        &decision,
        AuditDecision::Allow,
        None,
    );
    let approval = match consume_approval_when_required(
        request_id,
        &state,
        &principal,
        &access.mapping,
        &body,
        &decision,
    ) {
        Ok(approval) => approval,
        Err(response) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
            );
            return response;
        }
    };
    let receipt = serde_json::json!({
        "operation": "update_issue_milestone",
        "target": body.target,
        "before": before.clone(),
        "requested_milestone": requested.flatten(),
        "reconcile_with": format!(
            "GET /api/v1/repos/{}/{}/issues/{} and compare milestone, state, title, labels, and assignees",
            target.repository.owner, target.repository.repo, target.number
        ),
    });
    let (updated, forgejo_status) = match access
        .forgejo
        .update_issue_milestone(&access.token, &target, requested.flatten(), before)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                &principal,
                Some(&access.mapping),
                &body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&err),
            );
            if milestone_write_is_uncertain(&err) {
                return milestone_uncertain_response(
                    request_id,
                    &body.operation,
                    body.target.as_deref().unwrap_or_default(),
                    receipt,
                    err,
                );
            }
            return forgejo_error_response(
                request_id,
                "Forgejo issue milestone update failed",
                err,
            );
        }
    };
    audit_success(
        request_id,
        &principal,
        &access.mapping,
        &body,
        &decision,
        forgejo_status,
    );
    let result = serde_json::json!({
        "approval": approval,
        "milestone_change": updated,
    });
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(access.mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: access.mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
            operation: body.operation,
            allowed: true,
            reason: "approval consumed and the milestone-only issue edit verified by readback"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

fn approval_required_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    mapping: Option<&PrincipalMapping>,
) -> axum::response::Response {
    let approval_validation =
        body.approval_id
            .as_ref()
            .map(|_| match (state.approval_store.as_ref(), mapping) {
                (Some(store), Some(mapping)) => store.validate(&body, &principal, mapping),
                (None, _) => Err(ApprovalError::NotConfigured),
                (_, None) => Err(ApprovalError::PrincipalMismatch),
            });
    let status = match approval_validation.as_ref() {
        Some(Ok(_)) => StatusCode::ACCEPTED,
        Some(Err(_)) => StatusCode::FORBIDDEN,
        None => StatusCode::ACCEPTED,
    };
    let reason = match approval_validation.as_ref() {
        Some(Ok(_)) => "approval validated; operation execution is not implemented yet".to_string(),
        Some(Err(err)) => err.to_string(),
        None => "approval is required before this operation can execute".to_string(),
    };
    let result = approval_validation
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .map(|validation| serde_json::to_value(validation).unwrap_or_default());
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: mapping
            .map(|mapping| PrincipalType::from(mapping.principal_type))
            .unwrap_or(PrincipalType::Unknown),
        forgejo_user_id: mapping.and_then(|mapping| mapping.forgejo_user_id),
        forgejo_login: mapping.map(|mapping| mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Deny,
        approval_id: body.approval_id.clone(),
        forgejo_status: None,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    (
        status,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: mapping.map(|mapping| mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.and_then(|mapping| mapping.forgejo_user_id),
            trusted_delegation_headers: mapping
                .map(|mapping| state.trusted_headers.delegated_headers(mapping))
                .unwrap_or_default(),
            operation: body.operation,
            allowed: false,
            reason,
            required_scope: decision.required_scope.to_string(),
            approval_required: true,
            target: body.target,
            repository: None,
            result,
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

async fn create_approval_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> axum::response::Response {
    let Some(requested_operation) = body.requested_operation.as_deref() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "requested_operation is required for create_approval",
        );
    };
    let operation = match state.registry.operation(requested_operation) {
        Ok(operation) => operation,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    if !operation.approval_required {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "requested_operation does not require approval",
        );
    }
    if let Err(message) = validate_approval_state_field(requested_operation, body.state.as_deref())
    {
        return error_response(StatusCode::BAD_REQUEST, request_id, &message);
    }
    if body.target.as_deref().unwrap_or_default().trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target is required for create_approval",
        );
    }
    let Some(store) = state.approval_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    let mapping = match principal_mapping(&state, &principal, request_id) {
        Ok(mapping) => mapping,
        Err(response) => return response,
    };
    if requested_operation == "merge_pull_request" && state.require_merge_reservation {
        return governed_merge_approval_response(
            request_id, state, principal, body, decision, mapping,
        )
        .await;
    }
    let grant = match store.create(requested_operation, &body, &principal, &mapping) {
        Ok(grant) => grant,
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                request_id,
                &err.to_string(),
            );
        }
    };
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(mapping.principal_type),
        forgejo_user_id: mapping.forgejo_user_id,
        forgejo_login: Some(mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: Some(grant.approval_id.to_string()),
        forgejo_status: None,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&mapping),
            operation: body.operation,
            allowed: true,
            reason: "short-lived approval record created".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(serde_json::to_value(grant).unwrap_or_default()),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn principal_mapping(
    state: &AppState,
    principal: &identity::Principal,
    request_id: Uuid,
) -> Result<PrincipalMapping, axum::response::Response> {
    let Some(mapper) = &state.principal_mapper else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            "principal mapping is not configured",
        ));
    };
    mapper
        .resolve(principal)
        .cloned()
        .map_err(|err| error_response(StatusCode::FORBIDDEN, request_id, &err.to_string()))
}

#[allow(clippy::result_large_err)]
fn forgejo_access(
    state: &AppState,
    principal: &identity::Principal,
    request_id: Uuid,
) -> Result<ForgejoAccess, axum::response::Response> {
    let mapping = principal_mapping(state, principal, request_id)?;
    let Some(forgejo) = &state.forgejo else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            "Forgejo API URL is not configured",
        ));
    };
    let Some(token_env) = mapping.api_token_env.as_deref() else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ForgejoError::MissingTokenEnv.to_string(),
        ));
    };
    let token = match std::env::var(token_env) {
        Ok(token) if !token.trim().is_empty() => token,
        _ => {
            return Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                request_id,
                &ForgejoError::MissingToken.to_string(),
            ));
        }
    };
    Ok(ForgejoAccess {
        mapping,
        forgejo: forgejo.clone(),
        token,
    })
}

const MERGE_RESERVATION_MAX_REVIEW_PAGES: u32 = 10;
const MERGE_RESERVATION_REVIEW_PAGE_SIZE: u32 = 50;

fn merge_reservation_check(
    name: &str,
    result: impl Into<String>,
    detail: Option<String>,
) -> ApprovalCheck {
    ApprovalCheck {
        name: name.to_string(),
        result: result.into(),
        detail,
        observed_at_epoch: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    }
}

/// Canonical reservation identity for one parsed pull request. Forgejo treats
/// owner and repository case-insensitively and accepts several spellings for
/// the same number, so every spelling must map to this one key.
fn merge_reservation_key(target: &NumberedTarget) -> String {
    format!(
        "{}/{}#{}",
        target.repository.owner.to_ascii_lowercase(),
        target.repository.repo.to_ascii_lowercase(),
        target.number
    )
}

/// One admission rule for required checks, shared with the merge-readiness
/// helper so `skipped` is terminal and non-blocking here too. A truncated
/// status list cannot prove every required context, so it is refused explicitly
/// instead of looking like a missing context.
fn required_check_admission_refusal(
    checks: &forgejo::PullRequestChecksSummary,
    required: &forgejo::RequiredChecksSummary,
    live_head: &str,
) -> Option<String> {
    if !checks.head_sha.eq_ignore_ascii_case(live_head) {
        return Some(format!(
            "the pull request head moved from {live_head} to {} during the pre-merge checks; no approval record was created",
            checks.head_sha
        ));
    }
    if checks.statuses_truncated {
        return Some(format!(
            "the check-status list at the exact head {live_head} is truncated, so every required context cannot be verified; no approval record was created"
        ));
    }
    let blockers = blocking_required_contexts_for_checks(checks, &required.required_contexts);
    if blockers.is_empty() {
        None
    } else {
        Some(format!(
            "required checks are not green at the exact head {live_head}: {}; no approval record was created",
            blockers.join("; ")
        ))
    }
}

fn governed_merge_refusal(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    status: StatusCode,
    message: &str,
) -> axum::response::Response {
    audit_decision(
        request_id,
        principal,
        Some(mapping),
        body,
        decision,
        AuditDecision::Deny,
        None,
    );
    error_response(status, request_id, message)
}

/// The identity and ordered observations shared by the explicit
/// `create_approval` path and the standing merge-approval path.
struct MergeAdmission {
    live_head: String,
    base_branch: String,
    reviewer: String,
    checks: Vec<ApprovalCheck>,
}

/// Why no independent approval could be selected from the reviews read at the
/// current head. Every variant names the failed condition instead of folding it
/// into a generic refusal.
#[derive(Debug, PartialEq, Eq)]
enum IndependentReviewRefusal {
    AuthorOnly(String),
    ExecutorOnly(String),
    NotOfficial(String),
    PinnedElsewhere { reviewer: String, commit_id: String },
    Missing,
}

/// Select the independent `APPROVED` review that can serve as a merge approval:
/// an official, non-dismissed, non-stale review pinned to the exact head whose
/// reviewer is neither the pull-request author nor the executor.
fn select_independent_review(
    reviews: &[forgejo::PullRequestReviewSummary],
    live_head: &str,
    author: Option<&str>,
    executor_login: Option<&str>,
) -> Result<(String, i64), IndependentReviewRefusal> {
    let mut author_only = None;
    let mut executor_only = None;
    let mut not_official = None;
    let mut pinned_elsewhere = None;
    for review in reviews {
        if review.state.as_deref() != Some("APPROVED")
            || review.dismissed == Some(true)
            || review.stale == Some(true)
        {
            continue;
        }
        let Some(login) = review.user.as_deref() else {
            continue;
        };
        let at_head = review
            .commit_id
            .as_deref()
            .map(|commit| commit.eq_ignore_ascii_case(live_head))
            .unwrap_or(false);
        if !at_head {
            pinned_elsewhere.get_or_insert_with(|| {
                (
                    login.to_string(),
                    review.commit_id.clone().unwrap_or_default(),
                )
            });
            continue;
        }
        if review.official != Some(true) {
            not_official.get_or_insert_with(|| login.to_string());
            continue;
        }
        if author.is_some_and(|author| author == login) {
            author_only.get_or_insert_with(|| login.to_string());
            continue;
        }
        if executor_login.is_some_and(|executor| executor == login) {
            executor_only.get_or_insert_with(|| login.to_string());
            continue;
        }
        return Ok((login.to_string(), review.id));
    }
    Err(author_only
        .map(IndependentReviewRefusal::AuthorOnly)
        .or(executor_only.map(IndependentReviewRefusal::ExecutorOnly))
        .or(not_official.map(IndependentReviewRefusal::NotOfficial))
        .or(pinned_elsewhere.map(|(reviewer, commit_id)| {
            IndependentReviewRefusal::PinnedElsewhere {
                reviewer,
                commit_id,
            }
        }))
        .unwrap_or(IndependentReviewRefusal::Missing))
}

/// Name the failed independence condition and the HTTP class that reports it.
fn independent_review_refusal(
    refusal: &IndependentReviewRefusal,
    live_head: &str,
) -> (StatusCode, String) {
    match refusal {
        IndependentReviewRefusal::AuthorOnly(reviewer) => (
            StatusCode::CONFLICT,
            format!(
                "the only APPROVED review at head {live_head} is authored by the pull-request author {reviewer}; an independent review by a different identity is required"
            ),
        ),
        IndependentReviewRefusal::ExecutorOnly(reviewer) => (
            StatusCode::FORBIDDEN,
            format!(
                "the only APPROVED review at head {live_head} belongs to the merge executor {reviewer}; the approver and executor must be different mapped principals"
            ),
        ),
        IndependentReviewRefusal::NotOfficial(reviewer) => (
            StatusCode::CONFLICT,
            format!(
                "the only APPROVED review at head {live_head} by {reviewer} is not an official review; an official independent approval is required"
            ),
        ),
        IndependentReviewRefusal::PinnedElsewhere {
            reviewer,
            commit_id,
        } => (
            StatusCode::CONFLICT,
            format!(
                "the APPROVED review by {reviewer} is pinned to head {commit_id} but the pull request head is {live_head}; a new approval at the current head is required"
            ),
        ),
        IndependentReviewRefusal::Missing => (
            StatusCode::CONFLICT,
            format!(
                "no independent APPROVED review is pinned to the exact head {live_head}; no approval record was created"
            ),
        ),
    }
}

enum MergeAdmissionOutcome {
    Admissible(MergeAdmission),
    AlreadyMerged(Box<PullRequestReadback>),
}

/// Observe the ordered pre-merge conditions for one pull request. `executor_login`
/// is the mapped Forgejo login that would execute the merge; `None` leaves the
/// approver/executor separation to the consumption step, which is how the
/// explicit `create_approval` path behaves.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn observe_merge_admission(
    request_id: Uuid,
    state: &AppState,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    target_text: &str,
    target: &NumberedTarget,
    access: &ForgejoAccess,
    executor_login: Option<&str>,
) -> Result<MergeAdmissionOutcome, axum::response::Response> {
    let (readback, _) = match access
        .forgejo
        .pull_request_readback(&access.token, target)
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                principal,
                Some(mapping),
                body,
                decision,
                AuditDecision::Deny,
                None,
            );
            return Err(forgejo_error_response(
                request_id,
                "Forgejo pull-request readback failed",
                err,
            ));
        }
    };
    if readback.merged == Some(true) {
        return Ok(MergeAdmissionOutcome::AlreadyMerged(Box::new(readback)));
    }
    if readback.state.as_deref() != Some("open") {
        return Err(governed_merge_refusal(
            request_id,
            principal,
            mapping,
            body,
            decision,
            StatusCode::CONFLICT,
            &format!(
                "pull request {target_text} is not open (state={}); no approval record was created",
                readback.state.as_deref().unwrap_or("unknown")
            ),
        ));
    }
    let mut checks = vec![merge_reservation_check(
        "pull_request_state",
        "open_and_unmerged",
        None,
    )];
    let Some(live_head) = readback.head_sha.clone() else {
        return Err(governed_merge_refusal(
            request_id,
            principal,
            mapping,
            body,
            decision,
            StatusCode::BAD_GATEWAY,
            "Forgejo pull-request readback did not include a head revision; no approval record was created",
        ));
    };
    let requested_head = MergePullRequestOptions::from_body(body.body.as_deref())
        .ok()
        .and_then(|options| options.head_commit_id.clone());
    if let Some(requested) = requested_head.as_deref()
        && !requested.eq_ignore_ascii_case(&live_head)
    {
        return Err(governed_merge_refusal(
            request_id,
            principal,
            mapping,
            body,
            decision,
            StatusCode::CONFLICT,
            &format!(
                "the approval body binds head {requested} but the pull request head is {live_head}; no approval record was created"
            ),
        ));
    }
    checks.push(merge_reservation_check(
        "exact_head",
        live_head.clone(),
        requested_head.clone(),
    ));
    let author = readback.pull_request.author.clone();
    let mut reviews = Vec::new();
    let mut page = 1u32;
    loop {
        let (page_result, _) = match access
            .forgejo
            .list_pull_request_reviews(
                &access.token,
                target,
                PageRequest {
                    page,
                    limit: MERGE_RESERVATION_REVIEW_PAGE_SIZE,
                },
                state.max_pr_diagnostic_input_bytes,
            )
            .await
        {
            Ok(result) => result,
            Err(err) => {
                audit_decision(
                    request_id,
                    principal,
                    Some(mapping),
                    body,
                    decision,
                    AuditDecision::Deny,
                    None,
                );
                return Err(forgejo_error_response(
                    request_id,
                    "Forgejo pull-request review readback failed",
                    err,
                ));
            }
        };
        let next_cursor = page_result.next_cursor.clone();
        reviews.extend(page_result.items);
        match next_cursor {
            Some(_) if page < MERGE_RESERVATION_MAX_REVIEW_PAGES => page += 1,
            _ => break,
        }
    }
    let (reviewer, review_id) =
        match select_independent_review(&reviews, &live_head, author.as_deref(), executor_login) {
            Ok(selected) => selected,
            Err(refusal) => {
                let (status, message) = independent_review_refusal(&refusal, &live_head);
                return Err(governed_merge_refusal(
                    request_id, principal, mapping, body, decision, status, &message,
                ));
            }
        };
    checks.push(merge_reservation_check(
        "independent_review",
        format!("approved by {reviewer} at {live_head}"),
        Some(format!("review_id={review_id}")),
    ));
    let Some(base_branch) = readback
        .pull_request
        .base
        .as_ref()
        .and_then(|base| base.ref_name.clone())
    else {
        return Err(governed_merge_refusal(
            request_id,
            principal,
            mapping,
            body,
            decision,
            StatusCode::CONFLICT,
            "the pull request base branch is unknown; no approval record was created",
        ));
    };
    let (required, _) = match access
        .forgejo
        .required_checks(
            &access.token,
            &BranchTarget {
                repository: target.repository.clone(),
                branch: base_branch.clone(),
            },
        )
        .await
    {
        Ok(result) => result,
        Err(err) => {
            audit_decision(
                request_id,
                principal,
                Some(mapping),
                body,
                decision,
                AuditDecision::Deny,
                None,
            );
            return Err(forgejo_error_response(
                request_id,
                "Forgejo required-check readback failed",
                err,
            ));
        }
    };
    if required.required_contexts_truncated {
        return Err(governed_merge_refusal(
            request_id,
            principal,
            mapping,
            body,
            decision,
            StatusCode::CONFLICT,
            "the required check list is truncated; no approval record was created",
        ));
    }
    if required.enable_status_check != Some(true) || required.required_contexts.is_empty() {
        checks.push(merge_reservation_check(
            "required_checks",
            "no_required_contexts",
            Some(format!("branch {base_branch}")),
        ));
    } else {
        let (summary, _) = match access
            .forgejo
            .pull_request_checks(&access.token, target)
            .await
        {
            Ok(result) => result,
            Err(err) => {
                audit_decision(
                    request_id,
                    principal,
                    Some(mapping),
                    body,
                    decision,
                    AuditDecision::Deny,
                    None,
                );
                return Err(forgejo_error_response(
                    request_id,
                    "Forgejo pull-request check readback failed",
                    err,
                ));
            }
        };
        if let Some(refusal) = required_check_admission_refusal(&summary, &required, &live_head) {
            return Err(governed_merge_refusal(
                request_id,
                principal,
                mapping,
                body,
                decision,
                StatusCode::CONFLICT,
                &refusal,
            ));
        }
        checks.push(merge_reservation_check(
            "required_checks",
            format!(
                "{} required context(s) non-blocking",
                required.required_contexts.len()
            ),
            Some(required.required_contexts.join(", ")),
        ));
    }
    Ok(MergeAdmissionOutcome::Admissible(MergeAdmission {
        live_head,
        base_branch,
        reviewer,
        checks,
    }))
}

/// Admit a merge approval only after the ordered pre-merge checks and then, as
/// the final step, acquire the pull request's single atomic reservation. The
/// record itself is the reservation: it carries the owner, timestamps, expiry,
/// exact head and every observed check answer.
async fn governed_merge_approval_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
    mapping: PrincipalMapping,
) -> axum::response::Response {
    let Some(store) = state.approval_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    let Some(target_text) = body.target.clone() else {
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target is required for create_approval",
        );
    };
    let target = match NumberedTarget::parse(&target_text) {
        Ok(target) => target,
        Err(err) => return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()),
    };
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let admission = match observe_merge_admission(
        request_id,
        &state,
        &principal,
        &mapping,
        &body,
        &decision,
        &target_text,
        &target,
        &access,
        None,
    )
    .await
    {
        Ok(MergeAdmissionOutcome::Admissible(admission)) => admission,
        Ok(MergeAdmissionOutcome::AlreadyMerged(_)) => {
            let cleaned = match store.revoke_other_merge_records(
                &merge_reservation_key(&target),
                Some(&target_text),
                Uuid::nil(),
                "pull request already merged before approval",
            ) {
                Ok(ids) => ids.len(),
                Err(err) => {
                    warn!(
                        request_id = %request_id,
                        error = %err,
                        "unused merge approval cleanup failed for an already merged pull request"
                    );
                    0
                }
            };
            return governed_merge_refusal(
                request_id,
                &principal,
                &mapping,
                &body,
                &decision,
                StatusCode::CONFLICT,
                &format!(
                    "pull request {target_text} is already merged; no approval record was created and {cleaned} unused merge record(s) were revoked"
                ),
            );
        }
        Err(response) => return response,
    };
    let mut checks = admission.checks;
    // The reservation is the last admission check, so the slot is held for the
    // shortest possible time and only after every other answer was observed.
    checks.push(merge_reservation_check("reservation", "acquired", None));
    let context = approval::MergeReservationContext {
        reservation_key: merge_reservation_key(&target),
        head: Some(admission.live_head.clone()),
        base: Some(admission.base_branch.clone()),
        checks: checks.clone(),
        takeover_reason: body.takeover_reason.clone(),
        approver: None,
    };
    let grant = match store.create_with_reservation(
        "merge_pull_request",
        &body,
        &principal,
        &mapping,
        &context,
    ) {
        Ok(grant) => grant,
        Err(ApprovalError::MergeReservationHeld {
            owner,
            expires_at_epoch,
        }) => {
            return governed_merge_refusal(
                request_id,
                &principal,
                &mapping,
                &body,
                &decision,
                StatusCode::FORBIDDEN,
                &format!(
                    "a merge reservation for {target_text} is held by {owner} until epoch {expires_at_epoch}; retry after it expires or supply takeover_reason for an explicit takeover"
                ),
            );
        }
        Err(err @ ApprovalError::InvalidTakeoverReason) => {
            return governed_merge_refusal(
                request_id,
                &principal,
                &mapping,
                &body,
                &decision,
                StatusCode::BAD_REQUEST,
                &err.to_string(),
            );
        }
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                request_id,
                &err.to_string(),
            );
        }
    };
    let mut result = serde_json::to_value(&grant).unwrap_or_default();
    if let Some(object) = result.as_object_mut() {
        object.insert(
            "checks".to_string(),
            serde_json::to_value(&checks).unwrap_or_default(),
        );
    }
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(mapping.principal_type),
        forgejo_user_id: mapping.forgejo_user_id,
        forgejo_login: Some(mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: Some(grant.approval_id.to_string()),
        forgejo_status: None,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    (
        StatusCode::OK,
        Json(McpResponse {
            request_id,
            subject: principal.subject,
            oauth_client: principal.oauth_client,
            preferred_username: principal.preferred_username,
            forgejo_login: Some(mapping.forgejo_login.clone()),
            call_path: body.call_path,
            forgejo_user_id: mapping.forgejo_user_id,
            trusted_delegation_headers: state.trusted_headers.delegated_headers(&mapping),
            operation: body.operation,
            allowed: true,
            reason: "merge reservation acquired and short-lived approval record created"
                .to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: false,
            target: body.target,
            repository: None,
            result: Some(result),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

enum StandingMergeAdmission {
    Admitted(Uuid),
    AlreadyMerged(Box<PullRequestReadback>),
}

/// Admit a merge from an independent `APPROVED` review at the exact head plus
/// non-blocking required checks, in the same request that merges. The approval
/// record names the independent reviewer as its approver, never the executor,
/// so `approver != executor` still holds and the executor cannot approve its
/// own merge.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn admit_standing_merge_approval(
    request_id: Uuid,
    state: &AppState,
    principal: &identity::Principal,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    mapping: &PrincipalMapping,
    target_text: &str,
    target: &NumberedTarget,
    access: &ForgejoAccess,
    store: &ApprovalStore,
) -> Result<StandingMergeAdmission, axum::response::Response> {
    let admission = match observe_merge_admission(
        request_id,
        state,
        principal,
        mapping,
        body,
        decision,
        target_text,
        target,
        access,
        Some(&mapping.forgejo_login),
    )
    .await
    {
        Ok(MergeAdmissionOutcome::Admissible(admission)) => admission,
        Ok(MergeAdmissionOutcome::AlreadyMerged(readback)) => {
            if let Err(err) = store.revoke_other_merge_records(
                &merge_reservation_key(target),
                Some(target_text),
                Uuid::nil(),
                "pull request already merged before standing approval",
            ) {
                warn!(
                    request_id = %request_id,
                    error = %err,
                    "unused merge approval cleanup failed for an already merged pull request"
                );
            }
            return Ok(StandingMergeAdmission::AlreadyMerged(readback));
        }
        Err(response) => return Err(response),
    };
    let mut checks = admission.checks;
    checks.push(merge_reservation_check(
        "approver_executor_distinct",
        format!(
            "reviewer {} differs from executor {}",
            admission.reviewer, mapping.forgejo_login
        ),
        None,
    ));
    // The reservation is the last admission check, so the slot is held for the
    // shortest possible time and only after every other answer was observed.
    checks.push(merge_reservation_check("reservation", "acquired", None));
    let approver = match state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.mapping_for_login(&admission.reviewer))
    {
        Some(reviewer_mapping) => approval::MergeApprover {
            issuer: reviewer_mapping.issuer.clone(),
            subject: reviewer_mapping.subject.clone(),
            forgejo_login: reviewer_mapping.forgejo_login.clone(),
            forgejo_user_id: reviewer_mapping.forgejo_user_id,
        },
        None => approval::MergeApprover {
            issuer: "forgejo".to_string(),
            subject: admission.reviewer.clone(),
            forgejo_login: admission.reviewer.clone(),
            forgejo_user_id: None,
        },
    };
    let context = approval::MergeReservationContext {
        reservation_key: merge_reservation_key(target),
        head: Some(admission.live_head.clone()),
        base: Some(admission.base_branch.clone()),
        checks: checks.clone(),
        takeover_reason: body.takeover_reason.clone(),
        approver: Some(approver),
    };
    let grant = match store.create_with_reservation(
        "merge_pull_request",
        body,
        principal,
        mapping,
        &context,
    ) {
        Ok(grant) => grant,
        Err(ApprovalError::MergeReservationHeld {
            owner,
            expires_at_epoch,
        }) => {
            return Err(governed_merge_refusal(
                request_id,
                principal,
                mapping,
                body,
                decision,
                StatusCode::FORBIDDEN,
                &format!(
                    "a merge reservation for {target_text} is held by {owner} until epoch {expires_at_epoch}; retry this merge after it expires or supply takeover_reason for an explicit takeover"
                ),
            ));
        }
        Err(err @ ApprovalError::InvalidTakeoverReason) => {
            return Err(governed_merge_refusal(
                request_id,
                principal,
                mapping,
                body,
                decision,
                StatusCode::BAD_REQUEST,
                &err.to_string(),
            ));
        }
        Err(ApprovalError::ApproverExecutorSame) => {
            return Err(governed_merge_refusal(
                request_id,
                principal,
                mapping,
                body,
                decision,
                StatusCode::FORBIDDEN,
                &format!(
                    "the independent review at head {} belongs to the merge executor; the approver and executor must be different mapped principals",
                    admission.live_head
                ),
            ));
        }
        Err(err) => {
            return Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                request_id,
                &err.to_string(),
            ));
        }
    };
    let event = AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(mapping.principal_type),
        forgejo_user_id: mapping.forgejo_user_id,
        forgejo_login: Some(mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: Some(grant.approval_id.to_string()),
        forgejo_status: None,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    record_audit(&event);
    Ok(StandingMergeAdmission::Admitted(grant.approval_id))
}

#[allow(clippy::result_large_err)]
fn consume_approval_when_required(
    request_id: Uuid,
    state: &AppState,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
) -> Result<Option<ApprovalValidation>, axum::response::Response> {
    if !decision.approval_required {
        return Ok(None);
    }
    let Some(store) = state.approval_store.as_ref() else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        ));
    };
    store
        .consume(body, principal, mapping)
        .map(Some)
        .map_err(|err| error_response(StatusCode::FORBIDDEN, request_id, &err.to_string()))
}

#[allow(clippy::result_large_err)]
fn parse_repository_target(
    body: &McpProbeRequest,
    request_id: Uuid,
) -> Result<RepositoryTarget, axum::response::Response> {
    let Some(target) = body.target.as_deref() else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "repository target is required",
        ));
    };
    RepositoryTarget::parse(target)
        .map_err(|err| error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()))
}

#[allow(clippy::result_large_err)]
fn parse_numbered_target(
    body: &McpProbeRequest,
    request_id: Uuid,
) -> Result<NumberedTarget, axum::response::Response> {
    let Some(target) = body.target.as_deref() else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target is required: owner/repository#number (an issue and a pull request share one index) or owner/repository#pull/<number>",
        ));
    };
    NumberedTarget::parse(target)
        .map_err(|err| error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()))
}

#[allow(clippy::result_large_err)]
fn parse_milestone_target(
    body: &McpProbeRequest,
    request_id: Uuid,
) -> Result<MilestoneTarget, axum::response::Response> {
    let Some(target) = body.target.as_deref() else {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "target is required: owner/repository@milestone/<id> or forgejo://milestone/owner/repository/<id>",
        ));
    };
    MilestoneTarget::parse(target)
        .map_err(|err| error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string()))
}

fn pr_number_from_target(target: &str) -> Option<u64> {
    NumberedTarget::parse(target)
        .ok()
        .map(|target| target.number)
}

fn log_gateway_readback(
    request_id: Uuid,
    operation: &str,
    target: Option<&str>,
    pr_number: Option<u64>,
    response_shape: &str,
    readback: Option<&serde_json::Value>,
) {
    info!(
        request_id = %request_id,
        operation = %operation,
        target = ?target,
        pr_number = ?pr_number,
        response_shape = response_shape,
        readback_number = ?readback
            .and_then(|value| value.get("number"))
            .and_then(|value| value.as_u64()),
        readback_state = ?readback
            .and_then(|value| value.get("state"))
            .and_then(|value| value.as_str()),
        readback_merged = ?readback
            .and_then(|value| value.get("merged"))
            .and_then(|value| value.as_bool()),
        branch_ref_exists = ?readback
            .and_then(|value| value.get("branch_ref_exists"))
            .and_then(|value| value.as_bool()),
        stale = ?readback
            .and_then(|value| value.get("stale"))
            .and_then(|value| value.get("is_stale"))
            .and_then(|value| value.as_bool()),
        "mcp gateway readback"
    );
}

/// Webhook failures keep the upstream status class but never forward the
/// downstream body. The hook document can carry `config.secret`,
/// `config.authorization_header`, and `metadata`, so no raw body reaches an
/// MCP error, the audit record, or the log.
fn webhook_error_response(
    request_id: Uuid,
    prefix: &str,
    err: ForgejoError,
) -> axum::response::Response {
    match err {
        ForgejoError::WebhookUpstream { status } => {
            let status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            error_response(
                status,
                request_id,
                &format!("{prefix}: Forgejo rejected the webhook read"),
            )
        }
        ForgejoError::Api { status, .. } => {
            let status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            error_response(status, request_id, &format!("{prefix}: upstream failure"))
        }
        err => error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            &format!("{prefix}: {err}"),
        ),
    }
}

/// An ambiguous publication whose outcome was not established inside the one
/// bounded lifecycle. The gateway did not replay the mutation, so the caller
/// gets an explicit pending result instead of a generic transport failure.
fn change_files_pending_response(request_id: Uuid, err: ForgejoError) -> axum::response::Response {
    match err {
        ForgejoError::ChangeFilesOutcomePending {
            repo,
            branch,
            reason,
            diagnostic,
        } => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({
                "request_id": request_id,
                "outcome": "pending",
                "error": format!(
                    "repository file change outcome is pending for repo={repo} branch={branch}; {reason}; {diagnostic}"
                ),
                "repo": repo,
                "branch": branch,
                "reason": reason,
                "diagnostic": diagnostic,
                "retry_safe": false,
                "guidance": "do not replay on branch absence; inspect the candidate branch before another attempt",
            })),
        )
            .into_response(),
        other => error_response(StatusCode::BAD_GATEWAY, request_id, &other.to_string()),
    }
}

fn forgejo_error_response(
    request_id: Uuid,
    prefix: &str,
    err: ForgejoError,
) -> axum::response::Response {
    match err {
        ForgejoError::Api { status, body } | ForgejoError::PullRequestRejected { status, body } => {
            let status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            error_response(status, request_id, &format!("{prefix}: {body}"))
        }
        err @ (ForgejoError::PullRequestDraftPrefixUnknown
        | ForgejoError::PullRequestDraftTitleEmpty
        | ForgejoError::BranchProtectionLockoutRisk
        | ForgejoError::BranchProtectionIdentityUnknown { .. }
        | ForgejoError::BranchProtectionIdentityNotWritable { .. }
        | ForgejoError::BranchProtectionIdentityUnverifiable { .. }
        | ForgejoError::BranchProtectionProjectionUnverifiable { .. }
        | ForgejoError::BranchProtectionUnmanagedWhitelistsPresent { .. }) => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err @ ForgejoError::MilestoneIdMismatch { .. } => error_response(
            StatusCode::NOT_FOUND,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err @ (ForgejoError::MilestoneNumericNameCollision { .. }
        | ForgejoError::MilestoneNameFallbackUnverifiable { .. }) => error_response(
            StatusCode::CONFLICT,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err @ (ForgejoError::InvalidMilestoneState
        | ForgejoError::InvalidMilestoneTarget
        | ForgejoError::InvalidMilestoneOptions
        | ForgejoError::InvalidMilestoneWriteState
        | ForgejoError::InvalidMilestoneTitle
        | ForgejoError::InvalidMilestoneDescription
        | ForgejoError::InvalidMilestoneDueOn
        | ForgejoError::InvalidMilestonePrecondition
        | ForgejoError::EmptyMilestoneUpdate) => error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err @ ForgejoError::MilestoneDeadlineClearUnsupported => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err @ ForgejoError::MilestoneStaleUpdate { .. } => error_response(
            StatusCode::CONFLICT,
            request_id,
            &format!("{prefix}: {err}"),
        ),
        err => error_response(StatusCode::BAD_GATEWAY, request_id, &err.to_string()),
    }
}

/// Name the missing Forgejo role when a mapped identity may not choose reviewers.
fn reviewer_selection_denied_message(mapped_login: &str, repository: &str) -> String {
    format!(
        "Forgejo pull-request mutation failed: mapped principal {mapped_login} lacks the grant required to choose reviewers on {repository}; {REVIEWER_SELECTION_RULE} (or request reviewers from an identity that holds that grant)"
    )
}

fn branch_protection_audit_details(
    body: &McpProbeRequest,
    result: &serde_json::Value,
) -> Option<serde_json::Value> {
    if body.operation != "update_branch_protection" {
        return None;
    }
    let change = result.get("branch_protection_change")?;
    Some(serde_json::json!({
        "before": change.get("before").cloned().unwrap_or(serde_json::Value::Null),
        "after": change.get("after").cloned().unwrap_or(serde_json::Value::Null),
        "changes": change.get("changes").cloned().unwrap_or(serde_json::Value::Null),
        "projection_gap_identities": change
            .get("projection_gap_identities")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "approval_id": body.approval_id,
    }))
}

fn audit_success(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    forgejo_status: u16,
) {
    audit_success_with_details(
        request_id,
        principal,
        mapping,
        body,
        decision,
        forgejo_status,
        None,
    );
}

fn audit_success_with_details(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    forgejo_status: u16,
    details: Option<serde_json::Value>,
) {
    record_audit(&success_audit_event(
        request_id,
        principal,
        mapping,
        body,
        decision,
        forgejo_status,
        details,
    ));
}

fn success_audit_event(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: &PrincipalMapping,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    forgejo_status: u16,
    details: Option<serde_json::Value>,
) -> AuditEvent {
    AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: PrincipalType::from(mapping.principal_type),
        forgejo_user_id: mapping.forgejo_user_id,
        forgejo_login: Some(mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: AuditDecision::Allow,
        approval_id: body.approval_id.clone(),
        forgejo_status: Some(forgejo_status),
        duration_ms: 0,
        response_bytes: 0,
        details,
    }
}

fn audit_decision(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: Option<&PrincipalMapping>,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    audit_decision: AuditDecision,
    forgejo_status: Option<u16>,
) {
    audit_decision_with_details(
        request_id,
        principal,
        mapping,
        body,
        decision,
        audit_decision,
        forgejo_status,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn audit_decision_with_details(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: Option<&PrincipalMapping>,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    audit_decision: AuditDecision,
    forgejo_status: Option<u16>,
    details: Option<serde_json::Value>,
) {
    record_audit(&decision_audit_event(
        request_id,
        principal,
        mapping,
        body,
        decision,
        audit_decision,
        forgejo_status,
        details,
    ));
}

#[allow(clippy::too_many_arguments)]
fn decision_audit_event(
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: Option<&PrincipalMapping>,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    audit_decision: AuditDecision,
    forgejo_status: Option<u16>,
    details: Option<serde_json::Value>,
) -> AuditEvent {
    AuditEvent {
        request_id,
        timestamp_epoch_ms: now_epoch_ms(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        principal_type: mapping
            .map(|mapping| PrincipalType::from(mapping.principal_type))
            .unwrap_or(PrincipalType::Unknown),
        forgejo_user_id: mapping.and_then(|mapping| mapping.forgejo_user_id),
        forgejo_login: mapping.map(|mapping| mapping.forgejo_login.clone()),
        call_path: body.call_path,
        tool: body.operation.clone(),
        target: body.target.clone(),
        resource_uri: None,
        url: None,
        risk: decision.risk,
        decision: audit_decision,
        approval_id: body.approval_id.clone(),
        forgejo_status,
        duration_ms: 0,
        response_bytes: 0,
        details,
    }
}

fn record_audit(event: &AuditEvent) {
    let serialized = serde_json::to_string(event).unwrap_or_default();
    info!(audit = %serialized, "audit event");
    if let Some(sink) = AUDIT_SINK.get()
        && let Err(err) = sink.record(event)
    {
        warn!(error = %err, "failed to persist audit event");
    }
}

fn error_response(status: StatusCode, request_id: Uuid, error: &str) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({ "request_id": request_id, "error": error })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{
        AppState, ApprovalStore, ArtifactTerminalAudit, CallPath, IndependentReviewRefusal,
        JsonRpcRequest, LEGACY_MCP_PROTOCOL_VERSION, MODERN_MCP_PROTOCOL_VERSION, McpProbeRequest,
        RepositoryMutation, ToolsCallParams, accept_includes_media_type, artifact_download_target,
        bounded_artifact_body, branch_status_request_error, create_approval_response,
        download_action_artifact, execute_mcp_operation_for_principal, is_modern_request,
        json_rpc_handler, json_rpc_handler_for_principal, mcp_operation_from_tool_call,
        mcp_tool_descriptors, policy_decision_for_request, resolve_repository_mutation_staging,
        select_independent_review, validate_artifact_config, validate_forgejo_timeout_config,
        validate_modern_http_request, validate_origin, validate_rate_limit_config,
        validate_tls_urls,
    };
    use crate::content_staging::ContentStagingStore;
    use crate::forgejo::{ActionLogLimits, ForgejoClient};
    use crate::forgejo::{RepositoryFileTarget, RepositoryFileWriteOptions};
    use crate::principal::{PrincipalMapper, TrustedHeaderConfig};
    use crate::rate_limit::AgentRateLimiter;
    use axum::body::to_bytes;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use identity::Principal;
    use policy::OperationRegistry;
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;
    use uuid::Uuid;

    pub(super) const TEST_ISSUER: &str = "https://issuer.example/realms/agents";
    pub(super) const TEST_SUBJECT: &str = "review-agent";
    pub(super) const REVIEW_HEAD_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    struct ActionDispatcherFixture {
        state: AppState,
        requests: Arc<Mutex<Vec<(String, bool)>>>,
        server: std::thread::JoinHandle<()>,
        audit_path: std::path::PathBuf,
        headers: HeaderMap,
        scope: String,
    }

    impl ActionDispatcherFixture {
        fn new(responses: Vec<(u16, &'static str, String)>, output_bytes: usize) -> Self {
            Self::with_scope(responses, output_bytes, "forgejo:repo:read")
        }

        fn with_scope(
            responses: Vec<(u16, &'static str, String)>,
            output_bytes: usize,
            scope: &str,
        ) -> Self {
            Self::with_scope_and_oauth_client(responses, output_bytes, scope, None)
        }

        fn with_scope_and_oauth_client(
            responses: Vec<(u16, &'static str, String)>,
            output_bytes: usize,
            scope: &str,
            oauth_client: Option<&str>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let captured = Arc::clone(&requests);
            let server = std::thread::spawn(move || {
                for (status, content_type, body) in responses {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "missing upstream request"
                                );
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => panic!("upstream accept failed: {error}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request = String::new();
                    reader.read_line(&mut request).unwrap();
                    let mut authorized = false;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                        authorized |= line
                            .to_ascii_lowercase()
                            .starts_with("authorization: token ");
                    }
                    captured
                        .lock()
                        .unwrap()
                        .push((request.trim().to_string(), authorized));
                    write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            });
            let boundary = RecordingForgejoBoundary::bind();
            let mut state = review_test_state(&boundary);
            use base64::Engine;
            use ring::signature::KeyPair;
            let random = ring::rand::SystemRandom::new();
            let document = ring::signature::EcdsaKeyPair::generate_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &random,
            )
            .unwrap();
            let key = ring::signature::EcdsaKeyPair::from_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                document.as_ref(),
                &random,
            )
            .unwrap();
            let public = key.public_key().as_ref();
            state.validator = Arc::new(identity::JwtValidator::from_jwks(
                TEST_ISSUER,
                "forgejo-mcp",
                serde_json::from_value(serde_json::json!({"keys":[{
                    "kty":"EC","kid":"action-fixture","alg":"ES256","use":"sig","crv":"P-256",
                    "x":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[1..33]),
                    "y":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[33..65])
                }]}))
                .unwrap(),
            ));
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
            header.kid = Some("action-fixture".to_string());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let token = jsonwebtoken::encode(
                &header,
                &serde_json::json!({
                    "iss":TEST_ISSUER,"sub":TEST_SUBJECT,"aud":"forgejo-mcp","exp":now+300,
                    "iat":now,"scope":scope,"preferred_username":"review-agent",
                    "azp":oauth_client
                }),
                &jsonwebtoken::EncodingKey::from_ec_der(document.as_ref()),
            )
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            state.forgejo = Some(
                ForgejoClient::with_timeouts(url, Duration::from_secs(1), Duration::from_secs(1))
                    .unwrap(),
            );
            state.action_log_limits.timeout = Duration::from_secs(2);
            state.action_log_limits.output_bytes = output_bytes;
            let audit_path = std::env::temp_dir()
                .join(format!("action-dispatch-audit-{}.jsonl", Uuid::now_v7()));
            let sink = audit::JsonlAuditSink::open(&audit_path).unwrap();
            state.action_audit_recorder = Arc::new(move |event| sink.record(event).unwrap());
            Self {
                state,
                requests,
                server,
                audit_path,
                headers,
                scope: scope.to_string(),
            }
        }

        async fn call(
            self,
            name: &str,
            body: serde_json::Value,
        ) -> (
            StatusCode,
            Vec<u8>,
            Vec<(String, bool)>,
            Vec<audit::AuditEvent>,
            String,
        ) {
            self.call_mode(name, body, false).await
        }

        async fn call_mode(
            self,
            name: &str,
            body: serde_json::Value,
            rpc: bool,
        ) -> (
            StatusCode,
            Vec<u8>,
            Vec<(String, bool)>,
            Vec<audit::AuditEvent>,
            String,
        ) {
            self.call_arguments(
                name,
                serde_json::json!({"target":"rawholding/example#44","body":body}),
                rpc,
            )
            .await
        }

        async fn call_arguments(
            self,
            name: &str,
            arguments: serde_json::Value,
            rpc: bool,
        ) -> (
            StatusCode,
            Vec<u8>,
            Vec<(String, bool)>,
            Vec<audit::AuditEvent>,
            String,
        ) {
            let params = serde_json::json!({"name":name,"arguments":arguments});
            let request = mcp_operation_from_tool_call(
                serde_json::from_value::<ToolsCallParams>(params.clone()).unwrap(),
            )
            .unwrap();
            let principal = Principal {
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: None,
                scopes: BTreeSet::from([self.scope.clone()]),
                preferred_username: Some("review-agent".to_string()),
            };
            let response = if rpc {
                let body = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":params});
                super::json_rpc_handler(self.state, self.headers, body).await
            } else {
                execute_mcp_operation_for_principal(Uuid::now_v7(), self.state, principal, request)
                    .await
            };
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1_048_576)
                .await
                .unwrap()
                .to_vec();
            self.server.join().unwrap();
            let requests = Arc::try_unwrap(self.requests)
                .unwrap()
                .into_inner()
                .unwrap();
            let audit_text = std::fs::read_to_string(&self.audit_path).unwrap();
            let events = audit_text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            std::fs::remove_file(self.audit_path).unwrap();
            (status, bytes, requests, events, audit_text)
        }
    }

    #[tokio::test]
    async fn create_pull_request_refuses_before_forgejo_when_the_body_only_references_the_title_issue()
     {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                serde_json::json!({
                    "number": 1587,
                    "title": "register",
                    "state": "open"
                })
                .to_string(),
            )],
            4096,
            "forgejo:pr:write",
        );
        let (status, bytes, requests, _events, _) = fixture
            .call_arguments(
                "create_pull_request",
                serde_json::json!({
                    "target": "rawholding/example",
                    "body": {
                        "head": "ticket-1710",
                        "base": "main",
                        "title": "fix(fleet): read the approval marker once more (#1587)",
                        "body": "Part of #1587 — the register stays open."
                    }
                }),
                false,
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains("the title names #1587 as completed"),
            "{text}"
        );
        assert!(text.contains("The pull request was not created."), "{text}");
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0]
                .0
                .starts_with("GET /api/v1/repos/rawholding/example/issues/1587 "),
            "{requests:?}"
        );
        assert!(
            !requests.iter().any(|(line, _)| line.starts_with("POST ")),
            "no pull request write may reach Forgejo: {requests:?}"
        );
    }

    #[tokio::test]
    async fn create_pull_request_refuses_a_link_that_cannot_close_an_open_issue() {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                serde_json::json!({
                    "number": 1587,
                    "title": "register",
                    "state": "open"
                })
                .to_string(),
            )],
            4096,
            "forgejo:pr:write",
        );
        let (status, bytes, requests, _events, _) = fixture
            .call_arguments(
                "create_pull_request",
                serde_json::json!({
                    "target": "rawholding/example",
                    "body": {
                        "head": "ticket-1710",
                        "base": "main",
                        "title": "fix(fleet): read the approval marker once more",
                        "body": "Closes [#1587](https://forgejo.lan/rawholding/example/issues/1587)"
                    }
                }),
                false,
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(
                "the body names #1587 with neither a closing keyword nor a reference marker"
            ),
            "{text}"
        );
        assert!(text.contains("The pull request was not created."), "{text}");
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0]
                .0
                .starts_with("GET /api/v1/repos/rawholding/example/issues/1587 "),
            "{requests:?}"
        );
        assert!(
            !requests.iter().any(|(line, _)| line.starts_with("POST ")),
            "no pull request write may reach Forgejo: {requests:?}"
        );
    }

    #[tokio::test]
    async fn create_pull_request_refuses_a_title_completion_claim_without_a_body() {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                serde_json::json!({
                    "number": 1587,
                    "title": "register",
                    "state": "open"
                })
                .to_string(),
            )],
            4096,
            "forgejo:pr:write",
        );
        let (status, bytes, requests, _events, _) = fixture
            .call_arguments(
                "create_pull_request",
                serde_json::json!({
                    "target": "rawholding/example",
                    "body": {
                        "head": "ticket-1710",
                        "base": "main",
                        "title": "fix(fleet): read the approval marker once more (#1587)"
                    }
                }),
                false,
            )
            .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains("the title names #1587 as completed"),
            "{text}"
        );
        assert!(text.contains("The pull request was not created."), "{text}");
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0]
                .0
                .starts_with("GET /api/v1/repos/rawholding/example/issues/1587 "),
            "{requests:?}"
        );
        assert!(
            !requests.iter().any(|(line, _)| line.starts_with("POST ")),
            "no pull request write may reach Forgejo: {requests:?}"
        );
    }

    include!("workflow_dispatch_route_tests.rs");
    include!("action_rerun_route_tests.rs");
    include!("action_identifier_tests.rs");
    include!("webhook_write_tests.rs");

    #[test]
    fn create_issue_comment_schema_names_the_pull_request_target_form() {
        let tools = mcp_tool_descriptors(
            &OperationRegistry::current(),
            &BTreeSet::from(["forgejo:issue:write".to_string()]),
        );
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == "create_issue_comment")
            .expect("create_issue_comment is in the governed catalog");
        let description = tool["inputSchema"]["properties"]["target"]["description"]
            .as_str()
            .unwrap();
        assert!(description.contains("owner/repository#pull/<number>"));
        assert!(description.contains("owner/repository#number"));
    }

    #[test]
    fn milestone_tool_schemas_require_typed_targets_and_a_state_enum() {
        let list = crate::mcp_operation_input_schema("list_repository_milestones");
        assert_eq!(list["required"], serde_json::json!(["target"]));
        assert_eq!(
            list["properties"]["state"]["enum"],
            serde_json::json!(["open", "closed", "all"])
        );
        assert_eq!(list["properties"]["limit"]["minimum"], 1);
        assert_eq!(list["properties"]["cursor"]["type"], "string");

        let get = crate::mcp_operation_input_schema("get_repository_milestone");
        assert_eq!(get["required"], serde_json::json!(["target"]));
        assert!(get["properties"].get("limit").is_none());
        let description = get["properties"]["target"]["description"]
            .as_str()
            .expect("target description");
        assert!(description.contains("@milestone/<id>"));
        assert!(description.contains("never an issue number"));
    }

    #[test]
    fn milestone_tools_follow_the_issue_read_scope_filter() {
        let registry = OperationRegistry::current();
        let issue_read = mcp_tool_descriptors(
            &registry,
            &BTreeSet::from(["forgejo:issue:read".to_string()]),
        );
        for name in ["list_repository_milestones", "get_repository_milestone"] {
            let tool = issue_read
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("{name} must be visible with forgejo:issue:read"));
            assert_eq!(tool["_meta"]["forgejo/requiredScope"], "forgejo:issue:read");
            assert_eq!(tool["_meta"]["forgejo/risk"], "read_private");
            assert_eq!(
                tool["_meta"]["forgejo/approvalRequired"],
                serde_json::json!(false)
            );
        }

        let repo_read = mcp_tool_descriptors(
            &registry,
            &BTreeSet::from(["forgejo:repo:read".to_string()]),
        );
        for name in ["list_repository_milestones", "get_repository_milestone"] {
            assert!(
                !repo_read.iter().any(|tool| tool["name"] == name),
                "{name} must stay hidden without forgejo:issue:read"
            );
        }
    }

    #[tokio::test]
    async fn milestone_list_returns_a_bounded_page_with_state_and_cursor() {
        let upstream = serde_json::json!([{
            "id": 7,
            "title": "Research ↔ Plan",
            "description": "Governed setup",
            "state": "open",
            "open_issues": 3,
            "closed_issues": 1,
            "due_on": "2027-01-14T00:00:00Z",
            "created_at": "2026-11-21T10:00:00Z",
            "updated_at": "2026-11-21T10:00:00Z",
            "closed_at": null
        }])
        .to_string();
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(200, "application/json", upstream)],
            65_536,
            "forgejo:issue:read",
        );
        let (status, bytes, requests, _events, _audit_text) = fixture
            .call_arguments(
                "list_repository_milestones",
                serde_json::json!({"target":"rawholding/example","state":"open","limit":1}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["items"][0]["id"], 7);
        assert_eq!(payload["result"]["items"][0]["state"], "open");
        assert_eq!(
            payload["result"]["items"][0]["resource_uri"],
            "forgejo://milestone/rawholding/example/7"
        );
        assert_eq!(payload["result"]["limit"], 1);
        assert_eq!(payload["next_cursor"], "2");
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .0
                .contains("/api/v1/repos/rawholding/example/milestones?page=1&limit=1&state=open"),
            "{}",
            requests[0].0
        );
        assert!(requests[0].1, "mapped token must be sent");
    }

    #[tokio::test]
    async fn milestone_get_returns_the_bound_milestone_and_keeps_404_honest() {
        let upstream = serde_json::json!({
            "id": 7,
            "title": "Research ↔ Plan",
            "state": "open",
            "open_issues": 0,
            "closed_issues": 0,
            "created_at": "2026-11-21T10:00:00Z",
            "updated_at": "2026-11-21T10:00:00Z"
        })
        .to_string();
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(200, "application/json", upstream)],
            65_536,
            "forgejo:issue:read",
        );
        let (status, bytes, requests, _events, _audit) = fixture
            .call_arguments(
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example@milestone/7"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["id"], 7);
        assert_eq!(
            payload["result"]["resource_uri"],
            "forgejo://milestone/rawholding/example/7"
        );
        assert!(
            requests[0]
                .0
                .contains("/api/v1/repos/rawholding/example/milestones/7"),
            "{}",
            requests[0].0
        );

        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                404,
                "application/json",
                r#"{"message":"not found"}"#.to_string(),
            )],
            65_536,
            "forgejo:issue:read",
        );
        let (status, _bytes, _requests, _events, _audit) = fixture
            .call_arguments(
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example@milestone/99"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn milestone_get_rejects_a_forgejo_name_fallback_result() {
        // Forgejo resolves `/milestones/{id}` by id first and then by exact
        // name. A milestone titled "7" with a different real id must not be
        // reported as the requested id; the returned id and URI must agree.
        let upstream = serde_json::json!({
            "id": 9,
            "title": "7",
            "state": "open",
            "open_issues": 0,
            "closed_issues": 0
        })
        .to_string();
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(200, "application/json", upstream)],
            65_536,
            "forgejo:issue:read",
        );
        let (status, bytes, requests, _events, _audit) = fixture
            .call_arguments(
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example@milestone/7"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            payload["error"]
                .as_str()
                .unwrap_or_default()
                .contains("name fallback is not accepted")
        );
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn milestone_list_returns_an_empty_page_without_inventing_items() {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(200, "application/json", "[]".to_string())],
            65_536,
            "forgejo:issue:read",
        );
        let (status, bytes, requests, _events, _audit) = fixture
            .call_arguments(
                "list_repository_milestones",
                serde_json::json!({"target":"rawholding/example"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["items"], serde_json::json!([]));
        assert!(payload["result"]["next_cursor"].is_null());
        assert!(
            requests[0].0.contains("state=open"),
            "default state must be open: {}",
            requests[0].0
        );
    }

    #[tokio::test]
    async fn milestone_get_maps_an_upstream_forbidden_response() {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                403,
                "application/json",
                r#"{"message":"forbidden"}"#.to_string(),
            )],
            65_536,
            "forgejo:issue:read",
        );
        let (status, _bytes, _requests, _events, _audit) = fixture
            .call_arguments(
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example@milestone/7"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn milestone_reads_reject_issue_numbers_and_unknown_states_before_forgejo() {
        for (operation, arguments) in [
            (
                "list_repository_milestones",
                serde_json::json!({"target":"rawholding/example","state":"in_progress"}),
            ),
            (
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example#7"}),
            ),
            (
                "get_repository_milestone",
                serde_json::json!({"target":"rawholding/example@milestone/0"}),
            ),
        ] {
            let fixture = ActionDispatcherFixture::with_scope(vec![], 1024, "forgejo:issue:read");
            let (status, bytes, requests, _events, _audit) =
                fixture.call_arguments(operation, arguments, false).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{operation}: {}",
                String::from_utf8_lossy(&bytes)
            );
            assert!(requests.is_empty(), "{operation} must not call Forgejo");
        }
    }

    /// #131 acceptance: the same operation performed through the model-facing
    /// wrapper and directly from an OAuth client produces records that differ
    /// in exactly one machine-readable field, `call_path`, and neither call is
    /// refused. Correlation-only fields are normalized before the comparison.
    #[tokio::test]
    async fn call_path_is_the_only_recorded_difference_between_wrapper_and_direct() {
        let wrapper = call_path_dispatch_fixture(Some("wrapper"), None, &[])
            .call_arguments("dispatch_workflow", dispatch_arguments(), true)
            .await;
        let direct = call_path_dispatch_fixture(None, None, &[])
            .call_arguments("dispatch_workflow", dispatch_arguments(), true)
            .await;

        assert_eq!(wrapper.0, StatusCode::OK);
        assert_eq!(direct.0, StatusCode::OK);
        assert!(wrapper.2.is_empty());
        assert!(direct.2.is_empty());

        let wrapper_event = wrapper.3.first().expect("wrapper audit record");
        let direct_event = direct.3.first().expect("direct audit record");
        assert_eq!(wrapper_event.decision, audit::AuditDecision::Allow);
        assert_eq!(direct_event.decision, audit::AuditDecision::Allow);

        let mut wrapper_record = serde_json::to_value(wrapper_event).unwrap();
        let mut direct_record = serde_json::to_value(direct_event).unwrap();
        for key in ["request_id", "timestamp_epoch_ms"] {
            wrapper_record.as_object_mut().unwrap().remove(key);
            direct_record.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(wrapper_record["call_path"], "wrapper");
        assert_eq!(direct_record["call_path"], "direct");
        assert_eq!(
            differing_fields(&wrapper_record, &direct_record),
            vec!["call_path".to_string()]
        );

        let wrapper_body: serde_json::Value = serde_json::from_slice(&wrapper.1).unwrap();
        let direct_body: serde_json::Value = serde_json::from_slice(&direct.1).unwrap();
        assert_eq!(wrapper_body["result"]["isError"], false);
        assert_eq!(direct_body["result"]["isError"], false);
        let mut wrapper_payload = wrapper_body["result"]["structuredContent"].clone();
        let mut direct_payload = direct_body["result"]["structuredContent"].clone();
        wrapper_payload
            .as_object_mut()
            .unwrap()
            .remove("request_id");
        direct_payload.as_object_mut().unwrap().remove("request_id");
        assert_eq!(wrapper_payload["call_path"], "wrapper");
        assert_eq!(direct_payload["call_path"], "direct");
        assert_eq!(
            differing_fields(&wrapper_payload, &direct_payload),
            vec!["call_path".to_string()]
        );
    }

    #[tokio::test]
    async fn a_direct_call_without_the_header_records_direct_and_still_succeeds() {
        let (status, bytes, requests, events, _) = call_path_dispatch_fixture(None, None, &[])
            .call_arguments("dispatch_workflow", dispatch_arguments(), true)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(requests.is_empty());
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["isError"], false);
        assert_eq!(
            payload["result"]["structuredContent"]["call_path"],
            "direct"
        );
        let event = events.first().expect("audit record");
        assert_eq!(event.call_path, CallPath::Direct);
        assert_eq!(event.forgejo_login.as_deref(), Some("review-agent"));
    }

    #[tokio::test]
    async fn a_wrapper_call_records_wrapper() {
        let (status, bytes, requests, events, _) =
            call_path_dispatch_fixture(Some("wrapper"), None, &[])
                .call_arguments("dispatch_workflow", dispatch_arguments(), true)
                .await;
        assert_eq!(status, StatusCode::OK);
        assert!(requests.is_empty());
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["isError"], false);
        assert_eq!(
            payload["result"]["structuredContent"]["call_path"],
            "wrapper"
        );
        let event = events.first().expect("audit record");
        assert_eq!(event.call_path, CallPath::Wrapper);
    }

    /// Measured traffic shape: the same identity arrives through the wrapper's
    /// service-account OAuth client while its direct client uses another. The
    /// gateway therefore classifies the authenticated client, not only a
    /// header the wrapper does not send yet.
    #[tokio::test]
    async fn the_wrapper_oauth_client_records_wrapper_without_a_header() {
        let fixture = call_path_dispatch_fixture(
            None,
            Some("service-account-forgejo-mcp-callpath-test"),
            &["service-account-forgejo-mcp-*".to_string()],
        );
        assert!(!fixture.headers.contains_key("x-punch-call-path"));
        let (status, bytes, requests, events, _) = fixture
            .call_arguments("dispatch_workflow", dispatch_arguments(), true)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(requests.is_empty());
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["isError"], false);
        assert_eq!(
            payload["result"]["structuredContent"]["call_path"],
            "wrapper"
        );
        let event = events.first().expect("audit record");
        assert_eq!(event.call_path, CallPath::Wrapper);
        assert_eq!(
            event.oauth_client.as_deref(),
            Some("service-account-forgejo-mcp-callpath-test")
        );
    }

    /// The same operation from the wrapper client and from the agent's own
    /// client. Both are admitted; the record names the path, and the only other
    /// difference is the authenticated client that decided it.
    #[tokio::test]
    async fn a_wrapper_client_and_a_direct_client_differ_in_call_path() {
        let wrapper = call_path_dispatch_fixture(
            None,
            Some("service-account-forgejo-mcp-callpath-test"),
            &["service-account-forgejo-mcp-*".to_string()],
        )
        .call_arguments("dispatch_workflow", dispatch_arguments(), true)
        .await;
        let direct = call_path_dispatch_fixture(None, Some("punch-agent-callpath-test"), &[])
            .call_arguments("dispatch_workflow", dispatch_arguments(), true)
            .await;

        assert_eq!(wrapper.0, StatusCode::OK);
        assert_eq!(direct.0, StatusCode::OK);
        let wrapper_event = wrapper.3.first().expect("wrapper audit record");
        let direct_event = direct.3.first().expect("direct audit record");
        assert_eq!(wrapper_event.call_path, CallPath::Wrapper);
        assert_eq!(direct_event.call_path, CallPath::Direct);
        assert_eq!(
            wrapper_event.oauth_client.as_deref(),
            Some("service-account-forgejo-mcp-callpath-test")
        );
        assert_eq!(
            direct_event.oauth_client.as_deref(),
            Some("punch-agent-callpath-test")
        );

        let mut wrapper_record = serde_json::to_value(wrapper_event).unwrap();
        let mut direct_record = serde_json::to_value(direct_event).unwrap();
        for key in ["request_id", "timestamp_epoch_ms"] {
            wrapper_record.as_object_mut().unwrap().remove(key);
            direct_record.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(
            differing_fields(&wrapper_record, &direct_record),
            vec!["call_path".to_string(), "oauth_client".to_string()]
        );
    }

    #[tokio::test]
    async fn create_approval_response_surfaces_call_path_beside_forgejo_login() {
        for (header, expected) in [(Some("wrapper"), "wrapper"), (None, "direct")] {
            let mut fixture =
                ActionDispatcherFixture::with_scope(vec![], 2048, policy::APPROVAL_GRANT_SCOPE);
            fixture.state.approval_store = Some(ApprovalStore::new(
                std::env::temp_dir().join(format!("call-path-approval-{}.jsonl", Uuid::now_v7())),
                60,
            ));
            if let Some(value) = header {
                fixture
                    .headers
                    .insert("x-punch-call-path", value.parse().unwrap());
            }
            let (status, bytes, requests, _events, _) = fixture
                .call_arguments(
                    "create_approval",
                    serde_json::json!({
                        "requested_operation": "merge_pull_request",
                        "target": "rawholding/example#44",
                        "body": "{\"head_commit_id\":\"0123456789abcdef0123456789abcdef01234567\"}"
                    }),
                    true,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "header {header:?}");
            assert!(requests.is_empty(), "header {header:?}");
            let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(payload["result"]["isError"], false, "header {header:?}");
            let structured = &payload["result"]["structuredContent"];
            assert_eq!(structured["call_path"], expected, "header {header:?}");
            assert_eq!(
                structured["forgejo_login"], "review-agent",
                "header {header:?}"
            );
        }
    }

    #[test]
    fn call_path_resolution_prefers_the_header_then_the_authenticated_client() {
        let wrapper_clients = vec![
            "service-account-forgejo-mcp-*".to_string(),
            "punch-wrapper".to_string(),
        ];
        let resolve = |header: Option<&str>, client: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = header {
                headers.insert(
                    super::CALL_PATH_HEADER,
                    axum::http::HeaderValue::from_str(value).unwrap(),
                );
            }
            super::resolve_call_path(&headers, client, &wrapper_clients)
        };

        assert_eq!(resolve(None, None), CallPath::Direct);
        assert_eq!(
            resolve(None, Some("service-account-forgejo-mcp-vioce-ceo-codex")),
            CallPath::Wrapper
        );
        assert_eq!(resolve(None, Some("punch-wrapper")), CallPath::Wrapper);
        assert_eq!(resolve(None, Some("punch-ceo-agent")), CallPath::Direct);
        assert_eq!(
            resolve(Some("wrapper"), Some("punch-ceo-agent")),
            CallPath::Wrapper
        );
        assert_eq!(resolve(Some(" Wrapper "), None), CallPath::Wrapper);
        assert_eq!(
            resolve(Some("direct"), Some("punch-wrapper")),
            CallPath::Direct
        );
        assert_eq!(
            resolve(Some("something-else"), Some("punch-wrapper")),
            CallPath::Wrapper
        );
        assert_eq!(resolve(Some("something-else"), None), CallPath::Direct);

        let mut headers = HeaderMap::new();
        assert_eq!(
            super::resolve_call_path(&headers, Some("punch-wrapper"), &[]),
            CallPath::Direct
        );
        headers.insert(
            super::CALL_PATH_HEADER,
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(
            super::resolve_call_path(&headers, Some("punch-wrapper"), &wrapper_clients),
            CallPath::Wrapper
        );
    }

    #[test]
    fn wrapper_oauth_client_configuration_is_bounded() {
        assert_eq!(
            super::validate_wrapper_oauth_clients(&[
                " Service-Account-Forgejo-MCP-* ".to_string(),
                "punch-ceo-agent".to_string(),
            ])
            .unwrap(),
            vec![
                "service-account-forgejo-mcp-*".to_string(),
                "punch-ceo-agent".to_string(),
            ]
        );
        assert!(
            super::validate_wrapper_oauth_clients(&[])
                .unwrap()
                .is_empty()
        );
        assert!(super::validate_wrapper_oauth_clients(&["*".to_string()]).is_err());
        assert!(super::validate_wrapper_oauth_clients(&["a*b".to_string()]).is_err());
        assert!(super::validate_wrapper_oauth_clients(&["  ".to_string()]).is_err());
        assert!(super::validate_wrapper_oauth_clients(&["a".repeat(129)]).is_err());
        let too_many: Vec<String> = (0..33).map(|index| format!("client-{index}")).collect();
        assert!(super::validate_wrapper_oauth_clients(&too_many).is_err());
    }

    #[test]
    fn a_call_path_body_field_cannot_set_attribution() {
        let request: McpProbeRequest = serde_json::from_value(serde_json::json!({
            "operation": "gateway_probe",
            "call_path": "wrapper"
        }))
        .unwrap();
        assert_eq!(request.call_path, CallPath::Direct);
        assert!(request.unknown_fields.contains_key("call_path"));
    }

    fn dispatch_arguments() -> serde_json::Value {
        serde_json::json!({
            "target": "rawholding/example",
            "dry_run": true,
            "body": "{\"workflow\":\"ci.yml\",\"ref\":\"main\",\"expected_head_sha\":\"0123456789abcdef0123456789abcdef01234567\"}"
        })
    }

    fn call_path_dispatch_fixture(
        header: Option<&str>,
        oauth_client: Option<&str>,
        wrapper_clients: &[String],
    ) -> ActionDispatcherFixture {
        let mut fixture = ActionDispatcherFixture::with_scope_and_oauth_client(
            vec![],
            2048,
            "forgejo:repo:write",
            oauth_client,
        );
        fixture.state.wrapper_oauth_clients = wrapper_clients.to_vec();
        if let Some(value) = header {
            fixture
                .headers
                .insert("x-punch-call-path", value.parse().unwrap());
        }
        fixture
    }

    fn differing_fields(left: &serde_json::Value, right: &serde_json::Value) -> Vec<String> {
        left.as_object()
            .unwrap()
            .keys()
            .filter(|key| left.get(key.as_str()) != right.get(key.as_str()))
            .cloned()
            .collect()
    }

    fn issue_comment_response() -> (u16, &'static str, String) {
        (
            201,
            "application/json",
            serde_json::json!({
                "id": 91,
                "body": "Evidence-backed comment.",
                "user": {"login": "sa4"},
                "html_url": "https://forgejo.example/rawholding/example/issues/44#issuecomment-91",
                "created_at": "2026-11-19T00:00:00Z",
                "updated_at": "2026-11-19T00:00:00Z"
            })
            .to_string(),
        )
    }

    #[tokio::test]
    async fn create_issue_comment_addresses_a_pull_request_for_every_accepted_target_form() {
        // Regression for Rawholding/Punch#859: a pull request shares the issue
        // index, so the plain and the pull-explicit spellings must post to the
        // same comment endpoint instead of producing contradictory parse errors.
        for target in [
            "rawholding/example#44",
            "rawholding/example#pull/44",
            "forgejo://pull/rawholding/example/44",
        ] {
            let fixture = ActionDispatcherFixture::with_scope(
                vec![issue_comment_response()],
                2048,
                "forgejo:issue:write",
            );
            let (status, bytes, requests, _, _) = fixture
                .call_arguments(
                    "create_issue_comment",
                    serde_json::json!({"target": target, "body": "Evidence-backed comment."}),
                    false,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "target {target}");
            assert_eq!(requests.len(), 1, "target {target}");
            assert_eq!(
                requests[0].0, "POST /api/v1/repos/rawholding/example/issues/44/comments HTTP/1.1",
                "target {target}"
            );
            assert!(requests[0].1, "target {target}");
            let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(result["result"]["id"], 91, "target {target}");
            assert_eq!(
                result["result"]["resource_uri"],
                "forgejo://issue-comment/rawholding/example/44/91",
                "target {target}"
            );
        }
    }

    #[tokio::test]
    async fn create_issue_comment_names_the_accepted_target_forms_when_target_is_missing() {
        let fixture = ActionDispatcherFixture::with_scope(vec![], 2048, "forgejo:issue:write");
        let (status, bytes, requests, events, _) = fixture
            .call_arguments(
                "create_issue_comment",
                serde_json::json!({"body": "Evidence-backed comment."}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(requests.is_empty());
        assert!(events.is_empty());
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("target is required"), "{text}");
        assert!(text.contains("owner/repository#number"), "{text}");
        assert!(text.contains("owner/repository#pull/<number>"), "{text}");
    }

    fn action_run_response() -> (u16, &'static str, String) {
        (200, "application/json", serde_json::json!({"id":44,"commit_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repository":{"id":9,"full_name":"rawholding/example"}}).to_string())
    }

    fn action_jobs_response(attempt: u64) -> (u16, &'static str, String) {
        (200, "application/json", serde_json::json!([{"id":91,"run_id":44,"repo_id":9,"attempt":attempt,"handle":format!("task-{attempt}"),"name":"typecheck","status":"failure"}]).to_string())
    }

    #[tokio::test]
    async fn action_dispatcher_json_rpc_authenticates_and_returns_both_diagnostics() {
        for name in ["list_action_run_jobs", "get_action_job_logs"] {
            let mut responses = vec![action_run_response(), action_jobs_response(2)];
            let mut body =
                serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
            if name == "get_action_job_logs" {
                responses.extend([
                    (
                        200,
                        "text/plain",
                        "Authorization: Bearer private-rpc-marker\nbounded diagnostic".to_string(),
                    ),
                    action_run_response(),
                    action_jobs_response(2),
                ]);
                body["job_id"] = serde_json::json!(91);
                body["attempt"] = serde_json::json!(2);
            }
            let fixture = ActionDispatcherFixture::new(responses, 2048);
            let (status, bytes, requests, events, audit) =
                fixture.call_mode(name, body, true).await;
            assert_eq!(status, StatusCode::OK);
            let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(rpc["id"], 7);
            assert_eq!(rpc["result"]["isError"], false);
            let result = &rpc["result"]["structuredContent"];
            assert_eq!(result["operation"], name);
            assert_eq!(result["forgejo_user_id"], 466);
            assert_eq!(result["forgejo_login"], "review-agent");
            assert!(serde_json::to_vec(result).unwrap().len() <= 2048);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    rpc["result"]["content"][0]["text"].as_str().unwrap()
                )
                .unwrap(),
                *result
            );
            assert!(requests.iter().all(|(_, authorized)| *authorized));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].decision, audit::AuditDecision::Allow);
            assert_eq!(events[0].subject, TEST_SUBJECT);
            assert!(!String::from_utf8_lossy(&bytes).contains("private-rpc-marker"));
            assert!(!audit.contains("private-rpc-marker"));
            assert!(!audit.contains("bounded diagnostic"));
        }
    }

    #[tokio::test]
    async fn action_dispatcher_forgejo_acl_denial_discards_upstream_body() {
        let fixture = ActionDispatcherFixture::new(
            vec![(
                403,
                "application/json",
                "Bearer private-acl-marker access_token=upstream-secret".to_string(),
            )],
            2048,
        );
        let (status, bytes, requests, events, audit) = fixture
            .call(
                "list_action_run_jobs",
                serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(requests.len(), 1);
        assert!(requests[0].1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
        assert_eq!(events[0].forgejo_status, Some(403));
        for marker in [
            "private-acl-marker",
            "access_token",
            "upstream-secret",
            "Bearer",
        ] {
            assert!(!audit.contains(marker));
            assert!(!String::from_utf8_lossy(&bytes).contains(marker));
        }
    }

    #[tokio::test]
    async fn action_dispatcher_jobs_preserve_mapped_identity_and_durable_audit() {
        let fixture = ActionDispatcherFixture::new(
            vec![action_run_response(), action_jobs_response(2)],
            2048,
        );
        let (status, bytes, requests, events, audit) = fixture
            .call(
                "list_action_run_jobs",
                serde_json::json!({"expected_head_sha":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(bytes.len() <= 2048);
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["allowed"], true);
        assert_eq!(result["forgejo_login"], "review-agent");
        assert_eq!(result["forgejo_user_id"], 466);
        assert_eq!(result["required_scope"], "forgejo:repo:read");
        assert_eq!(result["result"]["jobs"][0]["attempt"], 2);
        assert!(
            result["result"]["jobs"][0]["handle"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert_eq!(
            requests
                .iter()
                .map(|(line, _)| line.as_str())
                .collect::<Vec<_>>(),
            [
                "GET /api/v1/repos/rawholding/example/actions/runs/44 HTTP/1.1",
                "GET /api/v1/repos/rawholding/example/actions/runs/44/jobs HTTP/1.1"
            ]
        );
        assert!(requests.iter().all(|(_, authorized)| *authorized));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Allow);
        assert_eq!(events[0].forgejo_user_id, Some(466));
        assert_eq!(events[0].forgejo_status, Some(200));
        assert_eq!(
            events[0].target.as_deref(),
            Some(
                "forgejo://action-run-jobs/rawholding/example/44?head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
        );
        assert!(!audit.contains("task-2"));
        assert!(!events[0].contains_sensitive_material());
        let response = axum::response::Response::builder()
            .status(status)
            .body(axum::body::Body::from(bytes))
            .unwrap();
        let rpc = super::wrap_operation_response(Some(serde_json::json!(7)), response, false).await;
        let rpc: serde_json::Value =
            serde_json::from_slice(&to_bytes(rpc.into_body(), 1_048_576).await.unwrap()).unwrap();
        assert_eq!(rpc["id"], 7);
        assert_eq!(rpc["result"]["structuredContent"], result);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                rpc["result"]["content"][0]["text"].as_str().unwrap()
            )
            .unwrap(),
            result
        );
    }

    #[tokio::test]
    async fn action_dispatcher_logs_bound_the_full_identity_result_and_redact_before_audit() {
        let log = format!(
            "Authorization: Bearer private-fixture-marker\naccess_token=second-private-marker\n{}",
            "diagnostic Å\\\"\n".repeat(400)
        );
        let fixture = ActionDispatcherFixture::new(
            vec![
                action_run_response(),
                action_jobs_response(2),
                (200, "text/plain", log),
                action_run_response(),
                action_jobs_response(2),
            ],
            2048,
        );
        let (status, bytes, requests, events, audit) = fixture.call("get_action_job_logs", serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":91,"attempt":2})).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            bytes.len() <= 2048,
            "complete mapped response exceeds configured output budget"
        );
        let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["forgejo_user_id"], 466);
        assert_eq!(result["result"]["attempt"], 2);
        assert_eq!(result["result"]["truncated"], true);
        assert_eq!(result["result"]["redacted"], true);
        let text = result["result"]["text"].as_str().unwrap();
        assert_eq!(result["result"]["returned_bytes"], text.len());
        assert!(
            !String::from_utf8(bytes)
                .unwrap()
                .contains("private-fixture-marker")
        );
        assert!(!text.contains("second-private-marker"));
        assert_eq!(requests.len(), 5);
        assert_eq!(
            requests[2].0,
            "GET /api/v1/repos/rawholding/example/actions/jobs/91/logs?attempt=2 HTTP/1.1"
        );
        assert!(requests.iter().all(|(_, authorized)| *authorized));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Allow);
        assert_eq!(
            events[0].target.as_deref(),
            Some(
                "forgejo://action-job-log/rawholding/example/44/91/2?head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
        );
        for marker in [
            "private-fixture-marker",
            "second-private-marker",
            "diagnostic",
            "Authorization",
            "access_token",
        ] {
            assert!(!audit.contains(marker));
        }
    }

    #[tokio::test]
    async fn action_dispatcher_rejects_same_head_rerun_without_returning_old_logs() {
        let fixture = ActionDispatcherFixture::new(
            vec![
                action_run_response(),
                action_jobs_response(2),
                (
                    200,
                    "text/plain",
                    "old attempt private diagnostic".to_string(),
                ),
                action_run_response(),
                action_jobs_response(3),
            ],
            2048,
        );
        let (status, bytes, requests, events, audit) = fixture.call("get_action_job_logs", serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":91,"attempt":2})).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(requests.len(), 5);
        assert!(!String::from_utf8(bytes).unwrap().contains("old attempt"));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
        assert!(!audit.contains("old attempt"));
    }

    #[tokio::test]
    async fn action_dispatcher_invalid_head_never_persists_raw_input() {
        for name in ["list_action_run_jobs", "get_action_job_logs"] {
            let fixture = ActionDispatcherFixture::new(vec![], 2048);
            let mut body = serde_json::json!({"expected_head_sha":"Bearer private-fixture-marker access_token=second-private-marker"});
            if name == "get_action_job_logs" {
                body["job_id"] = serde_json::json!(91);
                body["attempt"] = serde_json::json!(2);
            }
            let (status, bytes, requests, events, audit) = fixture.call(name, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(requests.is_empty());
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].decision, audit::AuditDecision::Deny);
            assert_eq!(events[0].target.as_deref(), Some("rawholding/example#44"));
            assert!(!events[0].contains_sensitive_material());
            for marker in [
                "Bearer",
                "access_token",
                "private-fixture-marker",
                "second-private-marker",
            ] {
                assert!(!audit.contains(marker));
                assert!(!String::from_utf8_lossy(&bytes).contains(marker));
            }
        }
    }

    #[test]
    fn runner_tools_are_discoverable_by_their_scopes() {
        let registry = OperationRegistry::current();
        let read = mcp_tool_descriptors(
            &registry,
            &BTreeSet::from(["forgejo:runner:read".to_string()]),
        );
        assert!(
            read.iter()
                .any(|tool| tool["name"] == "list_action_runners")
        );
        assert!(
            !read
                .iter()
                .any(|tool| tool["name"] == "get_action_runner_registration_token")
        );
        assert!(
            !read
                .iter()
                .any(|tool| tool["name"] == "delete_action_runner")
        );
        let list = read
            .iter()
            .find(|tool| tool["name"] == "list_action_runners")
            .unwrap();
        assert_eq!(
            list["_meta"]["forgejo/targetScopes"]["admin"],
            "forgejo:runner:admin"
        );

        let admin = mcp_tool_descriptors(
            &registry,
            &BTreeSet::from(["forgejo:runner:admin".to_string()]),
        );
        for name in [
            "list_action_runners",
            "get_action_runner_registration_token",
            "delete_action_runner",
        ] {
            assert!(admin.iter().any(|tool| tool["name"] == name), "{name}");
        }
    }

    #[tokio::test]
    async fn runner_list_returns_stable_registration_identity() {
        let fixture = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                serde_json::json!([
                    {"id":21,"uuid":"a2dcb055-4ba9-44f7-afb1-de531bc124b1","name":"ci1-slot1",
                     "labels":["docker","ci-ci1"],"status":"idle","version":"13.2.0","ephemeral":false}
                ])
                .to_string(),
            )],
            2048,
            "forgejo:runner:read",
        );
        let (status, bytes, requests, _events, _audit) = fixture
            .call_arguments(
                "list_action_runners",
                serde_json::json!({"target":"Rawholding/Punch","limit":50}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        assert_eq!(payload["result"]["items"][0]["id"], 21);
        assert_eq!(
            payload["result"]["items"][0]["uuid"],
            "a2dcb055-4ba9-44f7-afb1-de531bc124b1"
        );
        assert_eq!(payload["result"]["items"][0]["busy"], false);
        assert_eq!(
            payload["result"]["items"][0]["resource_uri"],
            "forgejo://action-runner/repository/Rawholding/Punch/21"
        );
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .0
                .contains("/api/v1/repos/Rawholding/Punch/actions/runners")
        );
    }

    #[tokio::test]
    async fn runner_registration_token_returns_only_a_reference_and_host_path() {
        let directory = std::env::temp_dir().join(format!("runner-token-mcp-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut fixture = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                serde_json::json!({"token":"fixture-registration-secret"}).to_string(),
            )],
            2048,
            "forgejo:runner:admin",
        );
        fixture.state.runner_token_store = Some(crate::runner_tokens::RunnerTokenStore::new(
            directory.clone(),
            60,
        ));
        let (status, bytes, _requests, _events, audit) = fixture
            .call_arguments(
                "get_action_runner_registration_token",
                serde_json::json!({"target":"Rawholding/Punch"}),
                false,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("fixture-registration-secret"));
        assert!(!audit.contains("fixture-registration-secret"));
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        let reference = payload["result"]["registration_token_reference"]
            .as_str()
            .unwrap();
        Uuid::parse_str(reference).unwrap();
        let path = payload["result"]["consume_path"].as_str().unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "fixture-registration-secret"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn runner_delete_binds_exact_identity_and_needs_a_different_approver() {
        let runner_uuid = "a2dcb055-4ba9-44f7-afb1-de531bc124b1";
        let approval_path =
            std::env::temp_dir().join(format!("runner-delete-approval-{}.jsonl", Uuid::now_v7()));
        let fixture = ActionDispatcherFixture::with_scope(
            vec![
                (
                    200,
                    "application/json",
                    serde_json::json!({
                        "id":21,"uuid":runner_uuid,"name":"ci1-slot1","labels":["docker"],
                        "status":"idle","version":"13.2.0","ephemeral":false
                    })
                    .to_string(),
                ),
                (204, "application/json", String::new()),
            ],
            2048,
            "forgejo:runner:admin",
        );
        let mut state = fixture.state.clone();
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        let exact_body = format!(r#"{{"runner_id":21,"expected_uuid":"{runner_uuid}"}}"#);
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("runner-approver".to_string()),
            scopes: BTreeSet::from([
                "forgejo:runner:admin".to_string(),
                policy::APPROVAL_GRANT_SCOPE.to_string(),
            ]),
            preferred_username: Some("review-agent".to_string()),
        };
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("runner-executor".to_string()),
            scopes: BTreeSet::from(["forgejo:runner:admin".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let create_request = McpProbeRequest {
            operation: "create_approval".to_string(),
            requested_operation: Some("delete_action_runner".to_string()),
            target: Some("Rawholding/Punch".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(exact_body.clone()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let create_decision =
            policy_decision_for_request(&state.registry, &create_request, &approver.scopes)
                .unwrap();
        let response = create_approval_response(
            Uuid::now_v7(),
            state.clone(),
            approver.clone(),
            create_request,
            create_decision,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        let approval_id = payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();

        let delete_request = McpProbeRequest {
            operation: "delete_action_runner".to_string(),
            requested_operation: None,
            target: Some("Rawholding/Punch".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(exact_body.clone()),
            approval_id: Some(approval_id.clone()),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            state.clone(),
            approver.clone(),
            delete_request.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(fixture.requests.lock().unwrap().is_empty());

        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, executor, delete_request)
                .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        assert_eq!(payload["result"]["result"]["runner_id"], 21);
        assert_eq!(payload["result"]["result"]["uuid"], runner_uuid);
        assert_eq!(payload["result"]["result"]["deleted"], true);
        assert_eq!(payload["result"]["result"]["already_absent"], false);

        fixture.server.join().unwrap();
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].0.starts_with("GET "));
        assert!(requests[1].0.starts_with("DELETE "));
        assert!(
            requests[1]
                .0
                .contains("/api/v1/repos/Rawholding/Punch/actions/runners/21")
        );
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[test]
    fn artifact_download_limit_must_be_positive() {
        assert!(validate_artifact_config(1).is_ok());
        assert!(validate_artifact_config(0).is_err());
    }

    #[tokio::test]
    async fn action_diagnostics_scope_and_invalid_fields_never_reach_forgejo() {
        for (name, scope, body, expected) in [
            (
                "list_action_run_jobs",
                "forgejo:pr:read",
                r#"{"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                "get_action_job_logs",
                "forgejo:pr:read",
                r#"{"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":3,"attempt":2}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                "get_action_job_logs",
                "forgejo:repo:read",
                r#"{"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":3,"attempt":2,"url":"https://other.invalid"}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let boundary = RecordingForgejoBoundary::bind();
            let request = mcp_operation_from_tool_call(
                serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                    "name": name, "arguments": {"target":"Rawholding/example#2", "body":body}
                }))
                .unwrap(),
            )
            .unwrap();
            let principal = Principal {
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: None,
                scopes: BTreeSet::from([scope.to_string()]),
                preferred_username: None,
            };
            let response = execute_mcp_operation_for_principal(
                Uuid::now_v7(),
                review_test_state(&boundary),
                principal,
                request,
            )
            .await;
            assert_eq!(response.status(), expected);
            assert_eq!(boundary.recorded_request_count(), 0);
        }
    }

    #[test]
    fn action_diagnostics_discovery_requires_repository_scope_and_exact_attempt() {
        let registry = OperationRegistry::current();
        let denied =
            mcp_tool_descriptors(&registry, &BTreeSet::from(["forgejo:pr:read".to_string()]));
        for name in ["list_action_run_jobs", "get_action_job_logs"] {
            assert!(!denied.iter().any(|tool| tool["name"] == name));
            let operation = registry.operation(name).unwrap();
            assert_eq!(operation.scope, "forgejo:repo:read");
            assert!(!operation.approval_required);
        }
        let allowed = mcp_tool_descriptors(
            &registry,
            &BTreeSet::from(["forgejo:repo:read".to_string()]),
        );
        assert!(
            allowed
                .iter()
                .any(|tool| tool["name"] == "get_action_job_logs")
        );
        let schema = super::structured_body_schema("get_action_job_logs").unwrap();
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["required"],
            serde_json::json!(["expected_head_sha", "job_id", "attempt"])
        );
        assert_eq!(schema["properties"]["attempt"]["minimum"], 1);
    }

    #[tokio::test]
    async fn action_diagnostics_reject_an_oversize_identity_envelope_before_upstream() {
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        state.action_log_limits.output_bytes = 64;
        let request = mcp_operation_from_tool_call(serde_json::from_value::<ToolsCallParams>(serde_json::json!({
            "name":"get_action_job_logs", "arguments":{"target":"example/project#44","body":{"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":91,"attempt":2}}
        })).unwrap()).unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: None,
            scopes: BTreeSet::from(["forgejo:repo:read".to_string()]),
            preferred_username: None,
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, principal, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(boundary.recorded_request_count(), 0);
    }

    #[test]
    fn artifact_download_identity_includes_run_and_artifact_ids() {
        assert_eq!(
            artifact_download_target("Rawholding", "Punch", 733, 91),
            "forgejo://action-artifact/Rawholding/Punch/733/91"
        );
        let registry = OperationRegistry::current();
        let operation = registry.operation("download_action_artifact").unwrap();
        assert_eq!(operation.scope, "forgejo:repo:read");
        assert!(!operation.approval_required);
        assert!(
            !mcp_tool_descriptors(
                &registry,
                &BTreeSet::from(["forgejo:repo:read".to_string()])
            )
            .iter()
            .any(|tool| tool["name"] == "download_action_artifact")
        );
    }

    #[tokio::test]
    async fn artifact_download_requires_keycloak_bearer_authentication() {
        let boundary = RecordingForgejoBoundary::bind();
        let response = download_action_artifact(
            State(review_test_state(&boundary)),
            Path(("rawholding".to_string(), "example".to_string(), 44, 91)),
            HeaderMap::new(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(boundary.recorded_request_count(), 0);
    }

    pub(super) struct RecordingForgejoBoundary {
        listener: TcpListener,
    }

    impl RecordingForgejoBoundary {
        pub(super) fn bind() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            Self { listener }
        }

        fn client(&self) -> ForgejoClient {
            ForgejoClient::with_timeouts(
                format!("http://{}", self.listener.local_addr().unwrap()),
                Duration::from_millis(50),
                Duration::from_millis(50),
            )
            .unwrap()
        }

        fn recorded_request_count(&self) -> usize {
            let mut count = 0;
            loop {
                match self.listener.accept() {
                    Ok((_stream, _address)) => count += 1,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => return count,
                    Err(err) => panic!("failed to inspect recording Forgejo boundary: {err}"),
                }
            }
        }
    }

    pub(super) fn review_test_state(boundary: &RecordingForgejoBoundary) -> AppState {
        let jwks = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "EC",
                "kid": "inc-466-test-signing",
                "alg": "ES256",
                "use": "sig",
                "crv": "P-256",
                "x": "Ob-JtvRn2qtopfCPTaRMyDp88Yy45yYjykrTvpeYBI8",
                "y": "HdfFzF7RzXiKyxTWYdZ7A_HoQ6ux1R4uOxpgx6dD7I0"
            }]
        }))
        .unwrap();
        let mapping = serde_json::json!({
            "mappings": [
                {
                    "issuer": TEST_ISSUER,
                    "subject": TEST_SUBJECT,
                    "forgejo_login": "review-agent",
                    "forgejo_user_id": 466,
                    "principal_type": "agent",
                    // A ubiquitous non-secret value ensures any accidental
                    // execution reaches the recording boundary instead of
                    // stopping at credential lookup.
                    "api_token_env": "PATH"
                },
                {
                    "issuer": TEST_ISSUER,
                    "subject": "merge-executor",
                    "forgejo_login": "merge-executor",
                    "forgejo_user_id": 467,
                    "principal_type": "agent",
                    "api_token_env": "PATH"
                },
                {
                    "issuer": TEST_ISSUER,
                    "subject": "approver-two",
                    "forgejo_login": "approver-two",
                    "forgejo_user_id": 468,
                    "principal_type": "agent",
                    "api_token_env": "PATH"
                }
            ]
        });
        AppState {
            validator: Arc::new(identity::JwtValidator::from_jwks(
                TEST_ISSUER,
                "forgejo-mcp",
                jwks,
            )),
            registry: OperationRegistry::current(),
            issuer: TEST_ISSUER.to_string(),
            resource: "https://mcp.example/mcp".to_string(),
            principal_mapper: Some(Arc::new(
                PrincipalMapper::from_json_str(&mapping.to_string()).unwrap(),
            )),
            forgejo: Some(boundary.client()),
            forgejo_server_version: Some("16.0.0".to_string()),
            trusted_headers: TrustedHeaderConfig::new("X-WEBAUTH-USER", None, None),
            max_page_limit: 50,
            max_diff_bytes: 65_536,
            max_pr_diagnostic_input_bytes: 1024 * 1024,
            max_artifact_bytes: 1024 * 1024,
            action_log_limits: ActionLogLimits {
                input_bytes: 1024 * 1024,
                output_bytes: 65_536,
                max_jobs: 50,
                timeout: Duration::from_millis(100),
            },
            action_audit_recorder: Arc::new(super::record_audit),
            approval_store: None,
            require_merge_reservation: false,
            standing_merge_approval: false,
            content_staging_store: None,
            runner_token_store: None,
            pr_queue: crate::pr_queue::PrQueueStore::default(),
            operation_receipts: crate::operation_receipt::OperationReceiptStore::default(),
            lifecycle: crate::lifecycle::ServiceLifecycle::new(),
            shutdown_drain_timeout_seconds: 75,
            agent_rate_limiter: AgentRateLimiter::new(100, Duration::from_secs(60), 100),
            webhook_write: crate::webhook_write::WebhookWriteConfig::default_unconfigured(),
            wrapper_oauth_clients: Vec::new(),
        }
    }

    #[tokio::test]
    async fn collaborator_scope_and_approval_refusals_do_not_contact_forgejo() {
        for scope in ["forgejo:repo:read", "forgejo:org:admin"] {
            let boundary = RecordingForgejoBoundary::bind();
            let request = serde_json::from_value::<McpProbeRequest>(serde_json::json!({
                "operation":"grant_repository_collaborator_access", "target":"example/repo",
                "body":"{\"username\":\"worker\",\"permission\":\"write\"}"
            }))
            .unwrap();
            let principal = Principal {
                issuer: TEST_ISSUER.into(),
                subject: TEST_SUBJECT.into(),
                oauth_client: Some("test".into()),
                scopes: BTreeSet::from([scope.into()]),
                preferred_username: None,
            };
            let response = execute_mcp_operation_for_principal(
                Uuid::now_v7(),
                review_test_state(&boundary),
                principal,
                request,
            )
            .await;
            assert!(!response.status().is_success());
            assert_eq!(boundary.recorded_request_count(), 0);
        }
    }

    fn collaborator_http_responses() -> Vec<(&'static str, String)> {
        vec![("200 OK",r#"{"name":"repo","full_name":"example/repo","owner":{"login":"example"},"private":true,"permissions":{"admin":true}}"#.into()),
            ("200 OK",r#"{"login":"worker"}"#.into()),
            ("200 OK",r#"{"permission":"none","user":{"login":"worker"}}"#.into())]
    }

    fn collaborator_principal(subject: &str) -> Principal {
        Principal {
            issuer: TEST_ISSUER.into(),
            subject: subject.into(),
            oauth_client: Some("test".into()),
            scopes: BTreeSet::from(["forgejo:org:admin".into()]),
            preferred_username: None,
        }
    }

    fn collaborator_request(dry_run: bool) -> McpProbeRequest {
        serde_json::from_value(
            serde_json::json!({"operation":"grant_repository_collaborator_access",
            "target":"example/repo","dry_run":dry_run,
            "body":"{\"username\":\"worker\",\"permission\":\"write\"}"}),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn collaborator_preview_reads_permission_without_an_approval_store() {
        let fixture = IssueStateForgejo::start(collaborator_http_responses());
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(fixture.client());
        assert!(state.approval_store.is_none());
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            state,
            collaborator_principal(TEST_SUBJECT),
            collaborator_request(true),
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let requests = fixture.finish();
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["result"]["approval"], serde_json::Value::Null);
        assert_eq!(value["result"]["result"]["would_change"], true);
        assert!(requests.iter().all(|(line, _)| line.starts_with("GET ")));
    }

    #[tokio::test]
    async fn collaborator_exact_independent_approval_dispatches_one_bound_grant() {
        let mut responses = collaborator_http_responses();
        responses.extend([
            ("204 No Content", String::new()),
            (
                "200 OK",
                r#"{"permission":"write","user":{"login":"worker"}}"#.into(),
            ),
        ]);
        let fixture = IssueStateForgejo::start(responses);
        let (state, path) = issue_state_state(&fixture);
        let principal = collaborator_principal(TEST_SUBJECT);
        let approver = collaborator_principal("approver-two");
        let mapper = state.principal_mapper.as_ref().unwrap();
        let mut request = collaborator_request(false);
        let grant = state
            .approval_store
            .as_ref()
            .unwrap()
            .create(
                &request.operation,
                &request,
                &approver,
                mapper.resolve(&approver).unwrap(),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            state.clone(),
            principal.clone(),
            request.clone(),
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let requests = fixture.finish();
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(requests.len(), 5);
        assert_eq!(
            requests[3].0,
            "PUT /api/v1/repos/example/repo/collaborators/worker HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[3].1).unwrap(),
            serde_json::json!({"permission":"write"})
        );
        assert!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .validate(&request, &principal, mapper.resolve(&principal).unwrap())
                .is_err()
        );
        std::fs::remove_file(&path).unwrap();
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        if std::path::Path::new(&lock).exists() {
            std::fs::remove_file(lock).unwrap();
        }
    }

    #[test]
    fn collaborator_schema_exposes_bounded_grant_and_reconciliation_inputs() {
        let schema = super::mcp_operation_input_schema("grant_repository_collaborator_access");
        assert_eq!(
            schema["properties"]["body"]["properties"]["permission"]["enum"],
            serde_json::json!(["read", "write"])
        );
        assert!(schema["properties"].get("approval_id").is_some());
        assert!(schema["properties"].get("dry_run").is_some());
    }

    fn install_signed_identity(state: &mut AppState, subject: &str, scope: &str) -> HeaderMap {
        use base64::Engine;
        use ring::signature::KeyPair;
        let random = ring::rand::SystemRandom::new();
        let document = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &random,
        )
        .unwrap();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            document.as_ref(),
            &random,
        )
        .unwrap();
        let public = key.public_key().as_ref();
        state.validator = Arc::new(identity::JwtValidator::from_jwks(
            TEST_ISSUER,
            "forgejo-mcp",
            serde_json::from_value(serde_json::json!({"keys":[{
                "kty":"EC","kid":"branch-protection-rpc","alg":"ES256","use":"sig","crv":"P-256",
                "x":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[1..33]),
                "y":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[33..65])
            }]}))
            .unwrap(),
        ));
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("branch-protection-rpc".to_string());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = jsonwebtoken::encode(
            &header,
            &serde_json::json!({
                "iss": TEST_ISSUER, "sub": subject, "aud": "forgejo-mcp",
                "exp": now + 300, "iat": now, "scope": scope, "preferred_username": subject
            }),
            &jsonwebtoken::EncodingKey::from_ec_der(document.as_ref()),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    async fn call_review_preview(
        scope: &str,
        review_state: &str,
    ) -> (StatusCode, serde_json::Value, RecordingForgejoBoundary) {
        let boundary = RecordingForgejoBoundary::bind();
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "submit_pull_request_review",
                "arguments": {
                    "target": "Rawholding/smoothie#4",
                    "body": "independent review evidence",
                    "state": review_state,
                    "commit_id": REVIEW_HEAD_SHA,
                    "dry_run": true
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("review-test".to_string()),
            scopes: BTreeSet::from([scope.to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            review_test_state(&boundary),
            principal,
            request,
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload, boundary)
    }

    async fn call_branch_preview() -> (StatusCode, serde_json::Value, RecordingForgejoBoundary) {
        let boundary = RecordingForgejoBoundary::bind();
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "create_branch",
                "arguments": {
                    "target": "Rawholding/Punch",
                    "body": "{\"new_branch_name\":\"dry-run-proof\",\"old_branch_name\":\"main\"}",
                    "dry_run": true
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-preview-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:write".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            review_test_state(&boundary),
            principal,
            request,
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload, boundary)
    }

    async fn call_branch_update_preview()
    -> (StatusCode, serde_json::Value, RecordingForgejoBoundary) {
        let boundary = RecordingForgejoBoundary::bind();
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_pull_request_branch",
                "arguments": {
                    "target": "Rawholding/example#42",
                    "body": {
                        "style": "rebase",
                        "head_commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "base_commit_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    },
                    "dry_run": true
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-update-preview-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            review_test_state(&boundary),
            principal,
            request,
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload, boundary)
    }

    fn branch_protection_mock_state() -> serde_json::Value {
        serde_json::json!({
            "branch_name": "main",
            "rule_name": "main",
            "required_approvals": 1,
            "enable_status_check": true,
            "status_check_contexts": ["ci / gates (push)"],
            "apply_to_admins": true,
            "enable_push": true,
            "enable_push_whitelist": true,
            "push_whitelist_usernames": ["sa1", "sa2", "sa3", "sa4", "sa5", "sa6", "sa7"],
            "enable_merge_whitelist": false,
            "merge_whitelist_usernames": [],
            "dismiss_stale_approvals": false,
            "block_on_rejected_reviews": false
        })
    }

    fn measured_branch_protection_body() -> serde_json::Value {
        serde_json::json!({
            "required_approvals": 1,
            "enable_push": true,
            "enable_push_whitelist": true,
            "push_whitelist_usernames": [],
            "enable_merge_whitelist": true,
            "merge_whitelist_usernames": ["punch-ceo-agent", "kentthoresen"],
            "dismiss_stale_approvals": true,
            "block_on_rejected_reviews": true
        })
    }

    fn default_branch_protection_permissions() -> std::collections::HashMap<String, String> {
        let mut permissions = std::collections::HashMap::new();
        for login in ["sa1", "sa2", "sa3", "sa4", "sa5", "sa6", "sa7"] {
            permissions.insert(login.to_string(), "write".to_string());
        }
        permissions.insert("punch-ceo-agent".to_string(), "admin".to_string());
        permissions.insert("kentthoresen".to_string(), "admin".to_string());
        permissions
    }

    fn default_branch_protection_readers() -> std::collections::HashSet<String> {
        default_branch_protection_permissions()
            .into_keys()
            .collect::<std::collections::HashSet<_>>()
    }

    fn default_branch_protection_writers() -> std::collections::HashSet<String> {
        default_branch_protection_readers()
    }

    struct BranchProtectionMock {
        address: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        current: Arc<Mutex<Option<serde_json::Value>>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl BranchProtectionMock {
        fn spawn(current: serde_json::Value) -> Self {
            Self::spawn_with_contract(
                current,
                default_branch_protection_permissions(),
                default_branch_protection_readers(),
                default_branch_protection_writers(),
            )
        }

        fn spawn_with_contract(
            current: serde_json::Value,
            permissions: std::collections::HashMap<String, String>,
            projected_readers: std::collections::HashSet<String>,
            writers: std::collections::HashSet<String>,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let current = Arc::new(Mutex::new(Some(current)));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let permissions = Arc::new(Mutex::new(permissions));
            let projected_readers = Arc::new(Mutex::new(projected_readers));
            let writers = Arc::new(Mutex::new(writers));
            let thread_stop = Arc::clone(&stop);
            let thread_current = Arc::clone(&current);
            let thread_requests = Arc::clone(&requests);
            let thread_permissions = Arc::clone(&permissions);
            let thread_readers = Arc::clone(&projected_readers);
            let thread_writers = Arc::clone(&writers);
            std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = handle_branch_protection_mock(
                                &mut stream,
                                &thread_current,
                                &thread_requests,
                                &thread_permissions,
                                &thread_readers,
                                &thread_writers,
                            );
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                address,
                stop,
                current,
                requests,
            }
        }

        fn client(&self) -> ForgejoClient {
            ForgejoClient::with_timeouts(
                format!("http://{}", self.address),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap()
        }

        /// Requests excluding the governed whitelist preflight reads.
        fn requests(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|line| !line.contains("/collaborators/") && !line.contains("/assignees"))
                .cloned()
                .collect()
        }

        fn current(&self) -> serde_json::Value {
            self.current.lock().unwrap().clone().unwrap()
        }
    }

    impl Drop for BranchProtectionMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.address);
        }
    }

    fn project_branch_protection_whitelists(
        rule: &mut serde_json::Value,
        projected_readers: &std::collections::HashSet<String>,
    ) {
        for field in ["push_whitelist_usernames", "merge_whitelist_usernames"] {
            let projected = rule[field]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter(|value| {
                            value
                                .as_str()
                                .is_some_and(|login| projected_readers.contains(login))
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            rule[field] = serde_json::Value::Array(projected);
        }
    }

    fn filter_branch_protection_whitelists_by_write_access(
        rule: &mut serde_json::Value,
        permissions: &std::collections::HashMap<String, String>,
    ) {
        for field in ["push_whitelist_usernames", "merge_whitelist_usernames"] {
            let filtered = rule[field]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter(|value| {
                            value.as_str().is_some_and(|login| {
                                matches!(
                                    permissions.get(login).map(String::as_str),
                                    Some("write" | "admin" | "owner")
                                )
                            })
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            rule[field] = serde_json::Value::Array(filtered);
        }
    }

    fn branch_protection_login(path: &str) -> Option<(&str, bool)> {
        let rest = path.split("/collaborators/").nth(1)?;
        let login = rest.split('/').next().unwrap_or_default();
        if login.is_empty() {
            return None;
        }
        Some((login, rest.ends_with("/permission")))
    }

    fn handle_branch_protection_mock(
        stream: &mut std::net::TcpStream,
        current: &Mutex<Option<serde_json::Value>>,
        requests: &Mutex<Vec<String>>,
        permissions: &Mutex<std::collections::HashMap<String, String>>,
        projected_readers: &Mutex<std::collections::HashSet<String>>,
        writers: &Mutex<std::collections::HashSet<String>>,
    ) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut bytes = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut bytes)?;
        }
        let request_line = request_line.trim().to_string();
        requests.lock().unwrap().push(request_line.clone());
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let path = parts
            .next()
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default();
        let rule = "/api/v1/repos/Rawholding/Punch/branch_protections/main";
        let collection = "/api/v1/repos/Rawholding/Punch/branch_protections";
        if method == "GET" && path.ends_with("/assignees") {
            let body = serde_json::Value::Array(
                writers
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|login| serde_json::json!({"login": login}))
                    .collect(),
            );
            return write_branch_protection_mock_response(stream, "200 OK", &body);
        }
        if let Some((login, is_permission)) = branch_protection_login(path) {
            let permission = permissions.lock().unwrap().get(login).cloned();
            let (status, body) = match permission {
                None => (
                    if is_permission {
                        "404 Not Found"
                    } else {
                        "422 Unprocessable Entity"
                    },
                    serde_json::json!({"message": "user does not exist"}),
                ),
                Some(permission) => (
                    "200 OK",
                    serde_json::json!({
                        "permission": permission,
                        "user": {"login": login}
                    }),
                ),
            };
            return write_branch_protection_mock_response(stream, status, &body);
        }
        let (status, body) = if method == "GET" && path == rule {
            match current.lock().unwrap().clone() {
                Some(mut value) => {
                    project_branch_protection_whitelists(
                        &mut value,
                        &projected_readers.lock().unwrap(),
                    );
                    ("200 OK", value)
                }
                None => ("404 Not Found", serde_json::json!({"message": "not found"})),
            }
        } else if method == "PATCH" && path == rule {
            let update: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            let mut guard = current.lock().unwrap();
            let mut merged = guard.clone().unwrap_or_else(|| serde_json::json!({}));
            if let (Some(merged), Some(update)) = (merged.as_object_mut(), update.as_object()) {
                for (key, value) in update {
                    merged.insert(key.clone(), value.clone());
                }
            }
            filter_branch_protection_whitelists_by_write_access(
                &mut merged,
                &permissions.lock().unwrap(),
            );
            *guard = Some(merged.clone());
            ("200 OK", merged)
        } else if method == "POST" && path == collection {
            let mut created: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            if let Some(object) = created.as_object_mut() {
                object.insert("branch_name".to_string(), serde_json::json!("main"));
            }
            filter_branch_protection_whitelists_by_write_access(
                &mut created,
                &permissions.lock().unwrap(),
            );
            *current.lock().unwrap() = Some(created.clone());
            ("201 Created", created)
        } else {
            (
                "404 Not Found",
                serde_json::json!({"message": "unexpected request"}),
            )
        };
        write_branch_protection_mock_response(stream, status, &body)
    }

    fn write_branch_protection_mock_response(
        stream: &mut std::net::TcpStream,
        status: &str,
        body: &serde_json::Value,
    ) -> std::io::Result<()> {
        let body = body.to_string();
        if status.starts_with("204") {
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
        } else {
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
        }
        stream.flush()
    }

    #[test]
    fn branch_protection_projection_can_hide_a_stored_identity() {
        // Forgejo 17.0.1 converts stored `WhitelistUserIDs` to names through
        // `GetRepoReaders` (materialized access rows, including team membership),
        // while `CanUserPush`
        // reads the stored ids. A stored owner/team identity can therefore be
        // absent from the API response while `user_can_push` is true.
        let stored = serde_json::json!({
            "push_whitelist_usernames": ["punch-ceo-agent"],
            "merge_whitelist_usernames": []
        });
        let mut projected = stored.clone();
        project_branch_protection_whitelists(&mut projected, &std::collections::HashSet::new());
        assert_eq!(projected["push_whitelist_usernames"], serde_json::json!([]));
        assert_eq!(
            stored["push_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent"])
        );
    }

    async fn call_branch_protection_preview()
    -> (StatusCode, serde_json::Value, BranchProtectionMock) {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body(),
                    "dry_run": true
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-protection-preview-test".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, principal, request).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload, mock)
    }

    #[test]
    fn tls_flag_requires_https_resource() {
        let err = validate_tls_urls(true, "http://127.0.0.1:7080/mcp", None).unwrap_err();
        assert!(err.to_string().contains("--resource"));
    }

    #[test]
    fn tls_flag_requires_https_forgejo_url_when_configured() {
        let err = validate_tls_urls(
            true,
            "https://forgejo.example.org/mcp",
            Some("http://forgejo.example.org"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("--forgejo-url"));
    }

    #[test]
    fn tls_flag_accepts_https_urls() {
        validate_tls_urls(
            true,
            "https://forgejo.example.org/mcp",
            Some("https://forgejo.example.org"),
        )
        .unwrap();
    }

    #[test]
    fn rate_limit_configuration_requires_positive_bounds() {
        assert!(validate_rate_limit_config(60, 60, 10_000).is_ok());
        assert!(validate_rate_limit_config(0, 60, 10_000).is_err());
        assert!(validate_rate_limit_config(60, 0, 10_000).is_err());
        assert!(validate_rate_limit_config(60, 60, 0).is_err());
    }

    #[test]
    fn forgejo_timeout_configuration_requires_positive_bounds() {
        assert!(validate_forgejo_timeout_config(5, 30).is_ok());
        assert!(validate_forgejo_timeout_config(0, 30).is_err());
        assert!(validate_forgejo_timeout_config(5, 0).is_err());
    }

    #[test]
    fn branch_status_rejects_unknown_and_operation_inapplicable_input() {
        let request = serde_json::from_value::<McpProbeRequest>(serde_json::json!({
            "operation": "get_branch_status",
            "target": "rawholding/example@main",
            "unknown": true
        }))
        .unwrap();
        assert_eq!(
            branch_status_request_error(&request),
            Some("get_branch_status accepts only operation and target fields")
        );
        let request = serde_json::from_value::<McpProbeRequest>(serde_json::json!({
            "operation": "get_branch_status",
            "target": "rawholding/example@main",
            "query": "not-applicable"
        }))
        .unwrap();
        assert_eq!(
            branch_status_request_error(&request),
            Some("get_branch_status accepts only operation and target fields")
        );
        let request = serde_json::from_value::<McpProbeRequest>(serde_json::json!({
            "operation": "get_branch_status",
            "target": "rawholding/example@main"
        }))
        .unwrap();
        assert_eq!(branch_status_request_error(&request), None);
    }

    #[test]
    fn standard_mcp_tool_list_is_scope_filtered() {
        let scopes = BTreeSet::from(["forgejo:repo:read".to_string()]);
        let tools = mcp_tool_descriptors(&OperationRegistry::current(), &scopes);
        let names = tools
            .iter()
            .filter_map(|tool| tool.get("name").and_then(|name| name.as_str()))
            .collect::<BTreeSet<_>>();

        assert!(names.contains("gateway_probe"));
        assert!(names.contains("list_repository_metadata"));
        assert!(names.contains("get_required_checks"));
        assert!(!names.contains("get_pr_checks"));
        assert!(!names.contains("create_branch"));
        assert!(!names.contains("merge_pull_request"));
        assert!(tools.iter().all(|tool| {
            tool.get("inputSchema")
                .and_then(|schema| schema.get("additionalProperties"))
                .and_then(|value| value.as_bool())
                == Some(false)
        }));
        assert!(tools.iter().all(|tool| {
            tool.pointer("/inputSchema/$schema")
                .and_then(|value| value.as_str())
                == Some("https://json-schema.org/draft/2020-12/schema")
        }));
    }

    fn modern_tool_call() -> (HeaderMap, serde_json::Value, JsonRpcRequest) {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "gateway_probe",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_MCP_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientInfo": {
                        "name": "test-client",
                        "version": "1.0.0"
                    },
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "traceparent": "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"
                }
            }
        });
        let request = serde_json::from_value(body.clone()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            "application/json, text/event-stream".parse().unwrap(),
        );
        headers.insert(
            "mcp-protocol-version",
            MODERN_MCP_PROTOCOL_VERSION.parse().unwrap(),
        );
        headers.insert("mcp-method", "tools/call".parse().unwrap());
        headers.insert("mcp-name", "gateway_probe".parse().unwrap());
        (headers, body, request)
    }

    #[test]
    fn modern_mcp_request_requires_matching_metadata_and_headers() {
        let (headers, body, request) = modern_tool_call();
        assert!(is_modern_request(&headers, &body));
        assert!(validate_modern_http_request(&headers, &body, &request).is_ok());

        let mut missing = headers.clone();
        missing.remove("mcp-method");
        let error = validate_modern_http_request(&missing, &body, &request).unwrap_err();
        assert_eq!(error.code, -32020);

        let mut mismatch = headers;
        mismatch.insert("mcp-name", "delete_repository".parse().unwrap());
        let error = validate_modern_http_request(&mismatch, &body, &request).unwrap_err();
        assert_eq!(error.code, -32020);
        assert!(error.message.contains("does not match"));
    }

    #[test]
    fn modern_mcp_accept_header_matches_exact_media_ranges() {
        assert!(accept_includes_media_type(
            "application/json; charset=utf-8, text/event-stream; q=1",
            "application/json"
        ));
        assert!(accept_includes_media_type(
            "Application/JSON; charset=utf-8, Text/Event-Stream",
            "text/event-stream"
        ));
        assert!(!accept_includes_media_type(
            "application/jsonx, text/event-streaming",
            "application/json"
        ));

        let (mut headers, body, request) = modern_tool_call();
        headers.insert(
            header::ACCEPT,
            "application/jsonx, text/event-streaming".parse().unwrap(),
        );
        let error = validate_modern_http_request(&headers, &body, &request).unwrap_err();
        assert_eq!(error.code, -32600);
    }

    #[tokio::test]
    async fn modern_mcp_invalid_request_ids_never_reach_forgejo() {
        let invalid_ids = [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(true)),
            Some(serde_json::json!([])),
            Some(serde_json::json!({})),
        ];

        for invalid_id in invalid_ids {
            let boundary = RecordingForgejoBoundary::bind();
            let mut state = review_test_state(&boundary);
            state.agent_rate_limiter = AgentRateLimiter::new(100, Duration::from_secs(60), 100);
            let (mut headers, mut body, _) = modern_tool_call();
            body["params"]["name"] = serde_json::json!("list_repository_metadata");
            body["params"]["arguments"] = serde_json::json!({
                "target": "Rawholding/forgejo-keycloak-rust-mcp"
            });
            match invalid_id {
                Some(id) => body["id"] = id,
                None => {
                    body.as_object_mut().unwrap().remove("id");
                }
            }
            headers.insert("mcp-name", "list_repository_metadata".parse().unwrap());
            let request = serde_json::from_value::<JsonRpcRequest>(body.clone()).unwrap();
            let principal = Principal {
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: Some("modern-id-test".to_string()),
                scopes: BTreeSet::from(["forgejo:repo:read".to_string()]),
                preferred_username: Some("review-agent".to_string()),
            };

            let response =
                json_rpc_handler_for_principal(state, headers, body, request, principal).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
            let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
            assert_eq!(payload["error"]["code"], -32600);
            assert_eq!(boundary.recorded_request_count(), 0);
        }
    }

    #[test]
    fn legacy_protocol_header_does_not_select_modern_semantics() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            "mcp-protocol-version",
            LEGACY_MCP_PROTOCOL_VERSION.parse().unwrap(),
        );
        assert!(!is_modern_request(&headers, &body));
    }

    #[test]
    fn modern_mcp_request_rejects_missing_capabilities_and_unknown_version() {
        let (headers, mut body, request) = modern_tool_call();
        body.pointer_mut("/params/_meta")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("io.modelcontextprotocol/clientCapabilities");
        let error = validate_modern_http_request(&headers, &body, &request).unwrap_err();
        assert_eq!(error.code, -32602);

        let (mut headers, mut body, request) = modern_tool_call();
        headers.insert("mcp-protocol-version", "2099-01-01".parse().unwrap());
        if let Some(value) =
            body.pointer_mut("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        {
            *value = serde_json::Value::String("2099-01-01".to_string());
        }
        let error = validate_modern_http_request(&headers, &body, &request).unwrap_err();
        assert_eq!(error.code, -32022);
        assert_eq!(
            error.data.unwrap()["supported"],
            serde_json::json!([MODERN_MCP_PROTOCOL_VERSION, LEGACY_MCP_PROTOCOL_VERSION])
        );
    }

    #[test]
    fn modern_mcp_name_supports_base64_sentinel_encoding() {
        let (mut headers, body, request) = modern_tool_call();
        headers.insert(
            "mcp-name",
            "=?base64?Z2F0ZXdheV9wcm9iZQ==?=".parse().unwrap(),
        );
        assert!(validate_modern_http_request(&headers, &body, &request).is_ok());
    }

    #[test]
    fn mcp_origin_must_match_configured_resource_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, "https://mcp.example.org".parse().unwrap());
        assert!(validate_origin("https://mcp.example.org/mcp", &headers).is_ok());

        headers.insert(header::ORIGIN, "https://attacker.example".parse().unwrap());
        assert!(validate_origin("https://mcp.example.org/mcp", &headers).is_err());
    }

    #[test]
    fn pull_request_review_tool_is_visible_to_reviewers_and_legacy_authorities() {
        for scope in [
            policy::PULL_REQUEST_REVIEW_SCOPE,
            policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE,
            policy::APPROVAL_GRANT_SCOPE,
        ] {
            let tools = mcp_tool_descriptors(
                &OperationRegistry::current(),
                &BTreeSet::from([scope.to_string()]),
            );
            let review = tools
                .iter()
                .find(|tool| tool["name"] == "submit_pull_request_review")
                .expect("review tool should be visible");
            for state in ["COMMENT", "REQUEST_CHANGES", "APPROVED"] {
                assert_eq!(
                    review["_meta"]["forgejo/reviewStateScopes"][state],
                    policy::PULL_REQUEST_REVIEW_SCOPE
                );
            }
            assert_eq!(
                review["_meta"]["forgejo/reviewStateLegacyScopes"]["COMMENT"][0],
                policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE
            );
            assert_eq!(
                review["_meta"]["forgejo/reviewStateLegacyScopes"]["APPROVED"][0],
                policy::APPROVAL_GRANT_SCOPE
            );
        }
    }

    #[test]
    fn pull_request_review_request_policy_routes_by_verdict_and_legacy_scope() {
        let registry = OperationRegistry::current();
        let review_scopes = BTreeSet::from([policy::PULL_REQUEST_REVIEW_SCOPE.to_string()]);
        let legacy_pr_write =
            BTreeSet::from([policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE.to_string()]);
        let approval_scopes = BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]);
        let request = |state: Option<&str>| {
            serde_json::from_value::<McpProbeRequest>(serde_json::json!({
                "operation": "submit_pull_request_review",
                "target": "Rawholding/smoothie#3",
                "state": state,
                "commit_id": REVIEW_HEAD_SHA,
                "body": "independent review evidence"
            }))
            .unwrap()
        };

        for state in [
            None,
            Some("COMMENT"),
            Some("REQUEST_CHANGES"),
            Some("APPROVED"),
        ] {
            let decision =
                policy_decision_for_request(&registry, &request(state), &review_scopes).unwrap();
            assert!(decision.allowed);
            assert_eq!(decision.required_scope, policy::PULL_REQUEST_REVIEW_SCOPE);
        }
        for state in [None, Some("COMMENT"), Some("REQUEST_CHANGES")] {
            let decision =
                policy_decision_for_request(&registry, &request(state), &legacy_pr_write).unwrap();
            assert!(decision.allowed);
            assert_eq!(
                decision.required_scope,
                policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE
            );
        }
        let legacy_approve =
            policy_decision_for_request(&registry, &request(Some("APPROVED")), &legacy_pr_write)
                .unwrap();
        assert!(!legacy_approve.allowed);
        assert_eq!(
            legacy_approve.required_scope,
            policy::PULL_REQUEST_REVIEW_SCOPE
        );
        assert!(
            policy_decision_for_request(&registry, &request(Some("APPROVED")), &approval_scopes)
                .unwrap()
                .allowed
        );
        for state in [Some("COMMENT"), Some("REQUEST_CHANGES")] {
            assert!(
                !policy_decision_for_request(&registry, &request(state), &approval_scopes)
                    .unwrap()
                    .allowed
            );
        }
    }

    #[test]
    fn review_tool_schema_requires_exact_commit_id() {
        let schema = crate::mcp_operation_input_schema("submit_pull_request_review");
        let required = schema["required"].as_array().expect("required array");
        assert!(required.iter().any(|value| value == "commit_id"));
        assert_eq!(
            schema["properties"]["commit_id"]["pattern"],
            "^[0-9a-fA-F]{40}$"
        );
        let comment = crate::mcp_operation_input_schema("create_issue_comment");
        assert!(
            !comment["required"]
                .as_array()
                .expect("required array")
                .iter()
                .any(|value| value == "commit_id")
        );
    }

    #[tokio::test]
    async fn review_rejects_missing_or_invalid_commit_id_before_forgejo() {
        for invalid in [None, Some("abc".to_string()), Some("z".repeat(40))] {
            let boundary = RecordingForgejoBoundary::bind();
            let mut arguments = serde_json::json!({
                "target": "Rawholding/smoothie#4",
                "body": "independent review evidence",
                "state": "COMMENT"
            });
            if let Some(value) = invalid {
                arguments["commit_id"] = serde_json::Value::String(value);
            }
            let request = mcp_operation_from_tool_call(
                serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                    "name": "submit_pull_request_review",
                    "arguments": arguments
                }))
                .unwrap(),
            )
            .unwrap();
            let principal = Principal {
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: Some("review-test".to_string()),
                scopes: BTreeSet::from([policy::PULL_REQUEST_REVIEW_SCOPE.to_string()]),
                preferred_username: Some("review-agent".to_string()),
            };
            let response = execute_mcp_operation_for_principal(
                Uuid::now_v7(),
                review_test_state(&boundary),
                principal,
                request,
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(boundary.recorded_request_count(), 0);
        }
    }

    #[tokio::test]
    async fn review_dry_run_rejects_empty_body_before_forgejo() {
        let boundary = RecordingForgejoBoundary::bind();
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "submit_pull_request_review",
                "arguments": {
                    "target": "Rawholding/smoothie#4",
                    "body": "   ",
                    "state": "COMMENT",
                    "commit_id": REVIEW_HEAD_SHA,
                    "dry_run": true
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("review-test".to_string()),
            scopes: BTreeSet::from([policy::PULL_REQUEST_REVIEW_SCOPE.to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            review_test_state(&boundary),
            principal,
            request,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(boundary.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn create_approval_rejects_state_absent_from_the_executable_operation_schema() {
        let boundary = RecordingForgejoBoundary::bind();
        let state = review_test_state(&boundary);
        let body = McpProbeRequest {
            operation: "create_approval".to_string(),
            requested_operation: Some("merge_pull_request".to_string()),
            target: Some("Rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: Some("approved".to_string()),
            commit_id: None,
            body: Some(r#"{"head_commit_id":"0123456789abcdef"}"#.to_string()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let scopes = BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]);
        let decision = policy_decision_for_request(&state.registry, &body, &scopes).unwrap();
        assert!(decision.allowed);

        let response = create_approval_response(
            Uuid::now_v7(),
            state,
            Principal {
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: Some("approval-test".to_string()),
                scopes,
                preferred_username: Some("review-agent".to_string()),
            },
            body,
            decision,
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        assert_eq!(
            payload["error"],
            "state is not accepted by merge_pull_request; omit state and bind supported preconditions in the exact operation body"
        );
        assert_eq!(boundary.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn stateless_merge_approval_round_trips_across_mapped_principals() {
        let boundary = RecordingForgejoBoundary::bind();
        let approval_path =
            std::env::temp_dir().join(format!("approval-schema-parity-{}.jsonl", Uuid::now_v7()));
        let mut state = review_test_state(&boundary);
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        let scopes = BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]);
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("approval-test".to_string()),
            scopes: scopes.clone(),
            preferred_username: Some("review-agent".to_string()),
        };
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("merge-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let executor_mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&executor)
            .unwrap()
            .clone();
        let exact_body = r#"{"head_commit_id":"0123456789abcdef","merge_method":"merge"}"#;

        let create = |state: AppState| async {
            let body = McpProbeRequest {
                operation: "create_approval".to_string(),
                requested_operation: Some("merge_pull_request".to_string()),
                target: Some("Rawholding/example#7".to_string()),
                query: None,
                limit: None,
                cursor: None,
                state: None,
                commit_id: None,
                body: Some(exact_body.to_string()),
                approval_id: None,
                operation_lease: None,
                call_path: CallPath::Direct,
                takeover_reason: None,
                dry_run: false,
                unknown_fields: Default::default(),
            };
            let decision = policy_decision_for_request(&state.registry, &body, &scopes).unwrap();
            create_approval_response(Uuid::now_v7(), state, approver.clone(), body, decision).await
        };

        let response = create(state.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        let approval_id = payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let mut merge_request = McpProbeRequest {
            operation: "merge_pull_request".to_string(),
            requested_operation: None,
            target: Some("Rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(exact_body.to_string()),
            approval_id: Some(approval_id),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        assert!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .consume(&merge_request, &executor, &executor_mapping)
                .is_ok()
        );

        let response = create(state.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        merge_request.approval_id = Some(
            payload["result"]["approval_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        merge_request.body =
            Some(r#"{"head_commit_id":"fedcba9876543210","merge_method":"merge"}"#.to_string());
        assert!(matches!(
            state.approval_store.as_ref().unwrap().consume(
                &merge_request,
                &executor,
                &executor_mapping
            ),
            Err(crate::approval::ApprovalError::BodyMismatch)
        ));
        assert_eq!(boundary.recorded_request_count(), 0);
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    /// Scripted Forgejo boundary for issue ownership reads: each queued
    /// response is served once, in order, and both method+path and body are
    /// captured so a test can prove exactly which calls the gateway made.
    struct IssueStateForgejo {
        address: std::net::SocketAddr,
        captured: Arc<Mutex<Vec<(String, String)>>>,
        server: std::thread::JoinHandle<()>,
    }

    impl IssueStateForgejo {
        fn start(responses: Vec<(&'static str, String)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let captured = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&captured);
            let server = std::thread::spawn(move || {
                for (status, body) in responses {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "missing upstream request"
                                );
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => panic!("upstream accept failed: {error}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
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
                        if let Some(value) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut payload = vec![0u8; content_length];
                    if content_length > 0 {
                        use std::io::Read;
                        reader.read_exact(&mut payload).unwrap();
                    }
                    sink.lock().unwrap().push((
                        request_line.trim().to_string(),
                        String::from_utf8(payload).unwrap_or_default(),
                    ));
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                }
            });
            Self {
                address,
                captured,
                server,
            }
        }

        fn client(&self) -> ForgejoClient {
            ForgejoClient::with_timeouts(
                format!("http://{}", self.address),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap()
        }

        fn finish(self) -> Vec<(String, String)> {
            self.server.join().unwrap();
            Arc::try_unwrap(self.captured)
                .unwrap()
                .into_inner()
                .unwrap()
        }
    }

    fn issue_state_state(fixture: &IssueStateForgejo) -> (AppState, std::path::PathBuf) {
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(fixture.client());
        let approval_path =
            std::env::temp_dir().join(format!("approval-issue-state-{}.jsonl", Uuid::now_v7()));
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        (state, approval_path)
    }

    async fn call_update_issue_state(
        state: AppState,
        body: &str,
        approval_id: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let request = McpProbeRequest {
            operation: "update_issue_state".to_string(),
            requested_operation: None,
            target: Some("rawholding/example#44".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(body.to_string()),
            approval_id: approval_id.map(str::to_string),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("issue-state-test".to_string()),
            scopes: BTreeSet::from(["forgejo:issue:write".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, principal, request).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload)
    }

    fn issue_author_response(number: u64, author: &str) -> String {
        serde_json::json!({
            "number": number,
            "title": "Task",
            "state": "open",
            "user": {"login": author},
        })
        .to_string()
    }

    fn issue_state_response(number: u64, state: &str) -> String {
        serde_json::json!({
            "number": number,
            "title": "Task",
            "state": state,
        })
        .to_string()
    }

    #[tokio::test]
    async fn update_issue_state_author_close_needs_no_second_principal() {
        let fixture = IssueStateForgejo::start(vec![
            ("200 OK", issue_author_response(44, "review-agent")),
            ("200 OK", issue_state_response(44, "closed")),
        ]);
        let (state, approval_path) = issue_state_state(&fixture);
        let (status, payload) = call_update_issue_state(state, r#"{"state":"closed"}"#, None).await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(payload["allowed"], serde_json::json!(true));
        assert_eq!(payload["approval_required"], serde_json::json!(false));
        assert!(payload["approval"].is_null());
        assert_eq!(payload["result"]["update"]["issue"]["state"], "closed");
        let captured = fixture.finish();
        assert_eq!(
            captured[0].0,
            "GET /api/v1/repos/rawholding/example/issues/44 HTTP/1.1"
        );
        assert_eq!(
            captured[1].0,
            "PATCH /api/v1/repos/rawholding/example/issues/44 HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&captured[1].1).unwrap(),
            serde_json::json!({"state": "closed"})
        );
        assert!(
            !approval_path.exists(),
            "an owner close must not write an approval record"
        );
    }

    #[tokio::test]
    async fn update_issue_state_other_author_close_still_requires_approval() {
        let fixture =
            IssueStateForgejo::start(vec![("200 OK", issue_author_response(44, "someone-else"))]);
        let (state, approval_path) = issue_state_state(&fixture);
        let (status, payload) = call_update_issue_state(state, r#"{"state":"closed"}"#, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        assert_eq!(
            payload["error"],
            "approval_id is required before this operation can execute"
        );
        let captured = fixture.finish();
        assert_eq!(captured.len(), 1, "the close edit must not be attempted");
        assert!(captured[0].0.starts_with("GET "));
        let _ = std::fs::remove_file(approval_path);
    }

    #[tokio::test]
    async fn update_issue_state_author_reopen_still_requires_approval() {
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        let approval_path =
            std::env::temp_dir().join(format!("approval-issue-state-{}.jsonl", Uuid::now_v7()));
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        let (status, payload) = call_update_issue_state(state, r#"{"state":"open"}"#, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        assert_eq!(
            payload["error"],
            "approval_id is required before this operation can execute"
        );
        assert_eq!(boundary.recorded_request_count(), 0);
        let _ = std::fs::remove_file(approval_path);
    }

    #[tokio::test]
    async fn update_issue_state_author_retitle_still_requires_approval() {
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        let approval_path =
            std::env::temp_dir().join(format!("approval-issue-state-{}.jsonl", Uuid::now_v7()));
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        let (status, payload) =
            call_update_issue_state(state, r#"{"state":"closed","title":"Retire"}"#, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        assert_eq!(
            payload["error"],
            "approval_id is required before this operation can execute"
        );
        assert_eq!(boundary.recorded_request_count(), 0);
        let _ = std::fs::remove_file(approval_path);
    }

    #[tokio::test]
    async fn update_issue_state_unreadable_author_fails_closed() {
        let fixture = IssueStateForgejo::start(vec![(
            "500 Internal Server Error",
            serde_json::json!({"message": "upstream failure"}).to_string(),
        )]);
        let (state, approval_path) = issue_state_state(&fixture);
        let (status, payload) = call_update_issue_state(state, r#"{"state":"closed"}"#, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        assert_eq!(
            payload["error"],
            "approval_id is required before this operation can execute"
        );
        let captured = fixture.finish();
        assert_eq!(captured.len(), 1, "the close edit must not be attempted");
        assert!(captured[0].0.starts_with("GET "));
        let _ = std::fs::remove_file(approval_path);
    }

    #[tokio::test]
    async fn ordinary_review_dry_runs_use_the_actual_non_mutating_mcp_path() {
        for state in ["COMMENT", "REQUEST_CHANGES"] {
            let (status, response, forgejo) =
                call_review_preview(policy::PULL_REQUEST_REVIEW_SCOPE, state).await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(response["allowed"], true);
            assert_eq!(
                response["required_scope"],
                policy::PULL_REQUEST_REVIEW_SCOPE
            );
            assert_eq!(response["forgejo_login"], "review-agent");
            assert_eq!(response["result"]["dry_run"], true);
            assert_eq!(response["result"]["would_execute"], false);
            assert_eq!(response["result"]["review_state"], state);
            assert_eq!(forgejo.recorded_request_count(), 0);
        }
    }

    #[tokio::test]
    async fn approved_review_dry_run_uses_review_scope_and_keeps_legacy_authorization() {
        let (review_status, review, review_forgejo) =
            call_review_preview(policy::PULL_REQUEST_REVIEW_SCOPE, "APPROVED").await;
        assert_eq!(review_status, StatusCode::OK);
        assert_eq!(review["allowed"], true);
        assert_eq!(review["required_scope"], policy::PULL_REQUEST_REVIEW_SCOPE);
        assert_eq!(review["result"]["review_state"], "APPROVED");
        assert_eq!(review["result"]["commit_id"], REVIEW_HEAD_SHA);
        assert_eq!(review_forgejo.recorded_request_count(), 0);

        let (denied_status, denied, denied_forgejo) =
            call_review_preview(policy::PULL_REQUEST_REVIEW_LEGACY_SCOPE, "APPROVED").await;
        assert_eq!(denied_status, StatusCode::FORBIDDEN);
        assert_eq!(denied["allowed"], false);
        assert_eq!(denied["required_scope"], policy::PULL_REQUEST_REVIEW_SCOPE);
        assert!(denied["result"].is_null());
        assert_eq!(denied_forgejo.recorded_request_count(), 0);

        let (legacy_status, legacy, legacy_forgejo) =
            call_review_preview(policy::APPROVAL_GRANT_SCOPE, "APPROVED").await;
        assert_eq!(legacy_status, StatusCode::OK);
        assert_eq!(legacy["allowed"], true);
        assert_eq!(legacy["required_scope"], policy::APPROVAL_GRANT_SCOPE);
        assert_eq!(legacy["result"]["review_state"], "APPROVED");
        assert_eq!(legacy_forgejo.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn review_dry_run_reports_the_canonical_execution_state() {
        let (status, response, forgejo) = call_review_preview(
            policy::PULL_REQUEST_REVIEW_SCOPE,
            "REQUEST_CHANGES_REQUIRED",
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["allowed"], true);
        assert_eq!(response["result"]["would_execute"], false);
        assert_eq!(response["result"]["review_state"], "REQUEST_CHANGES");
        assert_eq!(forgejo.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn create_branch_dry_run_never_reaches_forgejo() {
        let (status, response, forgejo) = call_branch_preview().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["allowed"], true);
        assert_eq!(
            response["reason"],
            "dry-run preview only; no Forgejo mutation executed"
        );
        assert_eq!(response["result"]["dry_run"], true);
        assert_eq!(response["result"]["would_execute"], false);
        assert_eq!(response["result"]["operation"], "create_branch");
        assert_eq!(
            response["result"]["resource_uri"],
            "forgejo://repository/Rawholding/Punch"
        );
        assert_eq!(
            response["result"]["branch_options"]["new_branch_name"],
            "dry-run-proof"
        );
        assert_eq!(forgejo.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn branch_update_dry_run_never_reaches_forgejo() {
        let (status, response, forgejo) = call_branch_update_preview().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["allowed"], true);
        assert_eq!(response["required_scope"], "forgejo:pr:merge");
        assert_eq!(response["approval_required"], true);
        assert_eq!(
            response["reason"],
            "dry-run preview only; no Forgejo mutation executed"
        );
        assert_eq!(response["result"]["dry_run"], true);
        assert_eq!(response["result"]["would_execute"], false);
        assert_eq!(
            response["result"]["operation"],
            "update_pull_request_branch"
        );
        assert_eq!(
            response["result"]["resource_uri"],
            "forgejo://pull/Rawholding/example/42"
        );
        assert_eq!(response["result"]["update_options"]["style"], "rebase");
        assert_eq!(
            response["result"]["update_options"]["head_commit_id"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            response["result"]["update_options"]["base_commit_id"],
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(forgejo.recorded_request_count(), 0);
    }

    #[tokio::test]
    async fn branch_update_without_approval_store_fails_closed_before_forgejo() {
        let boundary = RecordingForgejoBoundary::bind();
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_pull_request_branch",
                "arguments": {
                    "target": "Rawholding/example#42",
                    "body": {
                        "style": "rebase",
                        "head_commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "base_commit_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    },
                    "approval_id": "018f0000-0000-7000-8000-000000000000"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-update-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            review_test_state(&boundary),
            principal,
            request,
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        assert_eq!(payload["error"], "approval store is not configured");
        assert_eq!(boundary.recorded_request_count(), 0);
    }

    #[test]
    fn branch_update_tool_requires_pr_merge_scope_and_exact_body() {
        let tools = mcp_tool_descriptors(
            &OperationRegistry::current(),
            &BTreeSet::from(["forgejo:pr:write".to_string()]),
        );
        assert!(
            !tools
                .iter()
                .any(|tool| tool["name"] == "update_pull_request_branch"),
            "ordinary PR write must not expose the history-rewriting operation"
        );
        let tools = mcp_tool_descriptors(
            &OperationRegistry::current(),
            &BTreeSet::from(["forgejo:pr:merge".to_string()]),
        );
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == "update_pull_request_branch")
            .expect("pr:merge callers must see the governed branch update");
        assert_eq!(
            tool["inputSchema"]["required"],
            serde_json::json!(["target", "body"])
        );
        assert_eq!(
            tool["inputSchema"]["properties"]["body"]["required"],
            serde_json::json!(["style", "head_commit_id", "base_commit_id"])
        );
        assert_eq!(
            tool["inputSchema"]["properties"]["body"]["properties"]["style"]["enum"],
            serde_json::json!(["rebase", "merge"])
        );
        assert!(
            tool["inputSchema"]["properties"]
                .get("approval_id")
                .is_some()
        );
        assert!(tool["inputSchema"]["properties"].get("dry_run").is_some());
    }

    #[tokio::test]
    async fn branch_update_approval_binds_the_exact_head_and_base() {
        let boundary = RecordingForgejoBoundary::bind();
        let approval_path =
            std::env::temp_dir().join(format!("branch-update-approval-{}.jsonl", Uuid::now_v7()));
        let mut state = review_test_state(&boundary);
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("approval-test".to_string()),
            scopes: BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("branch-update-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let approver_mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&approver)
            .unwrap()
            .clone();
        let executor_mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&executor)
            .unwrap()
            .clone();
        let approved_body = r#"{"style":"rebase","head_commit_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","base_commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
        let request = McpProbeRequest {
            operation: "update_pull_request_branch".to_string(),
            requested_operation: None,
            target: Some("Rawholding/example#42".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(approved_body.to_string()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let grant = state
            .approval_store
            .as_ref()
            .unwrap()
            .create(
                "update_pull_request_branch",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        let mut exact = request.clone();
        exact.approval_id = Some(grant.approval_id.to_string());
        assert!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .consume(&exact, &executor, &executor_mapping)
                .is_ok()
        );

        let mut stale = request;
        stale.body = Some(
            r#"{"style":"rebase","head_commit_id":"cccccccccccccccccccccccccccccccccccccccc","base_commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#
                .to_string(),
        );
        let grant = state
            .approval_store
            .as_ref()
            .unwrap()
            .create(
                "update_pull_request_branch",
                &stale,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        stale.approval_id = Some(grant.approval_id.to_string());
        stale.body = Some(approved_body.to_string());
        assert!(matches!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .consume(&stale, &executor, &executor_mapping),
            Err(crate::approval::ApprovalError::BodyMismatch)
        ));
        assert_eq!(boundary.recorded_request_count(), 0);
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[tokio::test]
    async fn branch_protection_dry_run_returns_the_diff_without_writing() {
        let (status, response, forgejo) = call_branch_protection_preview().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["allowed"], true);
        assert_eq!(response["required_scope"], "forgejo:org:admin");
        assert_eq!(response["approval_required"], true);
        assert_eq!(response["result"]["dry_run"], true);
        assert_eq!(response["result"]["would_execute"], false);
        assert_eq!(response["result"]["operation"], "update_branch_protection");
        assert_eq!(
            response["result"]["before"]["push_whitelist_usernames"],
            serde_json::json!(["sa1", "sa2", "sa3", "sa4", "sa5", "sa6", "sa7"])
        );
        assert_eq!(
            response["result"]["proposed"]["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(
            response["result"]["proposed"]["merge_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent", "kentthoresen"])
        );
        assert_eq!(
            response["result"]["proposed"]["dismiss_stale_approvals"],
            true
        );
        assert_eq!(
            response["result"]["proposed"]["block_on_rejected_reviews"],
            true
        );
        assert!(
            response["result"]["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|change| {
                    change["field"] == "push_whitelist_usernames"
                        && change["before"].as_array().unwrap().len() == 7
                })
        );
        assert_eq!(
            forgejo.requests(),
            vec!["GET /api/v1/repos/Rawholding/Punch/branch_protections/main HTTP/1.1"]
        );
        // The observed state was not changed by the preview.
        assert_eq!(
            forgejo.current()["push_whitelist_usernames"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
    }

    #[tokio::test]
    async fn branch_protection_dry_run_reaches_the_json_rpc_mcp_channel() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body(),
                    "dry_run": true
                }
            }
        });
        let headers = install_signed_identity(&mut state, TEST_SUBJECT, "forgejo:org:admin");
        let response = json_rpc_handler(state, headers, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["id"], 7);
        assert_eq!(payload["result"]["isError"], false);
        let structured = &payload["result"]["structuredContent"];
        assert_eq!(structured["result"]["dry_run"], true);
        assert_eq!(
            structured["result"]["proposed"]["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(
            structured["result"]["proposed"]["merge_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent", "kentthoresen"])
        );
        assert_eq!(mock.requests().len(), 1);
        assert!(mock.requests()[0].starts_with("GET "));
    }

    #[tokio::test]
    async fn branch_protection_update_with_approval_reaches_the_json_rpc_mcp_channel() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let approval_path =
            std::env::temp_dir().join(format!("branch-protection-rpc-{}.jsonl", Uuid::now_v7()));
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 900));
        let arguments = serde_json::json!({
            "target": "Rawholding/Punch@main",
            "body": measured_branch_protection_body()
        });
        let approval_request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_branch_protection",
                "arguments": arguments
            }))
            .unwrap(),
        )
        .unwrap();
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-protection-rpc-approver".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let approver_mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&approver)
            .unwrap()
            .clone();
        let grant = state
            .approval_store
            .as_ref()
            .unwrap()
            .create(
                "update_branch_protection",
                &approval_request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body(),
                    "approval_id": grant.approval_id.to_string()
                }
            }
        });
        let headers = install_signed_identity(&mut state, "merge-executor", "forgejo:org:admin");
        let response = json_rpc_handler(state, headers, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["id"], 8);
        assert_eq!(payload["result"]["isError"], false);
        let structured = &payload["result"]["structuredContent"];
        assert_eq!(
            structured["result"]["result"]["branch_protection"]["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(
            structured["result"]["result"]["branch_protection_change"]["after"]["block_on_rejected_reviews"],
            true
        );
        assert_eq!(
            structured["result"]["approval"]["approval_id"],
            grant.approval_id.to_string()
        );
        assert_eq!(mock.requests().len(), 3);
        assert!(mock.requests()[1].starts_with("PATCH "));
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[tokio::test]
    async fn branch_protection_unapproved_update_is_refused_through_json_rpc() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let approval_path = std::env::temp_dir().join(format!(
            "branch-protection-rpc-refused-{}.jsonl",
            Uuid::now_v7()
        ));
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 900));
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body()
                }
            }
        });
        let headers = install_signed_identity(&mut state, "merge-executor", "forgejo:org:admin");
        let response = json_rpc_handler(state, headers, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["isError"], true);
        assert!(
            payload["result"]["structuredContent"]["error"]
                .as_str()
                .unwrap()
                .contains("approval_id")
        );
        assert!(mock.requests().is_empty());
        assert_eq!(
            mock.current()["push_whitelist_usernames"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[tokio::test]
    async fn branch_protection_lockout_is_refused_through_json_rpc() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": {
                        "required_approvals": 1,
                        "enable_merge_whitelist": true,
                        "merge_whitelist_usernames": []
                    }
                }
            }
        });
        let headers = install_signed_identity(&mut state, TEST_SUBJECT, "forgejo:org:admin");
        let response = json_rpc_handler(state, headers, body).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(payload["result"]["isError"], true);
        assert!(mock.requests().is_empty());
        assert_eq!(mock.current()["enable_merge_whitelist"], false);
    }

    #[tokio::test]
    async fn branch_protection_update_requires_an_independent_approval_and_reads_back() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let approval_path = std::env::temp_dir().join(format!(
            "branch-protection-approval-{}.jsonl",
            Uuid::now_v7()
        ));
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 900));
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body()
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-protection-approver".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let approver_mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&approver)
            .unwrap()
            .clone();
        let grant = state
            .approval_store
            .as_ref()
            .unwrap()
            .create(
                "update_branch_protection",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        let mut request = request;
        request.approval_id = Some(grant.approval_id.to_string());
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("branch-protection-executor".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, executor, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            payload["result"]["result"]["branch_protection"]["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(
            payload["result"]["result"]["branch_protection"]["merge_whitelist_usernames"],
            serde_json::json!(["punch-ceo-agent", "kentthoresen"])
        );
        assert_eq!(
            payload["result"]["result"]["branch_protection_change"]
                ["before"]["push_whitelist_usernames"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        assert_eq!(
            payload["result"]["result"]["branch_protection_change"]["after"]["dismiss_stale_approvals"],
            true
        );
        assert_eq!(
            payload["result"]["approval"]["approval_id"],
            grant.approval_id.to_string()
        );
        let requests = mock.requests();
        assert_eq!(requests.len(), 3);
        assert!(requests[0].starts_with("GET "));
        assert!(requests[1].starts_with("PATCH "));
        assert!(requests[2].starts_with("GET "));
        assert_eq!(
            mock.current()["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(mock.current()["block_on_rejected_reviews"], true);
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[tokio::test]
    async fn branch_protection_update_without_approval_is_refused_and_unchanged() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let approval_path = std::env::temp_dir().join(format!(
            "branch-protection-refused-{}.jsonl",
            Uuid::now_v7()
        ));
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 900));
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": measured_branch_protection_body()
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("branch-protection-executor".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, executor, request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(mock.requests().is_empty());
        assert_eq!(
            mock.current()["push_whitelist_usernames"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        let _ = std::fs::remove_file(&approval_path);
        let mut lock_path = approval_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    #[tokio::test]
    async fn branch_protection_update_refuses_a_merge_identity_lockout_without_a_write() {
        let mock = BranchProtectionMock::spawn(branch_protection_mock_state());
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(mock.client());
        let request = mcp_operation_from_tool_call(
            serde_json::from_value::<ToolsCallParams>(serde_json::json!({
                "name": "update_branch_protection",
                "arguments": {
                    "target": "Rawholding/Punch@main",
                    "body": {
                        "required_approvals": 1,
                        "enable_merge_whitelist": true,
                        "merge_whitelist_usernames": []
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-protection-lockout".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, principal, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(mock.requests().is_empty());
        assert_eq!(mock.current()["enable_merge_whitelist"], false);
    }

    #[test]
    fn branch_protection_success_audit_event_names_identity_time_and_fields() {
        let principal = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("branch-protection-audit".to_string()),
            scopes: BTreeSet::from(["forgejo:org:admin".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let state = review_test_state(&RecordingForgejoBoundary::bind());
        let mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&principal)
            .unwrap()
            .clone();
        let body = McpProbeRequest {
            operation: "update_branch_protection".to_string(),
            requested_operation: None,
            target: Some("Rawholding/Punch@main".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: None,
            approval_id: Some("01910000-0000-7000-8000-000000000001".to_string()),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let decision = policy::PolicyDecision {
            allowed: true,
            reason: "test".to_string(),
            required_scope: "forgejo:org:admin",
            risk: policy::RiskClass::WriteMutating,
            approval_required: true,
        };
        let details = serde_json::json!({
            "before": {"enable_push": true, "push_whitelist_usernames": ["sa1"]},
            "after": {"enable_push": true, "push_whitelist_usernames": []},
            "changes": [{"field": "push_whitelist_usernames", "before": ["sa1"], "after": []}],
            "approval_id": "01910000-0000-7000-8000-000000000001"
        });
        let event = super::success_audit_event(
            Uuid::now_v7(),
            &principal,
            &mapping,
            &body,
            &decision,
            200,
            Some(details),
        );
        assert!(event.timestamp_epoch_ms > 0);
        assert_eq!(event.forgejo_login.as_deref(), Some("review-agent"));
        assert_eq!(event.tool, "update_branch_protection");
        assert_eq!(
            event.approval_id.as_deref(),
            Some("01910000-0000-7000-8000-000000000001")
        );
        assert_eq!(
            event.details.unwrap()["changes"][0]["field"],
            "push_whitelist_usernames"
        );
    }

    #[test]
    fn branch_protection_change_details_name_before_after_and_approval() {
        let body = McpProbeRequest {
            operation: "update_branch_protection".to_string(),
            requested_operation: None,
            target: Some("Rawholding/Punch@main".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: None,
            approval_id: Some("01910000-0000-7000-8000-000000000001".to_string()),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let result = serde_json::json!({
            "branch_protection_change": {
                "before": {"required_approvals": 1, "push_whitelist_usernames": ["sa1"]},
                "after": {"required_approvals": 1, "push_whitelist_usernames": []},
                "changes": [{"field": "push_whitelist_usernames", "before": ["sa1"], "after": []}]
            }
        });
        let details = super::branch_protection_audit_details(&body, &result).unwrap();
        assert_eq!(
            details["before"]["push_whitelist_usernames"],
            serde_json::json!(["sa1"])
        );
        assert_eq!(
            details["after"]["push_whitelist_usernames"],
            serde_json::json!([])
        );
        assert_eq!(details["changes"][0]["field"], "push_whitelist_usernames");
        assert_eq!(
            details["approval_id"],
            "01910000-0000-7000-8000-000000000001"
        );
    }

    #[test]
    fn standard_mcp_tool_call_selects_operation_by_tool_name() {
        let params = serde_json::from_value::<ToolsCallParams>(serde_json::json!({
            "name": "create_branch",
            "arguments": {
                "target": "Rawholding/smoothie@repair/example",
                "body": "{\"from\":\"main\"}"
            }
        }))
        .unwrap();

        let operation = mcp_operation_from_tool_call(params).unwrap();
        assert_eq!(operation.operation, "create_branch");
        assert_eq!(
            operation.target.as_deref(),
            Some("Rawholding/smoothie@repair/example")
        );
        assert_eq!(operation.body.as_deref(), Some("{\"from\":\"main\"}"));
    }

    #[test]
    fn standard_mcp_tools_publish_operation_specific_schemas() {
        let scopes = BTreeSet::from([
            "forgejo:repo:read".to_string(),
            "forgejo:repo:write".to_string(),
            "forgejo:pr:read".to_string(),
            "forgejo:issue:read".to_string(),
            "forgejo:issue:write".to_string(),
        ]);
        let tools = mcp_tool_descriptors(&OperationRegistry::current(), &scopes);
        let schema = |name: &str| {
            tools.iter().find(|tool| tool["name"] == name).unwrap()["inputSchema"].clone()
        };

        let list = schema("list_pull_requests");
        assert_eq!(list["required"], serde_json::json!(["target"]));
        assert!(list["properties"].get("body").is_none());

        let assignees = schema("list_repository_assignees");
        assert_eq!(assignees["required"], serde_json::json!(["target"]));
        assert!(assignees["properties"].get("body").is_none());

        let issue_state = super::structured_body_schema("update_issue_state").unwrap();
        assert_eq!(issue_state["properties"]["assignees"]["type"], "array");
        assert_eq!(
            issue_state["properties"]["assignees"]["items"]["type"],
            "string"
        );
        assert!(issue_state["properties"].get("assignee").is_none());
        assert!(issue_state["properties"].get("due_date").is_none());
        assert!(issue_state["properties"].get("milestone").is_none());
        let comments = schema("list_issue_comments");
        assert_eq!(comments["required"], serde_json::json!(["target"]));
        assert!(comments["properties"].get("body").is_none());
        assert_eq!(comments["properties"]["limit"]["minimum"], 1);
        assert_eq!(comments["properties"]["cursor"]["type"], "string");

        let update = super::structured_body_schema("update_pull_request").unwrap();
        assert_eq!(update["properties"]["draft"]["type"], "boolean");
        assert_eq!(update["properties"]["draft_prefix"]["maxLength"], 32);
        assert_eq!(update["properties"]["draft_prefix"]["minLength"], 1);

        let protection = super::structured_body_schema("update_branch_protection").unwrap();
        let fields = &protection["properties"];
        assert_eq!(
            protection["required"],
            serde_json::json!(["required_approvals"])
        );
        assert_eq!(fields["required_approvals"]["maximum"], 100);
        assert_eq!(fields["enable_status_check"]["const"], true);
        assert_eq!(fields["status_check_contexts"]["minItems"], 1);
        assert_eq!(fields["status_check_contexts"]["maxItems"], 50);
        assert_eq!(fields["status_check_contexts"]["uniqueItems"], true);
        assert_eq!(fields["apply_to_admins"]["const"], true);
        assert_eq!(fields["enable_push_whitelist"]["type"], "boolean");
        assert_eq!(fields["push_whitelist_usernames"]["maxItems"], 50);
        assert_eq!(fields["push_whitelist_usernames"]["uniqueItems"], true);
        assert_eq!(
            fields["push_whitelist_usernames"]["items"]["maxLength"],
            100
        );
        assert_eq!(fields["enable_merge_whitelist"]["type"], "boolean");
        assert_eq!(fields["merge_whitelist_usernames"]["maxItems"], 50);
        assert_eq!(fields["merge_whitelist_usernames"]["uniqueItems"], true);
        assert_eq!(fields["dismiss_stale_approvals"]["type"], "boolean");
        assert_eq!(fields["block_on_rejected_reviews"]["type"], "boolean");
        assert_eq!(fields["create_if_missing"]["type"], "boolean");

        let artifacts = schema("list_action_run_artifacts");
        assert_eq!(artifacts["required"], serde_json::json!(["target"]));
        assert_eq!(artifacts["properties"]["limit"]["minimum"], 1);
        assert!(artifacts["properties"].get("body").is_none());

        let commit = schema("commit_repository_files");
        assert_eq!(commit["required"], serde_json::json!(["target", "body"]));
        assert_eq!(commit["properties"]["body"]["type"], "object");
        assert_eq!(
            commit["properties"]["body"]["properties"]["files"]["type"],
            "array"
        );
        for key in ["mode", "expected_prior_mode"] {
            let field =
                &commit["properties"]["body"]["properties"]["files"]["items"]["properties"][key];
            assert_eq!(field["type"], "string");
            assert_eq!(
                field["enum"],
                serde_json::json!(["100644", "100755", "120000"])
            );
        }
        let file_variants = &commit["properties"]["body"]["properties"]["files"]["items"]["oneOf"];
        assert_eq!(
            file_variants[1]["required"],
            serde_json::json!(["operation", "path", "sha", "staging_id", "content_sha256"])
        );
        assert_eq!(
            file_variants[2]["not"]["anyOf"],
            serde_json::json!([
                {"required": ["staging_id"]},
                {"required": ["content_sha256"]}
            ])
        );
    }

    #[test]
    fn webhook_reads_require_the_dedicated_scope_and_publish_typed_schemas() {
        let webhook_scopes = BTreeSet::from([policy::WEBHOOK_READ_SCOPE.to_string()]);
        let tools = mcp_tool_descriptors(&OperationRegistry::current(), &webhook_scopes);
        let names = tools
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect::<BTreeSet<_>>();
        assert!(names.contains("list_webhooks"));
        assert!(names.contains("get_webhook"));
        assert!(!names.contains("create_webhook"));
        assert!(!names.contains("update_webhook"));
        assert!(!names.contains("delete_webhook"));
        assert!(!names.contains("test_webhook"));

        for name in ["list_webhooks", "get_webhook"] {
            let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
            assert_eq!(
                tool["_meta"]["forgejo/requiredScope"],
                policy::WEBHOOK_READ_SCOPE
            );
            assert_eq!(tool["_meta"]["forgejo/risk"], "secret");
            assert_eq!(tool["_meta"]["forgejo/approvalRequired"], false);
        }

        let list = tools
            .iter()
            .find(|tool| tool["name"] == "list_webhooks")
            .unwrap()["inputSchema"]
            .clone();
        assert_eq!(list["required"], serde_json::json!(["target"]));
        assert_eq!(list["properties"]["limit"]["minimum"], 1);
        assert_eq!(list["properties"]["cursor"]["type"], "string");
        assert!(list["properties"].get("body").is_none());

        let get = tools
            .iter()
            .find(|tool| tool["name"] == "get_webhook")
            .unwrap()["inputSchema"]
            .clone();
        assert_eq!(get["required"], serde_json::json!(["target", "body"]));
        assert_eq!(
            get["properties"]["body"]["required"],
            serde_json::json!(["hook_id"])
        );
        assert_eq!(get["properties"]["body"]["additionalProperties"], false);
        assert_eq!(
            get["properties"]["body"]["properties"]["hook_id"]["minimum"],
            1
        );

        let repo_scopes = BTreeSet::from([
            "forgejo:repo:read".to_string(),
            "forgejo:repo:write".to_string(),
            "forgejo:org:admin".to_string(),
        ]);
        let repo_tools = mcp_tool_descriptors(&OperationRegistry::current(), &repo_scopes);
        assert!(
            !repo_tools
                .iter()
                .any(|tool| tool["name"] == "list_webhooks" || tool["name"] == "get_webhook")
        );
    }

    #[test]
    fn webhook_read_requests_reject_fields_outside_the_reviewed_surface() {
        let request =
            |value: serde_json::Value| serde_json::from_value::<McpProbeRequest>(value).unwrap();
        assert_eq!(
            super::webhook_read_request_error(&request(serde_json::json!({
                "operation": "list_webhooks",
                "target": "Rawholding/example",
                "limit": 10,
                "cursor": "2"
            }))),
            None
        );
        for (operation, extra) in [
            ("list_webhooks", serde_json::json!({"body": {"hook_id": 1}})),
            ("list_webhooks", serde_json::json!({"approval_id": "x"})),
            ("list_webhooks", serde_json::json!({"dry_run": true})),
            ("list_webhooks", serde_json::json!({"state": "open"})),
            ("list_webhooks", serde_json::json!({"query": "x"})),
            ("list_webhooks", serde_json::json!({"commit_id": "abc"})),
            ("list_webhooks", serde_json::json!({"takeover_reason": "x"})),
            ("list_webhooks", serde_json::json!({"surprise": true})),
            ("get_webhook", serde_json::json!({"limit": 1})),
            ("get_webhook", serde_json::json!({"cursor": "2"})),
            ("get_webhook", serde_json::json!({"approval_id": "x"})),
            ("get_webhook", serde_json::json!({"dry_run": true})),
            ("get_webhook", serde_json::json!({"surprise": true})),
        ] {
            let mut value = serde_json::json!({
                "operation": operation,
                "target": "Rawholding/example"
            });
            for (key, field) in extra.as_object().unwrap() {
                value[key] = field.clone();
            }
            assert!(
                super::webhook_read_request_error(&request(value)).is_some(),
                "{operation} must reject {extra}"
            );
        }
    }

    fn secret_bearing_webhook_object() -> serde_json::Value {
        serde_json::json!({
            "id": 17,
            "type": "forgejo",
            "events": ["push"],
            "active": true,
            "branch_filter": "main",
            "created_at": "2026-11-22T00:00:00Z",
            "updated_at": "2026-11-22T00:00:01Z",
            "config": {
                "url": "https://hooks.example.net/forgejo",
                "content_type": "json",
                "secret": "hook-secret-value",
                "authorization_header": "Bearer config-secret-header",
                "unknown_key": "unknown-config-value"
            },
            "authorization_header": "Bearer top-level-secret-header",
            "metadata": {"token": "metadata-secret-value"},
            "surprise": "unknown-top-level-value"
        })
    }

    fn secret_bearing_webhook_fixture() -> String {
        serde_json::json!([secret_bearing_webhook_object()]).to_string()
    }

    fn webhook_forbidden_values() -> [&'static str; 8] {
        [
            "hook-secret-value",
            "config-secret-header",
            "top-level-secret-header",
            "metadata-secret-value",
            "unknown-config-value",
            "unknown-top-level-value",
            "\"config\"",
            "authorization_header",
        ]
    }

    #[derive(Clone)]
    struct LogCapture(Arc<Mutex<Vec<u8>>>);

    struct LogWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = LogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogWriter(Arc::clone(&self.0))
        }
    }

    /// One process-wide capture buffer. A scoped thread-local subscriber is not
    /// reliable here: libtest runs the other tests in parallel and earlier
    /// callsites can permanently cache `Interest::never`, so the captured log
    /// would depend on test order. The global default is set once and only adds
    /// a bounded in-memory writer to the test process.
    fn webhook_log_capture() -> Arc<Mutex<Vec<u8>>> {
        static CAPTURE: std::sync::OnceLock<Arc<Mutex<Vec<u8>>>> = std::sync::OnceLock::new();
        CAPTURE
            .get_or_init(|| {
                let buffer = Arc::new(Mutex::new(Vec::new()));
                let subscriber = tracing_subscriber::fmt()
                    .with_writer(LogCapture(Arc::clone(&buffer)))
                    .with_ansi(false)
                    .finish();
                let _ = tracing::subscriber::set_global_default(subscriber);
                buffer
            })
            .clone()
    }

    #[tokio::test]
    async fn webhook_list_response_and_audit_log_never_expose_hook_secrets() {
        let captured = webhook_log_capture();
        captured.lock().unwrap().clear();
        let (status, bytes, requests, events, audit_text) = ActionDispatcherFixture::with_scope(
            vec![(200, "application/json", secret_bearing_webhook_fixture())],
            8192,
            policy::WEBHOOK_READ_SCOPE,
        )
        .call_arguments(
            "list_webhooks",
            serde_json::json!({"target": "Rawholding/example", "limit": 25}),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let item = &response["result"]["items"][0];
        assert_eq!(item["id"], 17);
        assert_eq!(
            item["resource_uri"],
            "forgejo://repository-webhook/Rawholding/example/17"
        );
        assert_eq!(item["url"], "https://hooks.example.net/forgejo");
        assert_eq!(item["content_type"], "json");
        assert_eq!(item["events"], serde_json::json!(["push"]));
        assert_eq!(item["active"], true);
        assert_eq!(item["branch_filter"], "main");
        assert!(item.get("config").is_none());
        assert!(item.get("authorization_header").is_none());
        assert!(item.get("metadata").is_none());
        assert_eq!(
            response["next_cursor"],
            serde_json::Value::Null,
            "a short page must not advertise another cursor"
        );

        let response_text = String::from_utf8_lossy(&bytes);
        let audit_log = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        // The capture is process-wide, so only the lines naming this operation
        // are evidence for this request. Other tests never log hook configs.
        let webhook_log = audit_log
            .lines()
            .filter(|line| line.contains("list_webhooks"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Allow);
        assert!(
            audit_text.contains("\"tool\":\"list_webhooks\""),
            "the audit record is missing: {audit_text}"
        );
        assert!(
            audit_text.contains("\"decision\":\"allow\""),
            "the audit record is not an allow decision: {audit_text}"
        );
        assert!(
            webhook_log.contains("mcp gateway request"),
            "the application log was not captured: {audit_log}"
        );
        for forbidden in webhook_forbidden_values() {
            assert!(
                !response_text.contains(forbidden),
                "{forbidden:?} leaked into the MCP response"
            );
            assert!(
                !audit_text.contains(forbidden),
                "{forbidden:?} leaked into the audit record"
            );
            assert!(
                !webhook_log.contains(forbidden),
                "{forbidden:?} leaked into the application log"
            );
        }
        assert_eq!(
            requests,
            vec![(
                "GET /api/v1/repos/Rawholding/example/hooks?page=1&limit=25 HTTP/1.1".to_string(),
                true
            )]
        );
    }

    #[tokio::test]
    async fn webhook_get_response_and_audit_record_never_expose_hook_secrets() {
        let (status, bytes, requests, events, audit_text) = ActionDispatcherFixture::with_scope(
            vec![(
                200,
                "application/json",
                secret_bearing_webhook_object().to_string(),
            )],
            8192,
            policy::WEBHOOK_READ_SCOPE,
        )
        .call_arguments(
            "get_webhook",
            serde_json::json!({
                "target": "Rawholding/example",
                "body": {"hook_id": 17}
            }),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let hook = &response["result"];
        assert_eq!(hook["id"], 17);
        assert_eq!(
            hook["resource_uri"],
            "forgejo://repository-webhook/Rawholding/example/17"
        );
        assert_eq!(hook["type"], "forgejo");
        assert_eq!(hook["url"], "https://hooks.example.net/forgejo");
        assert_eq!(hook["content_type"], "json");
        assert_eq!(hook["events"], serde_json::json!(["push"]));
        assert_eq!(hook["active"], true);
        assert_eq!(hook["branch_filter"], "main");
        assert!(hook.get("config").is_none());
        assert!(hook.get("authorization_header").is_none());
        assert!(hook.get("metadata").is_none());

        let response_text = String::from_utf8_lossy(&bytes);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Allow);
        assert_eq!(events[0].forgejo_status, Some(200));
        assert!(
            audit_text.contains("\"tool\":\"get_webhook\""),
            "the audit record is missing: {audit_text}"
        );
        assert!(
            audit_text.contains("\"decision\":\"allow\""),
            "the audit record is not an allow decision: {audit_text}"
        );
        for forbidden in webhook_forbidden_values() {
            assert!(
                !response_text.contains(forbidden),
                "{forbidden:?} leaked into the MCP response"
            );
            assert!(
                !audit_text.contains(forbidden),
                "{forbidden:?} leaked into the audit record"
            );
        }
        assert_eq!(
            requests,
            vec![(
                "GET /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1".to_string(),
                true
            )]
        );
    }

    #[tokio::test]
    async fn webhook_read_failures_keep_the_status_and_hide_the_upstream_body() {
        let upstream_body = serde_json::json!({
            "message": "upstream rejected",
            "config": {"secret": "hook-secret-value"},
            "authorization_header": "Bearer top-level-secret-header"
        })
        .to_string();
        for (operation, arguments, expected_request) in [
            (
                "list_webhooks",
                serde_json::json!({
                    "target": "Rawholding/example",
                    "limit": 25
                }),
                "GET /api/v1/repos/Rawholding/example/hooks?page=1&limit=25 HTTP/1.1",
            ),
            (
                "get_webhook",
                serde_json::json!({
                    "target": "Rawholding/example",
                    "body": {"hook_id": 17}
                }),
                "GET /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1",
            ),
        ] {
            let (status, bytes, requests, events, audit_text) =
                ActionDispatcherFixture::with_scope(
                    vec![(403, "application/json", upstream_body.clone())],
                    8192,
                    policy::WEBHOOK_READ_SCOPE,
                )
                .call_arguments(operation, arguments, false)
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{operation}");
            let response_text = String::from_utf8_lossy(&bytes);
            assert!(!response_text.contains("hook-secret-value"));
            assert!(!response_text.contains("top-level-secret-header"));
            assert!(!audit_text.contains("hook-secret-value"));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
            assert_eq!(
                events[0].forgejo_status,
                Some(StatusCode::FORBIDDEN.as_u16()),
                "{operation} must audit the upstream status class"
            );
            assert_eq!(requests, vec![(expected_request.to_string(), true)]);
        }
    }

    #[tokio::test]
    async fn webhook_read_validation_failures_never_reach_forgejo() {
        for (name, arguments) in [
            (
                "list_webhooks",
                serde_json::json!({"target": "owner/repository/extra"}),
            ),
            (
                "list_webhooks",
                serde_json::json!({"target": "forgejo://admin"}),
            ),
            ("list_webhooks", serde_json::json!({})),
            (
                "get_webhook",
                serde_json::json!({"target": "Rawholding/example"}),
            ),
            (
                "get_webhook",
                serde_json::json!({"target": "Rawholding/example", "body": {"hook_id": 0}}),
            ),
            (
                "get_webhook",
                serde_json::json!({"target": "Rawholding/example", "body": {"hook_id": -1}}),
            ),
            (
                "get_webhook",
                serde_json::json!({
                    "target": "Rawholding/example",
                    "body": {"hook_id": 17, "secret": "raw-secret-value"}
                }),
            ),
            (
                "list_webhooks",
                serde_json::json!({
                    "target": "Rawholding/example",
                    "body": {"hook_id": 17}
                }),
            ),
        ] {
            let (status, bytes, requests, events, _audit_text) =
                ActionDispatcherFixture::with_scope(Vec::new(), 8192, policy::WEBHOOK_READ_SCOPE)
                    .call_arguments(name, arguments, false)
                    .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
            assert!(requests.is_empty(), "{name} must not call Forgejo");
            assert_eq!(events[0].decision, audit::AuditDecision::Deny);
            assert!(!String::from_utf8_lossy(&bytes).contains("raw-secret-value"));
        }
    }

    #[test]
    fn standard_mcp_tool_call_canonicalizes_equivalent_structured_json_bodies() {
        let first = serde_json::from_str::<ToolsCallParams>(
            r#"{"name":"create_branch","arguments":{"target":"Rawholding/smoothie","body":{"old_branch_name":"main","new_branch_name":"repair/example"}}}"#,
        )
        .unwrap();
        let second = serde_json::from_str::<ToolsCallParams>(
            r#"{"name":"create_branch","arguments":{"target":"Rawholding/smoothie","body":{"new_branch_name":"repair/example","old_branch_name":"main"}}}"#,
        )
        .unwrap();

        let first = mcp_operation_from_tool_call(first).unwrap();
        let second = mcp_operation_from_tool_call(second).unwrap();
        assert_eq!(first.body, second.body);
        assert_eq!(
            first.body.as_deref(),
            Some("{\"new_branch_name\":\"repair/example\",\"old_branch_name\":\"main\"}")
        );
    }

    #[test]
    fn standard_mcp_tool_call_preserves_literal_text_body() {
        let params = serde_json::from_value::<ToolsCallParams>(serde_json::json!({
            "name": "create_issue_comment",
            "arguments": {
                "target": "Rawholding/smoothie#1",
                "body": " {\"status\": \"reviewed\"} "
            }
        }))
        .unwrap();

        let operation = mcp_operation_from_tool_call(params).unwrap();
        assert_eq!(
            operation.body.as_deref(),
            Some(" {\"status\": \"reviewed\"} ")
        );
    }

    #[test]
    fn standard_mcp_tool_call_rejects_operation_override() {
        let params = serde_json::from_value::<ToolsCallParams>(serde_json::json!({
            "name": "gateway_probe",
            "arguments": {
                "operation": "delete_repository"
            }
        }))
        .unwrap();

        let error = mcp_operation_from_tool_call(params).unwrap_err();
        assert!(error.contains("must not contain operation"));
    }

    #[test]
    fn staged_repository_mutation_rejects_missing_stage_at_execution() {
        let dir = std::env::temp_dir().join(format!("staging-main-{}", Uuid::now_v7()));
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        state.content_staging_store = Some(ContentStagingStore::new(dir.clone()));
        let target = RepositoryFileTarget::parse("rawholding/example:uv.lock").unwrap();
        let options = RepositoryFileWriteOptions::from_body(
            Some(r#"{"branch":"main","sha":"abc123","staging_id":"01932f4a-7b6e-7000-8000-000000000099","content_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","message":"update"}"#),
            true,
        )
        .unwrap();
        let body = McpProbeRequest {
            operation: "update_repository_file".to_string(),
            requested_operation: None,
            target: Some("rawholding/example:uv.lock".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(
                r#"{"branch":"main","sha":"abc123","staging_id":"01932f4a-7b6e-7000-8000-000000000099","content_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","message":"update"}"#.to_string(),
            ),
            approval_id: Some(Uuid::now_v7().to_string()),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let mutation = RepositoryMutation::UpdateFile(target, options);
        match resolve_repository_mutation_staging(&state, &mutation, &body) {
            Err(err) => assert!(err.contains("not found")),
            Ok(_) => panic!("expected missing staged content to fail"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    fn artifact_audit(records: Arc<Mutex<Vec<audit::AuditEvent>>>) -> ArtifactTerminalAudit {
        ArtifactTerminalAudit::new(
            audit::AuditEvent {
                request_id: Uuid::now_v7(),
                timestamp_epoch_ms: audit::now_epoch_ms(),
                issuer: TEST_ISSUER.to_string(),
                subject: TEST_SUBJECT.to_string(),
                oauth_client: Some("artifact-test".to_string()),
                principal_type: audit::PrincipalType::Agent,
                forgejo_user_id: Some(466),
                forgejo_login: Some("review-agent".to_string()),
                call_path: audit::CallPath::Direct,
                tool: "download_action_artifact".to_string(),
                target: Some("forgejo://action-artifact/rawholding/example/44/91".to_string()),
                resource_uri: None,
                url: None,
                risk: policy::RiskClass::ReadPrivate,
                decision: audit::AuditDecision::DownstreamFailure,
                approval_id: None,
                forgejo_status: Some(200),
                duration_ms: 0,
                response_bytes: 0,
                details: None,
            },
            Arc::new(move |event| records.lock().unwrap().push(event.clone())),
        )
    }

    async fn artifact_response(body: &'static str, declared_length: usize) -> reqwest::Response {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {declared_length}\r\nConnection: close\r\n\r\n{body}"
            )
            .unwrap();
        });
        let response = reqwest::get(format!("http://{address}")).await.unwrap();
        server.join().unwrap();
        response
    }

    #[tokio::test]
    async fn artifact_body_records_one_success_only_after_eof() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let response = artifact_response("1234", 4).await;
        let body =
            bounded_artifact_body(response, 4, Uuid::now_v7(), artifact_audit(records.clone()));

        assert!(records.lock().unwrap().is_empty());
        let bytes = to_bytes(body, 64).await.unwrap();

        assert_eq!(&bytes[..], b"1234");
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, audit::AuditDecision::Allow);
        assert_eq!(records[0].response_bytes, 4);
        assert_eq!(records[0].tool, "download_action_artifact");
        assert_eq!(
            records[0].target.as_deref(),
            Some("forgejo://action-artifact/rawholding/example/44/91")
        );
    }

    #[tokio::test]
    async fn artifact_body_aborts_and_records_one_failure_when_stream_exceeds_cap() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let response = artifact_response("12345678", 8).await;

        let result = to_bytes(
            bounded_artifact_body(response, 4, Uuid::now_v7(), artifact_audit(records.clone())),
            64,
        )
        .await;

        assert!(result.is_err());
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, audit::AuditDecision::DownstreamFailure);
        assert_eq!(records[0].response_bytes, 8);
    }

    #[tokio::test]
    async fn artifact_body_records_one_failure_when_upstream_body_is_truncated() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let response = artifact_response("12", 4).await;

        let result = to_bytes(
            bounded_artifact_body(response, 4, Uuid::now_v7(), artifact_audit(records.clone())),
            64,
        )
        .await;

        assert!(result.is_err());
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, audit::AuditDecision::DownstreamFailure);
    }

    #[tokio::test]
    async fn artifact_body_records_client_drop_as_one_failure() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let response = artifact_response("1234", 4).await;
        let body =
            bounded_artifact_body(response, 4, Uuid::now_v7(), artifact_audit(records.clone()));

        drop(body);

        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision, audit::AuditDecision::DownstreamFailure);
        assert_eq!(records[0].response_bytes, 0);
    }

    #[test]
    fn reviewer_selection_denial_names_the_missing_role_and_identity() {
        let message =
            super::reviewer_selection_denied_message("punch-ceo-agent", "Rawholding/Punch");
        assert!(message.contains("Forgejo pull-request mutation failed"));
        assert!(message.contains("punch-ceo-agent"));
        assert!(message.contains("Rawholding/Punch"));
        assert!(message.contains("Pull Requests unit"));
    }

    #[derive(Clone, Copy)]
    pub(super) enum MergeResponse {
        Success,
        RefuseFirst,
        RefuseEmptyFirst,
        ErrorFirst,
        AlreadyMerged,
        HoldMerge,
        Stale,
    }

    pub(super) struct MergeMock {
        address: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        merge_attempts: Arc<AtomicUsize>,
        merged: Arc<AtomicBool>,
        receipt_status_at_dispatch: Arc<Mutex<Option<String>>>,
        hold_reached: Arc<(Mutex<bool>, Condvar)>,
        hold_release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl MergeMock {
        pub(super) fn spawn(response: MergeResponse) -> Self {
            Self::spawn_inner(response, None)
        }

        pub(super) fn spawn_with_receipt_probe(
            response: MergeResponse,
            directory: PathBuf,
        ) -> Self {
            Self::spawn_inner(response, Some(directory))
        }

        fn spawn_inner(response: MergeResponse, receipt_dir: Option<PathBuf>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let merge_attempts = Arc::new(AtomicUsize::new(0));
            let thread_attempts = Arc::clone(&merge_attempts);
            let merged = Arc::new(AtomicBool::new(matches!(
                response,
                MergeResponse::AlreadyMerged
            )));
            let thread_merged = Arc::clone(&merged);
            let receipt_status_at_dispatch = Arc::new(Mutex::new(None::<String>));
            let thread_receipt_status = Arc::clone(&receipt_status_at_dispatch);
            let thread_receipt_dir = receipt_dir.clone();
            let hold_reached = Arc::new((Mutex::new(false), Condvar::new()));
            let hold_release = Arc::new((Mutex::new(false), Condvar::new()));
            let thread_hold_reached = Arc::clone(&hold_reached);
            let thread_hold_release = Arc::clone(&hold_release);
            std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let response = response;
                            let merged = Arc::clone(&thread_merged);
                            let attempts = Arc::clone(&thread_attempts);
                            let receipt_dir = thread_receipt_dir.clone();
                            let receipt_status = Arc::clone(&thread_receipt_status);
                            let hold_reached = Arc::clone(&thread_hold_reached);
                            let hold_release = Arc::clone(&thread_hold_release);
                            std::thread::spawn(move || {
                                let _ = handle_merge_mock_request(
                                    &mut stream,
                                    response,
                                    &merged,
                                    &attempts,
                                    receipt_dir.as_deref(),
                                    &receipt_status,
                                    &hold_reached,
                                    &hold_release,
                                );
                            });
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                address,
                stop,
                merge_attempts,
                merged,
                receipt_status_at_dispatch,
                hold_reached,
                hold_release,
            }
        }

        /// Read the durable receipt status from the store at the moment the
        /// upstream merge request arrives, proving the intent was persisted
        /// before dispatch.
        pub(super) fn observed_receipt_status(&self) -> Option<String> {
            self.receipt_status_at_dispatch.lock().unwrap().clone()
        }

        pub(super) fn merge_attempts(&self) -> usize {
            self.merge_attempts.load(Ordering::SeqCst)
        }

        pub(super) fn address(&self) -> std::net::SocketAddr {
            self.address
        }

        pub(super) fn is_merged(&self) -> bool {
            self.merged.load(Ordering::SeqCst)
        }

        /// Block until the held upstream merge request has arrived.
        pub(super) fn wait_for_hold(&self, timeout: Duration) -> bool {
            let (lock, condition) = &*self.hold_reached;
            let mut reached = lock.lock().unwrap();
            let deadline = std::time::Instant::now() + timeout;
            while !*reached {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return false;
                }
                let (next, timed_out) = condition
                    .wait_timeout(reached, deadline.saturating_duration_since(now))
                    .unwrap();
                reached = next;
                if timed_out.timed_out() && !*reached {
                    return false;
                }
            }
            true
        }

        /// Let the retained upstream operation complete.
        pub(super) fn release_hold(&self) {
            let (lock, condition) = &*self.hold_release;
            *lock.lock().unwrap() = true;
            condition.notify_all();
        }

        /// Model the PR being merged by another identity while this gateway
        /// still holds a live reservation.
        pub(super) fn mark_merged_by_another_party(&self) {
            self.merged.store(true, Ordering::SeqCst);
        }
    }

    impl Drop for MergeMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    pub(super) const MOCK_REPOSITORY: &str = "/api/v1/repos/Rawholding/example";
    pub(super) const MOCK_HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn read_only_receipt_status(directory: &std::path::Path) -> Option<String> {
        let entry = std::fs::read_dir(directory).ok()?.flatten().find(|entry| {
            entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension == "json")
        })?;
        let bytes = std::fs::read(entry.path()).ok()?;
        let record: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        record["status"].as_str().map(str::to_string)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_merge_mock_request(
        stream: &mut std::net::TcpStream,
        response: MergeResponse,
        merged: &AtomicBool,
        merge_attempts: &AtomicUsize,
        receipt_dir: Option<&std::path::Path>,
        receipt_status: &Mutex<Option<String>>,
        hold_reached: &(Mutex<bool>, Condvar),
        hold_release: &(Mutex<bool>, Condvar),
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        if content_length > 0 {
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body)?;
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let path = parts
            .next()
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default();
        if method == "POST"
            && path.ends_with("/merge")
            && let Some(directory) = receipt_dir
            && let Some(status) = read_only_receipt_status(directory)
        {
            *receipt_status.lock().unwrap() = Some(status);
        }
        let (status, body) = merge_mock_response(
            method,
            path,
            response,
            merged,
            merge_attempts,
            hold_reached,
            hold_release,
        );
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        stream.flush()
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_mock_response(
        method: &str,
        path: &str,
        response: MergeResponse,
        merged: &AtomicBool,
        merge_attempts: &AtomicUsize,
        hold_reached: &(Mutex<bool>, Condvar),
        hold_release: &(Mutex<bool>, Condvar),
    ) -> (&'static str, String) {
        let pull_path = format!("{MOCK_REPOSITORY}/pulls/7");
        if method == "GET" && path == pull_path {
            let is_merged = merged.load(Ordering::Relaxed);
            let body = serde_json::json!({
                "number": 7,
                "title": "Approval refusal regression",
                "state": if is_merged { "closed" } else { "open" },
                "merged": is_merged,
                "merge_commit_sha": is_merged.then_some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                "url": "https://forgejo.invalid/Rawholding/example/pulls/7",
                "html_url": "https://forgejo.invalid/Rawholding/example/pulls/7",
                "head": {"ref": "feature", "sha": MOCK_HEAD_SHA},
                "base": {"ref": "main"}
            });
            return ("200 OK", body.to_string());
        }
        if method == "GET" && path.starts_with(&format!("{MOCK_REPOSITORY}/branches/")) {
            let name = path.rsplit('/').next().unwrap_or("main");
            return ("200 OK", serde_json::json!({"name": name}).to_string());
        }
        if method == "GET"
            && path.starts_with(&format!("{MOCK_REPOSITORY}/commits/"))
            && path.ends_with("/status")
        {
            return ("404 Not Found", "{}".to_string());
        }
        if method == "GET" && path == format!("{pull_path}/reviews") {
            return (
                "200 OK",
                serde_json::json!([{
                    "id": 1,
                    "state": "APPROVED",
                    "commit_id": MOCK_HEAD_SHA,
                    "dismissed": false,
                    "stale": false,
                    "official": true,
                    "user": {"login": "independent-reviewer"},
                    "submitted_at": "2026-11-20T18:00:00Z"
                }])
                .to_string(),
            );
        }
        if method == "GET" && path == format!("{pull_path}/commits") {
            let commits = if matches!(response, MergeResponse::Stale) {
                serde_json::json!([])
            } else {
                serde_json::json!([{"sha": MOCK_HEAD_SHA}])
            };
            return ("200 OK", commits.to_string());
        }
        if method == "GET" && path == format!("{pull_path}/files") {
            return ("200 OK", "[]".to_string());
        }
        if method == "POST" && path == format!("{pull_path}/merge") {
            let attempt = merge_attempts.fetch_add(1, Ordering::SeqCst);
            if matches!(response, MergeResponse::HoldMerge) {
                *(hold_reached.0.lock().unwrap()) = true;
                hold_reached.1.notify_all();
                let (lock, condition) = hold_release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = condition.wait(released).unwrap();
                }
                drop(released);
            }
            match response {
                MergeResponse::RefuseFirst if attempt == 0 => {
                    return (
                        "403 Forbidden",
                        serde_json::json!({
                            "message": "not allowed to merge [reason: Does not have enough approvals]"
                        })
                        .to_string(),
                    );
                }
                MergeResponse::RefuseEmptyFirst if attempt == 0 => {
                    return ("403 Forbidden", String::new());
                }
                MergeResponse::ErrorFirst if attempt == 0 => {
                    return ("502 Bad Gateway", String::new());
                }
                _ => {}
            }
            merged.store(true, Ordering::Relaxed);
            return (
                "200 OK",
                serde_json::json!({"merged": true, "message": "merged"}).to_string(),
            );
        }
        ("404 Not Found", "{}".to_string())
    }

    pub(super) fn merge_regression_state(
        mock: &MergeMock,
        approval_path: &std::path::Path,
    ) -> AppState {
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        state.forgejo = Some(
            ForgejoClient::with_timeouts(
                format!("http://{}", mock.address),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap(),
        );
        state.approval_store = Some(ApprovalStore::new(approval_path.to_path_buf(), 60));
        state
    }

    pub(super) fn latest_approval_status(path: &std::path::Path) -> String {
        let content = std::fs::read_to_string(path).unwrap();
        let last = content
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .unwrap();
        let record: serde_json::Value = serde_json::from_str(last).unwrap();
        record["status"].as_str().unwrap().to_string()
    }

    pub(super) async fn issue_merge_approval(state: AppState, body: &str) -> String {
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("approval-test".to_string()),
            scopes: BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]),
            preferred_username: Some("review-agent".to_string()),
        };
        let request = McpProbeRequest {
            operation: "create_approval".to_string(),
            requested_operation: Some("merge_pull_request".to_string()),
            target: Some("Rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(body.to_string()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let decision =
            policy_decision_for_request(&state.registry, &request, &approver.scopes).unwrap();
        let response =
            create_approval_response(Uuid::now_v7(), state, approver, request, decision).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    pub(super) async fn execute_merge_with_approval(
        state: AppState,
        approval_id: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        execute_merge_with_optional_approval(state, Some(approval_id), body).await
    }

    pub(super) async fn execute_merge_without_approval(
        state: AppState,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        execute_merge_with_optional_approval(state, None, body).await
    }

    async fn execute_merge_with_optional_approval(
        state: AppState,
        approval_id: Option<&str>,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let executor = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "merge-executor".to_string(),
            oauth_client: Some("merge-test".to_string()),
            scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
            preferred_username: Some("merge-executor".to_string()),
        };
        let request = McpProbeRequest {
            operation: "merge_pull_request".to_string(),
            requested_operation: None,
            target: Some("Rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(body.to_string()),
            approval_id: approval_id.map(str::to_string),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), state, executor, request).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload)
    }

    async fn governed_merge_approval(
        state: AppState,
        approver_subject: &str,
        approver_login: &str,
        target: &str,
        body: &str,
        takeover_reason: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let scopes = BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]);
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: approver_subject.to_string(),
            oauth_client: Some("approval-test".to_string()),
            scopes: scopes.clone(),
            preferred_username: Some(approver_login.to_string()),
        };
        let request = McpProbeRequest {
            operation: "create_approval".to_string(),
            requested_operation: Some("merge_pull_request".to_string()),
            target: Some(target.to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(body.to_string()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: takeover_reason.map(str::to_string),
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let decision = policy_decision_for_request(&state.registry, &request, &scopes).unwrap();
        let response =
            create_approval_response(Uuid::now_v7(), state, approver, request, decision).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload)
    }

    fn reservation_test_state(mock: &MergeMock) -> AppState {
        let approval_path =
            std::env::temp_dir().join(format!("merge-reservation-{}.jsonl", Uuid::now_v7()));
        let mut state = merge_regression_state(mock, &approval_path);
        state.require_merge_reservation = true;
        state
    }

    fn standing_merge_state(mock: &MergeMock) -> (AppState, std::path::PathBuf) {
        let approval_path =
            std::env::temp_dir().join(format!("merge-standing-{}.jsonl", Uuid::now_v7()));
        let mut state = merge_regression_state(mock, &approval_path);
        state.require_merge_reservation = true;
        state.standing_merge_approval = true;
        (state, approval_path)
    }

    fn last_approval_record(path: &std::path::Path) -> serde_json::Value {
        let content = std::fs::read_to_string(path).unwrap();
        let last = content
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .unwrap();
        serde_json::from_str(last).unwrap()
    }

    #[tokio::test]
    async fn standing_merge_approval_admits_one_independent_approval_without_a_separate_mint() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let (state, approval_path) = standing_merge_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);

        let started = std::time::Instant::now();
        let (status, payload) = execute_merge_without_approval(state.clone(), &body).await;
        let elapsed = started.elapsed();
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(payload["result"]["approval"]["basis"], "independent_review");
        assert_eq!(
            payload["result"]["approval"]["forgejo_login"],
            "independent-reviewer"
        );
        let checks = payload["result"]["approval"]["checks"].as_array().unwrap();
        let names = checks
            .iter()
            .map(|check| check["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(names.contains(&"exact_head"), "{names:?}");
        assert!(names.contains(&"independent_review"), "{names:?}");
        assert!(names.contains(&"required_checks"), "{names:?}");
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 1);

        let record = last_approval_record(&approval_path);
        assert_eq!(record["status"], "consumed");
        assert_eq!(record["basis"], "independent_review");
        assert_eq!(record["forgejo_login"], "independent-reviewer");
        assert_eq!(record["head"], MOCK_HEAD_SHA);
        assert_eq!(record["operation"], "merge_pull_request");
        println!(
            "standing merge: one call, mint+merge observed in {elapsed:?} (created_at_epoch={}, consumed_at_epoch={})",
            record["created_at_epoch"], record["consumed_at_epoch"]
        );
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn standing_merge_approval_retries_the_same_reservation_after_a_transient_failure() {
        let mock = MergeMock::spawn(MergeResponse::ErrorFirst);
        let (state, approval_path) = standing_merge_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);

        let (status, first) = execute_merge_without_approval(state.clone(), &body).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{first}");
        assert!(
            first["error"]
                .as_str()
                .unwrap()
                .contains("outcome is unknown"),
            "{first}"
        );
        assert_eq!(latest_approval_status(&approval_path), "attempted");

        let (status, second) = execute_merge_without_approval(state, &body).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(latest_approval_status(&approval_path), "consumed");
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn a_reservation_without_standing_approval_still_requires_an_explicit_mint() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let state = reservation_test_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);

        let (status, payload) = execute_merge_without_approval(state, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("approval_id is required"),
            "{payload}"
        );
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 0);
    }

    fn review(
        id: i64,
        login: &str,
        state: &str,
        head: &str,
        official: bool,
        dismissed: bool,
        stale: bool,
    ) -> crate::forgejo::PullRequestReviewSummary {
        crate::forgejo::PullRequestReviewSummary {
            resource_uri: format!("forgejo://pull/Rawholding/example/7/review/{id}"),
            id,
            commit_id: Some(head.to_string()),
            dismissed: Some(dismissed),
            stale: Some(stale),
            official: Some(official),
            state: Some(state.to_string()),
            body: None,
            user: Some(login.to_string()),
            submitted_at: None,
        }
    }

    #[test]
    fn independent_review_selects_an_approval_that_is_neither_author_nor_executor() {
        let reviews = vec![
            review(
                1,
                "pr-author",
                "APPROVED",
                MOCK_HEAD_SHA,
                true,
                false,
                false,
            ),
            review(
                2,
                "merge-executor",
                "APPROVED",
                MOCK_HEAD_SHA,
                true,
                false,
                false,
            ),
            review(
                3,
                "independent-reviewer",
                "APPROVED",
                MOCK_HEAD_SHA,
                true,
                false,
                false,
            ),
        ];
        assert_eq!(
            select_independent_review(
                &reviews,
                MOCK_HEAD_SHA,
                Some("pr-author"),
                Some("merge-executor")
            ),
            Ok(("independent-reviewer".to_string(), 3))
        );
    }

    #[test]
    fn independent_review_names_the_author_when_the_only_approval_is_authored() {
        let reviews = vec![review(
            1,
            "pr-author",
            "APPROVED",
            MOCK_HEAD_SHA,
            true,
            false,
            false,
        )];
        assert_eq!(
            select_independent_review(&reviews, MOCK_HEAD_SHA, Some("pr-author"), None),
            Err(IndependentReviewRefusal::AuthorOnly(
                "pr-author".to_string()
            ))
        );
    }

    #[test]
    fn independent_review_names_the_executor_when_it_approved_its_own_merge() {
        let reviews = vec![review(
            1,
            "merge-executor",
            "APPROVED",
            MOCK_HEAD_SHA,
            true,
            false,
            false,
        )];
        assert_eq!(
            select_independent_review(
                &reviews,
                MOCK_HEAD_SHA,
                Some("pr-author"),
                Some("merge-executor")
            ),
            Err(IndependentReviewRefusal::ExecutorOnly(
                "merge-executor".to_string()
            ))
        );
    }

    #[test]
    fn independent_review_names_the_old_head_when_the_approval_is_pinned_elsewhere() {
        let old_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let reviews = vec![review(
            9,
            "independent-reviewer",
            "APPROVED",
            old_head,
            true,
            false,
            false,
        )];
        assert_eq!(
            select_independent_review(&reviews, MOCK_HEAD_SHA, Some("pr-author"), None),
            Err(IndependentReviewRefusal::PinnedElsewhere {
                reviewer: "independent-reviewer".to_string(),
                commit_id: old_head.to_string(),
            })
        );
    }

    #[test]
    fn independent_review_ignores_dismissed_and_stale_approvals() {
        let reviews = vec![
            review(
                1,
                "reviewer-a",
                "APPROVED",
                MOCK_HEAD_SHA,
                true,
                true,
                false,
            ),
            review(
                2,
                "reviewer-b",
                "APPROVED",
                MOCK_HEAD_SHA,
                true,
                false,
                true,
            ),
            review(
                3,
                "reviewer-c",
                "REQUEST_CHANGES",
                MOCK_HEAD_SHA,
                true,
                false,
                false,
            ),
        ];
        assert_eq!(
            select_independent_review(&reviews, MOCK_HEAD_SHA, Some("pr-author"), None),
            Err(IndependentReviewRefusal::Missing)
        );
    }

    #[test]
    fn independent_review_requires_an_official_approval() {
        let reviews = vec![review(
            1,
            "reviewer-a",
            "APPROVED",
            MOCK_HEAD_SHA,
            false,
            false,
            false,
        )];
        assert_eq!(
            select_independent_review(&reviews, MOCK_HEAD_SHA, Some("pr-author"), None),
            Err(IndependentReviewRefusal::NotOfficial(
                "reviewer-a".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn governed_merge_approval_admits_one_reservation_and_names_the_second_owner() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let state = reservation_test_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);
        let (status, payload) = governed_merge_approval(
            state.clone(),
            TEST_SUBJECT,
            "review-agent",
            "Rawholding/example#7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let approval_one = payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let checks = payload["result"]["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 5);
        assert_eq!(checks[0]["name"], "pull_request_state");
        assert_eq!(checks[1]["name"], "exact_head");
        assert_eq!(checks[2]["name"], "independent_review");
        assert_eq!(checks[3]["name"], "required_checks");
        assert_eq!(checks[4]["name"], "reservation");

        let (status, payload) = governed_merge_approval(
            state.clone(),
            "approver-two",
            "approver-two",
            "Rawholding/example#7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("held by review-agent")
        );

        let (status, payload) = governed_merge_approval(
            state.clone(),
            "approver-two",
            "approver-two",
            "Rawholding/example#7",
            &body,
            Some("review-agent is unavailable"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let approval_two = payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            payload["result"]["takeover_of"].as_str().unwrap(),
            approval_one
        );

        let (status, payload) =
            execute_merge_with_approval(state.clone(), &approval_one, &body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("is not that reservation")
        );

        let (status, _) = execute_merge_with_approval(state.clone(), &approval_two, &body).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn governed_merge_approval_refuses_a_body_bound_to_another_head() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let state = reservation_test_state(&mock);
        let other_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let body = format!(r#"{{"head_commit_id":"{other_head}"}}"#);
        let (status, payload) = governed_merge_approval(
            state.clone(),
            TEST_SUBJECT,
            "review-agent",
            "Rawholding/example#7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(payload["error"].as_str().unwrap().contains("binds head"));
        assert!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .active_merge_record("rawholding/example#7", Some("Rawholding/example#7"))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_reservation_is_cleaned_when_another_party_merges_the_pull_request() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let state = reservation_test_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);
        let (status, payload) = governed_merge_approval(
            state.clone(),
            TEST_SUBJECT,
            "review-agent",
            "Rawholding/example#7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let approval_id = payload["result"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        mock.mark_merged_by_another_party();
        let (status, payload) =
            execute_merge_with_approval(state.clone(), &approval_id, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload["result"]["already_merged"], true);
        assert!(
            payload["result"]["cleaned_approval_ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id.as_str() == Some(approval_id.as_str()))
        );
        assert!(
            state
                .approval_store
                .as_ref()
                .unwrap()
                .active_merge_record("rawholding/example#7", Some("Rawholding/example#7"))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_refused_merge_does_not_consume_the_approval_and_the_same_record_merges() {
        let mock = MergeMock::spawn(MergeResponse::RefuseFirst);
        let approval_path =
            std::env::temp_dir().join(format!("merge-refusal-{}.jsonl", Uuid::now_v7()));
        let state = merge_regression_state(&mock, &approval_path);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}","method":"merge"}}"#);
        let approval_id = issue_merge_approval(state.clone(), &body).await;

        let (status, refusal) =
            execute_merge_with_approval(state.clone(), &approval_id, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let message = refusal["error"].as_str().unwrap();
        assert!(message.contains("not allowed to merge"), "{message}");
        assert!(message.contains("not consumed"), "{message}");
        assert_eq!(latest_approval_status(&approval_path), "approved");

        let (status, merged) =
            execute_merge_with_approval(state.clone(), &approval_id, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(merged["result"]["approval"]["approval_id"], approval_id);
        assert_eq!(latest_approval_status(&approval_path), "consumed");

        let (status, replay) = execute_merge_with_approval(state, &approval_id, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            replay["error"]
                .as_str()
                .unwrap()
                .contains("already been consumed"),
            "{replay}"
        );
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(&approval_path);
    }

    /// Without the reservation flag `create_approval` keeps the pre-reservation
    /// flow: every request mints a legacy record that declares no reservation,
    /// so a duplicate confirmation yields two independently usable records. The
    /// consume path used to require the presented record to be the newest one
    /// and refused the earlier record as "expired or was taken over", which made
    /// a duplicate mint wedge every later merge that presented it.
    #[tokio::test]
    async fn flag_off_merge_accepts_an_older_duplicate_approval_record() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let approval_path =
            std::env::temp_dir().join(format!("merge-flag-off-{}.jsonl", Uuid::now_v7()));
        let state = merge_regression_state(&mock, &approval_path);
        assert!(!state.require_merge_reservation);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}","method":"merge"}}"#);

        let earlier = issue_merge_approval(state.clone(), &body).await;
        // A distinct creation second makes the later record strictly newest, so
        // the earlier record is the one the reservation check used to refuse.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let later = issue_merge_approval(state.clone(), &body).await;
        assert_ne!(earlier, later);

        let (status, merged) = execute_merge_with_approval(state.clone(), &earlier, &body).await;
        assert_eq!(status, StatusCode::OK, "{merged}");
        assert_eq!(merged["result"]["approval"]["approval_id"], earlier);
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(latest_approval_status(&approval_path), "consumed");
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn an_already_merged_pull_request_does_not_consume_the_approval() {
        let mock = MergeMock::spawn(MergeResponse::AlreadyMerged);
        let approval_path =
            std::env::temp_dir().join(format!("merge-already-{}.jsonl", Uuid::now_v7()));
        let state = merge_regression_state(&mock, &approval_path);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}","method":"merge"}}"#);
        let approval_id = issue_merge_approval(state.clone(), &body).await;

        let (status, response) = execute_merge_with_approval(state, &approval_id, &body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let message = response["error"].as_str().unwrap();
        assert!(message.contains("already merged"), "{message}");
        assert!(message.contains("not consumed"), "{message}");
        assert_eq!(latest_approval_status(&approval_path), "approved");
        assert_eq!(mock.merge_attempts.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn an_empty_merge_error_is_resolved_from_the_pull_request_state() {
        let mock = MergeMock::spawn(MergeResponse::RefuseEmptyFirst);
        let approval_path =
            std::env::temp_dir().join(format!("merge-empty-{}.jsonl", Uuid::now_v7()));
        let state = merge_regression_state(&mock, &approval_path);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}","method":"merge"}}"#);
        let approval_id = issue_merge_approval(state.clone(), &body).await;

        let (status, response) = execute_merge_with_approval(state, &approval_id, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let message = response["error"].as_str().unwrap();
        assert!(message.contains("empty message"), "{message}");
        assert!(message.contains("still open and not merged"), "{message}");
        assert!(message.contains("not consumed"), "{message}");
        assert_eq!(latest_approval_status(&approval_path), "approved");
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn an_uncertain_merge_outcome_allows_exactly_one_retry_on_the_same_record() {
        let mock = MergeMock::spawn(MergeResponse::ErrorFirst);
        let approval_path =
            std::env::temp_dir().join(format!("merge-unknown-{}.jsonl", Uuid::now_v7()));
        let state = merge_regression_state(&mock, &approval_path);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}","method":"merge"}}"#);
        let approval_id = issue_merge_approval(state.clone(), &body).await;

        let (status, unknown) =
            execute_merge_with_approval(state.clone(), &approval_id, &body).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let message = unknown["error"].as_str().unwrap();
        assert!(message.contains("outcome is unknown"), "{message}");
        assert_eq!(latest_approval_status(&approval_path), "attempted");

        let (status, merged) = execute_merge_with_approval(state, &approval_id, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(merged["result"]["approval"]["approval_id"], approval_id);
        assert_eq!(latest_approval_status(&approval_path), "consumed");
    }

    #[tokio::test]
    async fn equivalent_target_spellings_share_one_reservation() {
        let mock = MergeMock::spawn(MergeResponse::Success);
        let state = reservation_test_state(&mock);
        let body = format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#);
        let (status, _) = governed_merge_approval(
            state.clone(),
            TEST_SUBJECT,
            "review-agent",
            "Rawholding/example#7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, payload) = governed_merge_approval(
            state.clone(),
            "approver-two",
            "approver-two",
            "Rawholding/example#pull/7",
            &body,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("held by review-agent")
        );
    }

    fn required_checks_summary(contexts: &[&str]) -> crate::forgejo::RequiredChecksSummary {
        crate::forgejo::RequiredChecksSummary {
            resource_uri: "forgejo://required-checks/Rawholding/example/main".to_string(),
            repository_uri: "forgejo://repository/Rawholding/example".to_string(),
            branch: "main".to_string(),
            protected: Some(true),
            enable_status_check: Some(true),
            required_contexts: contexts.iter().map(|context| context.to_string()).collect(),
            required_contexts_truncated: false,
        }
    }

    fn checks_summary(
        statuses: &[(&str, &str)],
        statuses_truncated: bool,
    ) -> crate::forgejo::PullRequestChecksSummary {
        crate::forgejo::PullRequestChecksSummary {
            resource_uri: "forgejo://pull/Rawholding/example/7".to_string(),
            pull_request_uri: "forgejo://pull/Rawholding/example/7".to_string(),
            number: 7,
            head_sha: MOCK_HEAD_SHA.to_string(),
            combined_state: Some("success".to_string()),
            total_status_count: statuses.len(),
            returned_status_count: statuses.len(),
            statuses_truncated,
            statuses: statuses
                .iter()
                .map(
                    |(context, status)| crate::forgejo::PullRequestCheckSummary {
                        context: Some(context.to_string()),
                        status: Some(status.to_string()),
                        target_url: None,
                        url: None,
                        description: None,
                        run_number: None,
                        run_id: None,
                        log_unavailable: false,
                    },
                )
                .collect(),
        }
    }

    #[test]
    fn required_check_admission_treats_skipped_as_non_blocking() {
        let required = required_checks_summary(&["ci / validate", "ci / push-only"]);
        let checks = checks_summary(
            &[("ci / validate", "success"), ("ci / push-only", "skipped")],
            false,
        );
        assert!(
            crate::required_check_admission_refusal(&checks, &required, MOCK_HEAD_SHA).is_none()
        );
    }

    #[test]
    fn required_check_admission_names_failed_and_missing_contexts() {
        let required = required_checks_summary(&["ci / validate", "ci / missing"]);
        let checks = checks_summary(&[("ci / validate", "failure")], false);
        let refusal =
            crate::required_check_admission_refusal(&checks, &required, MOCK_HEAD_SHA).unwrap();
        assert!(
            refusal.contains("context=ci / validate status=failure"),
            "{refusal}"
        );
        assert!(
            refusal.contains("context=ci / missing status=missing"),
            "{refusal}"
        );
    }

    #[test]
    fn required_check_admission_refuses_a_truncated_status_list() {
        let required = required_checks_summary(&["ci / validate"]);
        let checks = checks_summary(&[("ci / validate", "success")], true);
        let refusal =
            crate::required_check_admission_refusal(&checks, &required, MOCK_HEAD_SHA).unwrap();
        assert!(refusal.contains("truncated"), "{refusal}");
    }
    fn milestone_state(fixture: &IssueStateForgejo) -> (AppState, std::path::PathBuf) {
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(fixture.client());
        let approval_path =
            std::env::temp_dir().join(format!("approval-milestone-{}.jsonl", Uuid::now_v7()));
        state.approval_store = Some(ApprovalStore::new(approval_path.clone(), 60));
        (state, approval_path)
    }

    fn milestone_principal() -> Principal {
        Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: TEST_SUBJECT.to_string(),
            oauth_client: Some("milestone-test".to_string()),
            scopes: BTreeSet::from(["forgejo:issue:write".to_string()]),
            preferred_username: Some("review-agent".to_string()),
        }
    }

    fn milestone_request(
        operation: &str,
        target: &str,
        body: &str,
        approval_id: Option<&str>,
        dry_run: bool,
    ) -> McpProbeRequest {
        McpProbeRequest {
            operation: operation.to_string(),
            requested_operation: None,
            target: Some(target.to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(body.to_string()),
            approval_id: approval_id.map(str::to_string),
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run,
            unknown_fields: Default::default(),
        }
    }

    fn grant_milestone_approval(state: &AppState, request: &McpProbeRequest) -> String {
        let approver = Principal {
            issuer: TEST_ISSUER.to_string(),
            subject: "approver-two".to_string(),
            oauth_client: Some("milestone-test".to_string()),
            scopes: BTreeSet::from(["forgejo:approval:grant".to_string()]),
            preferred_username: Some("approver-two".to_string()),
        };
        let mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&approver)
            .unwrap()
            .clone();
        state
            .approval_store
            .as_ref()
            .unwrap()
            .create(&request.operation, request, &approver, &mapping)
            .unwrap()
            .approval_id
            .to_string()
    }

    fn milestone_fixture(
        id: i64,
        title: &str,
        state: &str,
        due_on: Option<&str>,
        open: u64,
        closed: u64,
        updated_at: &str,
    ) -> String {
        serde_json::json!({
            "id": id,
            "title": title,
            "description": "",
            "state": state,
            "open_issues": open,
            "closed_issues": closed,
            "due_on": due_on,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": updated_at,
            "closed_at": null,
        })
        .to_string()
    }

    fn milestone_issue_fixture(milestone: Option<(i64, &str)>, state: &str, title: &str) -> String {
        serde_json::json!({
            "number": 44,
            "title": title,
            "state": state,
            "html_url": "https://forgejo.example/rawholding/example/issues/44",
            "comments": 0,
            "created_at": "2026-11-01T09:00:00Z",
            "updated_at": "2026-11-10T09:00:00Z",
            "labels": [{"name": "bug"}],
            "assignees": [{"login": "sa1"}],
            "milestone": milestone.map(|(id, title)| serde_json::json!({
                "id": id,
                "title": title,
                "open_issues": 0,
                "closed_issues": 0,
            })),
        })
        .to_string()
    }

    async fn call_milestone_operation(
        state: AppState,
        request: McpProbeRequest,
    ) -> (StatusCode, serde_json::Value) {
        let response = execute_mcp_operation_for_principal(
            Uuid::now_v7(),
            state,
            milestone_principal(),
            request,
        )
        .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
        (status, payload)
    }

    #[tokio::test]
    async fn create_repository_milestone_is_additive_and_verifies_readback() {
        let fixture = IssueStateForgejo::start(vec![(
            "201 Created",
            milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-27T10:00:00Z"),
        )]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "create_repository_milestone",
                "rawholding/example",
                r#"{"title":"Ship","state":"open"}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(
            payload["result"]["milestone"]["resource_uri"],
            "forgejo://milestone/rawholding/example/12"
        );
        assert_eq!(payload["result"]["readback_verified"], true);
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("POST "));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn create_repository_milestone_reports_transport_failure_as_uncertain() {
        let fixture = IssueStateForgejo::start(vec![]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "create_repository_milestone",
                "rawholding/example",
                r#"{"title":"Ship"}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
        assert_eq!(payload["outcome"], "uncertain");
        assert_eq!(payload["operation"], "create_repository_milestone");
        assert!(
            payload["receipt"]["reconcile_with"]
                .as_str()
                .unwrap()
                .contains("milestones")
        );
        fixture.finish();
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_repository_milestone_requires_approval_and_patches_only_supplied_fields() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", "[]".to_string()),
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", "[]".to_string()),
            (
                "200 OK",
                milestone_fixture(12, "Ship more", "open", None, 0, 0, "2026-11-27T11:00:00Z"),
            ),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let mut request = milestone_request(
            "update_repository_milestone",
            "rawholding/example@milestone/12",
            r#"{"title":"Ship more","expected_updated_at":"2026-11-10T09:00:00Z"}"#,
            None,
            false,
        );
        let (status, payload) = call_milestone_operation(state.clone(), request.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        let approval_id = grant_milestone_approval(&state, &request);
        request.approval_id = Some(approval_id);
        let (status, payload) = call_milestone_operation(state.clone(), request).await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(payload["result"]["update"]["changed_fields"][0], "title");
        assert_eq!(payload["result"]["update"]["concurrency"], "conditional");
        let requests = fixture.finish();
        assert_eq!(requests.len(), 5);
        assert!(requests[0].0.contains("/milestones/12"));
        assert!(requests[1].0.contains("/milestones?"));
        assert!(requests[2].0.contains("/milestones/12"));
        assert!(requests[3].0.contains("/milestones?"));
        assert!(requests[4].0.starts_with("PATCH "));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[4].1).unwrap(),
            serde_json::json!({"title": "Ship more"})
        );
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_repository_milestone_stale_precondition_writes_nothing() {
        let fixture = IssueStateForgejo::start(vec![(
            "200 OK",
            milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
        )]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "update_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"title":"New","expected_updated_at":"2026-11-09T00:00:00Z"}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{payload}");
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("precondition failed")
        );
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("GET "));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn delete_repository_milestone_refuses_linked_issues_without_force() {
        let fixture = IssueStateForgejo::start(vec![(
            "200 OK",
            milestone_fixture(12, "Ship", "open", None, 2, 1, "2026-11-10T09:00:00Z"),
        )]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "delete_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"force":false}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{payload}");
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("3 linked issue(s)")
        );
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("GET "));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn delete_repository_milestone_refuses_unknown_in_use_counts() {
        let fixture = IssueStateForgejo::start(vec![(
            "200 OK",
            r#"{"id":12,"title":"Ship","description":"","state":"open","due_on":null,"created_at":"2026-11-01T09:00:00Z","updated_at":"2026-11-10T09:00:00Z","closed_at":null}"#.to_string(),
        )]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "delete_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"force":true}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
        assert!(payload["error"].as_str().unwrap().contains("in-use counts"));
        let requests = fixture.finish();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("GET "));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_repository_milestone_refuses_a_numeric_name_collision() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(7, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", r#"[{"id":9,"title":"7"}]"#.to_string()),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "update_repository_milestone",
                "rawholding/example@milestone/7",
                r#"{"title":"New"}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{payload}");
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("titled exactly")
        );
        let requests = fixture.finish();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].0.contains("/milestones?"));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn delete_repository_milestone_refuses_a_numeric_name_collision() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(7, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", r#"[{"id":9,"title":"7"}]"#.to_string()),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "delete_repository_milestone",
                "rawholding/example@milestone/7",
                r#"{"force":false}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{payload}");
        assert!(
            payload["error"]
                .as_str()
                .unwrap()
                .contains("titled exactly")
        );
        let requests = fixture.finish();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].0.contains("/milestones?"));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_repository_milestone_deadline_clear_is_422() {
        let fixture = IssueStateForgejo::start(vec![]);
        let (state, approval_path) = milestone_state(&fixture);
        for body in [
            r#"{"due_on":null}"#,
            r#"{"clear_due_on":true}"#,
            r#"{"due_on":"0001-01-01T00:00:00Z"}"#,
        ] {
            let (status, payload) = call_milestone_operation(
                state.clone(),
                milestone_request(
                    "update_repository_milestone",
                    "rawholding/example@milestone/7",
                    body,
                    None,
                    false,
                ),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {payload}"
            );
            assert!(payload["error"].as_str().unwrap().contains("unsupported"));
        }
        fixture.finish();
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn create_repository_milestone_5xx_is_uncertain() {
        let fixture = IssueStateForgejo::start(vec![(
            "500 Internal Server Error",
            r#"{"message":"upstream failed"}"#.to_string(),
        )]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "create_repository_milestone",
                "rawholding/example",
                r#"{"title":"Ship"}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
        assert_eq!(payload["outcome"], "uncertain");
        assert_eq!(fixture.finish().len(), 1);
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn delete_repository_milestone_without_approval_is_denied() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", "[]".to_string()),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "delete_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"force":false}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
        let requests = fixture.finish();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|(line, _)| line.starts_with("GET ")));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn milestone_dry_runs_do_not_call_forgejo() {
        let fixture = IssueStateForgejo::start(vec![]);
        let (state, approval_path) = milestone_state(&fixture);
        for (operation, target, body) in [
            (
                "update_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"title":"New"}"#,
            ),
            (
                "delete_repository_milestone",
                "rawholding/example@milestone/12",
                r#"{"force":true}"#,
            ),
            (
                "update_issue_milestone",
                "rawholding/example#44",
                r#"{"milestone":12}"#,
            ),
        ] {
            let (status, payload) = call_milestone_operation(
                state.clone(),
                milestone_request(operation, target, body, None, true),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{operation}: {payload}");
            assert_eq!(payload["result"]["dry_run"], true, "{operation}");
        }
        fixture.finish();
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn forced_delete_reports_detached_issues_and_requires_404_readback() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 2, 1, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", "[]".to_string()),
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 2, 1, "2026-11-10T09:00:00Z"),
            ),
            ("204 No Content", String::new()),
            ("404 Not Found", String::new()),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let mut request = milestone_request(
            "delete_repository_milestone",
            "rawholding/example@milestone/12",
            r#"{"force":true}"#,
            None,
            false,
        );
        let approval_id = grant_milestone_approval(&state, &request);
        request.approval_id = Some(approval_id);
        let (status, payload) = call_milestone_operation(state.clone(), request).await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(payload["result"]["delete"]["detached_issues"], 3);
        assert_eq!(payload["result"]["delete"]["forced"], true);
        let requests = fixture.finish();
        assert_eq!(requests.len(), 5);
        assert!(requests[1].0.contains("/milestones?"));
        assert!(requests[2].0.contains("/milestones/12"));
        assert!(requests[3].0.starts_with("DELETE "));
        assert!(requests[4].0.starts_with("GET "));
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_issue_milestone_changes_only_the_milestone_field() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", milestone_issue_fixture(None, "open", "Task")),
            (
                "200 OK",
                milestone_issue_fixture(Some((12, "Ship")), "open", "Task"),
            ),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let mut request = milestone_request(
            "update_issue_milestone",
            "rawholding/example#44",
            r#"{"milestone":12}"#,
            None,
            false,
        );
        let approval_id = grant_milestone_approval(&state, &request);
        request.approval_id = Some(approval_id);
        let (status, payload) = call_milestone_operation(state.clone(), request).await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(
            payload["result"]["milestone_change"]["issue"]["milestone"]["id"],
            12
        );
        assert_eq!(payload["result"]["milestone_change"]["changed"], true);
        let requests = fixture.finish();
        assert_eq!(requests.len(), 3);
        assert!(requests[0].0.contains("/milestones/12"));
        assert!(requests[1].0.ends_with("/issues/44 HTTP/1.1"));
        assert!(requests[2].0.starts_with("PATCH "));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&requests[2].1).unwrap(),
            serde_json::json!({"milestone":12})
        );
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_issue_milestone_detects_an_unrelated_field_change() {
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", milestone_issue_fixture(None, "open", "Task")),
            (
                "200 OK",
                milestone_issue_fixture(Some((12, "Ship")), "closed", "Task"),
            ),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let mut request = milestone_request(
            "update_issue_milestone",
            "rawholding/example#44",
            r#"{"milestone":12}"#,
            None,
            false,
        );
        let approval_id = grant_milestone_approval(&state, &request);
        request.approval_id = Some(approval_id);
        let (status, payload) = call_milestone_operation(state.clone(), request).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
        assert!(payload["error"].as_str().unwrap().contains("state"));
        assert_eq!(fixture.finish().len(), 3);
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn update_issue_milestone_refuses_a_pull_request_target() {
        let mut pull = serde_json::from_str::<serde_json::Value>(&milestone_issue_fixture(
            None, "open", "Task",
        ))
        .unwrap();
        pull["pull_request"] = serde_json::json!({"merged": false});
        let fixture = IssueStateForgejo::start(vec![
            (
                "200 OK",
                milestone_fixture(12, "Ship", "open", None, 0, 0, "2026-11-10T09:00:00Z"),
            ),
            ("200 OK", pull.to_string()),
        ]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "update_issue_milestone",
                "rawholding/example#44",
                r#"{"milestone":12}"#,
                None,
                false,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert!(payload["error"].as_str().unwrap().contains("pull request"));
        assert_eq!(fixture.finish().len(), 2);
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn milestone_operations_reject_unsupported_extra_fields_before_any_call() {
        let fixture = IssueStateForgejo::start(vec![]);
        let (state, approval_path) = milestone_state(&fixture);
        let mut request = milestone_request(
            "create_repository_milestone",
            "rawholding/example",
            r#"{"title":"Ship"}"#,
            None,
            false,
        );
        request.query = Some("state=all".to_string());
        let (status, payload) = call_milestone_operation(state.clone(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        fixture.finish();
        let _ = std::fs::remove_file(&approval_path);
    }

    #[tokio::test]
    async fn create_repository_milestone_dry_run_never_calls_forgejo() {
        let fixture = IssueStateForgejo::start(vec![]);
        let (state, approval_path) = milestone_state(&fixture);
        let (status, payload) = call_milestone_operation(
            state.clone(),
            milestone_request(
                "create_repository_milestone",
                "rawholding/example",
                r#"{"title":"Ship"}"#,
                None,
                true,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        assert_eq!(payload["result"]["dry_run"], true);
        assert_eq!(payload["result"]["would_execute"], false);
        fixture.finish();
        let _ = std::fs::remove_file(&approval_path);
    }
}
