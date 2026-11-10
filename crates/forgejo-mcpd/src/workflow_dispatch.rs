// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exact-revision workflow dispatch. A possibly submitted POST is never retried here.

use super::{
    ForgejoClient, RepositoryTarget, canonical_action_head, percent_encode_path_segment,
    valid_branch_name,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDispatchRequest {
    pub workflow: String,
    pub r#ref: String,
    pub expected_head_sha: String,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
}

impl WorkflowDispatchRequest {
    pub fn from_body(body: Option<&str>) -> Result<Self, WorkflowDispatchError> {
        let body = body.ok_or(WorkflowDispatchError::InvalidRequest)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(WorkflowDispatchError::InvalidRequest);
        }
        let mut request: Self =
            serde_json::from_str(body).map_err(|_| WorkflowDispatchError::InvalidRequest)?;
        request.expected_head_sha = canonical_action_head(&request.expected_head_sha)
            .ok_or(WorkflowDispatchError::InvalidRequest)?;
        let workflow = &request.workflow;
        if workflow.is_empty()
            || workflow.len() > 255
            || !(workflow.ends_with(".yml") || workflow.ends_with(".yaml"))
            || workflow.starts_with('.')
            || !workflow
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            || !valid_branch_name(&request.r#ref)
            || request.inputs.len() > 10
            || request.inputs.iter().any(|(key, value)| {
                key.is_empty()
                    || key.len() > 100
                    || !key
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                    || value.len() > 4096
                    || value.chars().any(|c| c == '\0')
            })
        {
            return Err(WorkflowDispatchError::InvalidRequest);
        }
        Ok(request)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WorkflowDispatchError {
    #[error("invalid bounded workflow dispatch request")]
    InvalidRequest,
    #[error(
        "workflow dispatch source ref no longer matches expected_head_sha; no dispatch submitted"
    )]
    StaleRevision,
    #[error("workflow dispatch preflight timed out; no dispatch submitted")]
    PreflightTimeout,
    #[error("workflow dispatch preflight failed; no dispatch submitted")]
    Preflight { status: Option<u16> },
    #[error("Forgejo rejected workflow dispatch")]
    Rejected { status: u16 },
}

impl WorkflowDispatchError {
    pub fn upstream_status(&self) -> Option<u16> {
        match self {
            Self::Preflight { status } => *status,
            Self::Rejected { status } => Some(*status),
            _ => None,
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowDispatchOutcome {
    Accepted,
    Unknown,
}

/// An accepted dispatch is an enqueue receipt, never a claim that CI passed.
#[derive(Debug, Serialize)]
pub struct WorkflowDispatchSummary {
    pub resource_uri: String,
    pub workflow: String,
    pub source_ref: String,
    pub commit_sha: String,
    pub outcome: WorkflowDispatchOutcome,
    pub run_id: Option<u64>,
    pub run_number: Option<u64>,
    pub run_identity_verified: bool,
    /// Dispatch is not idempotent, including after an unidentifiable acceptance.
    pub retry_safe: bool,
    pub reason: &'static str,
}

#[derive(Deserialize)]
struct Commit {
    sha: String,
}

#[derive(Deserialize)]
struct CreatedRun {
    id: u64,
    run_number: u64,
}

#[derive(Deserialize)]
struct Run {
    id: u64,
    commit_sha: String,
    repository: RunRepository,
}

#[derive(Deserialize)]
struct RunRepository {
    full_name: String,
}

async fn bounded_bytes(mut response: reqwest::Response) -> Option<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

impl ForgejoClient {
    pub async fn dispatch_workflow(
        &self,
        token: &str,
        target: &RepositoryTarget,
        request: &WorkflowDispatchRequest,
    ) -> Result<(WorkflowDispatchSummary, Option<u16>), WorkflowDispatchError> {
        let repository = format!("{}/{}", target.owner, target.repo);
        let base = format!("{}/api/v1/repos/{repository}", self.base_url);
        let mut summary = WorkflowDispatchSummary {
            resource_uri: format!("forgejo://repository/{repository}"),
            workflow: request.workflow.clone(),
            source_ref: request.r#ref.clone(),
            commit_sha: request.expected_head_sha.clone(),
            outcome: WorkflowDispatchOutcome::Unknown,
            run_id: None,
            run_number: None,
            run_identity_verified: false,
            retry_safe: false,
            reason: "dispatch outcome unknown; reconcile exact-revision run metadata before another dispatch",
        };
        let mut submitted = false;
        let mut upstream_status = None;
        let result = tokio::time::timeout(self.request_timeout, async {
            let response = self.artifact_http
                .get(format!("{base}/git/commits/{}", percent_encode_path_segment(&request.r#ref)))
                .query(&[("stat", false), ("verification", false), ("files", false)])
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send().await.map_err(|error| if error.is_timeout() {
                    WorkflowDispatchError::PreflightTimeout
                } else {
                    WorkflowDispatchError::Preflight { status: None }
                })?;
            if !response.status().is_success() {
                return Err(WorkflowDispatchError::Preflight { status: Some(response.status().as_u16()) });
            }
            let bytes = bounded_bytes(response).await
                .ok_or(WorkflowDispatchError::Preflight { status: None })?;
            let commit: Commit = serde_json::from_slice(&bytes)
                .map_err(|_| WorkflowDispatchError::Preflight { status: None })?;
            if canonical_action_head(&commit.sha).as_ref() != Some(&request.expected_head_sha) {
                return Err(WorkflowDispatchError::StaleRevision);
            }
            // The suffix cannot name a Git ref, including one whose name shadows a full SHA.
            let immutable_ref = format!("{}^{{commit}}", request.expected_head_sha);
            submitted = true;
            let response = match self.artifact_http
                .post(format!("{base}/actions/workflows/{}/dispatches", percent_encode_path_segment(&request.workflow)))
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(&serde_json::json!({"ref": immutable_ref, "inputs": request.inputs, "return_run_info": true}))
                .send().await {
                    Ok(response) => response,
                    Err(_) => return Ok(()),
                };
            let status = response.status();
            upstream_status = Some(status.as_u16());
            if status.is_client_error() {
                return Err(WorkflowDispatchError::Rejected { status: status.as_u16() });
            }
            if status == reqwest::StatusCode::NO_CONTENT {
                summary.outcome = WorkflowDispatchOutcome::Accepted;
                summary.reason = "Forgejo accepted the immutable revision; no run identity returned";
                return Ok(());
            }
            if status != reqwest::StatusCode::CREATED {
                return Ok(());
            }
            let Some(bytes) = bounded_bytes(response).await else { return Ok(()) };
            let Ok(created) = serde_json::from_slice::<CreatedRun>(&bytes) else { return Ok(()) };
            if created.id == 0 || created.run_number == 0 { return Ok(()) }
            summary.run_id = Some(created.id);
            summary.run_number = Some(created.run_number);
            let Ok(response) = self.artifact_http.get(format!("{base}/actions/runs/{}", created.id))
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send().await else { return Ok(()) };
            if !response.status().is_success() { return Ok(()) }
            let Some(bytes) = bounded_bytes(response).await else { return Ok(()) };
            let Ok(run) = serde_json::from_slice::<Run>(&bytes) else { return Ok(()) };
            if run.id != created.id
                || !run.repository.full_name.eq_ignore_ascii_case(&repository)
                || canonical_action_head(&run.commit_sha).as_ref() != Some(&request.expected_head_sha)
            { return Ok(()) }
            summary.outcome = WorkflowDispatchOutcome::Accepted;
            summary.run_identity_verified = true;
            summary.resource_uri = format!("forgejo://action-run/{repository}/{}", created.id);
            summary.reason = "Forgejo accepted dispatch; exact repository and revision verified on returned run";
            Ok(())
        }).await;
        match result {
            Ok(Err(error)) => Err(error),
            Err(_) if !submitted => Err(WorkflowDispatchError::PreflightTimeout),
            // A timeout after POST issuance cannot establish whether Forgejo enqueued the run.
            _ => Ok((summary, upstream_status)),
        }
    }
}

#[cfg(test)]
#[path = "workflow_dispatch_tests.rs"]
mod tests;
