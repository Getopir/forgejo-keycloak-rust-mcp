// SPDX-License-Identifier: AGPL-3.0-or-later

//! One same-event rerun after bounded exact-run proof. A possibly submitted POST is never replayed.

use super::{
    ActionLogError, ActionLogLimits, ForgejoClient, NumberedTarget, canonical_action_head,
    supports_action_rerun,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminalRunStatus {
    Success,
    Failure,
    Cancelled,
    Skipped,
}

impl TerminalRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
        }
    }
    fn from_upstream(status: Option<&str>) -> Option<Self> {
        match status {
            Some("success") => Some(Self::Success),
            Some("failure") => Some(Self::Failure),
            Some("cancelled") => Some(Self::Cancelled),
            Some("skipped") => Some(Self::Skipped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRerunRequest {
    pub expected_head_sha: String,
    /// Maximum real job attempt observed through list_action_run_jobs; RunDTO has no attempt.
    pub expected_attempt: u64,
    pub expected_status: TerminalRunStatus,
}

impl ActionRerunRequest {
    pub fn from_body(body: Option<&str>, max_bytes: usize) -> Result<Self, ActionRerunError> {
        let body = body.ok_or(ActionRerunError::InvalidRequest)?;
        if body.len() > max_bytes {
            return Err(ActionRerunError::InvalidRequest);
        }
        let mut request: Self =
            serde_json::from_str(body).map_err(|_| ActionRerunError::InvalidRequest)?;
        request.expected_head_sha = canonical_action_head(&request.expected_head_sha)
            .ok_or(ActionRerunError::InvalidRequest)?;
        if request.expected_attempt == 0 {
            return Err(ActionRerunError::InvalidRequest);
        }
        Ok(request)
    }
}

/// Failed-PR job retries authorize the upstream whole-run artifact reset explicitly.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionJobRerunRequest {
    pub expected_head_sha: String,
    /// The selected job's real attempt, rather than the maximum attempt of the run.
    pub expected_attempt: u64,
    pub job_id: u64,
    pub allow_run_artifact_reset: bool,
}

impl ActionJobRerunRequest {
    pub(crate) fn run_request(&self) -> ActionRerunRequest {
        ActionRerunRequest {
            expected_head_sha: self.expected_head_sha.clone(),
            expected_attempt: self.expected_attempt,
            expected_status: TerminalRunStatus::Failure,
        }
    }
    pub fn from_body(body: Option<&str>, max_bytes: usize) -> Result<Self, ActionRerunError> {
        let body = body.ok_or(ActionRerunError::InvalidRequest)?;
        if body.len() > max_bytes {
            return Err(ActionRerunError::InvalidRequest);
        }
        let mut request: Self =
            serde_json::from_str(body).map_err(|_| ActionRerunError::InvalidRequest)?;
        request.expected_head_sha = canonical_action_head(&request.expected_head_sha)
            .ok_or(ActionRerunError::InvalidRequest)?;
        if request.job_id == 0 || request.expected_attempt == 0 || !request.allow_run_artifact_reset
        {
            return Err(ActionRerunError::InvalidRequest);
        }
        Ok(request)
    }
}

#[derive(Clone, Copy)]
enum RerunSelection {
    Run,
    FailedJob(u64),
}

/// Gate entries retain only locks held or awaited by current calls.
#[derive(Debug, Default)]
pub(super) struct ActionRerunGates {
    locks: std::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
}

impl ActionRerunGates {
    fn for_run(
        &self,
        key: String,
    ) -> Result<std::sync::Arc<tokio::sync::Mutex<()>>, ActionRerunError> {
        let mut locks = self
            .locks
            .lock()
            .map_err(|_| ActionRerunError::InvalidResponse)?;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
            return Ok(lock);
        }
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key, std::sync::Arc::downgrade(&lock));
        Ok(lock)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ActionRerunError {
    #[error("invalid bounded action rerun request")]
    InvalidRequest,
    #[error("Actions run identity, terminal state or real job attempt changed; no rerun submitted")]
    StaleIdentity,
    #[error("Actions run or jobs are not terminal; no rerun submitted")]
    Nonterminal,
    #[error("Actions rerun proof or receipt exceeds configured bounds; no rerun submitted")]
    TooLarge,
    #[error("Actions rerun preflight timed out; no rerun submitted")]
    PreflightTimeout,
    #[error("Actions rerun proof is missing or invalid; no rerun submitted")]
    InvalidResponse,
    #[error(
        "action rerun requires reviewed stable Forgejo 17.0.1 or a later 17.0.x patch; no rerun submitted"
    )]
    UnsupportedServer,
    #[error("Actions rerun preflight upstream request failed; no rerun submitted")]
    Preflight { status: Option<u16> },
    #[error("Forgejo rejected the action rerun")]
    Rejected { status: u16 },
}

impl ActionRerunError {
    pub fn upstream_status(&self) -> Option<u16> {
        match self {
            Self::Preflight { status } => *status,
            Self::Rejected { status } => Some(*status),
            _ => None,
        }
    }
}

impl From<ActionLogError> for ActionRerunError {
    fn from(error: ActionLogError) -> Self {
        match error {
            ActionLogError::StaleIdentity => Self::StaleIdentity,
            ActionLogError::Nonterminal => Self::Nonterminal,
            ActionLogError::TooLarge => Self::TooLarge,
            ActionLogError::Timeout => Self::PreflightTimeout,
            ActionLogError::Upstream { status } => Self::Preflight { status },
            ActionLogError::InvalidRequest => Self::InvalidRequest,
            ActionLogError::InvalidResponse => Self::InvalidResponse,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionRerunOutcome {
    Accepted,
    Unknown,
}

/// Same-run enqueue evidence, never a new run identity, attempt number or green CI result.
#[derive(Debug, Clone, Serialize)]
pub struct ActionRerunSummary {
    pub resource_uri: String,
    pub run_id: u64,
    pub commit_sha: String,
    pub prior_attempt: u64,
    pub prior_status: TerminalRunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_artifact_reset_authorized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependent_jobs_may_rerun: Option<bool>,
    pub outcome: ActionRerunOutcome,
    pub retry_safe: bool,
    pub reason: &'static str,
}

impl ForgejoClient {
    async fn acquire_rerun(
        &self,
        target: &NumberedTarget,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, ActionRerunError> {
        let key = format!(
            "{}/{}#{}",
            target.repository.owner.to_ascii_lowercase(),
            target.repository.repo.to_ascii_lowercase(),
            target.number
        );
        Ok(self.rerun_gates.for_run(key)?.lock_owned().await)
    }
    pub async fn rerun_action_run(
        &self,
        token: &str,
        target: &NumberedTarget,
        request: &ActionRerunRequest,
        limits: ActionLogLimits,
    ) -> Result<(ActionRerunSummary, Option<u16>), ActionRerunError> {
        self.rerun_action_selection(token, target, request, limits, RerunSelection::Run)
            .await
    }

    pub async fn rerun_failed_action_job(
        &self,
        token: &str,
        target: &NumberedTarget,
        request: &ActionJobRerunRequest,
        limits: ActionLogLimits,
    ) -> Result<(ActionRerunSummary, Option<u16>), ActionRerunError> {
        if request.job_id == 0 || !request.allow_run_artifact_reset {
            return Err(ActionRerunError::InvalidRequest);
        }
        self.rerun_action_selection(
            token,
            target,
            &request.run_request(),
            limits,
            RerunSelection::FailedJob(request.job_id),
        )
        .await
    }

    async fn rerun_action_selection(
        &self,
        token: &str,
        target: &NumberedTarget,
        request: &ActionRerunRequest,
        limits: ActionLogLimits,
        selection: RerunSelection,
    ) -> Result<(ActionRerunSummary, Option<u16>), ActionRerunError> {
        if !limits.validate()
            || target.number == 0
            || request.expected_attempt == 0
            || canonical_action_head(&request.expected_head_sha).as_ref()
                != Some(&request.expected_head_sha)
        {
            return Err(ActionRerunError::InvalidRequest);
        }
        let mut summary = ActionRerunSummary {
            resource_uri: format!(
                "forgejo://action-run/{}/{}/{}",
                target.repository.owner, target.repository.repo, target.number
            ),
            run_id: target.number,
            commit_sha: request.expected_head_sha.clone(),
            prior_attempt: request.expected_attempt,
            prior_status: request.expected_status,
            job_id: match selection {
                RerunSelection::Run => None,
                RerunSelection::FailedJob(id) => Some(id),
            },
            run_artifact_reset_authorized: match selection {
                RerunSelection::Run => None,
                RerunSelection::FailedJob(_) => Some(true),
            },
            dependent_jobs_may_rerun: match selection {
                RerunSelection::Run => None,
                RerunSelection::FailedJob(_) => Some(true),
            },
            outcome: ActionRerunOutcome::Unknown,
            retry_safe: false,
            reason: "rerun outcome unknown; reconcile this same run and its real jobs before another request",
        };
        let accepted = ActionRerunSummary {
            outcome: ActionRerunOutcome::Accepted,
            reason: match selection {
                RerunSelection::Run => {
                    "Forgejo accepted a rerun of this same run; inspect real job attempts and CI before continuing"
                }
                RerunSelection::FailedJob(_) => {
                    "Forgejo accepted the failed job and dependent-job rerun, including successful dependents, with ALL run artifacts invalidated; inspect real job attempts and CI before continuing"
                }
            },
            ..summary.clone()
        };
        for receipt in [&summary, &accepted] {
            if serde_json::to_vec(receipt)
                .map_err(|_| ActionRerunError::InvalidResponse)?
                .len()
                > limits.output_bytes
            {
                return Err(ActionRerunError::TooLarge);
            }
        }
        let mut submitted = false;
        let mut upstream_status = None;
        let outcome = tokio::time::timeout(limits.timeout, async {
            // Both rerun entry points share this per-run gate across cloned clients.
            // The upstream API has no atomic conditional rerun operation.
            let _guard = self.acquire_rerun(target).await?;
            #[derive(Deserialize)]
            struct ServerVersion {
                version: String,
            }
            let version: ServerVersion = self
                .action_json(
                    token,
                    format!("{}/api/v1/version", self.base_url),
                    limits.input_bytes,
                )
                .await?;
            if !supports_action_rerun(&version.version) {
                return Err(ActionRerunError::UnsupportedServer);
            }
            let mut prior_jobs = None;
            let mut prior_pr = None;
            for _ in 0..2 {
                let (run, mut jobs) = self
                    .bound_action_jobs(token, target, &request.expected_head_sha, limits)
                    .await?;
                let status = TerminalRunStatus::from_upstream(run.status.as_deref()).ok_or(
                    if run.status.is_none() {
                        ActionRerunError::InvalidResponse
                    } else {
                        ActionRerunError::Nonterminal
                    },
                )?;
                if status != request.expected_status {
                    return Err(ActionRerunError::StaleIdentity);
                }
                if jobs.is_empty() {
                    return Err(ActionRerunError::InvalidResponse);
                }
                if jobs
                    .iter()
                    .any(|job| TerminalRunStatus::from_upstream(Some(&job.status)).is_none())
                {
                    return Err(ActionRerunError::Nonterminal);
                }
                match selection {
                    RerunSelection::Run => {
                        if jobs.iter().map(|job| job.attempt).max()
                            != Some(request.expected_attempt)
                        {
                            return Err(ActionRerunError::StaleIdentity);
                        }
                    }
                    RerunSelection::FailedJob(id) => {
                        let job = jobs
                            .iter()
                            .find(|job| job.id == id)
                            .ok_or(ActionRerunError::StaleIdentity)?;
                        if job.attempt != request.expected_attempt
                            || job.status != "failure"
                            || jobs.iter().any(|job| job.status == "cancelled")
                        {
                            return Err(ActionRerunError::StaleIdentity);
                        }
                        let pr = self
                            .verify_failed_pr_run(
                                token,
                                target,
                                &run,
                                &request.expected_head_sha,
                                limits.input_bytes,
                            )
                            .await?;
                        if prior_pr.is_some_and(|prior| prior != pr) {
                            return Err(ActionRerunError::StaleIdentity);
                        }
                        prior_pr = Some(pr);
                    }
                }
                jobs.sort_by_key(|job| job.id);
                let identities: Vec<_> = jobs
                    .into_iter()
                    .map(|job| {
                        (
                            job.id,
                            job.run_id,
                            job.repo_id,
                            job.attempt,
                            job.handle,
                            job.status,
                        )
                    })
                    .collect();
                if prior_jobs
                    .as_ref()
                    .is_some_and(|prior| *prior != identities)
                {
                    return Err(ActionRerunError::StaleIdentity);
                }
                prior_jobs = Some(identities);
            }
            // Forgejo has no conditional-rerun parameter: this final observation is not an atomic CAS.
            submitted = true;
            let path = match selection {
                RerunSelection::Run => format!("runs/{}", target.number),
                RerunSelection::FailedJob(id) => format!("jobs/{id}"),
            };
            let response = match self
                .artifact_http
                .post(format!(
                    "{}/api/v1/repos/{}/{}/actions/{path}/rerun",
                    self.base_url, target.repository.owner, target.repository.repo
                ))
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .send()
                .await
            {
                Ok(response) => response,
                Err(_) => return Ok(()),
            };
            let status = response.status();
            upstream_status = Some(status.as_u16());
            if status.is_client_error() {
                return Err(ActionRerunError::Rejected {
                    status: status.as_u16(),
                });
            }
            if status == reqwest::StatusCode::NO_CONTENT {
                summary = accepted;
            }
            Ok(())
        })
        .await;
        match outcome {
            Ok(Err(error)) => Err(error),
            Err(_) if !submitted => Err(ActionRerunError::PreflightTimeout),
            _ => Ok((summary, upstream_status)),
        }
    }

    async fn verify_failed_pr_run(
        &self,
        token: &str,
        target: &NumberedTarget,
        run: &super::action_logs::Run,
        head: &str,
        max_bytes: usize,
    ) -> Result<u64, ActionRerunError> {
        if run.event.as_deref() != Some("pull_request")
            || run.trigger_event.as_deref() != Some("pull_request")
        {
            return Err(ActionRerunError::StaleIdentity);
        }
        let number = run
            .prettyref
            .as_deref()
            .and_then(|value| value.strip_prefix('#'))
            .filter(|value| !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|number| *number > 0)
            .ok_or(ActionRerunError::StaleIdentity)?;
        #[derive(Deserialize)]
        struct Revision {
            sha: String,
            repo: super::action_logs::RunRepository,
        }
        #[derive(Deserialize)]
        struct Base {
            repo: super::action_logs::RunRepository,
        }
        #[derive(Deserialize)]
        struct PullRequest {
            number: u64,
            state: String,
            merged: bool,
            head: Revision,
            base: Base,
        }
        let pr: PullRequest = self
            .action_json(
                token,
                format!(
                    "{}/api/v1/repos/{}/{}/pulls/{number}",
                    self.base_url, target.repository.owner, target.repository.repo
                ),
                max_bytes,
            )
            .await?;
        if pr.number != number
            || pr.state != "open"
            || pr.merged
            || pr.head.sha != head
            || pr.head.repo.id != run.repository.id
            || pr.head.repo.full_name != run.repository.full_name
            || pr.base.repo.id != run.repository.id
            || pr.base.repo.full_name != run.repository.full_name
        {
            return Err(ActionRerunError::StaleIdentity);
        }
        Ok(number)
    }
}

#[cfg(test)]
#[path = "action_rerun_tests.rs"]
mod tests;
