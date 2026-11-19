// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exact-run, terminal-attempt Actions diagnostics. Upstream bodies and errors stay private.

use super::{ForgejoClient, NumberedTarget, bounded_string};
use crate::hex::lower_hex;
use regex::Regex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::Duration;

/// Deployment limits apply to the whole operation, not each stream chunk.
#[derive(Debug, Clone, Copy)]
pub struct ActionLogLimits {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub max_jobs: usize,
    pub timeout: Duration,
}

impl ActionLogLimits {
    pub fn validate(self) -> bool {
        self.input_bytes > 0
            && self.output_bytes > 0
            && self.output_bytes <= self.input_bytes
            && self.max_jobs > 0
            && !self.timeout.is_zero()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRunJobsRequest {
    pub expected_head_sha: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionLogRequest {
    pub expected_head_sha: String,
    pub job_id: u64,
    pub attempt: u64,
    /// Optional lower output bound; the configured maximum cannot be increased.
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub tail: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ActionLogError {
    #[error("invalid Actions diagnostic request")]
    InvalidRequest,
    #[error("Actions run, repository, job or attempt does not match the requested evidence")]
    StaleIdentity,
    #[error("Actions job is not terminal; no complete log receipt is available")]
    Nonterminal,
    #[error("Actions diagnostic response exceeds the configured input bound")]
    TooLarge,
    #[error("Actions diagnostic operation timed out")]
    Timeout,
    #[error("Actions diagnostic upstream request failed")]
    Upstream { status: Option<u16> },
    #[error("Actions diagnostic upstream response is invalid")]
    InvalidResponse,
}

impl ActionLogError {
    pub fn upstream_status(&self) -> Option<u16> {
        match self {
            Self::Upstream { status } => *status,
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RunRepository {
    pub(super) id: u64,
    pub(super) full_name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct Run {
    id: u64,
    commit_sha: String,
    pub(super) repository: RunRepository,
    #[serde(default)]
    pub(super) status: Option<String>,
    #[serde(default)]
    pub(super) prettyref: Option<String>,
    #[serde(default)]
    pub(super) event: Option<String>,
    #[serde(default)]
    pub(super) trigger_event: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ActionJobSummary {
    pub id: u64,
    pub run_id: u64,
    pub repo_id: u64,
    pub attempt: u64,
    pub handle: String,
    pub name: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct ActionRunJobsSummary {
    pub resource_uri: String,
    pub run_id: u64,
    pub commit_sha: String,
    pub jobs: Vec<ActionJobSummary>,
}

#[derive(Debug, Serialize)]
pub struct ActionLogSummary {
    pub resource_uri: String,
    pub run_id: u64,
    pub job_id: u64,
    pub attempt: u64,
    pub handle: String,
    pub commit_sha: String,
    pub status: String,
    pub source_bytes: usize,
    pub redacted_bytes: usize,
    pub redacted_sha256: String,
    pub returned_bytes: usize,
    pub returned_sha256: String,
    pub truncated: bool,
    pub tail: bool,
    pub redacted: bool,
    pub text: String,
}

fn valid_head(head: &str) -> bool {
    matches!(head.len(), 40 | 64) && head.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Only validated candidate IDs may become durable audit identity fields.
pub(crate) fn canonical_action_head(head: &str) -> Option<String> {
    valid_head(head).then(|| head.to_ascii_lowercase())
}

fn valid_job(job: &ActionJobSummary, run: &Run) -> bool {
    job.id > 0
        && job.attempt > 0
        && job.run_id == run.id
        && job.repo_id == run.repository.id
        && !job.handle.is_empty()
}

impl ForgejoClient {
    async fn action_bytes(
        &self,
        token: &str,
        url: String,
        query: &[(&str, String)],
        max: usize,
        plaintext: bool,
    ) -> Result<Vec<u8>, ActionLogError> {
        // The credential-safe streaming client refuses all redirects. No arbitrary URL is accepted.
        let mut response = self
            .artifact_http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .query(query)
            .send()
            .await
            .map_err(|_| ActionLogError::Upstream { status: None })?;
        if !response.status().is_success() {
            // Error bodies may contain credentials, redirects or HTML. Never read or return them.
            return Err(ActionLogError::Upstream {
                status: Some(response.status().as_u16()),
            });
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(ActionLogError::InvalidResponse);
        }
        if plaintext {
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if content_type
                .split(';')
                .next()
                .is_none_or(|value| !value.trim().eq_ignore_ascii_case("text/plain"))
            {
                return Err(ActionLogError::InvalidResponse);
            }
        }
        if response
            .content_length()
            .is_some_and(|length| length > max as u64)
        {
            return Err(ActionLogError::TooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ActionLogError::Upstream { status: None })?
        {
            if bytes.len().saturating_add(chunk.len()) > max {
                return Err(ActionLogError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    pub(super) async fn action_json<T: DeserializeOwned>(
        &self,
        token: &str,
        url: String,
        max: usize,
    ) -> Result<T, ActionLogError> {
        let bytes = self.action_bytes(token, url, &[], max, false).await?;
        serde_json::from_slice(&bytes).map_err(|_| ActionLogError::InvalidResponse)
    }

    pub(super) async fn bound_action_jobs(
        &self,
        token: &str,
        target: &NumberedTarget,
        head: &str,
        limits: ActionLogLimits,
    ) -> Result<(Run, Vec<ActionJobSummary>), ActionLogError> {
        let base = format!(
            "{}/api/v1/repos/{}/{}/actions/runs/{}",
            self.base_url, target.repository.owner, target.repository.repo, target.number
        );
        let run: Run = self
            .action_json(token, base.clone(), limits.input_bytes)
            .await?;
        if run.id != target.number
            || run.repository.id == 0
            || !run.commit_sha.eq_ignore_ascii_case(head)
            || !run.repository.full_name.eq_ignore_ascii_case(&format!(
                "{}/{}",
                target.repository.owner, target.repository.repo
            ))
        {
            return Err(ActionLogError::StaleIdentity);
        }
        let jobs: Vec<ActionJobSummary> = self
            .action_json(token, format!("{base}/jobs"), limits.input_bytes)
            .await?;
        if jobs.len() > limits.max_jobs {
            return Err(ActionLogError::TooLarge);
        }
        if jobs.iter().any(|job| !valid_job(job, &run))
            || jobs
                .iter()
                .enumerate()
                .any(|(index, job)| jobs[..index].iter().any(|prior| prior.id == job.id))
        {
            return Err(ActionLogError::InvalidResponse);
        }
        Ok((run, jobs))
    }

    /// List actual API job IDs and attempt handles for one exact candidate run.
    pub async fn list_action_run_jobs(
        &self,
        token: &str,
        target: &NumberedTarget,
        request: &ActionRunJobsRequest,
        limits: ActionLogLimits,
    ) -> Result<ActionRunJobsSummary, ActionLogError> {
        if !limits.validate() || !valid_head(&request.expected_head_sha) || target.number == 0 {
            return Err(ActionLogError::InvalidRequest);
        }
        tokio::time::timeout(limits.timeout, async {
            let (run, mut jobs) = self
                .bound_action_jobs(token, target, &request.expected_head_sha, limits)
                .await?;
            for job in &mut jobs {
                job.name = bounded_string(redact_log(&job.name, token), limits.output_bytes);
                job.handle = format!(
                    "sha256:{}",
                    lower_hex(Sha256::digest(job.handle.as_bytes()))
                );
            }
            let summary = ActionRunJobsSummary {
                resource_uri: format!(
                    "forgejo://action-run/{}/{}/{}",
                    target.repository.owner, target.repository.repo, run.id
                ),
                run_id: run.id,
                commit_sha: run.commit_sha,
                jobs,
            };
            // Bound the serialized list as well as its individual fields.
            if serde_json::to_vec(&summary)
                .map_err(|_| ActionLogError::InvalidResponse)?
                .len()
                > limits.output_bytes
            {
                return Err(ActionLogError::TooLarge);
            }
            Ok(summary)
        })
        .await
        .map_err(|_| ActionLogError::Timeout)?
    }

    /// Read a complete terminal attempt, revalidate it, redact, then limit returned text.
    pub async fn get_action_job_logs(
        &self,
        token: &str,
        target: &NumberedTarget,
        request: &ActionLogRequest,
        limits: ActionLogLimits,
    ) -> Result<ActionLogSummary, ActionLogError> {
        let output = request.max_bytes.unwrap_or(limits.output_bytes);
        if !limits.validate()
            || !valid_head(&request.expected_head_sha)
            || target.number == 0
            || request.job_id == 0
            || request.attempt == 0
            || output == 0
            || output > limits.output_bytes
        {
            return Err(ActionLogError::InvalidRequest);
        }
        tokio::time::timeout(limits.timeout, async {
            let (run, jobs) = self
                .bound_action_jobs(token, target, &request.expected_head_sha, limits)
                .await?;
            let job = jobs
                .into_iter()
                .find(|job| job.id == request.job_id && job.attempt == request.attempt)
                .ok_or(ActionLogError::StaleIdentity)?;
            if !matches!(
                job.status.as_str(),
                "success" | "failure" | "cancelled" | "skipped"
            ) {
                return Err(ActionLogError::Nonterminal);
            }
            let bytes = self
                .action_bytes(
                    token,
                    format!(
                        "{}/api/v1/repos/{}/{}/actions/jobs/{}/logs",
                        self.base_url, target.repository.owner, target.repository.repo, job.id
                    ),
                    &[("attempt", request.attempt.to_string())],
                    limits.input_bytes,
                    true,
                )
                .await?;
            let text = std::str::from_utf8(&bytes).map_err(|_| ActionLogError::InvalidResponse)?;
            if text.contains('\0') {
                return Err(ActionLogError::InvalidResponse);
            }
            // A rerun or changed candidate during the read cannot create a settled receipt.
            let (_, after) = self
                .bound_action_jobs(token, target, &request.expected_head_sha, limits)
                .await?;
            let after = after
                .iter()
                .find(|next| next.id == job.id)
                .ok_or(ActionLogError::StaleIdentity)?;
            if after.attempt != job.attempt
                || after.handle != job.handle
                || after.status != job.status
            {
                return Err(ActionLogError::StaleIdentity);
            }
            let redacted = redact_log(text, token);
            let selected = select_text(&redacted, output, request.tail);
            let summary = ActionLogSummary {
                resource_uri: format!(
                    "forgejo://action-job-log/{}/{}/{}/{}/{}",
                    target.repository.owner, target.repository.repo, run.id, job.id, job.attempt
                ),
                run_id: run.id,
                job_id: job.id,
                attempt: job.attempt,
                handle: format!(
                    "sha256:{}",
                    lower_hex(Sha256::digest(job.handle.as_bytes()))
                ),
                commit_sha: run.commit_sha,
                status: job.status,
                source_bytes: bytes.len(),
                redacted_bytes: redacted.len(),
                redacted_sha256: lower_hex(Sha256::digest(redacted.as_bytes())),
                returned_bytes: selected.len(),
                returned_sha256: lower_hex(Sha256::digest(selected.as_bytes())),
                truncated: selected.len() < redacted.len(),
                tail: request.tail,
                redacted: redacted != text,
                text: selected.to_string(),
            };
            fit_log_summary(summary, &redacted, output, limits.output_bytes)
        })
        .await
        .map_err(|_| ActionLogError::Timeout)?
    }
}

fn select_text(text: &str, maximum: usize, tail: bool) -> &str {
    if text.len() <= maximum {
        return text;
    }
    if tail {
        let mut start = text.len() - maximum;
        while !text.is_char_boundary(start) {
            start += 1;
        }
        &text[start..]
    } else {
        let mut end = maximum;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    }
}

/// Fit the complete serialized diagnostic, including hashes, escaped text and metadata.
fn fit_log_summary(
    mut summary: ActionLogSummary,
    text: &str,
    maximum: usize,
    budget: usize,
) -> Result<ActionLogSummary, ActionLogError> {
    let mut low = 0;
    let mut high = maximum.min(text.len());
    let mut found = None;
    while low <= high {
        let middle = low + (high - low) / 2;
        let selected = select_text(text, middle, summary.tail);
        summary.text = selected.to_string();
        summary.returned_bytes = selected.len();
        summary.returned_sha256 = lower_hex(Sha256::digest(selected.as_bytes()));
        summary.truncated = selected.len() < text.len();
        let size = serde_json::to_vec(&summary)
            .map_err(|_| ActionLogError::InvalidResponse)?
            .len();
        if size <= budget {
            found = Some(middle);
            low = middle + 1;
        } else if middle == 0 {
            break;
        } else {
            high = middle - 1;
        }
    }
    let chosen = found.ok_or(ActionLogError::TooLarge)?;
    let selected = select_text(text, chosen, summary.tail);
    summary.text = selected.to_string();
    summary.returned_bytes = selected.len();
    summary.returned_sha256 = lower_hex(Sha256::digest(selected.as_bytes()));
    summary.truncated = selected.len() < text.len();
    Ok(summary)
}

fn redact_log(text: &str, token: &str) -> String {
    static RULES: OnceLock<Vec<Regex>> = OnceLock::new();
    let rules = RULES.get_or_init(|| [
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
        r"(?im)^.*(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=].*$",
        r#"(?im)^.*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret[_-]?id|private[_-]?key)\s*["':= ].*$"#,
        r"(?i)\b(?:bearer|token)\s+[A-Za-z0-9_.~+/-]+=*",
        r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        r"\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|crsr_[A-Za-z0-9_]+|apikey_[A-Za-z0-9_]+)\b",
    ].into_iter().map(|pattern| Regex::new(pattern).expect("static log redaction expression")).collect());
    // Strip terminal control sequences before matching keys and secrets.
    static ANSI: OnceLock<Regex> = OnceLock::new();
    let clean = ANSI
        .get_or_init(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").expect("static ANSI expression"))
        .replace_all(text, "");
    let mut redacted: String = clean
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .collect();
    if !token.is_empty() {
        redacted = redacted.replace(token, "[REDACTED]");
    }
    for rule in rules {
        redacted = rule.replace_all(&redacted, "[REDACTED]").into_owned();
    }
    redacted
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn serialized_log_budget_includes_metadata_hashes_escaping_and_utf8() {
        let text = "å\n\"quoted\"\\å";
        let summary = || ActionLogSummary {
            resource_uri: "forgejo://action-job-log/example/project/44/91/2".to_string(),
            run_id: 44,
            job_id: 91,
            attempt: 2,
            handle: "sha256:task".to_string(),
            commit_sha: HEAD.to_string(),
            status: "failure".to_string(),
            source_bytes: text.len(),
            redacted_bytes: text.len(),
            redacted_sha256: lower_hex(Sha256::digest(text.as_bytes())),
            returned_bytes: text.len(),
            returned_sha256: lower_hex(Sha256::digest(text.as_bytes())),
            truncated: false,
            tail: false,
            redacted: false,
            text: text.to_string(),
        };
        let exact = serde_json::to_vec(&summary()).unwrap().len();
        let full = fit_log_summary(summary(), text, text.len(), exact).unwrap();
        assert_eq!(serde_json::to_vec(&full).unwrap().len(), exact);
        assert_eq!(full.text, text);
        assert!(!full.truncated);
        for tail in [false, true] {
            let mut value = summary();
            value.tail = tail;
            let bounded = fit_log_summary(value, text, text.len(), exact - 4).unwrap();
            assert!(serde_json::to_vec(&bounded).unwrap().len() <= exact - 4);
            assert!(bounded.truncated);
            assert_eq!(bounded.returned_bytes, bounded.text.len());
            assert_eq!(
                bounded.returned_sha256,
                lower_hex(Sha256::digest(bounded.text.as_bytes()))
            );
            if tail {
                assert!(text.ends_with(&bounded.text));
            } else {
                assert!(text.starts_with(&bounded.text));
            }
        }
        assert!(matches!(
            fit_log_summary(summary(), text, text.len(), 1),
            Err(ActionLogError::TooLarge)
        ));
    }

    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

    fn run() -> String {
        serde_json::json!({"id": 44, "commit_sha": HEAD,
            "repository": {"id": 9, "full_name": "rawholding/example"}})
        .to_string()
    }

    fn jobs(attempt: u64, status: &str) -> String {
        // The pinned Forgejo 16 response is an array, with real attempt/handle fields.
        serde_json::json!([{"id": 91, "run_id": 44, "repo_id": 9,
            "attempt": attempt, "handle": format!("task-{attempt}"), "name": "typecheck", "status": status}]).to_string()
    }

    fn reply(body: &str, plaintext: bool) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            if plaintext { "text/plain; charset=utf-8" } else { "application/json" }, body.len()).into_bytes()
    }

    fn server(responses: Vec<Vec<u8>>) -> (ForgejoClient, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let join = thread::spawn(move || {
            let mut paths = Vec::new();
            for response in responses {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let size = socket.read(&mut chunk).unwrap();
                    assert!(size > 0);
                    request.extend_from_slice(&chunk[..size]);
                }
                paths.push(
                    String::from_utf8(request)
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_string(),
                );
                // Deliberately split bodies to exercise whole-document redaction across chunks.
                let midpoint = response.len() / 2;
                socket.write_all(&response[..midpoint]).unwrap();
                socket.write_all(&response[midpoint..]).unwrap();
            }
            paths
        });
        (
            ForgejoClient::with_timeouts(
                format!("http://{address}"),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap(),
            join,
        )
    }

    fn limits() -> ActionLogLimits {
        ActionLogLimits {
            input_bytes: 1024 * 1024,
            output_bytes: 65_536,
            max_jobs: 50,
            timeout: Duration::from_secs(2),
        }
    }

    fn request() -> ActionLogRequest {
        ActionLogRequest {
            expected_head_sha: HEAD.to_string(),
            job_id: 91,
            attempt: 2,
            max_bytes: None,
            tail: false,
        }
    }

    fn target() -> NumberedTarget {
        NumberedTarget::parse("rawholding/example#44").unwrap()
    }

    #[tokio::test]
    async fn lists_pinned_api_jobs_with_head_binding_and_opaque_handle_digest() {
        let (client, server) = server(vec![
            reply(&run(), false),
            reply(&jobs(2, "failure"), false),
        ]);
        let result = client
            .list_action_run_jobs(
                "mapped-credential",
                &target(),
                &ActionRunJobsRequest {
                    expected_head_sha: HEAD.to_string(),
                },
                limits(),
            )
            .await
            .unwrap();
        assert_eq!(result.commit_sha, HEAD);
        assert_eq!(result.jobs[0].attempt, 2);
        assert!(result.jobs[0].handle.starts_with("sha256:"));
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn reads_real_terminal_attempt_redacts_before_tail_and_revalidates() {
        let text = "begin\nAuthorization: Bearer example-credential\npassword=example-password\nerror TS1234: wrong type\n";
        let (client, server) = server(vec![
            reply(&run(), false),
            reply(&jobs(2, "failure"), false),
            reply(text, true),
            reply(&run(), false),
            reply(&jobs(2, "failure"), false),
        ]);
        let mut input = request();
        input.tail = true;
        input.max_bytes = Some(48);
        let result = client
            .get_action_job_logs("example-credential", &target(), &input, limits())
            .await
            .unwrap();
        assert!(result.redacted && result.truncated);
        assert!(!result.text.contains("example-password"));
        assert!(!result.text.contains("example-credential"));
        assert!(result.text.contains("TS1234"));
        assert_eq!(result.returned_bytes, result.text.len());
        assert_eq!(
            result.returned_sha256,
            lower_hex(Sha256::digest(result.text.as_bytes()))
        );
        assert_eq!(
            server.join().unwrap()[2],
            "GET /api/v1/repos/rawholding/example/actions/jobs/91/logs?attempt=2 HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn stale_head_never_fetches_jobs_or_logs() {
        let (client, server) = server(vec![reply(&run(), false)]);
        let mut input = request();
        input.expected_head_sha = "f".repeat(40);
        assert_eq!(
            client
                .get_action_job_logs("credential", &target(), &input, limits())
                .await
                .unwrap_err(),
            ActionLogError::StaleIdentity
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn wrong_job_attempt_or_nonterminal_never_fetches_log() {
        for (job, attempt, status, expected) in [
            (999, 2, "failure", ActionLogError::StaleIdentity),
            (91, 1, "failure", ActionLogError::StaleIdentity),
            (91, 2, "running", ActionLogError::Nonterminal),
        ] {
            let (client, server) =
                server(vec![reply(&run(), false), reply(&jobs(2, status), false)]);
            let mut input = request();
            input.job_id = job;
            input.attempt = attempt;
            assert_eq!(
                client
                    .get_action_job_logs("credential", &target(), &input, limits())
                    .await
                    .unwrap_err(),
                expected
            );
            assert_eq!(server.join().unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn cross_run_and_cross_repository_jobs_are_rejected() {
        for field in ["run_id", "repo_id"] {
            let mut changed: serde_json::Value = serde_json::from_str(&jobs(2, "failure")).unwrap();
            changed[0][field] = 999.into();
            let (client, server) = server(vec![
                reply(&run(), false),
                reply(&changed.to_string(), false),
            ]);
            assert_eq!(
                client
                    .get_action_job_logs("credential", &target(), &request(), limits())
                    .await
                    .unwrap_err(),
                ActionLogError::InvalidResponse
            );
            assert_eq!(server.join().unwrap().len(), 2);
        }
    }

    #[tokio::test]
    async fn concurrent_attempt_change_discards_already_read_log() {
        let (client, server) = server(vec![
            reply(&run(), false),
            reply(&jobs(2, "failure"), false),
            reply("old attempt", true),
            reply(&run(), false),
            reply(&jobs(3, "failure"), false),
        ]);
        assert_eq!(
            client
                .get_action_job_logs("credential", &target(), &request(), limits())
                .await
                .unwrap_err(),
            ActionLogError::StaleIdentity
        );
        assert_eq!(server.join().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn upstream_error_bodies_and_redirects_are_not_read_or_returned() {
        for status in ["403 Forbidden", "302 Found"] {
            let response = format!("HTTP/1.1 {status}\r\nContent-Length: 19\r\nLocation: http://elsewhere.invalid\r\nConnection: close\r\n\r\nprivate-credentials").into_bytes();
            let (client, server) = server(vec![response]);
            let error = client
                .get_action_job_logs("credential", &target(), &request(), limits())
                .await
                .unwrap_err();
            assert!(matches!(error, ActionLogError::Upstream { .. }));
            assert!(!error.to_string().contains("private-credentials"));
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn log_content_type_and_utf8_are_checked() {
        for response in [reply("<html>login</html>", false),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff".to_vec()] {
            let (client, server) = server(vec![reply(&run(), false), reply(&jobs(2, "failure"), false), response]);
            assert_eq!(client.get_action_job_logs("credential", &target(), &request(), limits()).await.unwrap_err(), ActionLogError::InvalidResponse);
            assert_eq!(server.join().unwrap().len(), 3);
        }
    }

    #[tokio::test]
    async fn declared_and_streamed_oversize_never_create_a_receipt() {
        for response in [reply(&"x".repeat(1500), true),
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5DC\r\n{}\r\n0\r\n\r\n", "x".repeat(1500)).into_bytes()] {
            let (client, server) = server(vec![reply(&run(), false), reply(&jobs(2, "failure"), false), response]);
            let mut bounded = limits(); bounded.input_bytes = 1024; bounded.output_bytes = 512;
            assert_eq!(client.get_action_job_logs("credential", &target(), &request(), bounded).await.unwrap_err(), ActionLogError::TooLarge);
            assert_eq!(server.join().unwrap().len(), 3);
        }
    }

    #[tokio::test]
    async fn malformed_requests_and_limits_make_no_upstream_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", listener.local_addr().unwrap()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let mut input = request();
        input.max_bytes = Some(limits().output_bytes + 1);
        assert_eq!(
            client
                .get_action_job_logs("credential", &target(), &input, limits())
                .await
                .unwrap_err(),
            ActionLogError::InvalidRequest
        );
        input = request();
        input.expected_head_sha = "bad".to_string();
        assert_eq!(
            client
                .get_action_job_logs("credential", &target(), &input, limits())
                .await
                .unwrap_err(),
            ActionLogError::InvalidRequest
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(serde_json::from_value::<ActionLogRequest>(serde_json::json!({"expected_head_sha":HEAD,"job_id":91,"attempt":2,"url":"http://elsewhere"})).is_err());
    }

    #[tokio::test]
    async fn complete_operation_has_one_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = ForgejoClient::with_timeouts(
            format!("http://{}", listener.local_addr().unwrap()),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        let server = thread::spawn(move || {
            let (_connection, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        let mut bounded = limits();
        bounded.timeout = Duration::from_millis(30);
        assert_eq!(
            client
                .get_action_job_logs("credential", &target(), &request(), bounded)
                .await
                .unwrap_err(),
            ActionLogError::Timeout
        );
        server.join().unwrap();
    }

    #[test]
    fn redaction_covers_controls_key_blocks_generic_credentials_and_utf8_edges() {
        let value = redact_log(
            concat!(
                "pass\u{1b}[31mword = example\n-----BEGIN ",
                "PRIVATE KEY-----\nexample\n-----END ",
                "PRIVATE KEY-----\nBearer example\neyJexample.payload.signature\napikey_example_example\nCookie: value\n"
            ),
            "known-credential",
        );
        assert!(!value.contains("example"));
        assert!(!value.contains("PRIVATE KEY"));
        assert!(!value.contains("value"));
        assert_eq!(select_text("æøå", 3, false), "æ");
        assert_eq!(select_text("æøå", 3, true), "å");
        assert_eq!(
            redact_log("known-credential", "known-credential"),
            "[REDACTED]"
        );
    }
}
