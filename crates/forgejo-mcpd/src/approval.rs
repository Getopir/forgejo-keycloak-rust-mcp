// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::McpProbeRequest;
use crate::principal::PrincipalMapping;
use identity::Principal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 900;

#[derive(Debug, Clone)]
pub struct ApprovalStore {
    path: PathBuf,
    lock_path: PathBuf,
    ttl_seconds: u64,
    consume_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Approved,
    /// An executor holds the record for one dispatched operation; no second
    /// executor may claim it while this attempt is unresolved.
    Attempting,
    /// The last dispatched attempt returned without a usable outcome and may be
    /// retried exactly once against the same bound payload.
    Attempted,
    Consumed,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approval_id: Uuid,
    pub operation: String,
    pub target: Option<String>,
    pub state: Option<String>,
    pub body_sha256: String,
    pub issuer: String,
    pub subject: String,
    pub oauth_client: Option<String>,
    pub forgejo_login: String,
    pub forgejo_user_id: Option<i64>,
    pub created_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub status: ApprovalStatus,
    #[serde(default)]
    pub attempt_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempting_since_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempted_at_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_oauth_client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_forgejo_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalGrant {
    pub approval_id: Uuid,
    pub operation: String,
    pub target: Option<String>,
    pub expires_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalValidation {
    pub approval_id: Uuid,
    pub expires_at_epoch: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval store is not configured")]
    NotConfigured,
    #[error("approval_id is required before this operation can execute")]
    MissingId,
    #[error("approval_id is not a valid UUID")]
    InvalidId,
    #[error("approval record was not found")]
    NotFound,
    #[error("approval record has been revoked")]
    Revoked,
    #[error("approval record has already been consumed")]
    AlreadyConsumed,
    #[error("approval record has an attempt that is still in progress")]
    AttemptInProgress,
    #[error(
        "approval record has an unresolved attempt and no retry left; a new approval record is required"
    )]
    RetryExhausted,
    #[error("approval record is not in an attempt state")]
    NotAttempting,
    #[error("approval record has expired")]
    Expired,
    #[error("approval record does not match this operation")]
    OperationMismatch,
    #[error("approval record does not match this target")]
    TargetMismatch,
    #[error("approval record does not match this request state")]
    StateMismatch,
    #[error("approval record does not match this request body")]
    BodyMismatch,
    #[error("approval record does not match this principal")]
    PrincipalMismatch,
    #[error("approval approver and executor must be different mapped principals")]
    ApproverExecutorSame,
    #[error("approval store I/O failed: {0}")]
    Io(String),
    #[error("approval record is invalid JSON: {0}")]
    Json(String),
}

#[derive(Serialize)]
struct BodyFingerprint<'a> {
    body: &'a str,
}

impl ApprovalStore {
    pub fn new(path: PathBuf, ttl_seconds: u64) -> Self {
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        Self {
            path,
            lock_path: PathBuf::from(lock_path),
            ttl_seconds: ttl_seconds.max(1),
            consume_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn default_ttl_seconds() -> u64 {
        DEFAULT_APPROVAL_TTL_SECONDS
    }

    pub fn create(
        &self,
        operation: &str,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalGrant, ApprovalError> {
        let now = now_epoch();
        let record = ApprovalRecord {
            approval_id: Uuid::now_v7(),
            operation: operation.to_string(),
            target: request.target.clone(),
            state: request.state.clone(),
            body_sha256: request_body_hash(request),
            issuer: principal.issuer.clone(),
            subject: principal.subject.clone(),
            oauth_client: principal.oauth_client.clone(),
            forgejo_login: mapping.forgejo_login.clone(),
            forgejo_user_id: mapping.forgejo_user_id,
            created_at_epoch: now,
            expires_at_epoch: now.saturating_add(self.ttl_seconds),
            status: ApprovalStatus::Approved,
            attempt_count: 0,
            attempting_since_epoch: None,
            attempted_at_epoch: None,
            consumed_by_issuer: None,
            consumed_by_subject: None,
            consumed_by_oauth_client: None,
            consumed_by_forgejo_login: None,
            consumed_at_epoch: None,
        };
        self.append(&record)?;
        Ok(ApprovalGrant {
            approval_id: record.approval_id,
            operation: record.operation,
            target: record.target,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    pub fn validate(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let record = self.validated_record(request, principal, mapping)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    pub fn consume(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_record(request, principal, mapping)?;
        if record.status != ApprovalStatus::Approved {
            return Err(match record.status {
                ApprovalStatus::Attempting => ApprovalError::AttemptInProgress,
                ApprovalStatus::Attempted => ApprovalError::RetryExhausted,
                _ => ApprovalError::AlreadyConsumed,
            });
        }
        record.status = ApprovalStatus::Consumed;
        record.consumed_by_issuer = Some(principal.issuer.clone());
        record.consumed_by_subject = Some(principal.subject.clone());
        record.consumed_by_oauth_client = principal.oauth_client.clone();
        record.consumed_by_forgejo_login = Some(mapping.forgejo_login.clone());
        record.consumed_at_epoch = Some(now_epoch());
        self.append(&record)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    /// Atomically claim a validated record for one dispatched operation. A
    /// concurrent executor cannot claim it, and an unresolved attempt can be
    /// claimed for exactly one retry with the same bound payload.
    pub fn begin_attempt(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_record(request, principal, mapping)?;
        match record.status {
            ApprovalStatus::Approved => {}
            ApprovalStatus::Attempted if record.attempt_count < 2 => {}
            ApprovalStatus::Attempted => return Err(ApprovalError::RetryExhausted),
            ApprovalStatus::Attempting => return Err(ApprovalError::AttemptInProgress),
            _ => return Err(ApprovalError::AlreadyConsumed),
        }
        record.status = ApprovalStatus::Attempting;
        record.attempt_count = record.attempt_count.saturating_add(1);
        record.attempting_since_epoch = Some(now_epoch());
        record.attempted_at_epoch = None;
        self.append(&record)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    /// Finish a claimed attempt after the bound operation is authoritative and
    /// succeeded. This is the only transition that consumes the record.
    pub fn complete_attempt(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_claimed_record(request, principal, mapping)?;
        if record.status != ApprovalStatus::Attempting {
            return Err(ApprovalError::NotAttempting);
        }
        record.status = ApprovalStatus::Consumed;
        record.attempting_since_epoch = None;
        record.consumed_by_issuer = Some(principal.issuer.clone());
        record.consumed_by_subject = Some(principal.subject.clone());
        record.consumed_by_oauth_client = principal.oauth_client.clone();
        record.consumed_by_forgejo_login = Some(mapping.forgejo_login.clone());
        record.consumed_at_epoch = Some(now_epoch());
        self.append(&record)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    /// Return a claimed attempt to the issued state when the target refused the
    /// operation before it could have an effect. The same record may be retried.
    pub fn release_attempt(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_claimed_record(request, principal, mapping)?;
        if record.status != ApprovalStatus::Attempting {
            return Err(ApprovalError::NotAttempting);
        }
        record.status = ApprovalStatus::Approved;
        record.attempting_since_epoch = None;
        self.append(&record)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    /// Mark a claimed attempt as unresolved. The record is not consumed and may
    /// be retried once with the same bound payload.
    pub fn record_failed_attempt(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_claimed_record(request, principal, mapping)?;
        if record.status != ApprovalStatus::Attempting {
            return Err(ApprovalError::NotAttempting);
        }
        record.status = ApprovalStatus::Attempted;
        record.attempting_since_epoch = None;
        record.attempted_at_epoch = Some(now_epoch());
        self.append(&record)?;
        Ok(ApprovalValidation {
            approval_id: record.approval_id,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    fn consumer_guard(&self) -> Result<std::sync::MutexGuard<'_, ()>, ApprovalError> {
        self.consume_lock
            .lock()
            .map_err(|_| ApprovalError::Io("approval consume lock is poisoned".to_string()))
    }

    fn lock_consumption(&self) -> Result<File, ApprovalError> {
        if let Some(parent) = self.lock_path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| ApprovalError::Io(err.to_string()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|err| ApprovalError::Io(err.to_string()))?;
        file.lock()
            .map_err(|err| ApprovalError::Io(err.to_string()))?;
        Ok(file)
    }

    fn validated_record(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalRecord, ApprovalError> {
        self.validated_record_inner(request, principal, mapping, true)
    }

    /// A claimed attempt may finish after the record's TTL: the claim itself
    /// proved the record was valid before dispatch, so completion, release and
    /// unresolved recording must not turn a long operation into a lost result.
    fn validated_claimed_record(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalRecord, ApprovalError> {
        self.validated_record_inner(request, principal, mapping, false)
    }

    fn validated_record_inner(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
        enforce_expiry: bool,
    ) -> Result<ApprovalRecord, ApprovalError> {
        let approval_id = request
            .approval_id
            .as_deref()
            .ok_or(ApprovalError::MissingId)?;
        let approval_id = Uuid::parse_str(approval_id).map_err(|_| ApprovalError::InvalidId)?;
        let record = self
            .find_latest(approval_id)?
            .ok_or(ApprovalError::NotFound)?;
        if record.status == ApprovalStatus::Revoked {
            return Err(ApprovalError::Revoked);
        }
        if record.status == ApprovalStatus::Consumed {
            return Err(ApprovalError::AlreadyConsumed);
        }
        if enforce_expiry && now_epoch() > record.expires_at_epoch {
            return Err(ApprovalError::Expired);
        }
        if record.operation != request.operation {
            return Err(ApprovalError::OperationMismatch);
        }
        if record.target != request.target {
            return Err(ApprovalError::TargetMismatch);
        }
        if record.state != request.state {
            return Err(ApprovalError::StateMismatch);
        }
        if record.body_sha256 != request_body_hash(request) {
            return Err(ApprovalError::BodyMismatch);
        }
        if (record.issuer == principal.issuer && record.subject == principal.subject)
            || record.forgejo_login == mapping.forgejo_login
        {
            return Err(ApprovalError::ApproverExecutorSame);
        }
        Ok(record)
    }

    fn append(&self, record: &ApprovalRecord) -> Result<(), ApprovalError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| ApprovalError::Io(err.to_string()))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|err| ApprovalError::Io(err.to_string()))?;
        let line =
            serde_json::to_string(record).map_err(|err| ApprovalError::Json(err.to_string()))?;
        writeln!(file, "{line}").map_err(|err| ApprovalError::Io(err.to_string()))
    }

    fn find_latest(&self, approval_id: Uuid) -> Result<Option<ApprovalRecord>, ApprovalError> {
        if !Path::new(&self.path).exists() {
            return Ok(None);
        }
        let file = File::open(&self.path).map_err(|err| ApprovalError::Io(err.to_string()))?;
        let reader = BufReader::new(file);
        let mut records = BTreeMap::new();
        for line in reader.lines() {
            let line = line.map_err(|err| ApprovalError::Io(err.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: ApprovalRecord =
                serde_json::from_str(&line).map_err(|err| ApprovalError::Json(err.to_string()))?;
            records.insert(record.approval_id, record);
        }
        Ok(records.remove(&approval_id))
    }
}

pub fn request_body_hash(request: &McpProbeRequest) -> String {
    let value = serde_json::to_vec(&BodyFingerprint {
        body: canonical_approval_body(request.body.as_deref()),
    })
    .expect("body fingerprint serialization should not fail");
    let digest = Sha256::digest(value);
    hex_lower(&digest)
}

fn canonical_approval_body(body: Option<&str>) -> &str {
    match body {
        None | Some("") => "{}",
        Some(body) => body,
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal::{PrincipalKind, PrincipalMapping};
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};

    fn request(operation: &str) -> McpProbeRequest {
        McpProbeRequest {
            operation: operation.to_string(),
            requested_operation: None,
            target: Some("rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some("ship it".to_string()),
            approval_id: None,
            dry_run: false,
            unknown_fields: Default::default(),
        }
    }

    fn principal(subject: &str) -> Principal {
        Principal {
            issuer: "https://sso.example/realms/main".to_string(),
            subject: subject.to_string(),
            oauth_client: Some("agent".to_string()),
            scopes: BTreeSet::new(),
            preferred_username: Some("agent".to_string()),
        }
    }

    #[test]
    fn protection_upsert_approval_binds_every_field_and_requires_an_independent_executor() {
        let directory =
            std::env::temp_dir().join(format!("protection-approval-{}", Uuid::now_v7()));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let store = ApprovalStore::new(directory.join("approvals.jsonl"), 60);
        let approver = principal("reviewer-subject");
        let approver_mapping = mapping("reviewer-agent");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-agent");
        let body = serde_json::json!({"required_approvals":1,"enable_status_check":true,
            "status_check_contexts":["ci / gates (push)"],"apply_to_admins":true,"create_if_missing":true});
        let mut operation = request("update_branch_protection");
        operation.target = Some("example/repo@main".to_string());
        operation.body = Some(body.to_string());
        let grant = store
            .create(
                "update_branch_protection",
                &operation,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        operation.approval_id = Some(grant.approval_id.to_string());
        for (field, value) in [
            ("required_approvals", serde_json::json!(2)),
            ("enable_status_check", serde_json::json!(false)),
            (
                "status_check_contexts",
                serde_json::json!(["another check"]),
            ),
            ("apply_to_admins", serde_json::json!(false)),
            ("create_if_missing", serde_json::json!(false)),
        ] {
            let mut changed = body.clone();
            changed[field] = value;
            operation.body = Some(changed.to_string());
            assert!(
                matches!(
                    store.consume(&operation, &executor, &executor_mapping),
                    Err(ApprovalError::BodyMismatch)
                ),
                "{field}"
            );
        }
        operation.body = Some(body.to_string());
        for (caller, mapped) in [
            (&approver, &approver_mapping),
            (&approver, &executor_mapping),
            (&executor, &approver_mapping),
        ] {
            assert!(matches!(
                store.consume(&operation, caller, mapped),
                Err(ApprovalError::ApproverExecutorSame)
            ));
        }
        assert!(
            store
                .consume(&operation, &executor, &executor_mapping)
                .is_ok()
        );
        assert!(matches!(
            store.consume(&operation, &executor, &executor_mapping),
            Err(ApprovalError::AlreadyConsumed)
        ));
    }

    fn mapping(login: &str) -> PrincipalMapping {
        PrincipalMapping {
            issuer: "https://sso.example/realms/main".to_string(),
            subject: "subject-1".to_string(),
            forgejo_login: login.to_string(),
            forgejo_user_id: Some(42),
            forgejo_email: None,
            forgejo_full_name: None,
            enabled: true,
            principal_type: PrincipalKind::Agent,
            api_token_env: Some("FORGEJO_TOKEN".to_string()),
        }
    }

    fn staged_manifest_request() -> McpProbeRequest {
        McpProbeRequest {
            operation: "update_repository_file".to_string(),
            requested_operation: None,
            target: Some("rawholding/smoothie:uv.lock".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(
                r#"{"branch":"fix/pr5","sha":"17ed8217bd16637f20f62d82223acc58ce30858d","content_sha256":"43d172d808ab82ec24ed10f2fe90d0f329284664020a02a05c48392c0c2fa107","staging_id":"01932f4a-7b6e-7000-8000-000000000001","message":"update uv.lock"}"#.to_string(),
            ),
            approval_id: None,
            dry_run: false,
            unknown_fields: Default::default(),
        }
    }

    #[test]
    fn approval_accepts_hash_bound_staged_manifest_without_inline_content() {
        let dir = std::env::temp_dir().join(format!("approval-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = staged_manifest_request();
        let grant = store
            .create(
                "update_repository_file",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );
        request.body = Some(r#"{"branch":"fix/pr5","sha":"17ed8217","content_sha256":"43d172d8","staging_id":"01932f4a-7b6e-7000-8000-000000000001","message":"tampered"}"#.to_string());
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));
    }

    #[test]
    fn approval_treats_an_omitted_or_empty_body_as_empty_json() {
        let dir =
            std::env::temp_dir().join(format!("approval-empty-body-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        request.body = None;
        let canonical_empty_hash = request_body_hash(&request);
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        request.body = Some("{}".to_string());
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );

        request.body = Some(String::new());
        assert_eq!(request_body_hash(&request), canonical_empty_hash);
        request.body = Some(" ".to_string());
        assert_ne!(request_body_hash(&request), canonical_empty_hash);
    }

    #[test]
    fn approval_rejects_wrong_branch_or_current_sha_in_staged_manifest() {
        let dir = std::env::temp_dir().join(format!("approval-branch-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = staged_manifest_request();
        let grant = store
            .create(
                "update_repository_file",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        request.body = Some(
            r#"{"branch":"main","sha":"17ed8217bd16637f20f62d82223acc58ce30858d","content_sha256":"43d172d808ab82ec24ed10f2fe90d0f329284664020a02a05c48392c0c2fa107","staging_id":"01932f4a-7b6e-7000-8000-000000000001","message":"update uv.lock"}"#.to_string(),
        );
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));

        request.body = Some(
            r#"{"branch":"fix/pr5","sha":"0000000000000000000000000000000000000000","content_sha256":"43d172d808ab82ec24ed10f2fe90d0f329284664020a02a05c48392c0c2fa107","staging_id":"01932f4a-7b6e-7000-8000-000000000001","message":"update uv.lock"}"#.to_string(),
        );
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));
    }

    #[test]
    fn approval_rejects_wrong_target_for_staged_manifest() {
        let dir = std::env::temp_dir().join(format!("approval-target-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = staged_manifest_request();
        let grant = store
            .create(
                "update_repository_file",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        request.target = Some("rawholding/other:uv.lock".to_string());
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::TargetMismatch)
        ));
    }

    #[test]
    fn approval_accepts_hash_bound_commit_manifest_without_inline_content() {
        let dir = std::env::temp_dir().join(format!("approval-commit-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = McpProbeRequest {
            operation: "commit_repository_files".to_string(),
            requested_operation: None,
            target: Some("rawholding/smoothie".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(
                r#"{"branch":"fix/pr5","sha":"17ed8217bd16637f20f62d82223acc58ce30858d","message":"bulk update","files":[{"operation":"update","path":"uv.lock","sha":"blob123","staging_id":"01932f4a-7b6e-7000-8000-000000000001","content_sha256":"43d172d808ab82ec24ed10f2fe90d0f329284664020a02a05c48392c0c2fa107"}]}"#.to_string(),
            ),
            approval_id: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let grant = store
            .create(
                "commit_repository_files",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );
        request.body = Some(
            r#"{"branch":"fix/pr5","sha":"17ed8217","message":"tampered","files":[{"operation":"update","path":"uv.lock","sha":"blob123","staging_id":"01932f4a-7b6e-7000-8000-000000000001","content_sha256":"43d172d8"}]}"#.to_string(),
        );
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));
    }

    #[test]
    fn approval_rejects_wrong_repository_target_for_commit_manifest() {
        let dir =
            std::env::temp_dir().join(format!("approval-commit-target-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = McpProbeRequest {
            operation: "commit_repository_files".to_string(),
            requested_operation: None,
            target: Some("rawholding/smoothie".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(
                r#"{"branch":"main","sha":"17ed8217bd16637f20f62d82223acc58ce30858d","message":"bulk update","files":[{"operation":"delete","path":"old.txt","sha":"blob123"}]}"#.to_string(),
            ),
            approval_id: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let grant = store
            .create(
                "commit_repository_files",
                &request,
                &approver,
                &approver_mapping,
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        request.target = Some("rawholding/other".to_string());
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::TargetMismatch)
        ));
    }

    #[test]
    fn approval_is_bound_to_exact_body() {
        let dir = std::env::temp_dir().join(format!("approval-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );

        request.body = Some("different".to_string());
        assert!(matches!(
            store.validate(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));
    }

    #[test]
    fn approval_rejects_principal_mismatch() {
        let dir = std::env::temp_dir().join(format!("approval-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let mut request = request("delete_repository");
        let grant = store
            .create(
                "delete_repository",
                &request,
                &principal("subject-1"),
                &mapping("agent-user"),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(matches!(
            store.validate(&request, &principal("subject-1"), &mapping("agent-user")),
            Err(ApprovalError::ApproverExecutorSame)
        ));
    }

    #[test]
    fn expired_approval_cannot_be_consumed() {
        let dir = std::env::temp_dir().join(format!("approval-expired-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 1);
        let mut request = request("merge_pull_request");
        let grant = store
            .create(
                "merge_pull_request",
                &request,
                &principal("approver"),
                &mapping("approver-user"),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(matches!(
            store.validate(&request, &principal("executor"), &mapping("executor-user")),
            Err(ApprovalError::Expired)
        ));
    }

    #[test]
    fn consumed_approval_cannot_be_replayed() {
        let dir = std::env::temp_dir().join(format!("approval-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let mut request = request("merge_pull_request");
        let grant = store
            .create(
                "merge_pull_request",
                &request,
                &principal("approver"),
                &mapping("approver-user"),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(
            store
                .consume(&request, &principal("executor"), &mapping("executor-user"))
                .is_ok()
        );
        assert!(matches!(
            store.validate(&request, &principal("executor"), &mapping("executor-user")),
            Err(ApprovalError::AlreadyConsumed)
        ));
    }

    #[test]
    fn concurrent_consumers_allow_exactly_one_execution() {
        let path = std::env::temp_dir().join(format!("approval-{}.jsonl", Uuid::now_v7()));
        let first_store = ApprovalStore::new(path.clone(), 60);
        let second_store = ApprovalStore::new(path, 60);
        let approved_request = request("merge_pull_request");
        let grant = first_store
            .create(
                "merge_pull_request",
                &approved_request,
                &principal("approver"),
                &mapping("approver-user"),
            )
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let run_consumer = |store: ApprovalStore, barrier: Arc<Barrier>| {
            let approval_id = grant.approval_id.to_string();
            std::thread::spawn(move || {
                let mut request = request("merge_pull_request");
                request.approval_id = Some(approval_id);
                barrier.wait();
                store.consume(&request, &principal("executor"), &mapping("executor-user"))
            })
        };
        let first = run_consumer(first_store, Arc::clone(&barrier));
        let second = run_consumer(second_store, barrier);
        let results = [first.join().unwrap(), second.join().unwrap()];

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(ApprovalError::AlreadyConsumed)))
                .count(),
            1
        );
    }

    fn issue_state_request(state: &str) -> McpProbeRequest {
        let mut request = request("update_issue_state");
        request.target = Some("rawholding/example#447".to_string());
        request.body = Some(format!("{{\"state\":\"{state}\"}}"));
        request
    }

    #[test]
    fn issue_state_approval_refuses_the_same_mapped_principal() {
        let dir =
            std::env::temp_dir().join(format!("approval-issue-state-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver-subject");
        let approver_mapping = mapping("approver-user");
        let mut request = issue_state_request("closed");
        let grant = store
            .create("update_issue_state", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        // Same Keycloak principal is rejected.
        assert!(matches!(
            store.validate(&request, &approver, &approver_mapping),
            Err(ApprovalError::ApproverExecutorSame)
        ));
        // A different Keycloak principal on the same mapped Forgejo login is rejected.
        let other_subject = principal("another-subject");
        assert!(matches!(
            store.validate(&request, &other_subject, &approver_mapping),
            Err(ApprovalError::ApproverExecutorSame)
        ));
        // Nothing was consumed by the refusals.
        let executor = principal("executor-subject");
        let executor_mapping = mapping("executor-user");
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );

        // The state transition itself is bound to the approved body.
        let mut tampered = request.clone();
        tampered.body = Some("{\"state\":\"open\"}".to_string());
        assert!(matches!(
            store.validate(&tampered, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));

        // A single approval authorizes exactly one transition.
        assert!(
            store
                .consume(&request, &executor, &executor_mapping)
                .is_ok()
        );
        assert!(matches!(
            store.consume(&request, &executor, &executor_mapping),
            Err(ApprovalError::AlreadyConsumed)
        ));
    }

    #[test]
    fn released_attempt_survives_a_refusal_and_allows_the_same_record_to_merge() {
        let dir = std::env::temp_dir().join(format!("approval-release-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        // A concurrent executor cannot claim a record that is in flight.
        assert!(matches!(
            store.begin_attempt(&request, &principal("other"), &mapping("other-user")),
            Err(ApprovalError::AttemptInProgress)
        ));
        // Forgejo refused the merge before it could have an effect.
        store
            .release_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        // The same record and payload may now merge.
        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        store
            .complete_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        // Replaying the now-consumed record is still refused.
        assert!(matches!(
            store.begin_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::AlreadyConsumed)
        ));
    }

    #[test]
    fn unresolved_attempt_allows_exactly_one_retry_then_names_the_remedy() {
        let dir = std::env::temp_dir().join(format!("approval-retry-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        store
            .record_failed_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        // One retry is allowed against the same bound payload.
        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        store
            .record_failed_attempt(&request, &executor, &executor_mapping)
            .unwrap();

        let err = store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap_err();
        assert!(matches!(err, ApprovalError::RetryExhausted));
        assert!(
            err.to_string()
                .contains("a new approval record is required"),
            "{err}"
        );
    }

    #[test]
    fn completion_and_release_require_a_claimed_attempt() {
        let dir = std::env::temp_dir().join(format!("approval-state-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 60);
        let approver = principal("approver");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        // Neither a completion nor a release can act on an issued record.
        assert!(matches!(
            store.complete_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::NotAttempting)
        ));
        assert!(matches!(
            store.release_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::NotAttempting)
        ));
        assert!(
            store
                .validate(&request, &executor, &executor_mapping)
                .is_ok()
        );
    }

    #[test]
    fn a_claimed_attempt_finishes_after_the_record_ttl() {
        let dir = std::env::temp_dir().join(format!("approval-ttl-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(dir, 1);
        let approver = principal("approver");
        let approver_mapping = mapping("approver-user");
        let executor = principal("executor");
        let executor_mapping = mapping("executor-user");
        let mut request = request("merge_pull_request");
        let grant = store
            .create("merge_pull_request", &request, &approver, &approver_mapping)
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());

        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        // The claim proved validity before dispatch; a long merge must not be
        // reported as a lost result because the record's TTL elapsed meanwhile.
        assert!(
            store
                .complete_attempt(&request, &executor, &executor_mapping)
                .is_ok()
        );
        assert!(matches!(
            store.begin_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::AlreadyConsumed)
        ));
    }
}
