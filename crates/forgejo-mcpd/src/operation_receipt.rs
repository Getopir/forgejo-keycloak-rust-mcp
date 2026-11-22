// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable gateway-owned receipts for one exact upstream mutation.
//!
//! The gateway is the process that owns the upstream Forgejo call, so it is the
//! only party that can record an intent before dispatch and observe the
//! authoritative terminal state afterwards. A caller-supplied status, a caller
//! PID, or a generic object readback is never terminal evidence here.
//!
//! The store keeps one bounded JSON record per caller-supplied `operation_id`
//! in one directory shared by every gateway process. Records are created with
//! exclusive OS file locking, replaced atomically and synchronized before the
//! upstream request. An incomplete temporary file is never authoritative.

use crate::hex::lower_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_RECORD_BYTES: u64 = 64 * 1024;
const MAX_IDENTIFIER_CHARS: usize = 200;
const MAX_READBACK_REF_CHARS: usize = 512;
const MAX_DETAIL_CHARS: usize = 500;
const SCHEMA_VERSION: u32 = 1;

/// One caller-supplied operation identity bound to the broker lease and fence
/// that authorised it. The gateway records these values but never treats them
/// as authorization: the authenticated principal comes from the request
/// certificate, and terminal state comes from the gateway's own readback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationLease {
    /// Stable identity of one exact mutation. Retries reuse it; a new mutation
    /// uses a new identity.
    pub operation_id: String,
    /// Optional broker-side per-endpoint payload digest, recorded verbatim and
    /// never compared with the gateway's own operation digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_payload_digest: Option<String>,
    /// Broker lease identity that authorised the operation.
    pub lease_id: String,
    /// Broker fence; a settlement must present the same value.
    pub fence: u64,
    /// Resource-owning host recorded on the lease.
    pub host_id: String,
    /// Resource-owning process generation recorded on the lease.
    pub instance_id: String,
}

impl OperationLease {
    pub fn validate(&self) -> Result<(), ReceiptError> {
        validate_identifier("operation_id", &self.operation_id)?;
        if let Some(digest) = self.broker_payload_digest.as_deref()
            && !is_lower_sha256(digest)
        {
            return Err(ReceiptError::Invalid(
                "broker_payload_digest must be 64 lowercase hexadecimal characters when supplied"
                    .into(),
            ));
        }
        validate_identifier("lease_id", &self.lease_id)?;
        validate_identifier("host_id", &self.host_id)?;
        validate_identifier("instance_id", &self.instance_id)?;
        Ok(())
    }
}

/// Authenticated caller identity taken from the validated MCP request, never
/// from the operation payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptPrincipal {
    pub issuer: String,
    pub subject: String,
    pub oauth_client: Option<String>,
}

impl ReceiptPrincipal {
    pub fn from_principal(principal: &identity::Principal) -> Self {
        Self {
            issuer: principal.issuer.clone(),
            subject: principal.subject.clone(),
            oauth_client: principal.oauth_client.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    /// Durable intent exists; the gateway has not dispatched the upstream call.
    Recorded,
    /// The gateway persisted this state immediately before the upstream call.
    /// The outcome is not known yet.
    Dispatched,
    /// Authoritative readback proved the mutation applied.
    Succeeded,
    /// Definitive evidence (a local pre-dispatch refusal or an explicit
    /// pre-mutation upstream rejection) proves the mutation did not apply.
    Refused,
    /// The upstream call may still apply. Never terminal and never releasable.
    Unknown,
    /// A recorded intent was explicitly released before dispatch.
    Cancelled,
}

impl std::fmt::Display for ReceiptStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl ReceiptStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Dispatched => "dispatched",
            Self::Succeeded => "succeeded",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
            Self::Cancelled => "cancelled",
        }
    }

    /// Only these statuses authorise a caller to release or resolve its lease.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Refused | Self::Cancelled)
    }
}

/// Authoritative Forgejo readback captured by the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptReadback {
    pub resource: String,
    pub merged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit_sha: Option<String>,
    pub readback_ref: String,
}

/// What established the terminal state of one operation. A read-only object
/// readback is never evidence that this exact operation terminated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptEvidence {
    /// This gateway process sent the upstream call and received a successful
    /// status for the exact recorded operation and head.
    GatewayUpstreamCall { upstream_status: u16 },
    /// Only an authoritative object readback was recorded. The state is useful
    /// resolution evidence but does not attribute the effect to this operation.
    AuthoritativeReadback,
}

/// One durable operation record. `observed_by` is the configured gateway
/// observer identity, never a caller argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationReceipt {
    pub schema_version: u32,
    pub operation_id: String,
    pub operation: String,
    pub target: String,
    /// SHA-256 of this gateway's canonical operation payload. It is distinct
    /// from the broker's per-endpoint `payload_digest`.
    pub operation_digest: String,
    /// Caller-supplied broker digest, recorded as opaque context and never
    /// compared with `operation_digest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_payload_digest: Option<String>,
    pub lease_id: String,
    pub fence: u64,
    pub host_id: String,
    pub instance_id: String,
    pub issuer: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client: Option<String>,
    pub observed_by: String,
    pub status: ReceiptStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ReceiptEvidence>,
    pub recorded_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<u64>,
    /// Canonical Forgejo object readback reference for the observed state.
    /// Kept at the top level because it is the machine-readable evidence a
    /// consumer resolves against; the richer object is in `readback`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback: Option<ReceiptReadback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub revision: u64,
}

impl OperationReceipt {
    fn new(
        lease: &OperationLease,
        operation_digest: &str,
        principal: &ReceiptPrincipal,
        operation: &str,
        target: &str,
        observed_by: &str,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            operation_id: lease.operation_id.clone(),
            operation: operation.to_string(),
            target: target.to_string(),
            operation_digest: operation_digest.to_string(),
            broker_payload_digest: lease.broker_payload_digest.clone(),
            lease_id: lease.lease_id.clone(),
            fence: lease.fence,
            host_id: lease.host_id.clone(),
            instance_id: lease.instance_id.clone(),
            issuer: principal.issuer.clone(),
            subject: principal.subject.clone(),
            oauth_client: principal.oauth_client.clone(),
            observed_by: observed_by.to_string(),
            status: ReceiptStatus::Recorded,
            evidence: None,
            recorded_at_ms: now_ms(),
            dispatched_at_ms: None,
            observed_at_ms: None,
            readback_ref: None,
            readback: None,
            detail: None,
            revision: 1,
        }
    }

    fn verify_principal(&self, principal: &ReceiptPrincipal) -> Result<(), ReceiptError> {
        if self.issuer != principal.issuer || self.subject != principal.subject {
            return Err(ReceiptError::ForeignPrincipal);
        }
        if self.oauth_client != principal.oauth_client {
            return Err(ReceiptError::ForeignPrincipal);
        }
        Ok(())
    }

    fn verify_binding(
        &self,
        lease: &OperationLease,
        principal: &ReceiptPrincipal,
        operation: &str,
        target: &str,
    ) -> Result<(), ReceiptError> {
        self.verify_principal(principal)?;
        if self.operation != operation {
            return Err(ReceiptError::Binding(format!(
                "operation is bound to {}, not {operation}",
                self.operation
            )));
        }
        if self.target != target {
            return Err(ReceiptError::Binding(
                "target differs from the recorded operation target".into(),
            ));
        }
        if self.broker_payload_digest != lease.broker_payload_digest {
            return Err(ReceiptError::Binding(
                "broker_payload_digest differs from the recorded operation binding".into(),
            ));
        }
        for (name, recorded, supplied) in [
            ("lease_id", self.lease_id.as_str(), lease.lease_id.as_str()),
            ("host_id", self.host_id.as_str(), lease.host_id.as_str()),
            (
                "instance_id",
                self.instance_id.as_str(),
                lease.instance_id.as_str(),
            ),
        ] {
            if recorded != supplied {
                return Err(ReceiptError::Binding(format!(
                    "{name} differs from the recorded operation binding"
                )));
            }
        }
        if self.fence != lease.fence {
            return Err(ReceiptError::Binding(
                "fence differs from the recorded operation binding".into(),
            ));
        }
        Ok(())
    }

    fn ensure_readback(readback: &ReceiptReadback) -> Result<(), ReceiptError> {
        if !readback.merged {
            return Err(ReceiptError::Invalid(
                "a success receipt requires authoritative readback merged=true".into(),
            ));
        }
        if readback.resource.trim().is_empty() {
            return Err(ReceiptError::Invalid(
                "a success receipt requires the observed resource".into(),
            ));
        }
        if readback.readback_ref.trim().is_empty()
            || readback.readback_ref.chars().count() > MAX_READBACK_REF_CHARS
        {
            return Err(ReceiptError::Invalid(
                "a success receipt requires a bounded readback_ref".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error("operation receipt store is not configured; set FORGEJO_MCPD_OPERATION_RECEIPT_DIR")]
    NotConfigured,
    #[error("operation receipt store is busy; retry after the active transition finishes")]
    Busy,
    #[error("invalid operation receipt input: {0}")]
    Invalid(String),
    #[error("operation receipt not found for this authenticated principal")]
    NotFound,
    #[error("operation receipt belongs to a different authenticated principal")]
    ForeignPrincipal,
    #[error("operation receipt binding mismatch: {0}")]
    Binding(String),
    #[error(
        "operation {status} state cannot be released; reconcile it from the authoritative receipt first"
    )]
    ReleaseRefused { status: ReceiptStatus },
    #[error("operation receipt storage failed; the receipt cannot be trusted: {0}")]
    Storage(String),
}

fn storage(err: impl std::fmt::Display) -> ReceiptError {
    ReceiptError::Storage(err.to_string())
}

/// A directory-backed receipt store. With no directory the provider is
/// disabled and every receipt-bearing call fails closed.
#[derive(Clone, Default)]
pub struct OperationReceiptStore {
    directory: Option<PathBuf>,
    observer_id: Option<String>,
}

impl OperationReceiptStore {
    pub fn new(directory: Option<PathBuf>, observer_id: &str) -> Result<Self, ReceiptError> {
        let observer_id = observer_id.trim();
        if observer_id.is_empty()
            || observer_id.chars().count() > MAX_IDENTIFIER_CHARS
            || observer_id.chars().any(char::is_control)
        {
            return Err(ReceiptError::Invalid(
                "operation observer id must be 1 to 200 characters without control characters"
                    .into(),
            ));
        }
        if let Some(path) = &directory {
            std::fs::create_dir_all(path).map_err(storage)?;
            let probe = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path.join("store.lock"))
                .map_err(storage)?;
            probe.sync_all().map_err(storage)?;
        }
        Ok(Self {
            directory,
            observer_id: Some(observer_id.to_string()),
        })
    }

    pub fn enabled(&self) -> bool {
        self.directory.is_some()
    }

    pub fn observer_id(&self) -> &str {
        self.observer_id
            .as_deref()
            .unwrap_or("forgejo-mcpd-gateway")
    }

    /// Create the durable intent for one exact operation, or return the
    /// existing record when the same identity and binding are reused.
    pub fn record_intent(
        &self,
        lease: &OperationLease,
        principal: &ReceiptPrincipal,
        operation: &str,
        target: &str,
        operation_digest: &str,
    ) -> Result<OperationReceipt, ReceiptError> {
        lease.validate()?;
        if !is_lower_sha256(operation_digest) {
            return Err(ReceiptError::Invalid(
                "operation_digest must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        if target.trim().is_empty() || target.chars().count() > MAX_IDENTIFIER_CHARS {
            return Err(ReceiptError::Invalid(
                "operation target must be a bounded non-empty resource identity".into(),
            ));
        }
        self.with_lock(|directory| {
            if let Some(existing) = self.read_record(directory, &lease.operation_id)? {
                existing.verify_binding(lease, principal, operation, target)?;
                if existing.operation_digest != operation_digest {
                    return Err(ReceiptError::Binding(
                        "operation_digest differs from the recorded gateway operation payload"
                            .into(),
                    ));
                }
                return Ok(existing);
            }
            let record = OperationReceipt::new(
                lease,
                operation_digest,
                principal,
                operation,
                target,
                self.observer_id(),
            );
            self.write_record(directory, &record)?;
            Ok(record)
        })
    }

    /// Persist `dispatched` immediately before the upstream call. A second
    /// claim is refused so one operation identity cannot dispatch twice.
    pub fn claim_dispatch(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
    ) -> Result<OperationReceipt, ReceiptError> {
        self.transition(operation_id, principal, |record| match record.status {
            ReceiptStatus::Recorded => {
                record.status = ReceiptStatus::Dispatched;
                record.dispatched_at_ms = Some(now_ms());
                Ok(())
            }
            status => Err(ReceiptError::Binding(format!(
                "operation state is {} and will not be dispatched again",
                status.as_str()
            ))),
        })
    }

    /// Record authoritative terminal success. Repeating the same terminal
    /// observation returns the stored record unchanged.
    pub fn record_success(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
        readback: ReceiptReadback,
        evidence: ReceiptEvidence,
    ) -> Result<OperationReceipt, ReceiptError> {
        if !matches!(evidence, ReceiptEvidence::GatewayUpstreamCall { .. }) {
            return Err(ReceiptError::Invalid(
                "success requires evidence from this gateway's own upstream call; a readback alone never attributes the effect to one operation"
                    .into(),
            ));
        }
        OperationReceipt::ensure_readback(&readback)?;
        self.transition(operation_id, principal, |record| match record.status {
            ReceiptStatus::Succeeded => Ok(()),
            ReceiptStatus::Dispatched | ReceiptStatus::Unknown => {
                record.status = ReceiptStatus::Succeeded;
                record.observed_at_ms = Some(now_ms());
                record.detail = None;
                record.evidence = Some(evidence);
                record.readback_ref = Some(readback.readback_ref.clone());
                record.readback = Some(readback);
                Ok(())
            }
            status => Err(ReceiptError::Binding(format!(
                "operation state {} cannot become succeeded",
                status.as_str()
            ))),
        })
    }

    /// Record definitive evidence that the mutation did not apply.
    pub fn record_refused(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
        detail: &str,
    ) -> Result<OperationReceipt, ReceiptError> {
        let detail = bounded(detail, MAX_DETAIL_CHARS);
        self.transition(operation_id, principal, |record| match record.status {
            ReceiptStatus::Refused => Ok(()),
            ReceiptStatus::Recorded | ReceiptStatus::Dispatched => {
                record.status = ReceiptStatus::Refused;
                record.observed_at_ms = Some(now_ms());
                record.evidence = None;
                record.readback_ref = None;
                record.readback = None;
                record.detail = Some(detail);
                Ok(())
            }
            status => Err(ReceiptError::Binding(format!(
                "operation state {} cannot become refused",
                status.as_str()
            ))),
        })
    }

    /// Record that the outcome remains unknown. Readback is retained as
    /// evidence but never turns an unknown outcome into a refusal.
    pub fn record_unknown(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
        readback: Option<ReceiptReadback>,
        detail: &str,
    ) -> Result<OperationReceipt, ReceiptError> {
        let detail = bounded(detail, MAX_DETAIL_CHARS);
        if let Some(readback) = readback.as_ref()
            && (readback.readback_ref.trim().is_empty()
                || readback.readback_ref.chars().count() > MAX_READBACK_REF_CHARS)
        {
            return Err(ReceiptError::Invalid(
                "unknown outcome requires a bounded readback_ref".into(),
            ));
        }
        self.transition(operation_id, principal, |record| match record.status {
            ReceiptStatus::Dispatched | ReceiptStatus::Unknown => {
                record.status = ReceiptStatus::Unknown;
                record.observed_at_ms = Some(now_ms());
                record.evidence = readback
                    .as_ref()
                    .map(|_| ReceiptEvidence::AuthoritativeReadback);
                record.readback_ref = readback
                    .as_ref()
                    .map(|readback| readback.readback_ref.clone());
                record.readback = readback;
                record.detail = Some(detail);
                Ok(())
            }
            ReceiptStatus::Succeeded | ReceiptStatus::Refused | ReceiptStatus::Cancelled => Ok(()),
            ReceiptStatus::Recorded => Err(ReceiptError::Binding(
                "a recorded operation that was never dispatched cannot be unknown".into(),
            )),
        })
    }

    /// Release only a durable intent that never reached dispatch. A
    /// dispatched, unknown or terminal operation refuses the release.
    pub fn release(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
    ) -> Result<OperationReceipt, ReceiptError> {
        self.transition(operation_id, principal, |record| match record.status {
            ReceiptStatus::Recorded => {
                record.status = ReceiptStatus::Cancelled;
                record.observed_at_ms = Some(now_ms());
                record.detail = Some("released before upstream dispatch".into());
                Ok(())
            }
            ReceiptStatus::Cancelled => Ok(()),
            status => Err(ReceiptError::ReleaseRefused { status }),
        })
    }

    /// Load one receipt for the authenticated owner and verify every binding
    /// value supplied by the caller.
    pub fn get_bound(
        &self,
        lease: &OperationLease,
        principal: &ReceiptPrincipal,
        operation: &str,
        target: &str,
    ) -> Result<OperationReceipt, ReceiptError> {
        lease.validate()?;
        let directory = self.directory.as_ref().ok_or(ReceiptError::NotConfigured)?;
        let record = self
            .read_record(directory, &lease.operation_id)?
            .ok_or(ReceiptError::NotFound)?;
        record.verify_binding(lease, principal, operation, target)?;
        Ok(record)
    }

    fn transition<F>(
        &self,
        operation_id: &str,
        principal: &ReceiptPrincipal,
        apply: F,
    ) -> Result<OperationReceipt, ReceiptError>
    where
        F: FnOnce(&mut OperationReceipt) -> Result<(), ReceiptError>,
    {
        validate_identifier("operation_id", operation_id)?;
        self.with_lock(|directory| {
            let mut record = self
                .read_record(directory, operation_id)?
                .ok_or(ReceiptError::NotFound)?;
            record.verify_principal(principal)?;
            apply(&mut record)?;
            record.revision = record.revision.saturating_add(1);
            self.write_record(directory, &record)?;
            Ok(record)
        })
    }

    fn with_lock<T>(
        &self,
        action: impl FnOnce(&Path) -> Result<T, ReceiptError>,
    ) -> Result<T, ReceiptError> {
        let directory = self.directory.as_ref().ok_or(ReceiptError::NotConfigured)?;
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(directory.join("store.lock"))
            .map_err(storage)?;
        lock.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => ReceiptError::Busy,
            TryLockError::Error(err) => storage(err),
        })?;
        let result = action(directory);
        drop(lock);
        result
    }

    fn read_record(
        &self,
        directory: &Path,
        operation_id: &str,
    ) -> Result<Option<OperationReceipt>, ReceiptError> {
        let path = record_path(directory, operation_id);
        match File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_RECORD_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(storage)?;
                if bytes.len() as u64 > MAX_RECORD_BYTES {
                    return Err(storage("operation receipt exceeds the size limit"));
                }
                let record: OperationReceipt = serde_json::from_slice(&bytes).map_err(storage)?;
                if record.operation_id != operation_id {
                    return Err(storage("operation receipt identity mismatch"));
                }
                if record.schema_version != SCHEMA_VERSION {
                    return Err(storage("unsupported operation receipt schema version"));
                }
                Ok(Some(record))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(storage(err)),
        }
    }

    fn write_record(
        &self,
        directory: &Path,
        record: &OperationReceipt,
    ) -> Result<(), ReceiptError> {
        let bytes = serde_json::to_vec(record).map_err(storage)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(storage("operation receipt exceeds the size limit"));
        }
        let path = record_path(directory, &record.operation_id);
        let temporary = path.with_extension(format!("{}.tmp", Uuid::now_v7()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(storage)?;
        file.write_all(&bytes).map_err(storage)?;
        file.sync_all().map_err(storage)?;
        drop(file);
        std::fs::rename(&temporary, &path).map_err(storage)?;
        #[cfg(unix)]
        File::open(directory)
            .map_err(storage)?
            .sync_all()
            .map_err(storage)?;
        Ok(())
    }
}

fn record_path(directory: &Path, operation_id: &str) -> PathBuf {
    directory.join(format!(
        "{}.json",
        lower_hex(Sha256::digest(operation_id.as_bytes()))
    ))
}

fn validate_identifier(name: &str, value: &str) -> Result<(), ReceiptError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_IDENTIFIER_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(ReceiptError::Invalid(format!(
            "{name} must be 1 to {MAX_IDENTIFIER_CHARS} characters without control characters"
        )));
    }
    Ok(())
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn bounded(value: &str, limit: usize) -> String {
    let mut bounded: String = value.chars().take(limit).collect();
    if value.chars().count() > limit {
        bounded.push('…');
    }
    bounded
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Canonical JSON used for the request digest: compact serialization with
/// recursively sorted object keys, independent of serde_json's map ordering.
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut output = String::new();
    write_canonical(value, &mut output);
    output
}

fn write_canonical(value: &serde_json::Value, output: &mut String) {
    match value {
        serde_json::Value::Null => output.push_str("null"),
        serde_json::Value::Bool(value) => {
            output.push_str(if *value { "true" } else { "false" });
        }
        serde_json::Value::Number(value) => output.push_str(&value.to_string()),
        serde_json::Value::String(value) => {
            output.push_str(
                &serde_json::to_string(value).expect("string serialization should not fail"),
            );
        }
        serde_json::Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(value, output);
            }
            output.push(']');
        }
        serde_json::Value::Object(values) => {
            let mut keys: Vec<&String> = values.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).expect("key serialization should not fail"),
                );
                output.push(':');
                write_canonical(&values[key.as_str()], output);
            }
            output.push('}');
        }
    }
}

/// Digest of one canonical operation payload.
pub fn payload_digest(payload: &serde_json::Value) -> String {
    lower_hex(Sha256::digest(canonical_json(payload).as_bytes()))
}
