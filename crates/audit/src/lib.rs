// SPDX-License-Identifier: AGPL-3.0-or-later

use policy::RiskClass;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Wall-clock time for the audit record. Millisecond precision is enough to
/// order changes and is stable across JSONL consumers.
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub request_id: Uuid,
    /// When the event was recorded. Defaulted so existing JSONL records remain
    /// readable after the field was added.
    #[serde(default)]
    pub timestamp_epoch_ms: u64,
    pub issuer: String,
    pub subject: String,
    pub oauth_client: Option<String>,
    pub principal_type: PrincipalType,
    pub forgejo_user_id: Option<i64>,
    pub forgejo_login: Option<String>,
    /// How the request reached the gateway: through the model-facing wrapper or
    /// directly from the caller's own OAuth client. It is attribution only and
    /// never contributes to an allow or deny decision. Defaulted so existing
    /// JSONL records remain readable after the field was added.
    #[serde(default)]
    pub call_path: CallPath,
    pub tool: String,
    pub target: Option<String>,
    /// Stable resource URI for operations whose target alone cannot identify
    /// the affected resource, such as a webhook id. Bounded and never secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<String>,
    /// Canonical validated destination URL for egress operations. Never a
    /// secret value or an authorization header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub risk: RiskClass,
    pub decision: AuditDecision,
    pub approval_id: Option<String>,
    pub forgejo_status: Option<u16>,
    pub duration_ms: u64,
    pub response_bytes: usize,
    /// Bounded operation-specific before/after evidence. It names settings,
    /// never credentials or request bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    Human,
    Agent,
    Unknown,
}

/// The sanctioned request path named by the caller, recorded for attribution.
///
/// The model-facing wrapper (`punch_mcp_call`) sets the
/// `X-Punch-Call-Path: wrapper` header. Every other arrival, including a direct
/// streamable-HTTP call from an agent's own OAuth client, is `direct`. The value
/// is caller-declared evidence, never an authorization input: an unrecognized
/// or missing header is `direct` and no decision changes because of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallPath {
    #[default]
    Direct,
    Wrapper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
    DownstreamFailure,
}

impl AuditEvent {
    pub fn contains_sensitive_material(&self) -> bool {
        let serialized = serde_json::to_string(self)
            .unwrap_or_default()
            .to_lowercase();
        [
            "authorization",
            "bearer ",
            "access_token",
            "refresh_token",
            "pat_",
        ]
        .iter()
        .any(|needle| serialized.contains(needle))
    }
}

#[derive(Debug)]
pub struct JsonlAuditSink {
    file: Mutex<File>,
}

impl JsonlAuditSink {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn record(&self, event: &AuditEvent) -> io::Result<()> {
        let mut record = serde_json::to_vec(event).map_err(io::Error::other)?;
        record.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("audit sink lock poisoned"))?;
        file.write_all(&record)?;
        file.flush()?;
        file.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn audit_event_does_not_report_sensitive_marker_for_normal_data() {
        let event = test_event();
        assert!(!event.contains_sensitive_material());
    }

    #[test]
    fn jsonl_sink_appends_complete_records() {
        let path = std::env::temp_dir().join(format!("audit-{}.jsonl", Uuid::now_v7()));
        let sink = JsonlAuditSink::open(&path).unwrap();
        sink.record(&test_event()).unwrap();
        sink.record(&test_event()).unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        let records = contents
            .lines()
            .map(serde_json::from_str::<AuditEvent>)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 2);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn operation_details_are_optional_and_survive_serialization() {
        let mut event = test_event();
        let value = serde_json::to_value(&event).unwrap();
        assert!(value.get("details").is_none());
        event.details = Some(serde_json::json!({
            "before": {"required_approvals": 1},
            "after": {"required_approvals": 1, "push_whitelist_usernames": []},
            "approval_id": "01910000-0000-7000-8000-000000000001"
        }));
        let value = serde_json::to_value(&event).unwrap();
        assert!(event.timestamp_epoch_ms > 0);
        assert_eq!(value["timestamp_epoch_ms"], event.timestamp_epoch_ms);
        assert_eq!(value["details"]["before"]["required_approvals"], 1);
        assert_eq!(
            value["details"]["approval_id"],
            "01910000-0000-7000-8000-000000000001"
        );
    }

    #[test]
    fn downstream_failure_has_a_distinct_structured_decision() {
        let mut event = test_event();
        event.decision = AuditDecision::DownstreamFailure;
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["decision"], "downstream_failure");
    }

    #[test]
    fn call_path_is_always_a_machine_readable_field() {
        let mut event = test_event();
        assert_eq!(
            serde_json::to_value(&event).unwrap()["call_path"],
            "wrapper"
        );
        event.call_path = CallPath::Direct;
        assert_eq!(serde_json::to_value(&event).unwrap()["call_path"], "direct");
    }

    #[test]
    fn older_records_without_call_path_read_as_direct() {
        let mut value = serde_json::to_value(test_event()).unwrap();
        value.as_object_mut().unwrap().remove("call_path");
        let event = serde_json::from_value::<AuditEvent>(value).unwrap();
        assert_eq!(event.call_path, CallPath::Direct);
    }

    fn test_event() -> AuditEvent {
        AuditEvent {
            request_id: Uuid::nil(),
            timestamp_epoch_ms: now_epoch_ms(),
            issuer: "https://sso.example/realms/company".to_string(),
            subject: "sub".to_string(),
            oauth_client: Some("agent-client".to_string()),
            principal_type: PrincipalType::Agent,
            forgejo_user_id: Some(42),
            forgejo_login: Some("bot-agent".to_string()),
            call_path: CallPath::Wrapper,
            tool: "gateway_probe".to_string(),
            target: None,
            resource_uri: None,
            url: None,
            risk: RiskClass::ReadPrivate,
            decision: AuditDecision::Allow,
            approval_id: None,
            forgejo_status: None,
            duration_ms: 1,
            response_bytes: 100,
            details: None,
        }
    }
}
