// SPDX-License-Identifier: AGPL-3.0-or-later

//! The reviewed webhook write surface.
//!
//! `create_webhook`, `update_webhook`, and `delete_webhook` are destructive
//! data-egress configuration: one hook can send every repository event to an
//! arbitrary URL. Every write therefore requires a dedicated scope, a
//! single-use exact-payload approval from a different mapped principal, a
//! deployment-owned URL allowlist with default deny, reference-only secrets,
//! and a verified readback. `test_webhook` is a bounded, rate-limited network
//! egress that accepts no caller payload.

use super::*;
use forgejo::{
    CreateWebhookConfig, CreateWebhookRequest, EditWebhookConfig, EditWebhookRequest,
    WebhookCurrentState, WebhookSummary,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const WEBHOOK_URL_MAX_BYTES: usize = 2048;
pub const WEBHOOK_BRANCH_FILTER_MAX_BYTES: usize = 255;
pub const WEBHOOK_MAX_EVENTS: usize = 50;
pub const WEBHOOK_AUTHORIZATION_HEADER_MAX_BYTES: usize = 8192;
const MAX_REFERENCE_NAME_BYTES: usize = 128;
const DEFAULT_TEST_LIMIT_REQUESTS: u32 = 3;
const DEFAULT_TEST_LIMIT_WINDOW_SECONDS: u64 = 60;
const MAX_TEST_LIMIT_KEYS: usize = 10_000;
const CREDENTIAL_QUERY_NAMES: [&str; 6] = [
    "token",
    "secret",
    "password",
    "key",
    "signature",
    "access_token",
];

/// The pinned Forgejo 17.0.1 webhook selector vocabulary. Output-only names are
/// rejected before any Forgejo call because Forgejo silently ignores them.
pub const WEBHOOK_EVENT_SELECTORS: [&str; 37] = [
    "create",
    "delete",
    "fork",
    "push",
    "issues",
    "issue_assign",
    "issue_label",
    "issue_milestone",
    "issue_comment",
    "pull_request",
    "pull_request_assign",
    "pull_request_label",
    "pull_request_milestone",
    "pull_request_comment",
    "pull_request_review",
    "pull_request_sync",
    "pull_request_review_request",
    "wiki",
    "repository",
    "release",
    "package",
    "action_run_failure",
    "action_run_success",
    "workflow_run_blocked",
    "workflow_run_cancelled",
    "workflow_run_failure",
    "workflow_run_running",
    "workflow_run_skipped",
    "workflow_run_success",
    "workflow_run_waiting",
    "workflow_job_blocked",
    "workflow_job_cancelled",
    "workflow_job_failure",
    "workflow_job_running",
    "workflow_job_skipped",
    "workflow_job_success",
    "workflow_job_waiting",
];

const OUTPUT_ONLY_EVENTS: [&str; 3] = [
    "pull_request_review_approved",
    "pull_request_review_rejected",
    "pull_request_review_comment",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WebhookWriteError {
    #[error("webhook write body must be a JSON object containing only the reviewed fields")]
    InvalidBody,
    #[error(
        "webhook target must be owner/repository, forgejo://repository/owner/repository, an organization name, or forgejo://organization/organization"
    )]
    InvalidTarget,
    #[error("webhook type must be forgejo and content_type must be json or form")]
    InvalidType,
    #[error("webhook events must contain between one and fifty unique known selectors")]
    InvalidEvents,
    #[error(
        "pull_request_review_approved, pull_request_review_rejected, and pull_request_review_comment are hook-document readback names, not Forgejo selectors; use pull_request_review for approved and rejected reviews and pull_request_comment for the pull-request comment event"
    )]
    OutputOnlyEvent,
    #[error(
        "webhook branch_filter must be at most 255 UTF-8 bytes, contain no control character, and be a well-formed glob"
    )]
    InvalidBranchFilter,
    #[error("webhook URL must be an absolute http or https URL at most 2048 bytes")]
    InvalidUrl,
    #[error(
        "webhook URL must not contain credentials, a fragment, a control character, or a credential-named query parameter"
    )]
    UnsafeUrl,
    #[error("webhook URL host and port are not in the configured allowlist")]
    UrlNotAllowed,
    #[error(
        "webhook URL names a loopback, private, link-local, or metadata address without an explicit host:port allowlist entry"
    )]
    PrivateUrlNotAllowed,
    #[error("webhook secret reference must be env:NAME or file:NAME with a valid bounded name")]
    InvalidSecretReference,
    #[error(
        "webhook secret_ref is not accepted on update because the pinned Forgejo 17.0.1 PATCH route ignores config.secret; rotate with an approved delete followed by an approved create"
    )]
    SecretRotationNotSupported,
    #[error(
        "update_webhook requires url, events, branch_filter, and active because the pinned Forgejo PATCH route resets omitted values"
    )]
    MissingUpdateFields,
    #[error("authorization_header_ref and clear_authorization_header are mutually exclusive")]
    ConflictingAuthorizationHeader,
    #[error("the referenced webhook secret is missing, empty, or unreadable")]
    SecretUnavailable,
    #[error("the webhook secret directory is not configured; file: references are unavailable")]
    SecretDirectoryNotConfigured,
    #[error(
        "the resolved authorization header must be non-empty, at most 8192 bytes, and free of CR or LF"
    )]
    InvalidAuthorizationHeader,
    #[error(
        "test_webhook is limited to repository hooks because the pinned contract has no organization test route"
    )]
    OrganizationTestNotSupported,
    #[error("hook_id is required as a positive integer in the webhook body")]
    InvalidHookId,
    #[error("webhook readback mismatch on {fields}")]
    ReadbackMismatch { fields: &'static str },
    #[error("the stored hook has no URL to revalidate before a test delivery")]
    MissingStoredUrl,
    #[error(
        "test_webhook rate limit reached for this hook; retry after {retry_after_seconds} seconds"
    )]
    TestRateLimited { retry_after_seconds: u64 },
}

/// One parsed `env:` or `file:` reference. Only the reference string ever
/// enters an approval, audit record, or error. The resolved value is held for
/// one call and dropped without serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretReference {
    Env(String),
    File(String),
}

impl SecretReference {
    pub fn parse(value: &str) -> Result<Self, WebhookWriteError> {
        if let Some(name) = value.strip_prefix("env:") {
            if valid_env_name(name) {
                return Ok(Self::Env(name.to_string()));
            }
            return Err(WebhookWriteError::InvalidSecretReference);
        }
        if let Some(name) = value.strip_prefix("file:") {
            if valid_file_name(name) {
                return Ok(Self::File(name.to_string()));
            }
            return Err(WebhookWriteError::InvalidSecretReference);
        }
        Err(WebhookWriteError::InvalidSecretReference)
    }

    /// Resolve the referenced value server-side. A missing or empty value is a
    /// bounded error that names neither the value nor the secret store.
    fn resolve(&self, secret_dir: Option<&Path>) -> Result<String, WebhookWriteError> {
        match self {
            Self::Env(name) => std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or(WebhookWriteError::SecretUnavailable),
            Self::File(name) => {
                let directory =
                    secret_dir.ok_or(WebhookWriteError::SecretDirectoryNotConfigured)?;
                std::fs::read_to_string(directory.join(name))
                    .ok()
                    .filter(|value| !value.is_empty())
                    .ok_or(WebhookWriteError::SecretUnavailable)
            }
        }
    }
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REFERENCE_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REFERENCE_NAME_BYTES
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_authorization_header(value: &str) -> Result<(), WebhookWriteError> {
    if value.is_empty()
        || value.len() > WEBHOOK_AUTHORIZATION_HEADER_MAX_BYTES
        || value.contains(['\r', '\n'])
    {
        return Err(WebhookWriteError::InvalidAuthorizationHeader);
    }
    Ok(())
}

/// A deployment-owned URL allowlist. There are no default entries, so an
/// unconfigured gateway accepts no create or update destination at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebhookUrlAllowlist {
    entries: Vec<AllowlistEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowlistEntry {
    host: String,
    port: Option<u16>,
}

impl WebhookUrlAllowlist {
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut parsed = Vec::new();
        for entry in entries {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            parsed.push(parse_allowlist_entry(entry)?);
        }
        Ok(Self { entries: parsed })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn permits(&self, host: &str, port: u16, scheme: &str, explicit_required: bool) -> bool {
        let default_port = default_port(scheme);
        self.entries.iter().any(|entry| {
            entry.host == host
                && match entry.port {
                    Some(entry_port) => entry_port == port,
                    None => !explicit_required && port == default_port,
                }
        })
    }
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

fn parse_allowlist_entry(entry: &str) -> Result<AllowlistEntry, String> {
    let (host_part, port_part) = if let Some(rest) = entry.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| {
            format!("webhook URL allowlist entry {entry:?} has an unterminated IPv6 bracket")
        })?;
        if after.is_empty() {
            (host, None)
        } else if let Some(port) = after.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err(format!(
                "webhook URL allowlist entry {entry:?} must be host, host:port, or [ipv6]:port"
            ));
        }
    } else if let Some((host, port)) = entry.rsplit_once(':') {
        if host.contains(':') {
            return Err(format!(
                "webhook URL allowlist entry {entry:?} is ambiguous; bracket IPv6 addresses"
            ));
        }
        (host, Some(port))
    } else {
        (entry, None)
    };
    let host = normalize_host(host_part)
        .ok_or_else(|| format!("webhook URL allowlist entry {entry:?} has an invalid host"))?;
    let port = match port_part {
        Some(value) => Some(
            value
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| {
                    format!("webhook URL allowlist entry {entry:?} has an invalid port")
                })?,
        ),
        None => None,
    };
    Ok(AllowlistEntry { host, port })
}

/// Normalize a host for allowlist comparison: IP literals become their
/// canonical text, domains are lowercased.
fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty()
        || host.contains(['/', '@', '?', '#', ' '])
        || host.chars().any(char::is_control)
    {
        return None;
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        return Some(address.to_string());
    }
    Some(host.to_ascii_lowercase())
}

/// A validated webhook destination: normalized text plus the host and port the
/// allowlist matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWebhookUrl {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
}

/// Validate the config-independent safety and length rules of a webhook URL
/// and return its normalized text. The allowlist check is separate because the
/// approval payload must not depend on deployment configuration.
pub fn normalize_webhook_url(raw: &str) -> Result<ValidatedWebhookUrl, WebhookWriteError> {
    if raw.len() > WEBHOOK_URL_MAX_BYTES {
        return Err(WebhookWriteError::InvalidUrl);
    }
    if raw.chars().any(char::is_control) {
        return Err(WebhookWriteError::UnsafeUrl);
    }
    let url = reqwest::Url::parse(raw).map_err(|_| WebhookWriteError::InvalidUrl)?;
    let scheme = url.scheme().to_string();
    if scheme != "http" && scheme != "https" {
        return Err(WebhookWriteError::InvalidUrl);
    }
    if url.fragment().is_some() || authority_contains_userinfo(raw) {
        return Err(WebhookWriteError::UnsafeUrl);
    }
    if url.query_pairs().any(|(name, _)| {
        CREDENTIAL_QUERY_NAMES
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&name))
    }) {
        return Err(WebhookWriteError::UnsafeUrl);
    }
    let raw_host = url.host_str().ok_or(WebhookWriteError::InvalidUrl)?;
    let host = normalize_host(raw_host).ok_or(WebhookWriteError::InvalidUrl)?;
    let port = url
        .port_or_known_default()
        .ok_or(WebhookWriteError::InvalidUrl)?;
    Ok(ValidatedWebhookUrl {
        url: url.to_string(),
        host,
        port,
        scheme,
    })
}

fn authority_contains_userinfo(raw: &str) -> bool {
    let Some((_, rest)) = raw.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.contains('@')
}

fn host_requires_explicit_entry(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return ip_requires_explicit_entry(address);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
}

fn ip_requires_explicit_entry(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_unspecified()
                || address.is_broadcast()
                || address.is_multicast()
                || is_cgnat(address)
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return ip_requires_explicit_entry(IpAddr::V4(mapped));
            }
            address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_unique_local()
                || address.is_unicast_link_local()
        }
    }
}

fn is_cgnat(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

/// The event selectors normalized for one payload: unique, sorted, and limited
/// to the pinned input vocabulary.
pub fn normalize_events(events: &[String]) -> Result<Vec<String>, WebhookWriteError> {
    if events.is_empty() || events.len() > WEBHOOK_MAX_EVENTS {
        return Err(WebhookWriteError::InvalidEvents);
    }
    let mut unique = std::collections::BTreeSet::new();
    for event in events {
        if OUTPUT_ONLY_EVENTS.contains(&event.as_str()) {
            return Err(WebhookWriteError::OutputOnlyEvent);
        }
        if !WEBHOOK_EVENT_SELECTORS.contains(&event.as_str()) {
            return Err(WebhookWriteError::InvalidEvents);
        }
        if !unique.insert(event.clone()) {
            return Err(WebhookWriteError::InvalidEvents);
        }
    }
    Ok(unique.into_iter().collect())
}

/// Expand the selected input names to the hook-document event set the pinned
/// Forgejo 17.0.1 readback reports.
pub fn expand_events(selectors: &[String]) -> std::collections::BTreeSet<String> {
    let mut expanded = std::collections::BTreeSet::new();
    for selector in selectors {
        match selector.as_str() {
            "issues" => {
                expanded.insert("issues".to_string());
                for event in [
                    "issue_assign",
                    "issue_label",
                    "issue_milestone",
                    "issue_comment",
                ] {
                    expanded.insert(event.to_string());
                }
            }
            "pull_request" => {
                for event in [
                    "pull_request",
                    "pull_request_assign",
                    "pull_request_label",
                    "pull_request_milestone",
                    "pull_request_comment",
                    "pull_request_review_approved",
                    "pull_request_review_rejected",
                    "pull_request_review_comment",
                    "pull_request_sync",
                    "pull_request_review_request",
                ] {
                    expanded.insert(event.to_string());
                }
            }
            "pull_request_review" => {
                expanded.insert("pull_request_review_approved".to_string());
                expanded.insert("pull_request_review_rejected".to_string());
            }
            "pull_request_comment" => {
                expanded.insert("pull_request_comment".to_string());
                expanded.insert("pull_request_review_comment".to_string());
            }
            other => {
                expanded.insert(other.to_string());
            }
        }
    }
    expanded
}

/// Validate the bounded branch-filter glob. Empty is the clear value.
pub fn validate_branch_filter(value: &str) -> Result<(), WebhookWriteError> {
    if value.len() > WEBHOOK_BRANCH_FILTER_MAX_BYTES
        || value.chars().any(|character| character.is_control())
    {
        return Err(WebhookWriteError::InvalidBranchFilter);
    }
    let mut chars = value.chars().peekable();
    let mut class_open = false;
    let mut brace_depth = 0u8;
    while let Some(character) = chars.next() {
        if class_open {
            match character {
                ']' => class_open = false,
                '\\' if chars.next().is_none() => {
                    return Err(WebhookWriteError::InvalidBranchFilter);
                }
                '[' => return Err(WebhookWriteError::InvalidBranchFilter),
                _ => {}
            }
            continue;
        }
        match character {
            '\\' if chars.next().is_none() => {
                return Err(WebhookWriteError::InvalidBranchFilter);
            }
            '[' => class_open = true,
            ']' => return Err(WebhookWriteError::InvalidBranchFilter),
            '{' => {
                if brace_depth >= 1 {
                    return Err(WebhookWriteError::InvalidBranchFilter);
                }
                brace_depth = 1;
            }
            '}' => {
                if brace_depth == 0 {
                    return Err(WebhookWriteError::InvalidBranchFilter);
                }
                brace_depth = 0;
            }
            _ => {}
        }
    }
    if class_open || brace_depth != 0 {
        return Err(WebhookWriteError::InvalidBranchFilter);
    }
    Ok(())
}

fn parse_body<T: DeserializeOwned>(body: Option<&str>) -> Result<T, WebhookWriteError> {
    let Some(body) = body.map(str::trim).filter(|body| !body.is_empty()) else {
        return Err(WebhookWriteError::InvalidBody);
    };
    serde_json::from_str(body).map_err(|_| WebhookWriteError::InvalidBody)
}

/// The normalized create payload. This is the exact approval body: optional
/// fields the caller omitted stay absent, but required defaults such as
/// `type: "forgejo"` and `content_type: "json"` are always present.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CreateWebhookPayload {
    #[serde(rename = "type")]
    pub hook_type: String,
    pub url: String,
    pub content_type: String,
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_filter: Option<String>,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_header_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCreateWebhookPayload {
    #[serde(rename = "type", default)]
    hook_type: Option<String>,
    url: String,
    #[serde(default)]
    content_type: Option<String>,
    events: Vec<String>,
    #[serde(default)]
    branch_filter: Option<String>,
    active: bool,
    #[serde(default)]
    secret_ref: Option<String>,
    #[serde(default)]
    authorization_header_ref: Option<String>,
}

impl CreateWebhookPayload {
    pub fn parse(body: Option<&str>) -> Result<Self, WebhookWriteError> {
        let raw: RawCreateWebhookPayload = parse_body(body)?;
        if raw.hook_type.as_deref().unwrap_or("forgejo") != "forgejo" {
            return Err(WebhookWriteError::InvalidType);
        }
        let content_type = normalize_content_type(raw.content_type.as_deref())?;
        let events = normalize_events(&raw.events)?;
        if let Some(branch_filter) = raw.branch_filter.as_deref() {
            validate_branch_filter(branch_filter)?;
        }
        let url = normalize_webhook_url(&raw.url)?;
        let secret_ref = raw
            .secret_ref
            .as_deref()
            .map(SecretReference::parse)
            .transpose()?;
        let authorization_header_ref = raw
            .authorization_header_ref
            .as_deref()
            .map(SecretReference::parse)
            .transpose()?;
        Ok(Self {
            hook_type: "forgejo".to_string(),
            url: url.url,
            content_type,
            events,
            branch_filter: raw.branch_filter,
            active: raw.active,
            secret_ref: secret_ref.map(|reference| reference_text(&reference)),
            authorization_header_ref: authorization_header_ref
                .map(|reference| reference_text(&reference)),
        })
    }
}

/// The normalized update payload. `events` and `branch_filter` are required
/// because the pinned PATCH route resets them when omitted. An empty
/// `branch_filter` clears the stored filter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateWebhookPayload {
    pub hook_id: u64,
    pub url: String,
    pub content_type: String,
    pub events: Vec<String>,
    pub branch_filter: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_header_ref: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub clear_authorization_header: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdateWebhookPayload {
    hook_id: u64,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    events: Option<Vec<String>>,
    #[serde(default)]
    branch_filter: Option<String>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    secret_ref: Option<String>,
    #[serde(default)]
    authorization_header_ref: Option<String>,
    #[serde(default)]
    clear_authorization_header: bool,
}

impl UpdateWebhookPayload {
    pub fn parse(body: Option<&str>) -> Result<Self, WebhookWriteError> {
        let raw: RawUpdateWebhookPayload = parse_body(body)?;
        if raw.hook_id == 0 {
            return Err(WebhookWriteError::InvalidHookId);
        }
        if raw.secret_ref.is_some() {
            return Err(WebhookWriteError::SecretRotationNotSupported);
        }
        if raw.clear_authorization_header && raw.authorization_header_ref.is_some() {
            return Err(WebhookWriteError::ConflictingAuthorizationHeader);
        }
        let (Some(url), Some(events), Some(branch_filter), Some(active)) =
            (raw.url, raw.events, raw.branch_filter, raw.active)
        else {
            return Err(WebhookWriteError::MissingUpdateFields);
        };
        let content_type = normalize_content_type(raw.content_type.as_deref())?;
        let events = normalize_events(&events)?;
        validate_branch_filter(&branch_filter)?;
        let url = normalize_webhook_url(&url)?;
        let authorization_header_ref = raw
            .authorization_header_ref
            .as_deref()
            .map(SecretReference::parse)
            .transpose()?;
        Ok(Self {
            hook_id: raw.hook_id,
            url: url.url,
            content_type,
            events,
            branch_filter,
            active,
            authorization_header_ref: authorization_header_ref
                .map(|reference| reference_text(&reference)),
            clear_authorization_header: raw.clear_authorization_header,
        })
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HookIdPayload {
    pub hook_id: u64,
}

impl HookIdPayload {
    pub fn parse(body: Option<&str>) -> Result<Self, WebhookWriteError> {
        let payload: Self = parse_body(body)?;
        if payload.hook_id == 0 {
            return Err(WebhookWriteError::InvalidHookId);
        }
        Ok(payload)
    }
}

fn normalize_content_type(value: Option<&str>) -> Result<String, WebhookWriteError> {
    match value.unwrap_or("json") {
        "json" => Ok("json".to_string()),
        "form" => Ok("form".to_string()),
        _ => Err(WebhookWriteError::InvalidType),
    }
}

fn reference_text(reference: &SecretReference) -> String {
    match reference {
        SecretReference::Env(name) => format!("env:{name}"),
        SecretReference::File(name) => format!("file:{name}"),
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Canonical approval body for the webhook writes. Returning `None` means the
/// body is not a parseable webhook payload, so the approval store falls back to
/// its ordinary byte-exact fingerprint (the execution path rejects such a body
/// before any Forgejo call).
pub(crate) fn canonical_approval_body(request: &McpProbeRequest) -> Option<String> {
    let operation = if request.operation == "create_approval" {
        request.requested_operation.as_deref()?
    } else {
        request.operation.as_str()
    };
    let body = request.body.as_deref()?;
    let payload = match operation {
        "create_webhook" => serde_json::to_string(&CreateWebhookPayload::parse(Some(body)).ok()?),
        "update_webhook" => serde_json::to_string(&UpdateWebhookPayload::parse(Some(body)).ok()?),
        "delete_webhook" => serde_json::to_string(&HookIdPayload::parse(Some(body)).ok()?),
        _ => return None,
    };
    payload.ok()
}

/// Deployment-owned webhook write policy: the URL allowlist, the secret
/// directory, and the per-hook test-delivery limiter.
#[derive(Debug, Clone)]
pub struct WebhookWriteConfig {
    allowlist: WebhookUrlAllowlist,
    secret_dir: Option<PathBuf>,
    test_limiter: WebhookTestLimiter,
}

impl Default for WebhookWriteConfig {
    fn default() -> Self {
        Self::default_unconfigured()
    }
}

impl WebhookWriteConfig {
    pub fn new(
        allowlist_entries: &[String],
        secret_dir: Option<PathBuf>,
        test_limit_requests: u32,
        test_limit_window_seconds: u64,
    ) -> Result<Self, String> {
        let allowlist = WebhookUrlAllowlist::parse(allowlist_entries)?;
        if test_limit_requests == 0 {
            return Err("webhook test rate-limit requests must be positive".to_string());
        }
        if test_limit_window_seconds == 0 {
            return Err("webhook test rate-limit window must be positive".to_string());
        }
        Ok(Self {
            allowlist,
            secret_dir,
            test_limiter: WebhookTestLimiter::new(
                test_limit_requests,
                Duration::from_secs(test_limit_window_seconds),
                MAX_TEST_LIMIT_KEYS,
            ),
        })
    }

    /// Default deny: no allowlist entries and no secret directory.
    pub fn default_unconfigured() -> Self {
        Self {
            allowlist: WebhookUrlAllowlist::default(),
            secret_dir: None,
            test_limiter: WebhookTestLimiter::new(
                DEFAULT_TEST_LIMIT_REQUESTS,
                Duration::from_secs(DEFAULT_TEST_LIMIT_WINDOW_SECONDS),
                MAX_TEST_LIMIT_KEYS,
            ),
        }
    }

    pub fn allowlist_entry_count(&self) -> usize {
        self.allowlist.len()
    }

    /// Enforce the deployment allowlist. A non-public literal address or a
    /// loopback name needs an explicit `host:port` entry; a hostname entry is
    /// the operator's explicit trust decision and DNS pinning remains a
    /// deployment control.
    pub fn ensure_allowed(&self, url: &ValidatedWebhookUrl) -> Result<(), WebhookWriteError> {
        let explicit_required = host_requires_explicit_entry(&url.host);
        if self
            .allowlist
            .permits(&url.host, url.port, &url.scheme, explicit_required)
        {
            return Ok(());
        }
        if explicit_required {
            return Err(WebhookWriteError::PrivateUrlNotAllowed);
        }
        Err(WebhookWriteError::UrlNotAllowed)
    }

    fn resolve(&self, reference: &SecretReference) -> Result<String, WebhookWriteError> {
        reference.resolve(self.secret_dir.as_deref())
    }
}

#[derive(Debug)]
struct TestBucket {
    tokens: f64,
    updated_at: Instant,
}

/// A bounded token bucket keyed by canonical target and hook id. The key never
/// contains a URL, secret, or caller-controlled payload beyond the hook id.
#[derive(Debug, Clone)]
struct WebhookTestLimiter {
    inner: Arc<Mutex<HashMap<String, TestBucket>>>,
    capacity: u32,
    window: Duration,
    max_keys: usize,
}

impl WebhookTestLimiter {
    fn new(capacity: u32, window: Duration, max_keys: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity,
            window,
            max_keys,
        }
    }

    fn check(&self, key: &str) -> rate_limit::RateLimitDecision {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> rate_limit::RateLimitDecision {
        let mut buckets = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !buckets.contains_key(key) && buckets.len() >= self.max_keys {
            let idle_limit = self.window.saturating_mul(2);
            buckets.retain(|_, bucket| now.duration_since(bucket.updated_at) < idle_limit);
            if buckets.len() >= self.max_keys {
                return rate_limit::RateLimitDecision::Limited {
                    retry_after_seconds: self.window.as_secs().max(1),
                };
            }
        }
        let bucket = buckets
            .entry(key.to_string())
            .or_insert_with(|| TestBucket {
                tokens: f64::from(self.capacity),
                updated_at: now,
            });
        let elapsed = now.duration_since(bucket.updated_at).as_secs_f64();
        let refill_per_second = f64::from(self.capacity) / self.window.as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_second).min(f64::from(self.capacity));
        bucket.updated_at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return rate_limit::RateLimitDecision::Allowed;
        }
        let retry_after_seconds =
            ((1.0 - bucket.tokens) / refill_per_second).ceil().max(1.0) as u64;
        rate_limit::RateLimitDecision::Limited {
            retry_after_seconds,
        }
    }
}

/// The secret-bearing values for one create call. Never serialized and never
/// logged.
struct ResolvedCreateSecrets {
    secret: Option<String>,
    authorization_header: Option<String>,
}

fn resolve_create_secrets(
    config: &WebhookWriteConfig,
    payload: &CreateWebhookPayload,
) -> Result<ResolvedCreateSecrets, WebhookWriteError> {
    let secret = payload
        .secret_ref
        .as_deref()
        .map(SecretReference::parse)
        .transpose()?
        .map(|reference| config.resolve(&reference))
        .transpose()?;
    let authorization_header = payload
        .authorization_header_ref
        .as_deref()
        .map(SecretReference::parse)
        .transpose()?
        .map(|reference| config.resolve(&reference))
        .transpose()?;
    if let Some(header) = authorization_header.as_deref() {
        validate_authorization_header(header)?;
    }
    Ok(ResolvedCreateSecrets {
        secret,
        authorization_header,
    })
}

/// Verify a create readback against the normalized payload. A mismatch is a
/// field-name-only error, never a claim of success.
pub fn verify_create_readback(
    summary: &WebhookSummary,
    payload: &CreateWebhookPayload,
) -> Result<(), WebhookWriteError> {
    let mut mismatched = Vec::new();
    if summary.r#type != "forgejo" {
        mismatched.push("type");
    }
    if summary.url.as_deref() != Some(payload.url.as_str()) {
        mismatched.push("url");
    }
    if summary.content_type.as_deref() != Some(payload.content_type.as_str()) {
        mismatched.push("content_type");
    }
    if summary.active != payload.active {
        mismatched.push("active");
    }
    if summary.branch_filter.as_deref() != normalized_filter(payload.branch_filter.as_deref()) {
        mismatched.push("branch_filter");
    }
    if summary.events.iter().cloned().collect::<BTreeSet<_>>() != expand_events(&payload.events) {
        mismatched.push("events");
    }
    mismatch_from(mismatched)
}

/// Verify an update readback for every named mutable field. The absent secret
/// and authorization header are not readback fields, so their absence is not a
/// mismatch.
pub fn verify_update_readback(
    summary: &WebhookSummary,
    payload: &UpdateWebhookPayload,
) -> Result<(), WebhookWriteError> {
    let mut mismatched = Vec::new();
    if summary.url.as_deref() != Some(payload.url.as_str()) {
        mismatched.push("url");
    }
    if summary.content_type.as_deref() != Some(payload.content_type.as_str()) {
        mismatched.push("content_type");
    }
    if summary.active != payload.active {
        mismatched.push("active");
    }
    if summary.branch_filter.as_deref() != normalized_filter(Some(&payload.branch_filter)) {
        mismatched.push("branch_filter");
    }
    if summary.events.iter().cloned().collect::<BTreeSet<_>>() != expand_events(&payload.events) {
        mismatched.push("events");
    }
    mismatch_from(mismatched)
}

fn normalized_filter(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

fn mismatch_from(fields: Vec<&'static str>) -> Result<(), WebhookWriteError> {
    if fields.is_empty() {
        return Ok(());
    }
    let fields: &'static str = match fields.as_slice() {
        ["type"] => "type",
        ["url"] => "url",
        ["content_type"] => "content_type",
        ["active"] => "active",
        ["branch_filter"] => "branch_filter",
        ["events"] => "events",
        ["type", "url"] => "type and url",
        ["url", "content_type"] => "url and content_type",
        ["url", "active"] => "url and active",
        ["url", "events"] => "url and events",
        ["content_type", "events"] => "content_type and events",
        ["active", "events"] => "active and events",
        ["branch_filter", "events"] => "branch_filter and events",
        _ => "one or more safe fields",
    };
    Err(WebhookWriteError::ReadbackMismatch { fields })
}

fn request_error(body: &McpProbeRequest) -> Option<&'static str> {
    let operation = body.operation.as_str();
    let common = body.requested_operation.is_some()
        || body.query.is_some()
        || body.state.is_some()
        || body.commit_id.is_some()
        || body.limit.is_some()
        || body.cursor.is_some()
        || body.takeover_reason.is_some()
        || !body.unknown_fields.is_empty();
    if common {
        return Some("webhook operation accepts only the reviewed target and body fields");
    }
    match operation {
        "test_webhook" => (body.approval_id.is_some() || body.dry_run)
            .then_some("test_webhook accepts no approval_id and no dry_run"),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn audit(
    state: &AppState,
    request_id: Uuid,
    principal: &identity::Principal,
    mapping: Option<&PrincipalMapping>,
    body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    verdict: AuditDecision,
    forgejo_status: Option<u16>,
    resource_uri: Option<&str>,
    url: Option<&str>,
) {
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
        resource_uri: resource_uri.map(str::to_string),
        url: url.map(str::to_string),
        risk: decision.risk,
        decision: verdict,
        approval_id: body.approval_id.clone(),
        forgejo_status,
        duration_ms: 0,
        response_bytes: 0,
        details: None,
    };
    (state.action_audit_recorder)(&event);
}

fn bounded_status(status: reqwest::StatusCode) -> StatusCode {
    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
}

fn upstream_error_response(request_id: Uuid, prefix: &str, err: ForgejoError) -> Response {
    match err {
        ForgejoError::WebhookMutationUpstream { status } => error_response(
            bounded_status(status),
            request_id,
            &format!("{prefix}: Forgejo rejected the webhook write"),
        ),
        ForgejoError::WebhookUpstream { status } => error_response(
            bounded_status(status),
            request_id,
            &format!("{prefix}: Forgejo rejected the webhook read"),
        ),
        ForgejoError::WebhookNotFound { hook_id } => error_response(
            StatusCode::NOT_FOUND,
            request_id,
            &format!("{prefix}: webhook {hook_id} was not found"),
        ),
        ForgejoError::Api { status, .. } => error_response(
            bounded_status(status),
            request_id,
            &format!("{prefix}: upstream failure"),
        ),
        err => error_response(
            StatusCode::BAD_GATEWAY,
            request_id,
            &format!("{prefix}: {err}"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn success_response(
    request_id: Uuid,
    state: &AppState,
    principal: identity::Principal,
    access: &ForgejoAccess,
    body: McpProbeRequest,
    decision: &policy::PolicyDecision,
    reason: &str,
    result: serde_json::Value,
) -> Response {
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
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

#[allow(clippy::too_many_arguments)]
fn preview_response(
    request_id: Uuid,
    state: &AppState,
    principal: identity::Principal,
    mapping: Option<&PrincipalMapping>,
    body: McpProbeRequest,
    decision: &policy::PolicyDecision,
    operation: &str,
    payload: serde_json::Value,
) -> Response {
    (
        StatusCode::OK,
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
            allowed: true,
            reason: "dry-run preview only; no Forgejo mutation executed".to_string(),
            required_scope: decision.required_scope.to_string(),
            approval_required: decision.approval_required,
            target: body.target,
            repository: None,
            result: Some(serde_json::json!({
                "dry_run": true,
                "would_execute": false,
                "operation": operation,
                "payload": payload,
                "approval_required": decision.approval_required,
                "approval_store_configured": state.approval_store.is_some(),
                "webhook_url_allowlist_entries": state.webhook_write.allowlist_entry_count(),
            })),
            limit: None,
            next_cursor: None,
        }),
    )
        .into_response()
}

/// Handle one reviewed webhook write or test delivery.
pub(super) async fn webhook_write_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> Response {
    let mapping = state
        .principal_mapper
        .as_ref()
        .and_then(|mapper| mapper.resolve(&principal).ok())
        .cloned();
    if let Some(message) = request_error(&body) {
        audit(
            &state,
            request_id,
            &principal,
            mapping.as_ref(),
            &body,
            &decision,
            AuditDecision::Deny,
            None,
            None,
            None,
        );
        return error_response(StatusCode::BAD_REQUEST, request_id, message);
    }
    let parsed_target = body
        .target
        .as_deref()
        .ok_or(WebhookWriteError::InvalidTarget)
        .and_then(|raw| WebhookTarget::parse(raw).map_err(|_| WebhookWriteError::InvalidTarget));
    let target = match parsed_target {
        Ok(target) => target,
        Err(err) => {
            audit(
                &state,
                request_id,
                &principal,
                mapping.as_ref(),
                &body,
                &decision,
                AuditDecision::Deny,
                None,
                None,
                None,
            );
            return error_response(StatusCode::BAD_REQUEST, request_id, &err.to_string());
        }
    };
    let mut audit_body = body.clone();
    audit_body.target = Some(target.audit_uri());
    let operation = body.operation.clone();
    match operation.as_str() {
        "create_webhook" => {
            create_webhook_response(
                request_id, state, principal, body, audit_body, decision, target, mapping,
            )
            .await
        }
        "update_webhook" => {
            update_webhook_response(
                request_id, state, principal, body, audit_body, decision, target, mapping,
            )
            .await
        }
        "delete_webhook" => {
            delete_webhook_response(
                request_id, state, principal, body, audit_body, decision, target, mapping,
            )
            .await
        }
        "test_webhook" => {
            test_webhook_response(
                request_id, state, principal, body, audit_body, decision, target, mapping,
            )
            .await
        }
        _ => error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "operation is not a webhook write",
        ),
    }
}

fn parse_error(
    state: &AppState,
    request_id: Uuid,
    principal: &identity::Principal,
    audit_body: &McpProbeRequest,
    decision: &policy::PolicyDecision,
    mapping: Option<&PrincipalMapping>,
    error: WebhookWriteError,
) -> Response {
    audit(
        state,
        request_id,
        principal,
        mapping,
        audit_body,
        decision,
        AuditDecision::Deny,
        None,
        None,
        None,
    );
    error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn create_webhook_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    audit_body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: WebhookTarget,
    mapping: Option<PrincipalMapping>,
) -> Response {
    let payload = match CreateWebhookPayload::parse(body.body.as_deref()) {
        Ok(payload) => payload,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    let validated = match normalize_webhook_url(&payload.url) {
        Ok(validated) => validated,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    if let Err(error) = state.webhook_write.ensure_allowed(&validated) {
        return parse_error(
            &state,
            request_id,
            &principal,
            &audit_body,
            &decision,
            mapping.as_ref(),
            error,
        );
    }
    if body.dry_run {
        audit(
            &state,
            request_id,
            &principal,
            mapping.as_ref(),
            &audit_body,
            &decision,
            AuditDecision::Allow,
            None,
            None,
            Some(validated.url.as_str()),
        );
        return preview_response(
            request_id,
            &state,
            principal,
            mapping.as_ref(),
            audit_body,
            &decision,
            "create_webhook",
            serde_json::to_value(&payload).unwrap_or_default(),
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if body.approval_id.is_none() {
        return approval_required_response(
            request_id,
            state,
            principal,
            body,
            decision,
            Some(&access.mapping),
        );
    }
    let Some(store) = state.approval_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    if let Err(error) = store.validate(&body, &principal, &access.mapping) {
        audit(
            &state,
            request_id,
            &principal,
            Some(&access.mapping),
            &audit_body,
            &decision,
            AuditDecision::Deny,
            None,
            None,
            Some(validated.url.as_str()),
        );
        return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
    }
    let secrets = match resolve_create_secrets(&state.webhook_write, &payload) {
        Ok(secrets) => secrets,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                None,
                Some(validated.url.as_str()),
            );
            return error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string());
        }
    };
    let approval = match store.consume(&body, &principal, &access.mapping) {
        Ok(approval) => approval,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                None,
                Some(validated.url.as_str()),
            );
            return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
        }
    };
    let request = CreateWebhookRequest {
        hook_type: "forgejo",
        config: CreateWebhookConfig {
            url: validated.url.as_str(),
            content_type: payload.content_type.as_str(),
            secret: secrets.secret.as_deref(),
        },
        events: payload.events.as_slice(),
        branch_filter: payload.branch_filter.as_deref(),
        active: payload.active,
        authorization_header: secrets.authorization_header.as_deref(),
    };
    let (hook_id, create_status) = match access
        .forgejo
        .create_webhook(&access.token, &target, &request)
        .await
    {
        Ok(result) => result,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                None,
                Some(validated.url.as_str()),
            );
            return upstream_error_response(request_id, "Forgejo webhook create failed", error);
        }
    };
    let resource_uri = target.hook_resource_uri(hook_id);
    let summary = match access
        .forgejo
        .get_webhook(&access.token, &target, hook_id)
        .await
    {
        Ok((summary, _)) => summary,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                Some(validated.url.as_str()),
            );
            return upstream_error_response(
                request_id,
                "Forgejo created the webhook but the readback failed; the hook may exist and requires verification",
                error,
            );
        }
    };
    if let Err(error) = verify_create_readback(&summary, &payload) {
        audit(
            &state,
            request_id,
            &principal,
            Some(&access.mapping),
            &audit_body,
            &decision,
            AuditDecision::DownstreamFailure,
            Some(create_status),
            Some(&resource_uri),
            Some(validated.url.as_str()),
        );
        return error_response(StatusCode::BAD_GATEWAY, request_id, &error.to_string());
    }
    audit(
        &state,
        request_id,
        &principal,
        Some(&access.mapping),
        &audit_body,
        &decision,
        AuditDecision::Allow,
        Some(create_status),
        Some(&resource_uri),
        Some(validated.url.as_str()),
    );
    success_response(
        request_id,
        &state,
        principal,
        &access,
        body,
        &decision,
        "approval consumed, webhook created by Forgejo, and the redacted readback matched",
        serde_json::json!({
            "approval": approval,
            "webhook": summary,
            "readback": {"verified": true},
        }),
    )
}

#[allow(clippy::too_many_arguments)]
async fn update_webhook_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    audit_body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: WebhookTarget,
    mapping: Option<PrincipalMapping>,
) -> Response {
    let payload = match UpdateWebhookPayload::parse(body.body.as_deref()) {
        Ok(payload) => payload,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    let validated = match normalize_webhook_url(&payload.url) {
        Ok(validated) => validated,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    if let Err(error) = state.webhook_write.ensure_allowed(&validated) {
        return parse_error(
            &state,
            request_id,
            &principal,
            &audit_body,
            &decision,
            mapping.as_ref(),
            error,
        );
    }
    if body.dry_run {
        audit(
            &state,
            request_id,
            &principal,
            mapping.as_ref(),
            &audit_body,
            &decision,
            AuditDecision::Allow,
            None,
            Some(&target.hook_resource_uri(payload.hook_id)),
            Some(validated.url.as_str()),
        );
        return preview_response(
            request_id,
            &state,
            principal,
            mapping.as_ref(),
            audit_body,
            &decision,
            "update_webhook",
            serde_json::to_value(&payload).unwrap_or_default(),
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if body.approval_id.is_none() {
        return approval_required_response(
            request_id,
            state,
            principal,
            body,
            decision,
            Some(&access.mapping),
        );
    }
    let Some(store) = state.approval_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    if let Err(error) = store.validate(&body, &principal, &access.mapping) {
        audit(
            &state,
            request_id,
            &principal,
            Some(&access.mapping),
            &audit_body,
            &decision,
            AuditDecision::Deny,
            None,
            Some(&target.hook_resource_uri(payload.hook_id)),
            Some(validated.url.as_str()),
        );
        return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
    }
    let current = match access
        .forgejo
        .webhook_current_state(&access.token, &target, payload.hook_id)
        .await
    {
        Ok(Some((current, _))) => current,
        Ok(None) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                Some(StatusCode::NOT_FOUND.as_u16()),
                Some(&target.hook_resource_uri(payload.hook_id)),
                Some(validated.url.as_str()),
            );
            return error_response(
                StatusCode::NOT_FOUND,
                request_id,
                &format!("webhook {} was not found", payload.hook_id),
            );
        }
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&target.hook_resource_uri(payload.hook_id)),
                Some(validated.url.as_str()),
            );
            return upstream_error_response(request_id, "Forgejo webhook pre-read failed", error);
        }
    };
    let header = match resolve_update_header(&state.webhook_write, &payload, &current) {
        Ok(header) => header,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                Some(&target.hook_resource_uri(payload.hook_id)),
                Some(validated.url.as_str()),
            );
            return error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string());
        }
    };
    let approval = match store.consume(&body, &principal, &access.mapping) {
        Ok(approval) => approval,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                Some(&target.hook_resource_uri(payload.hook_id)),
                Some(validated.url.as_str()),
            );
            return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
        }
    };
    let resource_uri = target.hook_resource_uri(payload.hook_id);
    let request = EditWebhookRequest {
        config: EditWebhookConfig {
            url: validated.url.as_str(),
            content_type: payload.content_type.as_str(),
        },
        events: payload.events.as_slice(),
        branch_filter: payload.branch_filter.as_str(),
        active: payload.active,
        authorization_header: header.as_deref(),
    };
    let edit_status = match access
        .forgejo
        .edit_webhook(&access.token, &target, payload.hook_id, &request)
        .await
    {
        Ok(status) => status,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                Some(validated.url.as_str()),
            );
            return upstream_error_response(request_id, "Forgejo webhook update failed", error);
        }
    };
    let summary = match access
        .forgejo
        .get_webhook(&access.token, &target, payload.hook_id)
        .await
    {
        Ok((summary, _)) => summary,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                Some(validated.url.as_str()),
            );
            return upstream_error_response(
                request_id,
                "Forgejo updated the webhook but the readback failed; verify the hook manually",
                error,
            );
        }
    };
    if let Err(error) = verify_update_readback(&summary, &payload) {
        audit(
            &state,
            request_id,
            &principal,
            Some(&access.mapping),
            &audit_body,
            &decision,
            AuditDecision::DownstreamFailure,
            Some(edit_status),
            Some(&resource_uri),
            Some(validated.url.as_str()),
        );
        return error_response(StatusCode::BAD_GATEWAY, request_id, &error.to_string());
    }
    audit(
        &state,
        request_id,
        &principal,
        Some(&access.mapping),
        &audit_body,
        &decision,
        AuditDecision::Allow,
        Some(edit_status),
        Some(&resource_uri),
        Some(validated.url.as_str()),
    );
    success_response(
        request_id,
        &state,
        principal,
        &access,
        body,
        &decision,
        "approval consumed, webhook updated by Forgejo, and the redacted readback matched",
        serde_json::json!({
            "approval": approval,
            "webhook": summary,
            "readback": {"verified": true},
        }),
    )
}

fn resolve_update_header(
    config: &WebhookWriteConfig,
    payload: &UpdateWebhookPayload,
    current: &WebhookCurrentState,
) -> Result<Option<String>, WebhookWriteError> {
    if payload.clear_authorization_header {
        return Ok(None);
    }
    if let Some(reference) = payload.authorization_header_ref.as_deref() {
        let value = config.resolve(&SecretReference::parse(reference)?)?;
        validate_authorization_header(&value)?;
        return Ok(Some(value));
    }
    if let Some(current_header) = current.authorization_header() {
        validate_authorization_header(current_header)?;
        return Ok(Some(current_header.to_string()));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn delete_webhook_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    audit_body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: WebhookTarget,
    mapping: Option<PrincipalMapping>,
) -> Response {
    let payload = match HookIdPayload::parse(body.body.as_deref()) {
        Ok(payload) => payload,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    let resource_uri = target.hook_resource_uri(payload.hook_id);
    if body.dry_run {
        audit(
            &state,
            request_id,
            &principal,
            mapping.as_ref(),
            &audit_body,
            &decision,
            AuditDecision::Allow,
            None,
            Some(&resource_uri),
            None,
        );
        return preview_response(
            request_id,
            &state,
            principal,
            mapping.as_ref(),
            audit_body,
            &decision,
            "delete_webhook",
            serde_json::to_value(&payload).unwrap_or_default(),
        );
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if body.approval_id.is_none() {
        return approval_required_response(
            request_id,
            state,
            principal,
            body,
            decision,
            Some(&access.mapping),
        );
    }
    let Some(store) = state.approval_store.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            request_id,
            &ApprovalError::NotConfigured.to_string(),
        );
    };
    let validation = match store.validate(&body, &principal, &access.mapping) {
        Ok(validation) => validation,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                Some(&resource_uri),
                None,
            );
            return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
        }
    };
    // The pre-read proves existence and yields the canonical audit URL. The
    // pinned contract reports an absent hook as success without a delete call,
    // and it must not consume the approval in that case.
    let current = match access
        .forgejo
        .webhook_current_state(&access.token, &target, payload.hook_id)
        .await
    {
        Ok(Some((current, _))) => current,
        Ok(None) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Allow,
                Some(StatusCode::NOT_FOUND.as_u16()),
                Some(&resource_uri),
                None,
            );
            return success_response(
                request_id,
                &state,
                principal,
                &access,
                body,
                &decision,
                "approval verified; the hook was already absent and no delete call was made",
                serde_json::json!({
                    "approval": validation,
                    "approval_consumed": false,
                    "hook_id": payload.hook_id,
                    "deleted": false,
                    "already_absent": true,
                }),
            );
        }
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                None,
            );
            return upstream_error_response(request_id, "Forgejo webhook pre-read failed", error);
        }
    };
    let audit_url = current
        .summary
        .url
        .as_deref()
        .and_then(|raw| normalize_webhook_url(raw).ok())
        .map(|validated| validated.url);
    let approval = match store.consume(&body, &principal, &access.mapping) {
        Ok(approval) => approval,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                None,
                Some(&resource_uri),
                audit_url.as_deref(),
            );
            return error_response(StatusCode::FORBIDDEN, request_id, &error.to_string());
        }
    };
    let (already_absent, delete_status) = match access
        .forgejo
        .delete_webhook(&access.token, &target, payload.hook_id)
        .await
    {
        Ok(status) => (false, status),
        Err(ForgejoError::WebhookNotFound { .. }) => (true, StatusCode::NOT_FOUND.as_u16()),
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                audit_url.as_deref(),
            );
            return upstream_error_response(request_id, "Forgejo webhook delete failed", error);
        }
    };
    match access
        .forgejo
        .get_webhook(&access.token, &target, payload.hook_id)
        .await
    {
        Ok((_summary, _)) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                Some(delete_status),
                Some(&resource_uri),
                audit_url.as_deref(),
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                request_id,
                "webhook delete readback mismatch: the hook is still readable after the delete",
            );
        }
        Err(ForgejoError::WebhookUpstream { status })
            if status == reqwest::StatusCode::NOT_FOUND => {}
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                audit_url.as_deref(),
            );
            return upstream_error_response(
                request_id,
                "Forgejo deleted the webhook but the 404 readback failed; verify the hook manually",
                error,
            );
        }
    };
    audit(
        &state,
        request_id,
        &principal,
        Some(&access.mapping),
        &audit_body,
        &decision,
        AuditDecision::Allow,
        Some(delete_status),
        Some(&resource_uri),
        audit_url.as_deref(),
    );
    success_response(
        request_id,
        &state,
        principal,
        &access,
        body,
        &decision,
        "approval consumed, hook deleted by Forgejo, and the 404 readback matched",
        serde_json::json!({
            "approval": approval,
            "approval_consumed": true,
            "hook_id": payload.hook_id,
            "deleted": !already_absent,
            "already_absent": already_absent,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
async fn test_webhook_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    audit_body: McpProbeRequest,
    decision: policy::PolicyDecision,
    target: WebhookTarget,
    mapping: Option<PrincipalMapping>,
) -> Response {
    let payload = match HookIdPayload::parse(body.body.as_deref()) {
        Ok(payload) => payload,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                mapping.as_ref(),
                error,
            );
        }
    };
    let Some(repository) = target.repository() else {
        return parse_error(
            &state,
            request_id,
            &principal,
            &audit_body,
            &decision,
            mapping.as_ref(),
            WebhookWriteError::OrganizationTestNotSupported,
        );
    };
    let resource_uri = target.hook_resource_uri(payload.hook_id);
    match state.webhook_write.test_limiter.check(&format!(
        "{}:{}",
        target.canonical_identity(),
        payload.hook_id
    )) {
        rate_limit::RateLimitDecision::Allowed => {}
        rate_limit::RateLimitDecision::Limited {
            retry_after_seconds,
        } => {
            audit(
                &state,
                request_id,
                &principal,
                mapping.as_ref(),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                Some(StatusCode::TOO_MANY_REQUESTS.as_u16()),
                Some(&resource_uri),
                None,
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, retry_after_seconds.to_string())],
                Json(serde_json::json!({
                    "request_id": request_id,
                    "error": WebhookWriteError::TestRateLimited { retry_after_seconds }.to_string(),
                    "retry_after_seconds": retry_after_seconds,
                })),
            )
                .into_response();
        }
    }
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let summary = match access
        .forgejo
        .get_webhook(&access.token, &target, payload.hook_id)
        .await
    {
        Ok((summary, _)) => summary,
        Err(ForgejoError::WebhookUpstream { status })
            if status == reqwest::StatusCode::NOT_FOUND =>
        {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::Deny,
                Some(StatusCode::NOT_FOUND.as_u16()),
                Some(&resource_uri),
                None,
            );
            return error_response(
                StatusCode::NOT_FOUND,
                request_id,
                &format!("webhook {} was not found", payload.hook_id),
            );
        }
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                None,
            );
            return upstream_error_response(request_id, "Forgejo webhook pre-read failed", error);
        }
    };
    let Some(stored_url) = summary.url.as_deref() else {
        return parse_error(
            &state,
            request_id,
            &principal,
            &audit_body,
            &decision,
            Some(&access.mapping),
            WebhookWriteError::MissingStoredUrl,
        );
    };
    let validated = match normalize_webhook_url(stored_url) {
        Ok(validated) => validated,
        Err(error) => {
            return parse_error(
                &state,
                request_id,
                &principal,
                &audit_body,
                &decision,
                Some(&access.mapping),
                error,
            );
        }
    };
    if let Err(error) = state.webhook_write.ensure_allowed(&validated) {
        return parse_error(
            &state,
            request_id,
            &principal,
            &audit_body,
            &decision,
            Some(&access.mapping),
            error,
        );
    }
    let status = match access
        .forgejo
        .test_webhook(&access.token, repository, payload.hook_id)
        .await
    {
        Ok(status) => status,
        Err(error) => {
            audit(
                &state,
                request_id,
                &principal,
                Some(&access.mapping),
                &audit_body,
                &decision,
                AuditDecision::DownstreamFailure,
                forgejo_status_from_error(&error),
                Some(&resource_uri),
                Some(validated.url.as_str()),
            );
            return upstream_error_response(request_id, "Forgejo webhook test failed", error);
        }
    };
    audit(
        &state,
        request_id,
        &principal,
        Some(&access.mapping),
        &audit_body,
        &decision,
        AuditDecision::Allow,
        Some(status),
        Some(&resource_uri),
        Some(validated.url.as_str()),
    );
    success_response(
        request_id,
        &state,
        principal,
        &access,
        body,
        &decision,
        "one bounded test delivery was requested from Forgejo; delivery success is not claimed",
        serde_json::json!({
            "hook_id": payload.hook_id,
            "test_requested": true,
            "upstream_status": status,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_body(pairs: serde_json::Value) -> String {
        pairs.to_string()
    }

    #[test]
    fn environment_and_file_references_use_a_bounded_grammar() {
        assert_eq!(
            SecretReference::parse("env:FORGEJO_HOOK_SECRET").unwrap(),
            SecretReference::Env("FORGEJO_HOOK_SECRET".to_string())
        );
        assert_eq!(
            SecretReference::parse("file:hook-secret.txt").unwrap(),
            SecretReference::File("hook-secret.txt".to_string())
        );
        for invalid in [
            "",
            "env:",
            "env:has-dash",
            "env:../../../etc/passwd",
            "file:../escape",
            "file:name/with/path",
            "file:.",
            "file:..",
            "raw-value",
            "ENV:UPPER",
            "vault:name",
        ] {
            assert_eq!(
                SecretReference::parse(invalid),
                Err(WebhookWriteError::InvalidSecretReference),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn file_references_never_escape_the_secret_directory() {
        let directory = std::env::temp_dir().join(format!("webhook-secret-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("secret.txt"), "hook-value").unwrap();
        let reference = SecretReference::File("secret.txt".to_string());
        assert_eq!(reference.resolve(Some(&directory)).unwrap(), "hook-value");
        assert!(matches!(
            SecretReference::File("absent.txt".to_string()).resolve(Some(&directory)),
            Err(WebhookWriteError::SecretUnavailable)
        ));
        assert!(matches!(
            SecretReference::Env("WEBHOOK_TEST_ABSENT_VALUE".to_string()).resolve(None),
            Err(WebhookWriteError::SecretUnavailable)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn authorization_header_bounds_are_enforced_without_echoing_the_value() {
        assert!(validate_authorization_header("Bearer value").is_ok());
        for invalid in ["", "line\r\nInjection: value", "line\nInjection: value"] {
            assert_eq!(
                validate_authorization_header(invalid),
                Err(WebhookWriteError::InvalidAuthorizationHeader)
            );
        }
        let oversized = "a".repeat(WEBHOOK_AUTHORIZATION_HEADER_MAX_BYTES + 1);
        assert_eq!(
            validate_authorization_header(&oversized),
            Err(WebhookWriteError::InvalidAuthorizationHeader)
        );
    }

    #[test]
    fn url_normalization_rejects_unsafe_destinations_and_normalizes_the_rest() {
        assert_eq!(
            normalize_webhook_url("https://hooks.example.net/forgejo")
                .unwrap()
                .url,
            "https://hooks.example.net/forgejo"
        );
        assert_eq!(
            normalize_webhook_url("https://hooks.example.net:443/forgejo")
                .unwrap()
                .url,
            "https://hooks.example.net/forgejo"
        );
        for invalid in [
            "file:///etc/passwd",
            "gopher://hooks.example.net/",
            "ftp://hooks.example.net/",
            "https://user:pass@hooks.example.net/",
            "https://@hooks.example.net/",
            "https://hooks.example.net/forgejo#fragment",
            "https://hooks.example.net/forgejo?token=value",
            "https://hooks.example.net/forgejo\r\nX-Injected: 1",
            "not a url",
        ] {
            assert!(
                normalize_webhook_url(invalid).is_err(),
                "{invalid} must be rejected"
            );
        }
        let oversized = format!(
            "https://hooks.example.net/{}",
            "a".repeat(WEBHOOK_URL_MAX_BYTES)
        );
        assert_eq!(
            normalize_webhook_url(&oversized),
            Err(WebhookWriteError::InvalidUrl)
        );
    }

    #[test]
    fn allowlist_defaults_to_deny_and_requires_explicit_private_entries() {
        let empty = WebhookUrlAllowlist::default();
        let public = normalize_webhook_url("https://hooks.example.net/forgejo").unwrap();
        assert!(!empty.permits(&public.host, public.port, &public.scheme, false));

        let allowlist = WebhookUrlAllowlist::parse(&[
            "hooks.example.net".to_string(),
            "hooks.example.net:8443".to_string(),
            "127.0.0.1:18081".to_string(),
        ])
        .unwrap();
        assert!(allowlist.permits("hooks.example.net", 443, "https", false));
        assert!(!allowlist.permits("hooks.example.net", 8080, "https", false));
        assert!(allowlist.permits("hooks.example.net", 8443, "https", false));
        assert!(allowlist.permits("127.0.0.1", 18081, "http", true));
        assert_eq!(
            WebhookUrlAllowlist::parse(&["hooks.example.net:not-a-port".to_string()]),
            Err(
                "webhook URL allowlist entry \"hooks.example.net:not-a-port\" has an invalid port"
                    .to_string()
            )
        );
        assert!(WebhookUrlAllowlist::parse(&["::1".to_string()]).is_err());
    }

    #[test]
    fn localhost_name_spellings_require_explicit_entries() {
        assert!(host_requires_explicit_entry("localhost"));
        assert!(host_requires_explicit_entry("localhost."));
        assert!(host_requires_explicit_entry("Hooks.LocalHost."));
        assert!(host_requires_explicit_entry("nested.localhost."));
        assert!(!host_requires_explicit_entry("localhost.example.net"));
    }

    #[test]
    fn private_and_metadata_literals_require_explicit_entries_even_when_listed() {
        let config = WebhookWriteConfig::new(
            &[
                "127.0.0.1".to_string(),
                "169.254.169.254".to_string(),
                "localhost".to_string(),
            ],
            None,
            3,
            60,
        )
        .unwrap();
        for url in [
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/hook",
        ] {
            let normalized = normalize_webhook_url(url).unwrap();
            assert_eq!(
                config.ensure_allowed(&normalized),
                Err(WebhookWriteError::PrivateUrlNotAllowed),
                "{url} must need an explicit host:port entry"
            );
        }
        let explicit =
            WebhookWriteConfig::new(&["127.0.0.1:18081".to_string()], None, 3, 60).unwrap();
        let normalized = normalize_webhook_url("http://127.0.0.1:18081/hook").unwrap();
        assert_eq!(explicit.ensure_allowed(&normalized), Ok(()));
        let public = normalize_webhook_url("https://hooks.example.net/forgejo").unwrap();
        assert_eq!(
            explicit.ensure_allowed(&public),
            Err(WebhookWriteError::UrlNotAllowed)
        );
    }

    #[test]
    fn event_validation_uses_only_input_selectors_and_expands_for_readback() {
        assert_eq!(
            normalize_events(&["push".to_string(), "issues".to_string()]).unwrap(),
            vec!["issues".to_string(), "push".to_string()]
        );
        assert_eq!(
            normalize_events(&["pull_request_review_approved".to_string()]),
            Err(WebhookWriteError::OutputOnlyEvent)
        );
        assert_eq!(
            normalize_events(&["unknown_event".to_string()]),
            Err(WebhookWriteError::InvalidEvents)
        );
        assert_eq!(
            normalize_events(&["push".to_string(), "push".to_string()]),
            Err(WebhookWriteError::InvalidEvents)
        );
        assert_eq!(normalize_events(&[]), Err(WebhookWriteError::InvalidEvents));
        let too_many = (0..=WEBHOOK_MAX_EVENTS)
            .map(|_| "push".to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            normalize_events(&too_many),
            Err(WebhookWriteError::InvalidEvents)
        );
        let expanded = expand_events(&["issues".to_string()]);
        assert!(expanded.contains("issue_comment"));
        let review = expand_events(&["pull_request_review".to_string()]);
        assert_eq!(review.len(), 2);
        assert!(review.contains("pull_request_review_approved"));
        let comment = expand_events(&["pull_request_comment".to_string()]);
        assert!(comment.contains("pull_request_review_comment"));
    }

    #[test]
    fn branch_filter_validation_is_bounded_and_balanced() {
        for value in ["main", "release/*", "**", "[a-z]*", "{main,develop}", ""] {
            assert!(validate_branch_filter(value).is_ok(), "{value} must pass");
        }
        for value in [
            "release/[",
            "release/]",
            "release/{main",
            "release/main}",
            "tail\\",
        ] {
            assert_eq!(
                validate_branch_filter(value),
                Err(WebhookWriteError::InvalidBranchFilter),
                "{value} must fail"
            );
        }
        assert_eq!(
            validate_branch_filter(&"a".repeat(WEBHOOK_BRANCH_FILTER_MAX_BYTES + 1)),
            Err(WebhookWriteError::InvalidBranchFilter)
        );
    }

    #[test]
    fn create_payload_normalizes_defaults_and_rejects_raw_secret_values() {
        let body = create_body(serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true
        }));
        let payload = CreateWebhookPayload::parse(Some(body.as_str())).unwrap();
        assert_eq!(payload.hook_type, "forgejo");
        assert_eq!(payload.content_type, "json");
        assert_eq!(payload.url, "https://hooks.example.net/forgejo");

        for body in [
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true,
                "secret": "raw-value"
            }),
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true,
                "authorization_header": "Bearer raw"
            }),
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true,
                "type": "gitea"
            }),
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": [],
                "active": true
            }),
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true,
                "content_type": "xml"
            }),
        ] {
            assert!(CreateWebhookPayload::parse(Some(body.to_string().as_str())).is_err());
        }
    }

    #[test]
    fn update_payload_requires_the_full_mutable_state_and_rejects_secret_rotation() {
        let valid = serde_json::json!({
            "hook_id": 17,
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "branch_filter": "",
            "active": false
        });
        let payload = UpdateWebhookPayload::parse(Some(valid.to_string().as_str())).unwrap();
        assert_eq!(payload.branch_filter, "");
        assert_eq!(payload.content_type, "json");

        for body in [
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main"
            }),
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "branch_filter": "main",
                "active": true
            }),
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true,
                "secret_ref": "env:NEW_SECRET"
            }),
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true,
                "authorization_header_ref": "env:HEADER",
                "clear_authorization_header": true
            }),
        ] {
            assert!(UpdateWebhookPayload::parse(Some(body.to_string().as_str())).is_err());
        }
        assert_eq!(
            UpdateWebhookPayload::parse(Some(
                serde_json::json!({
                    "hook_id": 17,
                    "url": "https://hooks.example.net/forgejo",
                    "events": ["push"],
                    "branch_filter": "main",
                    "active": true,
                    "secret_ref": "env:NEW_SECRET"
                })
                .to_string()
                .as_str()
            )),
            Err(WebhookWriteError::SecretRotationNotSupported)
        );
    }

    #[test]
    fn hook_id_payload_requires_a_positive_integer() {
        assert_eq!(
            HookIdPayload::parse(Some(r#"{"hook_id":17}"#)).unwrap(),
            HookIdPayload { hook_id: 17 }
        );
        assert_eq!(
            HookIdPayload::parse(Some(r#"{"hook_id":0}"#)),
            Err(WebhookWriteError::InvalidHookId)
        );
        for body in [r#"{"hook_id":-1}"#, r#"{"hook_id":1.5}"#, "{}"] {
            assert!(
                HookIdPayload::parse(Some(body)).is_err(),
                "{body} must be rejected"
            );
        }
    }

    #[test]
    fn canonical_approval_bodies_ignore_key_order_and_event_order() {
        let first = McpProbeRequest {
            operation: "create_webhook".to_string(),
            requested_operation: None,
            target: Some("Rawholding/example".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(
                r#"{"url":"https://hooks.example.net/forgejo","events":["push","issues"],"active":true}"#
                    .to_string(),
            ),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        let second = McpProbeRequest {
            body: Some(
                r#"{"active":true,"events":["issues","push"],"url":"https://hooks.example.net/forgejo","content_type":"json"}"#
                    .to_string(),
            ),
            ..first.clone()
        };
        assert_eq!(
            canonical_approval_body(&first),
            canonical_approval_body(&second)
        );
        let resolved = canonical_approval_body(&first).unwrap();
        assert!(resolved.contains("\"type\":\"forgejo\""));
        assert!(resolved.contains("\"content_type\":\"json\""));
        assert!(!resolved.contains("secret"));
    }

    #[test]
    fn canonical_approval_body_handles_the_create_approval_request() {
        let approval_request = McpProbeRequest {
            operation: "create_approval".to_string(),
            requested_operation: Some("delete_webhook".to_string()),
            target: Some("Rawholding/example".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(r#"{"hook_id":17}"#.to_string()),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        };
        assert_eq!(
            canonical_approval_body(&approval_request),
            Some(r#"{"hook_id":17}"#.to_string())
        );
    }

    #[test]
    fn readback_verification_compares_only_safe_named_fields() {
        let payload = CreateWebhookPayload::parse(Some(
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["issues"],
                "branch_filter": "main",
                "active": true
            })
            .to_string()
            .as_str(),
        ))
        .unwrap();
        let summary = WebhookSummary {
            resource_uri: "forgejo://repository-webhook/Rawholding/example/17".to_string(),
            id: 17,
            r#type: "forgejo".to_string(),
            url: Some("https://hooks.example.net/forgejo".to_string()),
            content_type: Some("json".to_string()),
            events: expand_events(&payload.events).into_iter().collect(),
            active: true,
            branch_filter: Some("main".to_string()),
            created_at: None,
            updated_at: None,
        };
        assert!(verify_create_readback(&summary, &payload).is_ok());
        let mut mismatched = summary.clone();
        mismatched.active = false;
        assert_eq!(
            verify_create_readback(&mismatched, &payload),
            Err(WebhookWriteError::ReadbackMismatch { fields: "active" })
        );
        let mut missing = summary;
        missing.url = None;
        assert_eq!(
            verify_create_readback(&missing, &payload),
            Err(WebhookWriteError::ReadbackMismatch { fields: "url" })
        );
    }

    #[test]
    fn update_readback_treats_an_empty_filter_as_cleared() {
        let payload = UpdateWebhookPayload::parse(Some(
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "",
                "active": true
            })
            .to_string()
            .as_str(),
        ))
        .unwrap();
        let summary = WebhookSummary {
            resource_uri: "forgejo://repository-webhook/Rawholding/example/17".to_string(),
            id: 17,
            r#type: "forgejo".to_string(),
            url: Some("https://hooks.example.net/forgejo".to_string()),
            content_type: Some("json".to_string()),
            events: vec!["push".to_string()],
            active: true,
            branch_filter: None,
            created_at: None,
            updated_at: None,
        };
        assert!(verify_update_readback(&summary, &payload).is_ok());
    }

    #[test]
    fn test_limiter_is_per_key_and_refills() {
        let limiter = WebhookTestLimiter::new(2, Duration::from_secs(60), 10);
        let start = Instant::now();
        assert_eq!(
            limiter.check_at("repo:hook:17", start),
            rate_limit::RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("repo:hook:17", start),
            rate_limit::RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("repo:hook:17", start),
            rate_limit::RateLimitDecision::Limited {
                retry_after_seconds: 30
            }
        );
        assert_eq!(
            limiter.check_at("repo:hook:18", start),
            rate_limit::RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("repo:hook:17", start + Duration::from_secs(30)),
            rate_limit::RateLimitDecision::Allowed
        );
    }

    #[test]
    fn config_rejects_invalid_limits_and_parses_allowlist_entries() {
        assert!(WebhookWriteConfig::new(&[], None, 0, 60).is_err());
        assert!(WebhookWriteConfig::new(&[], None, 1, 0).is_err());
        assert!(WebhookWriteConfig::new(&["bad entry".to_string()], None, 1, 60).is_err());
        assert!(
            WebhookWriteConfig::new(&["hooks.example.net".to_string()], None, 1, 60)
                .unwrap()
                .allowlist_entry_count()
                == 1
        );
    }
}
