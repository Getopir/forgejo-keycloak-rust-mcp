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
/// A takeover justification is stored verbatim, so it is bounded here rather
/// than trusting the caller to keep the audit record small.
const MAX_TAKEOVER_REASON_CHARS: usize = 500;
const MAX_CHECK_DETAIL_CHARS: usize = 300;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalCheck {
    /// Stable check name in the order the merge gate evaluates it.
    pub name: String,
    /// Bounded observed result, never a secret or a full response body.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub observed_at_epoch: u64,
}

/// The identity a merge approval is attributed to when the gateway derives it
/// from an independent review instead of a separate approver mint.
#[derive(Debug, Clone)]
pub struct MergeApprover {
    pub issuer: String,
    pub subject: String,
    pub forgejo_login: String,
    pub forgejo_user_id: Option<i64>,
}

/// The ordered pre-merge checks and the exact revision a merge reservation is
/// bound to. `checks` is recorded on the approval record itself so the grant
/// cannot be read as if the preconditions had not been observed.
#[derive(Debug, Clone, Default)]
pub struct MergeReservationContext {
    /// Canonical pull-request identity (`owner/repository#number`, lowercased)
    /// derived from the parsed target, so every accepted spelling of one pull
    /// request maps to the same reservation.
    pub reservation_key: String,
    pub head: Option<String>,
    pub base: Option<String>,
    pub checks: Vec<ApprovalCheck>,
    pub takeover_reason: Option<String>,
    /// Set only by the standing merge-approval path. The record then names the
    /// independent reviewer as its approver instead of the calling executor, so
    /// the approver/executor separation survives an automatically admitted
    /// merge.
    pub approver: Option<MergeApprover>,
}

/// How an approval record's approver identity was established.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalBasis {
    /// The approver principal minted the record through `create_approval`.
    #[default]
    Direct,
    /// The gateway derived the record from an independent `APPROVED` review
    /// pinned to the exact head; the reviewer is the approver.
    IndependentReview,
}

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
    /// Exact merge head the reservation was admitted for. Absent on records
    /// created for other operations, and on legacy records read after upgrade.
    /// Canonical pull-request identity the reservation is keyed on. Legacy
    /// records read after an upgrade fall back to their exact target string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_of: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<ApprovalCheck>,
    /// How the approver identity was established. Legacy records default to a
    /// direct mint by the approver principal.
    #[serde(default)]
    pub basis: ApprovalBasis,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalGrant {
    pub approval_id: Uuid,
    pub operation: String,
    pub target: Option<String>,
    pub expires_at_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takeover_of: Option<Uuid>,
    /// True when a repeated request from the same owner returned the record it
    /// already holds instead of minting a second one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub repeated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalValidation {
    pub approval_id: Uuid,
    pub expires_at_epoch: u64,
    /// The mapped Forgejo identity that approved the record. It is the
    /// independent reviewer for a standing-admitted merge and the minting
    /// principal otherwise.
    pub forgejo_login: String,
    #[serde(default)]
    pub basis: ApprovalBasis,
    /// The ordered observations the admission recorded, so the one merge
    /// response carries the same evidence as the durable record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<ApprovalCheck>,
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
    #[error(
        "a merge reservation for this pull request is held by {owner} until epoch {expires_at_epoch}; an explicit takeover requires takeover_reason"
    )]
    MergeReservationHeld {
        owner: String,
        expires_at_epoch: u64,
    },
    #[error(
        "the merge reservation for this pull request expired or was taken over; acquire a new reservation before merging"
    )]
    MergeReservationLost,
    #[error(
        "takeover_reason must be a non-empty justification of at most 500 characters without control characters"
    )]
    InvalidTakeoverReason,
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
        self.create_inner(operation, request, principal, mapping, None)
    }

    /// Mint an approval record. For `merge_pull_request` the supplied
    /// reservation context turns the record into the pull request's single
    /// integration reservation: after the caller has observed the ordered
    /// pre-checks, this method atomically admits exactly one active record for
    /// that pull request, refusing a second owner unless the existing record
    /// has expired or the caller supplies an explicit takeover justification.
    pub fn create_with_reservation(
        &self,
        operation: &str,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
        context: &MergeReservationContext,
    ) -> Result<ApprovalGrant, ApprovalError> {
        self.create_inner(operation, request, principal, mapping, Some(context))
    }

    fn create_inner(
        &self,
        operation: &str,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
        context: Option<&MergeReservationContext>,
    ) -> Result<ApprovalGrant, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let now = now_epoch();
        let mut takeover_of = None;
        let mut takeover_reason = None;
        let standing_approver = context.and_then(|context| context.approver.clone());
        if let Some(approver) = standing_approver.as_ref()
            && ((approver.issuer == principal.issuer && approver.subject == principal.subject)
                || approver.forgejo_login == mapping.forgejo_login)
        {
            // The standing path derives the approver from an independent review.
            // If that review belongs to the caller, the caller would approve its
            // own merge, which the separation forbids.
            return Err(ApprovalError::ApproverExecutorSame);
        }
        let (issuer, subject, oauth_client, forgejo_login, forgejo_user_id, basis) =
            match standing_approver {
                Some(approver) => (
                    approver.issuer,
                    approver.subject,
                    None,
                    approver.forgejo_login,
                    approver.forgejo_user_id,
                    ApprovalBasis::IndependentReview,
                ),
                None => (
                    principal.issuer.clone(),
                    principal.subject.clone(),
                    principal.oauth_client.clone(),
                    mapping.forgejo_login.clone(),
                    mapping.forgejo_user_id,
                    ApprovalBasis::Direct,
                ),
            };
        if let Some(context) = context {
            let reason = normalize_takeover_reason(context.takeover_reason.as_deref())?;
            let active = self.active_merge_record_locked(
                &context.reservation_key,
                request.target.as_deref(),
                now,
            )?;
            if let Some(existing) = active {
                // A retry by the same approver principal repeats the record. The
                // standing path is retried by the executor while the approver is
                // the independent reviewer, so the incoming approver identity is
                // the one that must match the existing reservation.
                let same_owner = existing.issuer == issuer && existing.subject == subject;
                if same_owner && existing.body_sha256 == request_body_hash(request) {
                    return Ok(ApprovalGrant {
                        approval_id: existing.approval_id,
                        operation: existing.operation,
                        target: existing.target,
                        expires_at_epoch: existing.expires_at_epoch,
                        head: existing.head,
                        takeover_of: existing.takeover_of,
                        repeated: true,
                    });
                }
                let Some(reason) = reason else {
                    return Err(ApprovalError::MergeReservationHeld {
                        owner: existing.forgejo_login,
                        expires_at_epoch: existing.expires_at_epoch,
                    });
                };
                takeover_of = Some(existing.approval_id);
                takeover_reason = Some(reason.clone());
                self.revoke_locked(
                    existing.approval_id,
                    &format!("taken over: {}", bounded(&reason, MAX_CHECK_DETAIL_CHARS)),
                    now,
                )?;
            }
            // A record whose lease ran out is explicitly closed instead of
            // silently lingering until its next reader misreads it as active.
            self.revoke_expired_merge_records_locked(
                &context.reservation_key,
                request.target.as_deref(),
                now,
            )?;
        }
        let record = ApprovalRecord {
            approval_id: Uuid::now_v7(),
            operation: operation.to_string(),
            target: request.target.clone(),
            state: request.state.clone(),
            body_sha256: request_body_hash(request),
            issuer,
            subject,
            oauth_client,
            forgejo_login,
            forgejo_user_id,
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
            reservation_key: context.map(|context| context.reservation_key.clone()),
            head: context.and_then(|context| context.head.clone()),
            base: context.and_then(|context| context.base.clone()),
            takeover_of,
            takeover_reason,
            revoked_reason: None,
            checks: context
                .map(|context| normalized_checks(&context.checks))
                .unwrap_or_default(),
            basis,
        };
        self.append(&record)?;
        Ok(ApprovalGrant {
            approval_id: record.approval_id,
            operation: record.operation,
            target: record.target,
            expires_at_epoch: record.expires_at_epoch,
            head: record.head,
            takeover_of: record.takeover_of,
            repeated: false,
        })
    }

    /// The single active merge reservation for a pull request, or `None` when
    /// no live reservation exists.
    pub fn active_merge_record(
        &self,
        reservation_key: &str,
        target: Option<&str>,
    ) -> Result<Option<ApprovalRecord>, ApprovalError> {
        let now = now_epoch();
        self.active_merge_record_locked(reservation_key, target, now)
    }

    /// Explicitly revoke one record, for example when the merge it was bound to
    /// was completed by another party.
    pub fn revoke(&self, approval_id: Uuid, reason: &str) -> Result<(), ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        self.revoke_locked(approval_id, reason, now_epoch())
    }

    /// Revoke every other unfinished merge record for one pull request so an
    /// unused grant cannot outlive the operation it was minted for.
    pub fn revoke_other_merge_records(
        &self,
        reservation_key: &str,
        target: Option<&str>,
        keep: Uuid,
        reason: &str,
    ) -> Result<Vec<Uuid>, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let now = now_epoch();
        let mut revoked = Vec::new();
        for record in self.latest_records()?.into_values() {
            if record.approval_id == keep || record.operation != "merge_pull_request" {
                continue;
            }
            if !record_matches_reservation(&record, reservation_key, target) {
                continue;
            }
            if !matches!(
                record.status,
                ApprovalStatus::Approved | ApprovalStatus::Attempting | ApprovalStatus::Attempted
            ) {
                continue;
            }
            self.revoke_locked(record.approval_id, reason, now)?;
            revoked.push(record.approval_id);
        }
        Ok(revoked)
    }

    fn active_merge_record_locked(
        &self,
        reservation_key: &str,
        target: Option<&str>,
        now: u64,
    ) -> Result<Option<ApprovalRecord>, ApprovalError> {
        let mut newest: Option<ApprovalRecord> = None;
        for record in self.latest_records()?.into_values() {
            if record.operation != "merge_pull_request"
                || !record_matches_reservation(&record, reservation_key, target)
            {
                continue;
            }
            if !matches!(
                record.status,
                ApprovalStatus::Approved | ApprovalStatus::Attempting | ApprovalStatus::Attempted
            ) {
                continue;
            }
            if record.expires_at_epoch <= now {
                continue;
            }
            if newest
                .as_ref()
                .map(|current| current.created_at_epoch < record.created_at_epoch)
                .unwrap_or(true)
            {
                newest = Some(record);
            }
        }
        Ok(newest)
    }

    fn revoke_expired_merge_records_locked(
        &self,
        reservation_key: &str,
        target: Option<&str>,
        now: u64,
    ) -> Result<(), ApprovalError> {
        for record in self.latest_records()?.into_values() {
            if record.operation != "merge_pull_request"
                || !record_matches_reservation(&record, reservation_key, target)
            {
                continue;
            }
            if !matches!(
                record.status,
                ApprovalStatus::Approved | ApprovalStatus::Attempting | ApprovalStatus::Attempted
            ) {
                continue;
            }
            if record.expires_at_epoch > now {
                continue;
            }
            self.revoke_locked(record.approval_id, "reservation expired", now)?;
        }
        Ok(())
    }

    fn revoke_locked(
        &self,
        approval_id: Uuid,
        reason: &str,
        now: u64,
    ) -> Result<(), ApprovalError> {
        let Some(mut record) = self.find_latest(approval_id)? else {
            return Ok(());
        };
        if matches!(
            record.status,
            ApprovalStatus::Consumed | ApprovalStatus::Revoked
        ) {
            return Ok(());
        }
        record.status = ApprovalStatus::Revoked;
        record.revoked_reason = Some(bounded(reason, MAX_CHECK_DETAIL_CHARS));
        record.attempting_since_epoch = None;
        record.attempted_at_epoch = Some(now);
        self.append(&record)
    }

    pub fn validate(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let record = self.validated_record(request, principal, mapping)?;
        Ok(validation_of(&record))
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
        Ok(validation_of(&record))
    }

    /// Atomically claim a validated record for one dispatched operation. A
    /// concurrent executor cannot claim it, and an unresolved attempt can be
    /// claimed for exactly one retry with the same bound payload.
    ///
    /// A `merge_pull_request` record must still hold the pull request's single
    /// reservation. Use [`Self::begin_attempt_without_merge_reservation`] when
    /// the gateway runs without `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION`, where
    /// `create_approval` mints legacy records that declare no reservation.
    pub fn begin_attempt(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        self.begin_attempt_inner(request, principal, mapping, true)
    }

    /// Claim a validated record without requiring it to be the pull request's
    /// current merge reservation.
    ///
    /// Without `FORGEJO_MCPD_REQUIRE_MERGE_RESERVATION` the create path keeps
    /// the pre-reservation approval flow: every `create_approval` mints a legacy
    /// record with no reservation, so minting the same approval twice yields two
    /// independently usable records. The consume path must accept either one;
    /// enforcing the reservation here would let a duplicate confirmation
    /// silently supersede the earlier record and refuse every later merge that
    /// presents it, which is the create/consume asymmetry this method closes.
    pub fn begin_attempt_without_merge_reservation(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<ApprovalValidation, ApprovalError> {
        self.begin_attempt_inner(request, principal, mapping, false)
    }

    fn begin_attempt_inner(
        &self,
        request: &McpProbeRequest,
        principal: &Principal,
        mapping: &PrincipalMapping,
        require_merge_reservation: bool,
    ) -> Result<ApprovalValidation, ApprovalError> {
        let _process_guard = self.consumer_guard()?;
        let _file_guard = self.lock_consumption()?;
        let mut record = self.validated_record(request, principal, mapping)?;
        if require_merge_reservation && record.operation == "merge_pull_request" {
            // A merge may only proceed while this exact record still holds the
            // pull request's single reservation. A takeover revokes the old
            // record, and this check names the loss instead of letting an
            // executor merge on a reservation another actor now owns.
            let reservation_key = record
                .reservation_key
                .clone()
                .unwrap_or_else(|| record.target.clone().unwrap_or_default());
            match self.active_merge_record_locked(
                &reservation_key,
                record.target.as_deref(),
                now_epoch(),
            )? {
                Some(active) if active.approval_id == record.approval_id => {}
                _ => return Err(ApprovalError::MergeReservationLost),
            }
        }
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
        Ok(validation_of(&record))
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
        Ok(validation_of(&record))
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
        Ok(validation_of(&record))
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
        Ok(validation_of(&record))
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
        Ok(self.latest_records()?.remove(&approval_id))
    }

    /// Latest record per approval id. The store is append-only, so the later
    /// line for one id is the authoritative state.
    fn latest_records(&self) -> Result<BTreeMap<Uuid, ApprovalRecord>, ApprovalError> {
        let mut records = BTreeMap::new();
        if !Path::new(&self.path).exists() {
            return Ok(records);
        }
        let file = File::open(&self.path).map_err(|err| ApprovalError::Io(err.to_string()))?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = line.map_err(|err| ApprovalError::Io(err.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: ApprovalRecord =
                serde_json::from_str(&line).map_err(|err| ApprovalError::Json(err.to_string()))?;
            records.insert(record.approval_id, record);
        }
        Ok(records)
    }
}

/// Match a record to a reservation by its canonical key. Records written before
/// the canonical key existed carry no key and are matched by their exact target.
fn record_matches_reservation(
    record: &ApprovalRecord,
    reservation_key: &str,
    target: Option<&str>,
) -> bool {
    match record.reservation_key.as_deref() {
        Some(key) => key == reservation_key,
        None => record.target.as_deref() == target,
    }
}

fn normalize_takeover_reason(reason: Option<&str>) -> Result<Option<String>, ApprovalError> {
    let Some(reason) = reason else {
        return Ok(None);
    };
    let reason = reason.trim();
    if reason.is_empty() {
        return Ok(None);
    }
    if reason.chars().count() > MAX_TAKEOVER_REASON_CHARS || reason.chars().any(char::is_control) {
        return Err(ApprovalError::InvalidTakeoverReason);
    }
    Ok(Some(reason.to_string()))
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Bound every stored answer so a large required-context list or an upstream
/// string cannot grow one approval record without limit.
fn normalized_checks(checks: &[ApprovalCheck]) -> Vec<ApprovalCheck> {
    checks
        .iter()
        .take(8)
        .map(|check| ApprovalCheck {
            name: bounded(&check.name, 64),
            result: bounded(&check.result, MAX_CHECK_DETAIL_CHARS),
            detail: check
                .detail
                .as_deref()
                .map(|detail| bounded(detail, MAX_CHECK_DETAIL_CHARS)),
            observed_at_epoch: check.observed_at_epoch,
        })
        .collect()
}

fn bounded(value: &str, limit: usize) -> String {
    let mut bounded: String = value.chars().take(limit).collect();
    if value.chars().count() > limit {
        bounded.push('…');
    }
    bounded
}

pub fn validation_of(record: &ApprovalRecord) -> ApprovalValidation {
    ApprovalValidation {
        approval_id: record.approval_id,
        expires_at_epoch: record.expires_at_epoch,
        forgejo_login: record.forgejo_login.clone(),
        basis: record.basis,
        checks: record.checks.clone(),
    }
}

fn request_body_hash(request: &McpProbeRequest) -> String {
    let body = canonical_approval_body(request);
    let value = serde_json::to_vec(&BodyFingerprint { body: &body })
        .expect("body fingerprint serialization should not fail");
    let digest = Sha256::digest(value);
    hex_lower(&digest)
}

/// The body text bound into an approval.
///
/// The reviewed webhook writes bind their *normalized* payload: required and
/// defaulted values are present even when the caller omitted them, `events`
/// are sorted, and JSON key order or whitespace does not change the hash. Every
/// other operation keeps the byte-exact body, where an omitted or empty body is
/// the canonical empty JSON object `{}`.
fn canonical_approval_body(request: &McpProbeRequest) -> String {
    if let Some(canonical) = crate::webhook_write::canonical_approval_body(request) {
        return canonical;
    }
    match request.body.as_deref() {
        None | Some("") => "{}".to_string(),
        Some(body) => body.to_string(),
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
    use audit::CallPath;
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
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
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
    fn collaborator_approval_binds_repository_username_permission_and_other_principal() {
        let path =
            std::env::temp_dir().join(format!("approval-collaborator-{}.jsonl", Uuid::now_v7()));
        let store = ApprovalStore::new(path.clone(), 60);
        let mut command = request("grant_repository_collaborator_access");
        command.target = Some("example/repo".into());
        command.body = Some(r#"{"username":"worker","permission":"read"}"#.into());
        let approver = principal("approver");
        let executor = principal("executor");
        let am = mapping("approver");
        let em = mapping("executor");
        let grant = store
            .create(&command.operation, &command, &approver, &am)
            .unwrap();
        command.approval_id = Some(grant.approval_id.to_string());
        assert!(store.validate(&command, &approver, &am).is_err());
        let valid = command.clone();
        for body in [
            r#"{"username":"other","permission":"read"}"#,
            r#"{"username":"worker","permission":"write"}"#,
        ] {
            command.body = Some(body.into());
            assert!(store.validate(&command, &executor, &em).is_err());
        }
        command = valid.clone();
        command.target = Some("example/other".into());
        assert!(store.validate(&command, &executor, &em).is_err());
        store.consume(&valid, &executor, &em).unwrap();
        assert!(store.consume(&valid, &executor, &em).is_err());
        std::fs::remove_file(&path).unwrap();
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        if std::path::Path::new(&lock).exists() {
            std::fs::remove_file(lock).unwrap();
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
            "status_check_contexts":["ci / gates (push)"],"apply_to_admins":true,
            "enable_push":true,"enable_push_whitelist":true,"push_whitelist_usernames":[],
            "enable_merge_whitelist":true,"merge_whitelist_usernames":["punch-ceo-agent"],
            "dismiss_stale_approvals":true,"block_on_rejected_reviews":true,
            "create_if_missing":true});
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
            ("enable_push", serde_json::json!(false)),
            ("enable_push_whitelist", serde_json::json!(false)),
            ("push_whitelist_usernames", serde_json::json!(["sa1"])),
            ("enable_merge_whitelist", serde_json::json!(false)),
            (
                "merge_whitelist_usernames",
                serde_json::json!(["somebody-else"]),
            ),
            ("dismiss_stale_approvals", serde_json::json!(false)),
            ("block_on_rejected_reviews", serde_json::json!(false)),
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
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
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
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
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
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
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

#[cfg(test)]
mod merge_reservation_tests {
    use super::*;
    use crate::principal::{PrincipalKind, PrincipalMapping};
    use audit::CallPath;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    const HEAD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEAD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn principal(subject: &str) -> Principal {
        Principal {
            issuer: "https://sso.example/realms/main".to_string(),
            subject: subject.to_string(),
            oauth_client: Some("agent".to_string()),
            scopes: BTreeSet::new(),
            preferred_username: Some(subject.to_string()),
        }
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

    fn merge_request(head: &str) -> McpProbeRequest {
        McpProbeRequest {
            operation: "merge_pull_request".to_string(),
            requested_operation: None,
            target: Some("rawholding/example#7".to_string()),
            query: None,
            limit: None,
            cursor: None,
            state: None,
            commit_id: None,
            body: Some(format!(r#"{{"head_commit_id":"{head}"}}"#)),
            approval_id: None,
            operation_lease: None,
            call_path: CallPath::Direct,
            takeover_reason: None,
            dry_run: false,
            unknown_fields: Default::default(),
        }
    }

    fn reservation(head: &str) -> MergeReservationContext {
        MergeReservationContext {
            reservation_key: "rawholding/example#7".to_string(),
            head: Some(head.to_string()),
            base: Some("main".to_string()),
            checks: vec![ApprovalCheck {
                name: "pull_request_state".to_string(),
                result: "open_and_unmerged".to_string(),
                detail: None,
                observed_at_epoch: 1,
            }],
            takeover_reason: None,
            approver: None,
        }
    }

    fn temp_store(ttl: u64) -> (ApprovalStore, PathBuf) {
        let path = std::env::temp_dir().join(format!("merge-reservation-{}.jsonl", Uuid::now_v7()));
        (ApprovalStore::new(path.clone(), ttl), path)
    }

    fn expire(store: &ApprovalStore, approval_id: Uuid) {
        let mut record = store.find_latest(approval_id).unwrap().unwrap();
        record.expires_at_epoch = 1;
        store.append(&record).unwrap();
    }

    #[test]
    fn one_owner_holds_the_pull_request_reservation_and_the_second_is_named() {
        let (store, _) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        let error = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &reservation(HEAD_A),
            )
            .unwrap_err();
        match error {
            ApprovalError::MergeReservationHeld {
                owner,
                expires_at_epoch,
            } => {
                assert_eq!(owner, "approver-one");
                assert!(expires_at_epoch > 0);
            }
            other => panic!("expected a named reservation refusal, got {other}"),
        }
        let active = store
            .active_merge_record("rawholding/example#7", request.target.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(active.approval_id, grant.approval_id);
        assert_eq!(active.head.as_deref(), Some(HEAD_A));
        assert_eq!(active.base.as_deref(), Some("main"));
        assert_eq!(active.checks.len(), 1);
    }

    fn standing_context(reviewer_login: &str, reviewer_subject: &str) -> MergeReservationContext {
        let mut context = reservation(HEAD_A);
        context.approver = Some(MergeApprover {
            issuer: "https://sso.example/realms/main".to_string(),
            subject: reviewer_subject.to_string(),
            forgejo_login: reviewer_login.to_string(),
            forgejo_user_id: Some(77),
        });
        context
    }

    #[test]
    fn a_standing_approval_records_the_reviewer_and_the_executor_can_consume_it() {
        let (store, _) = temp_store(60);
        let executor = principal("merge-executor");
        let executor_mapping = mapping("merge-executor");
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &executor,
                &executor_mapping,
                &standing_context("independent-reviewer", "reviewer-subject"),
            )
            .unwrap();
        let record = store.find_latest(grant.approval_id).unwrap().unwrap();
        assert_eq!(record.basis, ApprovalBasis::IndependentReview);
        assert_eq!(record.forgejo_login, "independent-reviewer");
        assert_eq!(record.subject, "reviewer-subject");
        let mut request = merge_request(HEAD_A);
        request.approval_id = Some(grant.approval_id.to_string());
        assert!(
            store
                .begin_attempt(&request, &executor, &executor_mapping)
                .is_ok()
        );
    }

    #[test]
    fn a_standing_approval_that_belongs_to_the_executor_is_refused() {
        let (store, _) = temp_store(60);
        let executor = principal("merge-executor");
        let executor_mapping = mapping("merge-executor");
        let error = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &executor,
                &executor_mapping,
                &standing_context("merge-executor", "reviewer-subject"),
            )
            .unwrap_err();
        assert!(matches!(error, ApprovalError::ApproverExecutorSame));
    }

    #[test]
    fn a_standing_reservation_is_repeated_for_the_same_reviewer() {
        let (store, _) = temp_store(60);
        let executor = principal("merge-executor");
        let executor_mapping = mapping("merge-executor");
        let first = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &executor,
                &executor_mapping,
                &standing_context("independent-reviewer", "reviewer-subject"),
            )
            .unwrap();
        let second = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &executor,
                &executor_mapping,
                &standing_context("independent-reviewer", "reviewer-subject"),
            )
            .unwrap();
        assert!(second.repeated);
        assert_eq!(second.approval_id, first.approval_id);
    }

    #[test]
    fn equivalent_target_spellings_share_one_reservation() {
        let (store, _) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        let mut alternate = merge_request(HEAD_A);
        alternate.target = Some("rawholding/example#pull/7".to_string());
        let error = store
            .create_with_reservation(
                "merge_pull_request",
                &alternate,
                &second,
                &second_mapping,
                &reservation(HEAD_A),
            )
            .unwrap_err();
        assert!(matches!(error, ApprovalError::MergeReservationHeld { .. }));
        let active = store
            .active_merge_record("rawholding/example#7", alternate.target.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(active.approval_id, grant.approval_id);
    }

    #[test]
    fn a_same_owner_repeat_returns_the_same_record_and_a_changed_body_conflicts() {
        let (store, _) = temp_store(60);
        let approver = principal("approver-one");
        let approver_mapping = mapping("approver-one");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &approver,
                &approver_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        let repeated = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &approver,
                &approver_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        assert!(repeated.repeated);
        assert_eq!(repeated.approval_id, grant.approval_id);
        let changed = merge_request(HEAD_B);
        assert!(matches!(
            store.create_with_reservation(
                "merge_pull_request",
                &changed,
                &approver,
                &approver_mapping,
                &reservation(HEAD_B),
            ),
            Err(ApprovalError::MergeReservationHeld { .. })
        ));
    }

    #[test]
    fn the_same_owner_can_supersede_its_reservation_with_a_reason() {
        let (store, _) = temp_store(60);
        let approver = principal("approver-one");
        let approver_mapping = mapping("approver-one");
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_A),
                &approver,
                &approver_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        let mut takeover = reservation(HEAD_B);
        takeover.takeover_reason = Some("head moved after a new push".to_string());
        let replacement = store
            .create_with_reservation(
                "merge_pull_request",
                &merge_request(HEAD_B),
                &approver,
                &approver_mapping,
                &takeover,
            )
            .unwrap();
        assert_eq!(replacement.takeover_of, Some(grant.approval_id));
        assert_eq!(
            store
                .find_latest(grant.approval_id)
                .unwrap()
                .unwrap()
                .status,
            ApprovalStatus::Revoked
        );
        assert_eq!(replacement.head.as_deref(), Some(HEAD_B));
    }

    #[test]
    fn an_expired_reservation_is_revoked_and_replaced_without_a_reason() {
        let (store, _) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        expire(&store, grant.approval_id);
        assert!(
            store
                .active_merge_record("rawholding/example#7", request.target.as_deref())
                .unwrap()
                .is_none()
        );
        let replacement = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        assert_ne!(replacement.approval_id, grant.approval_id);
        let old = store.find_latest(grant.approval_id).unwrap().unwrap();
        assert_eq!(old.status, ApprovalStatus::Revoked);
        assert_eq!(old.revoked_reason.as_deref(), Some("reservation expired"));
        let active = store
            .active_merge_record("rawholding/example#7", request.target.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(active.approval_id, replacement.approval_id);
    }

    #[test]
    fn an_explicit_takeover_needs_a_reason_and_revokes_the_previous_owner() {
        let (store, _) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        assert!(matches!(
            store.create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &reservation(HEAD_A),
            ),
            Err(ApprovalError::MergeReservationHeld { .. })
        ));
        let mut takeover = reservation(HEAD_A);
        takeover.takeover_reason = Some("owner is unavailable; taking the merge".to_string());
        let replacement = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &takeover,
            )
            .unwrap();
        assert_eq!(replacement.takeover_of, Some(grant.approval_id));
        let old = store.find_latest(grant.approval_id).unwrap().unwrap();
        assert_eq!(old.status, ApprovalStatus::Revoked);
        assert!(
            old.revoked_reason
                .as_deref()
                .unwrap_or_default()
                .contains("taken over")
        );
    }

    #[test]
    fn a_takeover_during_an_attempt_refuses_the_old_executor_afterwards() {
        let (store, _) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let executor = principal("executor-one");
        let executor_mapping = mapping("executor-one");
        let mut request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        store
            .begin_attempt(&request, &executor, &executor_mapping)
            .unwrap();
        // A restart or a long merge must not leave an expired claim without a
        // controlled takeover path: the next owner may replace it after expiry.
        expire(&store, grant.approval_id);
        let mut takeover = reservation(HEAD_A);
        takeover.takeover_reason = Some("previous attempt expired".to_string());
        store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &takeover,
            )
            .unwrap();
        assert!(matches!(
            store.complete_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::Revoked)
        ));
        assert!(matches!(
            store.begin_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::Revoked)
        ));
    }

    #[test]
    fn the_reservation_survives_a_store_restart() {
        let (store, path) = temp_store(60);
        let first = principal("approver-one");
        let first_mapping = mapping("approver-one");
        let second = principal("approver-two");
        let second_mapping = mapping("approver-two");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &first,
                &first_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        let restarted = ApprovalStore::new(path, 60);
        let active = restarted
            .active_merge_record("rawholding/example#7", request.target.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(active.approval_id, grant.approval_id);
        assert!(matches!(
            restarted.create_with_reservation(
                "merge_pull_request",
                &request,
                &second,
                &second_mapping,
                &reservation(HEAD_A),
            ),
            Err(ApprovalError::MergeReservationHeld { .. })
        ));
    }

    #[test]
    fn an_unused_grant_is_revoked_when_the_operation_completes() {
        let (store, _) = temp_store(60);
        let approver = principal("approver-one");
        let approver_mapping = mapping("approver-one");
        let request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &approver,
                &approver_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        // Model a legacy second record written by a gateway that predates the
        // reservation gate; completing the operation must clean it up.
        let mut legacy = store.find_latest(grant.approval_id).unwrap().unwrap();
        legacy.approval_id = Uuid::now_v7();
        legacy.body_sha256 = "legacy".to_string();
        store.append(&legacy).unwrap();
        let cleaned = store
            .revoke_other_merge_records(
                "rawholding/example#7",
                request.target.as_deref(),
                grant.approval_id,
                "merge operation completed",
            )
            .unwrap();
        assert_eq!(cleaned, vec![legacy.approval_id]);
        assert_eq!(
            store
                .find_latest(legacy.approval_id)
                .unwrap()
                .unwrap()
                .status,
            ApprovalStatus::Revoked
        );
        assert_eq!(
            store
                .find_latest(grant.approval_id)
                .unwrap()
                .unwrap()
                .status,
            ApprovalStatus::Approved
        );
    }

    #[test]
    fn a_record_minted_for_one_head_cannot_execute_another() {
        let (store, _) = temp_store(60);
        let approver = principal("approver-one");
        let approver_mapping = mapping("approver-one");
        let executor = principal("executor-one");
        let executor_mapping = mapping("executor-one");
        let mut request = merge_request(HEAD_A);
        let grant = store
            .create_with_reservation(
                "merge_pull_request",
                &request,
                &approver,
                &approver_mapping,
                &reservation(HEAD_A),
            )
            .unwrap();
        request.approval_id = Some(grant.approval_id.to_string());
        request.body = Some(format!(r#"{{"head_commit_id":"{HEAD_B}"}}"#));
        assert!(matches!(
            store.begin_attempt(&request, &executor, &executor_mapping),
            Err(ApprovalError::BodyMismatch)
        ));
    }
}
