// SPDX-License-Identifier: AGPL-3.0-or-later

//! Repository-scoped PR admission shared by gateway processes on one durable store.

use crate::forgejo::{ForgejoClient, ForgejoError, PullRequestSummary, RepositoryTarget};
use crate::hex::lower_hex;
use audit::now_epoch_ms;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_RECONCILIATION_REPORT_BYTES: usize = 256 * 1024;
/// Bound the evidence list so one report cannot grow without limit. Every
/// settled reservation is still released; an omitted tail is marked.
const MAX_RECONCILIATION_ENTRIES: usize = 64;
/// Bound the settlement journal; one previous generation is kept so a long
/// history cannot fill the queue directory. Older evidence is archived by the
/// operator with the audit records.
const MAX_RECONCILIATION_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
/// Retained attempts always need an independent operator, never an expiry.
const REPAIR_OWNER: &str = "gateway-operator";
/// Binding accepts a matching pull request created no earlier than the
/// reservation time minus this clock-skew allowance. A clearly earlier match is
/// retained instead of being attributed to the attempt.
const PULL_REQUEST_CREATION_SKEW_MS: u64 = 60 * 1000;

#[derive(Clone, Default)]
pub struct PrQueueStore {
    directory: Option<PathBuf>,
    limits: BTreeMap<String, usize>,
}

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("PR queue configuration: {0}")]
    Config(String),
    #[error("PR queue busy; another mutation holds admission; retry after its result")]
    Busy,
    #[error(
        "PR queue capacity reached: open={open}, unresolved={unresolved}, limit={limit}; finish existing PRs first"
    )]
    Full {
        open: usize,
        unresolved: usize,
        limit: usize,
    },
    #[error(
        "PR queue capacity reached: open={open}, unresolved={unresolved}, limit={limit}; reconciliation unavailable ({outcome}); finish existing PRs first"
    )]
    ReconciliationUnavailable {
        open: usize,
        unresolved: usize,
        limit: usize,
        outcome: ReconciliationPassOutcome,
    },
    #[error("PR queue storage failed; admission denied: {0}")]
    Storage(String),
    #[error("PR queue readback failed; admission denied: {0}")]
    Forgejo(#[from] ForgejoError),
}

/// What the gateway knows about a retained attempt after its upstream call.
///
/// `Unknown` is the only safe default: a transport failure, caller disconnect
/// or restart proves nothing, so the attempt may still apply and must hold
/// capacity. `DefinitiveError` records that the gateway received a complete
/// `500 Internal Server Error` reply from the create call; a later complete
/// repository scan may then show that no matching pull request exists.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReservationOutcome {
    #[default]
    Unknown,
    DefinitiveError,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    request_id: Uuid,
    issuer: String,
    subject: String,
    operation: String,
    target: String,
    payload_sha256: String,
    #[serde(default)]
    head: Option<String>,
    #[serde(default)]
    base: Option<String>,
    /// Mapped Forgejo author of the caller. Binding a completed attempt to an
    /// existing pull request requires this identity; records written before the
    /// field existed stay unresolved instead of being guessed.
    #[serde(default)]
    forgejo_login: Option<String>,
    /// Evidence only. Binding never compares gateway and Forgejo clocks.
    #[serde(default)]
    created_at_epoch_ms: u64,
    #[serde(default)]
    outcome: ReservationOutcome,
}

#[derive(Debug, Serialize)]
pub struct AdmissionReceipt {
    pub request_id: Uuid,
    pub open_before: usize,
    pub unresolved_before: usize,
    pub limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<ReconciliationReport>,
}

/// Named result of one reconciliation pass. `Complete` means the bounded scan
/// finished; `PageOverLimit` means one upstream page exceeded the dedicated
/// per-page bound, so no attempt was settled and admission failed closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationPassOutcome {
    #[default]
    Complete,
    PageOverLimit,
}

impl ReconciliationPassOutcome {
    fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }
}

impl std::fmt::Display for ReconciliationPassOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Complete => "complete",
            Self::PageOverLimit => "page_over_limit",
        })
    }
}

/// One deterministic reconciliation pass over the unresolved attempts that
/// share a repository. Only attempts whose outcome is provable are settled;
/// every other attempt is retained and names the operator who must repair it
/// after independent review.
#[derive(Debug, Default, Serialize)]
pub struct ReconciliationReport {
    pub outcome: ReconciliationPassOutcome,
    /// False when the pass stopped on the named per-page bound before the whole
    /// repository history was parsed; `scanned_pull_requests` then counts only
    /// the records parsed before that point (zero when the first page tripped).
    pub scan_complete: bool,
    pub scanned_pull_requests: usize,
    pub settled_total: usize,
    pub retained_total: usize,
    #[serde(default, skip_serializing_if = "std::vec::Vec::is_empty")]
    pub settled: Vec<SettledReservation>,
    #[serde(default, skip_serializing_if = "std::vec::Vec::is_empty")]
    pub retained: Vec<RetainedReservation>,
    /// True when the evidence lists omit a tail beyond the fixed entry bound.
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct SettledReservation {
    pub request_id: Uuid,
    /// `completed` when one pull request is provably this attempt's result;
    /// `not_applied` when a complete backend error and a complete scan prove
    /// that the attempt did not apply.
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<RecoveredPullRequest>,
}

#[derive(Debug, Serialize)]
pub struct RecoveredPullRequest {
    pub number: u64,
    pub url: Option<String>,
    pub state: Option<String>,
    pub merged: bool,
    pub merge_commit_sha: Option<String>,
    pub author: Option<String>,
    pub head: Option<String>,
    pub base: Option<String>,
    pub created_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RetainedReservation {
    pub request_id: Uuid,
    pub head: Option<String>,
    pub base: Option<String>,
    pub reason: &'static str,
    pub repair_owner: &'static str,
}

pub struct QueueLease {
    // Keep the stable lock inode open until mutation and durable settlement finish.
    _lock: File,
    path: PathBuf,
    reservations: Vec<Reservation>,
    limit: usize,
    active: Option<Uuid>,
}

impl PrQueueStore {
    pub fn new(directory: Option<PathBuf>, specifications: &[String]) -> Result<Self, QueueError> {
        let mut limits = BTreeMap::new();
        for specification in specifications {
            let (name, value) = specification.split_once('=').ok_or_else(|| {
                QueueError::Config("limits must be owner/repository=positive-count".into())
            })?;
            let repository =
                RepositoryTarget::parse(name).map_err(|err| QueueError::Config(err.to_string()))?;
            let limit = value
                .parse::<usize>()
                .ok()
                .filter(|value| (1..=1000).contains(value))
                .ok_or_else(|| QueueError::Config("limits must be between 1 and 1000".into()))?;
            if limits
                .insert(repository.full_name().to_ascii_lowercase(), limit)
                .is_some()
            {
                return Err(QueueError::Config("duplicate repository limit".into()));
            }
        }
        if !limits.is_empty() && directory.is_none() {
            return Err(QueueError::Config(
                "configured limits require --pr-queue-dir".into(),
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
        Ok(Self { directory, limits })
    }

    pub fn limit(&self, repository: &RepositoryTarget) -> Option<usize> {
        self.limits
            .get(&repository.full_name().to_ascii_lowercase())
            .copied()
    }

    pub fn acquire(&self, repository: &RepositoryTarget) -> Result<Option<QueueLease>, QueueError> {
        let Some(limit) = self.limit(repository) else {
            return Ok(None);
        };
        let directory = self.directory.as_ref().expect("validated queue directory");
        let key = lower_hex(Sha256::digest(repository.full_name().to_ascii_lowercase()));
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(directory.join(format!("{key}.lock")))
            .map_err(storage)?;
        lock.try_lock().map_err(|err| match err {
            std::fs::TryLockError::WouldBlock => QueueError::Busy,
            std::fs::TryLockError::Error(err) => storage(err),
        })?;
        let path = directory.join(format!("{key}.json"));
        let reservations = match File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_STATE_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(storage)?;
                if bytes.len() as u64 > MAX_STATE_BYTES {
                    return Err(QueueError::Storage("reservation file exceeds limit".into()));
                }
                serde_json::from_slice::<Vec<Reservation>>(&bytes).map_err(storage)?
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(storage(err)),
        };
        Ok(Some(QueueLease {
            _lock: lock,
            path,
            reservations,
            limit,
            active: None,
        }))
    }
}

impl QueueLease {
    pub async fn admit(
        &mut self,
        client: &ForgejoClient,
        token: &str,
        repository: &RepositoryTarget,
        attempt: AdmissionAttempt<'_>,
    ) -> Result<AdmissionReceipt, QueueError> {
        let mut open = client.count_open_pull_requests(token, repository).await?;
        let mut reconciliation = None;
        // A full queue can only be relieved by settling something, so an
        // unresolved attempt is required before paying for a repository scan.
        if open.saturating_add(self.reservations.len()) >= self.limit
            && !self.reservations.is_empty()
        {
            let report = self
                .reconcile(client, token, repository, attempt.request_id)
                .await?;
            if !report.settled.is_empty() {
                // A completed attempt's pull request may have appeared after the
                // first count, so capacity is recounted from the current state.
                open = client.count_open_pull_requests(token, repository).await?;
            }
            reconciliation = Some(report);
        }
        self.reserve(open, attempt, reconciliation)
    }

    /// Prove or retain every unresolved attempt without mutating Forgejo.
    ///
    /// Only two outcomes are settled automatically. A lost response is
    /// `completed` only when the repository scan finds exactly one pull request
    /// with the reserved head, base and mapped author and no other unresolved
    /// attempt shares that identity. A recorded complete `500` reply is
    /// `not_applied` only when the same complete scan finds no matching pull
    /// request. Anything
    /// else stays unresolved for the reviewed operator procedure.
    async fn reconcile(
        &mut self,
        client: &ForgejoClient,
        token: &str,
        repository: &RepositoryTarget,
        triggering_request_id: Uuid,
    ) -> Result<ReconciliationReport, QueueError> {
        let observed: Vec<ObservedPullRequest> = match client
            .enumerate_pull_requests(token, repository, "all")
            .await
        {
            Ok(pulls) => pulls
                .into_iter()
                .map(ObservedPullRequest::from_summary)
                .collect(),
            // A page above the dedicated bound is a local, named outcome: no
            // attempt is settled and the admission fails closed with the same
            // outcome instead of surfacing an opaque upstream error.
            Err(ForgejoError::ResponseTooLarge { .. }) => {
                return self.retain_page_over_limit(triggering_request_id);
            }
            Err(err) => return Err(QueueError::Forgejo(err)),
        };
        let mut report = ReconciliationReport {
            scan_complete: true,
            scanned_pull_requests: observed.len(),
            ..ReconciliationReport::default()
        };
        let mut settlements = Vec::new();
        let mut truncated = false;
        for reservation in &self.reservations {
            match decide_reconciliation(reservation, &self.reservations, &observed) {
                ReconciliationDecision::Completed(pull_request) => {
                    report.settled_total += 1;
                    if report.settled.len() < MAX_RECONCILIATION_ENTRIES {
                        report.settled.push(SettledReservation {
                            request_id: reservation.request_id,
                            decision: "completed",
                            pull_request: Some(pull_request.recovered()),
                        });
                    } else {
                        truncated = true;
                    }
                    settlements.push(reservation.request_id);
                }
                ReconciliationDecision::NotApplied => {
                    report.settled_total += 1;
                    if report.settled.len() < MAX_RECONCILIATION_ENTRIES {
                        report.settled.push(SettledReservation {
                            request_id: reservation.request_id,
                            decision: "not_applied",
                            pull_request: None,
                        });
                    } else {
                        truncated = true;
                    }
                    settlements.push(reservation.request_id);
                }
                ReconciliationDecision::Retained(reason) => {
                    report.retained_total += 1;
                    if report.retained.len() < MAX_RECONCILIATION_ENTRIES {
                        report.retained.push(RetainedReservation {
                            request_id: reservation.request_id,
                            head: reservation.head.clone(),
                            base: reservation.base.clone(),
                            reason,
                            repair_owner: REPAIR_OWNER,
                        });
                    } else {
                        truncated = true;
                    }
                }
            }
        }
        report.truncated = truncated;
        // Durable evidence is written before capacity is released so a crash
        // cannot free a slot without the reason that authorised it.
        self.persist_reconciliation(triggering_request_id, &report)?;
        if !settlements.is_empty() {
            self.reservations
                .retain(|reservation| !settlements.contains(&reservation.request_id));
            self.persist()?;
        }
        Ok(report)
    }

    /// Retain every unresolved attempt when one page exceeds the dedicated
    /// scan bound. Nothing is settled, and the durable evidence names the
    /// `page_over_limit` outcome, records the scan as incomplete and names the
    /// operator who must repair each attempt.
    fn retain_page_over_limit(
        &self,
        triggering_request_id: Uuid,
    ) -> Result<ReconciliationReport, QueueError> {
        let mut report = ReconciliationReport {
            outcome: ReconciliationPassOutcome::PageOverLimit,
            retained_total: self.reservations.len(),
            ..ReconciliationReport::default()
        };
        let mut truncated = false;
        for reservation in &self.reservations {
            if report.retained.len() < MAX_RECONCILIATION_ENTRIES {
                report.retained.push(RetainedReservation {
                    request_id: reservation.request_id,
                    head: reservation.head.clone(),
                    base: reservation.base.clone(),
                    reason: RETAINED_PAGE_OVER_LIMIT,
                    repair_owner: REPAIR_OWNER,
                });
            } else {
                truncated = true;
            }
        }
        report.truncated = truncated;
        self.persist_reconciliation(triggering_request_id, &report)?;
        Ok(report)
    }

    fn reserve(
        &mut self,
        open: usize,
        attempt: AdmissionAttempt<'_>,
        reconciliation: Option<ReconciliationReport>,
    ) -> Result<AdmissionReceipt, QueueError> {
        let unresolved = self.reservations.len();
        if open.saturating_add(unresolved) >= self.limit {
            let unavailable = reconciliation
                .as_ref()
                .map(|report| report.outcome)
                .filter(|outcome| !outcome.is_complete());
            return Err(match unavailable {
                Some(outcome) => QueueError::ReconciliationUnavailable {
                    open,
                    unresolved,
                    limit: self.limit,
                    outcome,
                },
                None => QueueError::Full {
                    open,
                    unresolved,
                    limit: self.limit,
                },
            });
        }
        let options: serde_json::Value = serde_json::from_str(attempt.payload).map_err(storage)?;
        let reservation = Reservation {
            request_id: attempt.request_id,
            issuer: attempt.issuer.into(),
            subject: attempt.subject.into(),
            operation: attempt.operation.into(),
            target: attempt.target.into(),
            payload_sha256: lower_hex(Sha256::digest(attempt.payload)),
            head: options
                .get("head")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
            base: options
                .get("base")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
            forgejo_login: attempt.forgejo_login.map(str::to_owned),
            created_at_epoch_ms: now_epoch_ms(),
            outcome: ReservationOutcome::Unknown,
        };
        self.reservations.push(reservation);
        self.persist()?;
        self.active = Some(attempt.request_id);
        Ok(AdmissionReceipt {
            request_id: attempt.request_id,
            open_before: open,
            unresolved_before: unresolved,
            limit: self.limit,
            reconciliation,
        })
    }

    /// Record that the create or reopen call received a complete `500 Internal
    /// Server Error` reply. A later complete scan can then prove
    /// non-application for a create instead of waiting for an operator forever.
    pub fn record_definitive_error(&mut self) -> Result<(), QueueError> {
        let Some(active) = self.active else {
            return Ok(());
        };
        let Some(reservation) = self
            .reservations
            .iter_mut()
            .find(|reservation| reservation.request_id == active)
        else {
            return Ok(());
        };
        if reservation.outcome == ReservationOutcome::DefinitiveError {
            return Ok(());
        }
        reservation.outcome = ReservationOutcome::DefinitiveError;
        self.persist()
    }

    /// Release only after authoritative success or a definitive pre-mutation rejection.
    /// Dropping a lease never releases an unresolved slot, including cancellation or restart.
    pub fn settle(&mut self) -> Result<(), QueueError> {
        if let Some(id) = self.active {
            self.reservations
                .retain(|reservation| reservation.request_id != id);
            self.persist()?;
            self.active = None;
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), QueueError> {
        let bytes = serde_json::to_vec(&self.reservations).map_err(storage)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(QueueError::Storage("reservation file exceeds limit".into()));
        }
        write_atomic(&self.path, &bytes)
    }

    fn persist_reconciliation(
        &self,
        triggering_request_id: Uuid,
        report: &ReconciliationReport,
    ) -> Result<(), QueueError> {
        #[derive(Serialize)]
        struct ReconciliationEnvelope<'a> {
            triggered_by_request_id: Uuid,
            recorded_at_epoch_ms: u64,
            #[serde(flatten)]
            report: &'a ReconciliationReport,
        }
        let bytes = serde_json::to_vec(&ReconciliationEnvelope {
            triggered_by_request_id: triggering_request_id,
            recorded_at_epoch_ms: now_epoch_ms(),
            report,
        })
        .map_err(storage)?;
        if bytes.len() > MAX_RECONCILIATION_REPORT_BYTES {
            return Err(QueueError::Storage(
                "reconciliation report exceeds limit".into(),
            ));
        }
        write_atomic(&self.path.with_extension("reconciliation.json"), &bytes)?;
        if !report.settled.is_empty() {
            append_reconciliation(&self.path.with_extension("reconciliations.jsonl"), &bytes)?;
        }
        Ok(())
    }
}

/// Append one settlement record to the durable journal. The latest report file
/// is replaced by every later pass, so a pass that settles attempts also keeps
/// an append-only line that a later pass cannot erase.
fn append_reconciliation(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    append_reconciliation_with_limit(path, bytes, MAX_RECONCILIATION_JOURNAL_BYTES)
}

fn append_reconciliation_with_limit(
    path: &Path,
    bytes: &[u8],
    limit: u64,
) -> Result<(), QueueError> {
    let needed = (bytes.len() as u64).saturating_add(1);
    let rotate =
        std::fs::metadata(path).is_ok_and(|metadata| metadata.len().saturating_add(needed) > limit);
    if rotate {
        std::fs::rename(path, path.with_extension("jsonl.1")).map_err(storage)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(storage)?;
    file.write_all(bytes).map_err(storage)?;
    file.write_all(b"\n").map_err(storage)?;
    file.sync_data().map_err(storage)?;
    #[cfg(unix)]
    File::open(path.parent().expect("queue directory"))
        .map_err(storage)?
        .sync_all()
        .map_err(storage)?;
    Ok(())
}

/// Replace one queue file atomically and durably. An incomplete temporary file
/// is never authoritative and the stable file is only replaced once complete.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::now_v7()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(storage)?;
    file.write_all(bytes).map_err(storage)?;
    file.sync_all().map_err(storage)?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(storage)?;
    #[cfg(unix)]
    File::open(path.parent().expect("queue directory"))
        .map_err(storage)?
        .sync_all()
        .map_err(storage)?;
    Ok(())
}

pub struct AdmissionAttempt<'a> {
    pub request_id: Uuid,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub operation: &'a str,
    pub target: &'a str,
    pub payload: &'a str,
    pub forgejo_login: Option<&'a str>,
}

/// The repository scan view used for binding. Branch identity is exact, while
/// the mapped login is compared case-insensitively like other Forgejo logins.
#[derive(Debug, Clone)]
struct ObservedPullRequest {
    number: u64,
    url: Option<String>,
    state: Option<String>,
    merged: bool,
    merge_commit_sha: Option<String>,
    author: Option<String>,
    head_ref: Option<String>,
    head_label: Option<String>,
    base_ref: Option<String>,
    base_label: Option<String>,
    created_at: Option<String>,
}

impl ObservedPullRequest {
    fn from_summary(pull: PullRequestSummary) -> Self {
        let (head_ref, head_label) = pull
            .head
            .map(|branch| (branch.ref_name, branch.label))
            .unwrap_or_default();
        let (base_ref, base_label) = pull
            .base
            .map(|branch| (branch.ref_name, branch.label))
            .unwrap_or_default();
        Self {
            number: pull.number,
            url: pull.url,
            state: pull.state,
            merged: pull.merged.unwrap_or(false),
            merge_commit_sha: pull.merge_commit_sha,
            author: pull.author,
            head_ref,
            head_label,
            base_ref,
            base_label,
            created_at: pull.created_at,
        }
    }

    fn matches(&self, reservation: &Reservation) -> bool {
        let (Some(login), Some(head), Some(base)) = (
            reservation.forgejo_login.as_deref(),
            reservation.head.as_deref(),
            reservation.base.as_deref(),
        ) else {
            return false;
        };
        let author_matches = self
            .author
            .as_deref()
            .is_some_and(|author| author.eq_ignore_ascii_case(login));
        let head_matches =
            self.head_ref.as_deref() == Some(head) || self.head_label.as_deref() == Some(head);
        let base_matches =
            self.base_ref.as_deref() == Some(base) || self.base_label.as_deref() == Some(base);
        author_matches && head_matches && base_matches
    }

    fn recovered(&self) -> RecoveredPullRequest {
        RecoveredPullRequest {
            number: self.number,
            url: self.url.clone(),
            state: self.state.clone(),
            merged: self.merged,
            merge_commit_sha: self.merge_commit_sha.clone(),
            author: self.author.clone(),
            head: self.head_ref.clone().or_else(|| self.head_label.clone()),
            base: self.base_ref.clone().or_else(|| self.base_label.clone()),
            created_at: self.created_at.clone(),
        }
    }
}

#[derive(Debug)]
enum ReconciliationDecision {
    Completed(Box<ObservedPullRequest>),
    NotApplied,
    Retained(&'static str),
}

const RETAINED_OPERATION_WITHOUT_CREATE_IDENTITY: &str = "operation_without_create_identity";
const RETAINED_NO_BRANCH_IDENTITY: &str = "no_branch_identity";
const RETAINED_CONCURRENT_RESERVATION: &str = "ambiguous_concurrent_reservation";
const RETAINED_MULTIPLE_PULL_REQUESTS: &str = "ambiguous_multiple_matching_pull_requests";
const RETAINED_UNKNOWN_OUTCOME: &str = "unknown_outcome_without_matching_pull_request";
const RETAINED_BACKEND_ERROR_WITH_PULL_REQUEST: &str =
    "definitive_error_with_matching_pull_request";
const RETAINED_MISSING_RESERVATION_TIME: &str = "missing_reservation_creation_time";
const RETAINED_MISSING_PULL_REQUEST_TIME: &str = "unknown_pull_request_creation_time";
const RETAINED_PULL_REQUEST_PREDATES_RESERVATION: &str = "pull_request_predates_reservation";
const RETAINED_PAGE_OVER_LIMIT: &str = "reconciliation_page_over_limit";

fn decide_reconciliation(
    reservation: &Reservation,
    reservations: &[Reservation],
    observed: &[ObservedPullRequest],
) -> ReconciliationDecision {
    if reservation.operation != "create_pull_request" {
        // A reopen reservation names one existing pull request instead of a
        // create identity; that path keeps the reviewed operator procedure.
        return ReconciliationDecision::Retained(RETAINED_OPERATION_WITHOUT_CREATE_IDENTITY);
    }
    if reservation.head.is_none()
        || reservation.base.is_none()
        || reservation.forgejo_login.is_none()
    {
        return ReconciliationDecision::Retained(RETAINED_NO_BRANCH_IDENTITY);
    }
    // One pull request cannot be attributed to two unresolved attempts that
    // reserved the same head, base and author; keep both and let an operator
    // resolve the duplicate.
    let collisions = reservations
        .iter()
        .filter(|other| {
            other.request_id != reservation.request_id && same_identity(reservation, other)
        })
        .count();
    if collisions > 0 {
        return ReconciliationDecision::Retained(RETAINED_CONCURRENT_RESERVATION);
    }
    let matching: Vec<&ObservedPullRequest> = observed
        .iter()
        .filter(|pull| pull.matches(reservation))
        .collect();
    match (reservation.outcome, matching.len()) {
        (ReservationOutcome::Unknown, 1) => match binding_creation_time(reservation, matching[0]) {
            Ok(()) => ReconciliationDecision::Completed(Box::new(matching[0].clone())),
            Err(reason) => ReconciliationDecision::Retained(reason),
        },
        (ReservationOutcome::Unknown, 0) => {
            ReconciliationDecision::Retained(RETAINED_UNKNOWN_OUTCOME)
        }
        (ReservationOutcome::Unknown, _) => {
            ReconciliationDecision::Retained(RETAINED_MULTIPLE_PULL_REQUESTS)
        }
        (ReservationOutcome::DefinitiveError, 0) => ReconciliationDecision::NotApplied,
        (ReservationOutcome::DefinitiveError, _) => {
            ReconciliationDecision::Retained(RETAINED_BACKEND_ERROR_WITH_PULL_REQUEST)
        }
    }
}

/// A single matching pull request proves this attempt only when it can have
/// been created by it. The reservation records the gateway time at admission;
/// the pull request carries the Forgejo creation time. A small documented
/// allowance absorbs clock skew, while a clearly earlier match, or any missing
/// timestamp, is retained instead of attributed to the attempt.
fn binding_creation_time(
    reservation: &Reservation,
    pull_request: &ObservedPullRequest,
) -> Result<(), &'static str> {
    if reservation.created_at_epoch_ms == 0 {
        return Err(RETAINED_MISSING_RESERVATION_TIME);
    }
    let created_at = pull_request
        .created_at
        .as_deref()
        .ok_or(RETAINED_MISSING_PULL_REQUEST_TIME)?;
    let created = OffsetDateTime::parse(created_at, &Rfc3339)
        .map_err(|_| RETAINED_MISSING_PULL_REQUEST_TIME)?;
    let created_ms = u64::try_from(created.unix_timestamp_nanos() / 1_000_000)
        .map_err(|_| RETAINED_MISSING_PULL_REQUEST_TIME)?;
    if created_ms.saturating_add(PULL_REQUEST_CREATION_SKEW_MS) < reservation.created_at_epoch_ms {
        return Err(RETAINED_PULL_REQUEST_PREDATES_RESERVATION);
    }
    Ok(())
}

fn same_identity(left: &Reservation, right: &Reservation) -> bool {
    if left.operation != "create_pull_request" || right.operation != left.operation {
        return false;
    }
    let logins_match = match (
        left.forgejo_login.as_deref(),
        right.forgejo_login.as_deref(),
    ) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    };
    left.head == right.head && left.base == right.base && logins_match
}

fn storage(err: impl std::fmt::Display) -> QueueError {
    QueueError::Storage(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("forgejo-pr-queue-{}", Uuid::now_v7())))
        }
        fn store(&self) -> PrQueueStore {
            PrQueueStore::new(Some(self.0.clone()), &["owner/repo=5".into()]).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn repository() -> RepositoryTarget {
        RepositoryTarget::parse("Owner/Repo").unwrap()
    }
    fn reserve(lease: &mut QueueLease, open: usize) -> Result<AdmissionReceipt, QueueError> {
        lease.reserve(
            open,
            AdmissionAttempt {
                request_id: Uuid::now_v7(),
                issuer: "issuer",
                subject: "subject",
                operation: "create_pull_request",
                target: "owner/repo",
                payload: r#"{"head":"feature","base":"main"}"#,
                forgejo_login: Some("review-agent"),
            },
            None,
        )
    }

    fn candidate(outcome: ReservationOutcome) -> Reservation {
        Reservation {
            request_id: Uuid::now_v7(),
            issuer: "issuer".into(),
            subject: "subject".into(),
            operation: "create_pull_request".into(),
            target: "owner/repo".into(),
            payload_sha256: "0".repeat(64),
            head: Some("feature".into()),
            base: Some("main".into()),
            forgejo_login: Some("review-agent".into()),
            created_at_epoch_ms: 1,
            outcome,
        }
    }

    fn observed(number: u64, head: &str, base: &str, author: &str) -> ObservedPullRequest {
        ObservedPullRequest {
            number,
            url: Some(format!("https://forgejo.example/owner/repo/pulls/{number}")),
            state: Some("open".into()),
            merged: false,
            merge_commit_sha: None,
            author: Some(author.into()),
            head_ref: Some(head.into()),
            head_label: Some(head.into()),
            base_ref: Some(base.into()),
            base_label: Some(base.into()),
            created_at: Some("2026-11-11T19:50:46Z".into()),
        }
    }

    fn decision(
        reservation: &Reservation,
        reservations: &[Reservation],
        observed: &[ObservedPullRequest],
    ) -> ReconciliationDecision {
        decide_reconciliation(reservation, reservations, observed)
    }

    #[test]
    fn validates_configuration_and_leaves_other_repositories_unchanged() {
        assert!(PrQueueStore::new(None, &["owner/repo=5".into()]).is_err());
        for value in ["owner/repo=0", "owner/repo=1001", "../repo=5", "owner/repo"] {
            assert!(PrQueueStore::new(None, &[value.into()]).is_err());
        }
        let fixture = Fixture::new();
        assert!(
            PrQueueStore::new(
                Some(fixture.0.clone()),
                &["owner/repo=5".into(), "OWNER/REPO=5".into()]
            )
            .is_err()
        );
        assert!(
            fixture
                .store()
                .acquire(&RepositoryTarget::parse("owner/other").unwrap())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn independent_instances_serialize_the_same_case_insensitive_repository() {
        let fixture = Fixture::new();
        let mut first = fixture.store().acquire(&repository()).unwrap().unwrap();
        assert!(matches!(
            fixture.store().acquire(&repository()),
            Err(QueueError::Busy)
        ));
        let receipt = reserve(&mut first, 4).unwrap();
        assert_eq!(receipt.open_before, 4);
        drop(first);
        let mut restarted = fixture.store().acquire(&repository()).unwrap().unwrap();
        assert!(matches!(
            reserve(&mut restarted, 4),
            Err(QueueError::Full {
                open: 4,
                unresolved: 1,
                limit: 5
            })
        ));
    }

    #[test]
    fn confirmed_success_settles_but_cancellation_retains_capacity() {
        let fixture = Fixture::new();
        let mut lease = fixture.store().acquire(&repository()).unwrap().unwrap();
        reserve(&mut lease, 4).unwrap();
        lease.settle().unwrap();
        drop(lease);
        let mut next = fixture.store().acquire(&repository()).unwrap().unwrap();
        assert!(matches!(
            reserve(&mut next, 5),
            Err(QueueError::Full { unresolved: 0, .. })
        ));
        reserve(&mut next, 4).unwrap();
    }

    #[test]
    fn corrupt_storage_never_admits_a_mutation() {
        let fixture = Fixture::new();
        let lease = fixture.store().acquire(&repository()).unwrap().unwrap();
        let path = lease.path.clone();
        drop(lease);
        std::fs::write(&path, b"[").unwrap();
        assert!(matches!(
            fixture.store().acquire(&repository()),
            Err(QueueError::Storage(_))
        ));
    }

    #[test]
    fn conclusive_completion_requires_one_exact_identity_match() {
        let reservation = candidate(ReservationOutcome::Unknown);
        let observed = [observed(695, "feature", "main", "review-agent")];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Completed(pull) => assert_eq!(pull.number, 695),
            other => panic!("expected a completed attempt, got {other:?}"),
        }
    }

    fn creation_epoch_ms(rfc3339: &str) -> u64 {
        u64::try_from(
            OffsetDateTime::parse(rfc3339, &Rfc3339)
                .unwrap()
                .unix_timestamp_nanos()
                / 1_000_000,
        )
        .unwrap()
    }

    fn with_creation_time(created_at: Option<&str>) -> ObservedPullRequest {
        let mut pull = observed(695, "feature", "main", "review-agent");
        pull.created_at = created_at.map(str::to_owned);
        pull
    }

    #[test]
    fn a_pull_request_created_before_the_reservation_is_not_completed() {
        let mut reservation = candidate(ReservationOutcome::Unknown);
        reservation.created_at_epoch_ms = creation_epoch_ms("2026-11-11T20:00:00Z");
        let observed = [with_creation_time(Some("2026-11-11T19:50:46Z"))];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_PULL_REQUEST_PREDATES_RESERVATION)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_pull_request_created_within_the_skew_allowance_is_completed() {
        let mut reservation = candidate(ReservationOutcome::Unknown);
        reservation.created_at_epoch_ms =
            creation_epoch_ms("2026-11-11T19:50:46Z") + PULL_REQUEST_CREATION_SKEW_MS;
        let observed = [with_creation_time(Some("2026-11-11T19:50:46Z"))];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Completed(pull) => assert_eq!(pull.number, 695),
            other => panic!("expected a completed attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_matching_pull_request_without_a_creation_time_is_not_completed() {
        let reservation = candidate(ReservationOutcome::Unknown);
        let observed = [with_creation_time(None)];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_MISSING_PULL_REQUEST_TIME)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_reservation_without_a_creation_time_is_not_completed() {
        let mut reservation = candidate(ReservationOutcome::Unknown);
        reservation.created_at_epoch_ms = 0;
        let observed = [with_creation_time(Some("2026-11-11T19:50:46Z"))];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_MISSING_RESERVATION_TIME)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn the_settlement_journal_rotates_at_its_bound() {
        let fixture = Fixture::new();
        std::fs::create_dir_all(&fixture.0).unwrap();
        let path = fixture.0.join("journal.jsonl");
        append_reconciliation_with_limit(&path, b"first", 10).unwrap();
        append_reconciliation_with_limit(&path, b"second", 10).unwrap();
        assert_eq!(
            std::fs::read_to_string(path.with_extension("jsonl.1")).unwrap(),
            "first\n"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second\n");
    }

    #[test]
    fn the_settlement_journal_appends_below_its_bound() {
        let fixture = Fixture::new();
        std::fs::create_dir_all(&fixture.0).unwrap();
        let path = fixture.0.join("journal.jsonl");
        append_reconciliation_with_limit(&path, b"one", 1024).unwrap();
        append_reconciliation_with_limit(&path, b"two", 1024).unwrap();
        assert!(!path.with_extension("jsonl.1").exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn a_page_over_limit_outcome_is_named_and_not_complete() {
        assert!(!ReconciliationPassOutcome::PageOverLimit.is_complete());
        assert_eq!(
            ReconciliationPassOutcome::PageOverLimit.to_string(),
            "page_over_limit"
        );
        assert!(ReconciliationPassOutcome::Complete.is_complete());
    }

    #[test]
    fn unknown_outcome_without_a_matching_pull_request_stays_unresolved() {
        let reservation = candidate(ReservationOutcome::Unknown);
        match decision(&reservation, std::slice::from_ref(&reservation), &[]) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_UNKNOWN_OUTCOME)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn definitive_backend_error_without_a_matching_pull_request_is_not_applied() {
        let reservation = candidate(ReservationOutcome::DefinitiveError);
        assert!(matches!(
            decision(&reservation, std::slice::from_ref(&reservation), &[]),
            ReconciliationDecision::NotApplied
        ));
    }

    #[test]
    fn a_mismatched_head_base_or_author_is_never_bound() {
        let reservation = candidate(ReservationOutcome::Unknown);
        for wrong in [
            observed(695, "other", "main", "review-agent"),
            observed(695, "feature", "release", "review-agent"),
            observed(695, "feature", "main", "someone-else"),
        ] {
            match decision(&reservation, std::slice::from_ref(&reservation), &[wrong]) {
                ReconciliationDecision::Retained(reason) => {
                    assert_eq!(reason, RETAINED_UNKNOWN_OUTCOME)
                }
                other => panic!("expected a retained attempt, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_second_unresolved_attempt_for_the_same_identity_blocks_binding() {
        let reservation = candidate(ReservationOutcome::Unknown);
        let concurrent = candidate(ReservationOutcome::Unknown);
        let all = [reservation.clone(), concurrent.clone()];
        let observed = [observed(695, "feature", "main", "review-agent")];
        for candidate in &all {
            match decision(candidate, &all, &observed) {
                ReconciliationDecision::Retained(reason) => {
                    assert_eq!(reason, RETAINED_CONCURRENT_RESERVATION)
                }
                other => panic!("expected a retained attempt, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_definitive_error_with_a_matching_pull_request_is_ambiguous() {
        let reservation = candidate(ReservationOutcome::DefinitiveError);
        let observed = [observed(695, "feature", "main", "review-agent")];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_BACKEND_ERROR_WITH_PULL_REQUEST)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn multiple_matching_pull_requests_are_ambiguous() {
        let reservation = candidate(ReservationOutcome::Unknown);
        let observed = [
            observed(695, "feature", "main", "review-agent"),
            observed(698, "feature", "main", "review-agent"),
        ];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_MULTIPLE_PULL_REQUESTS)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_reopen_attempt_keeps_the_operator_procedure() {
        let mut reservation = candidate(ReservationOutcome::Unknown);
        reservation.operation = "update_pull_request".into();
        match decision(&reservation, std::slice::from_ref(&reservation), &[]) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_OPERATION_WITHOUT_CREATE_IDENTITY)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_legacy_attempt_without_author_identity_is_retained() {
        let mut reservation = candidate(ReservationOutcome::Unknown);
        reservation.forgejo_login = None;
        let observed = [observed(695, "feature", "main", "review-agent")];
        match decision(&reservation, std::slice::from_ref(&reservation), &observed) {
            ReconciliationDecision::Retained(reason) => {
                assert_eq!(reason, RETAINED_NO_BRANCH_IDENTITY)
            }
            other => panic!("expected a retained attempt, got {other:?}"),
        }
    }

    #[test]
    fn a_definitive_backend_error_is_persisted_with_its_reservation() {
        let fixture = Fixture::new();
        let mut lease = fixture.store().acquire(&repository()).unwrap().unwrap();
        reserve(&mut lease, 0).unwrap();
        lease.record_definitive_error().unwrap();
        drop(lease);
        let restarted = fixture.store().acquire(&repository()).unwrap().unwrap();
        assert_eq!(
            restarted.reservations[0].outcome,
            ReservationOutcome::DefinitiveError
        );
        assert_eq!(
            restarted.reservations[0].forgejo_login.as_deref(),
            Some("review-agent")
        );
        assert!(restarted.reservations[0].created_at_epoch_ms > 0);
    }

    #[test]
    #[ignore = "invoked by the cross-process lock test"]
    fn cross_process_lock_helper() {
        let directory = std::env::var("FORGEJO_QUEUE_TEST_DIRECTORY").unwrap();
        let nonce = std::env::var("FORGEJO_QUEUE_HELPER_NONCE").unwrap();
        let store =
            PrQueueStore::new(Some(PathBuf::from(&directory)), &["owner/repo=5".into()]).unwrap();
        assert!(matches!(
            store.acquire(&repository()),
            Err(QueueError::Busy)
        ));
        std::fs::write(PathBuf::from(directory).join("lock-helper.checked"), nonce).unwrap();
    }

    #[test]
    fn another_process_cannot_admit_while_a_mutation_holds_the_lock() {
        let fixture = Fixture::new();
        let _lease = fixture.store().acquire(&repository()).unwrap().unwrap();
        let nonce = Uuid::now_v7().to_string();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "pr_queue::tests::cross_process_lock_helper",
            ])
            .env("FORGEJO_QUEUE_TEST_DIRECTORY", &fixture.0)
            .env("FORGEJO_QUEUE_HELPER_NONCE", &nonce)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(fixture.0.join("lock-helper.checked")).unwrap(),
            nonce
        );
    }

    #[test]
    #[ignore = "invoked by the abrupt-process-exit test"]
    fn interrupted_process_helper() {
        let directory = std::env::var("FORGEJO_QUEUE_CRASH_DIRECTORY").unwrap();
        let nonce = std::env::var("FORGEJO_QUEUE_HELPER_NONCE").unwrap();
        let store =
            PrQueueStore::new(Some(PathBuf::from(&directory)), &["owner/repo=5".into()]).unwrap();
        let mut lease = store.acquire(&repository()).unwrap().unwrap();
        reserve(&mut lease, 4).unwrap();
        // Model termination before replacing a later incomplete temporary write.
        std::fs::write(lease.path.with_extension("interrupted.tmp"), b"[").unwrap();
        std::fs::write(PathBuf::from(directory).join("crash-helper.checked"), nonce).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn abrupt_process_exit_preserves_reservation_and_ignores_incomplete_temporary_state() {
        let fixture = Fixture::new();
        let nonce = Uuid::now_v7().to_string();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "pr_queue::tests::interrupted_process_helper",
            ])
            .env("FORGEJO_QUEUE_CRASH_DIRECTORY", &fixture.0)
            .env("FORGEJO_QUEUE_HELPER_NONCE", &nonce)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            std::fs::read_to_string(fixture.0.join("crash-helper.checked")).unwrap(),
            nonce
        );
        let mut restarted = fixture.store().acquire(&repository()).unwrap().unwrap();
        assert!(matches!(
            reserve(&mut restarted, 4),
            Err(QueueError::Full { unresolved: 1, .. })
        ));
        assert_eq!(restarted.reservations[0].head.as_deref(), Some("feature"));
        assert_eq!(restarted.reservations[0].base.as_deref(), Some("main"));
        assert_eq!(restarted.reservations[0].payload_sha256.len(), 64);
    }
}
