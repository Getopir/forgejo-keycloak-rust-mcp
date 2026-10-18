// SPDX-License-Identifier: AGPL-3.0-or-later

//! Repository-scoped PR admission shared by gateway processes on one durable store.

use crate::forgejo::{ForgejoClient, ForgejoError, RepositoryTarget};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use uuid::Uuid;

const MAX_STATE_BYTES: u64 = 1024 * 1024;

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
    #[error("PR queue storage failed; admission denied: {0}")]
    Storage(String),
    #[error("PR queue readback failed; admission denied: {0}")]
    Forgejo(#[from] ForgejoError),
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
    head: Option<String>,
    base: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdmissionReceipt {
    pub request_id: Uuid,
    pub open_before: usize,
    pub unresolved_before: usize,
    pub limit: usize,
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
        let key = format!(
            "{:x}",
            Sha256::digest(repository.full_name().to_ascii_lowercase())
        );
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
        let open = client.count_open_pull_requests(token, repository).await?;
        self.reserve(open, attempt)
    }

    fn reserve(
        &mut self,
        open: usize,
        attempt: AdmissionAttempt<'_>,
    ) -> Result<AdmissionReceipt, QueueError> {
        let unresolved = self.reservations.len();
        if open.saturating_add(unresolved) >= self.limit {
            return Err(QueueError::Full {
                open,
                unresolved,
                limit: self.limit,
            });
        }
        let options: serde_json::Value = serde_json::from_str(attempt.payload).map_err(storage)?;
        let reservation = Reservation {
            request_id: attempt.request_id,
            issuer: attempt.issuer.into(),
            subject: attempt.subject.into(),
            operation: attempt.operation.into(),
            target: attempt.target.into(),
            payload_sha256: format!("{:x}", Sha256::digest(attempt.payload)),
            head: options
                .get("head")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
            base: options
                .get("base")
                .and_then(|value| value.as_str())
                .map(str::to_owned),
        };
        self.reservations.push(reservation);
        self.persist()?;
        self.active = Some(attempt.request_id);
        Ok(AdmissionReceipt {
            request_id: attempt.request_id,
            open_before: open,
            unresolved_before: unresolved,
            limit: self.limit,
        })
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
        let temporary = self.path.with_extension(format!("{}.tmp", Uuid::now_v7()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(storage)?;
        file.write_all(&bytes).map_err(storage)?;
        file.sync_all().map_err(storage)?;
        drop(file);
        std::fs::rename(&temporary, &self.path).map_err(storage)?;
        #[cfg(unix)]
        File::open(self.path.parent().expect("queue directory"))
            .map_err(storage)?
            .sync_all()
            .map_err(storage)?;
        Ok(())
    }
}

pub struct AdmissionAttempt<'a> {
    pub request_id: Uuid,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub operation: &'a str,
    pub target: &'a str,
    pub payload: &'a str,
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
            },
        )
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
