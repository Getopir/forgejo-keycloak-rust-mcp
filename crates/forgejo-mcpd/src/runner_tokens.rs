// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const DEFAULT_RUNNER_TOKEN_TTL_SECONDS: u64 = 900;
pub const MAX_RUNNER_TOKEN_TTL_SECONDS: u64 = 3600;
pub const MIN_RUNNER_TOKEN_TTL_SECONDS: u64 = 60;
pub const MAX_STAGED_RUNNER_TOKENS: usize = 64;

/// Stores short-lived runner registration tokens outside model context.
///
/// The MCP operation returns only a reference and the path the bounded host
/// step must read. Files are mode 0600 where the platform supports it and are
/// removed once older than the configured TTL.
#[derive(Debug, Clone)]
pub struct RunnerTokenStore {
    directory: PathBuf,
    ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunnerTokenGrant {
    pub registration_token_reference: String,
    pub consume_path: String,
    pub expires_at_epoch: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum RunnerTokenError {
    #[error("runner token store is not configured")]
    NotConfigured,
    #[error("runner token reference is not a valid UUID")]
    InvalidReference,
    #[error("runner token staging is at its {MAX_STAGED_RUNNER_TOKENS}-entry capacity")]
    Capacity,
    #[error("runner token store I/O failed: {0}")]
    Io(String),
}

impl RunnerTokenStore {
    pub fn new(directory: PathBuf, ttl_seconds: u64) -> Self {
        Self {
            directory,
            ttl_seconds: ttl_seconds.clamp(1, MAX_RUNNER_TOKEN_TTL_SECONDS),
        }
    }

    pub fn stage(&self, token: &str) -> Result<RunnerTokenGrant, RunnerTokenError> {
        if token.trim().is_empty() {
            return Err(RunnerTokenError::Io(
                "runner registration token is empty".to_string(),
            ));
        }
        std::fs::create_dir_all(&self.directory)
            .map_err(|err| RunnerTokenError::Io(err.to_string()))?;
        self.purge_expired()?;
        if self.staged_count()? >= MAX_STAGED_RUNNER_TOKENS {
            return Err(RunnerTokenError::Capacity);
        }
        let reference = Uuid::now_v7();
        let path = self.path_for(reference.to_string().as_str())?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|err| RunnerTokenError::Io(err.to_string()))?;
        file.write_all(token.trim().as_bytes())
            .map_err(|err| RunnerTokenError::Io(err.to_string()))?;
        file.sync_all()
            .map_err(|err| RunnerTokenError::Io(err.to_string()))?;
        Ok(RunnerTokenGrant {
            registration_token_reference: reference.to_string(),
            consume_path: path.display().to_string(),
            expires_at_epoch: now_epoch().saturating_add(self.ttl_seconds),
        })
    }

    pub fn path_for(&self, reference: &str) -> Result<PathBuf, RunnerTokenError> {
        let reference = reference
            .trim()
            .parse::<Uuid>()
            .map_err(|_| RunnerTokenError::InvalidReference)?;
        Ok(self.directory.join(format!("{reference}.token")))
    }

    pub fn purge_expired(&self) -> Result<usize, RunnerTokenError> {
        let entries = match std::fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(RunnerTokenError::Io(err.to_string())),
        };
        let now = SystemTime::now();
        let ttl = Duration::from_secs(self.ttl_seconds);
        let mut removed = 0;
        for entry in entries {
            let entry = entry.map_err(|err| RunnerTokenError::Io(err.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("token") {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(RunnerTokenError::Io(err.to_string())),
            };
            let expired = metadata
                .modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age >= ttl);
            if !expired {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(RunnerTokenError::Io(err.to_string())),
            }
        }
        Ok(removed)
    }

    fn staged_count(&self) -> Result<usize, RunnerTokenError> {
        let entries = std::fs::read_dir(&self.directory)
            .map_err(|err| RunnerTokenError::Io(err.to_string()))?;
        let mut count = 0;
        for entry in entries {
            let entry = entry.map_err(|err| RunnerTokenError::Io(err.to_string()))?;
            if entry.path().extension().and_then(|value| value.to_str()) == Some("token") {
                count += 1;
            }
        }
        Ok(count)
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn test_directory() -> PathBuf {
        let path = std::env::temp_dir().join(format!("runner-tokens-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn stage_returns_only_a_reference_and_path_to_the_host_copy() {
        let directory = test_directory();
        let store = RunnerTokenStore::new(directory.clone(), 60);
        let grant = store.stage("short-lived-registration-token").unwrap();
        let path = std::path::Path::new(&grant.consume_path);
        assert_eq!(
            path,
            store
                .path_for(grant.registration_token_reference.as_str())
                .unwrap()
        );
        assert_eq!(
            std::fs::read(path).unwrap(),
            b"short-lived-registration-token"
        );
        assert!(grant.expires_at_epoch >= now_epoch());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn purge_removes_only_expired_token_files() {
        let directory = test_directory();
        let store = RunnerTokenStore::new(directory.clone(), 60);
        let expired = store.stage("expired").unwrap();
        let current = store.stage("current").unwrap();
        let expired_path = store
            .path_for(expired.registration_token_reference.as_str())
            .unwrap();
        let file = OpenOptions::new().write(true).open(&expired_path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(120))
            .unwrap();
        std::fs::write(directory.join("notes.txt"), b"keep").unwrap();
        assert_eq!(store.purge_expired().unwrap(), 1);
        assert!(!expired_path.exists());
        assert!(
            store
                .path_for(current.registration_token_reference.as_str())
                .unwrap()
                .exists()
        );
        assert!(directory.join("notes.txt").exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn path_for_rejects_non_uuid_references() {
        let store = RunnerTokenStore::new(test_directory(), 60);
        assert!(matches!(
            store.path_for("../escape"),
            Err(RunnerTokenError::InvalidReference)
        ));
    }
}
