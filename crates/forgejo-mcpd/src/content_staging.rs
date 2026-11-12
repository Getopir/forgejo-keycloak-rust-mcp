// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::principal::PrincipalMapping;
use flate2::read::GzDecoder;
use identity::Principal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const DEFAULT_COMMIT_FILES: usize = 20_000;
pub const DEFAULT_COMMIT_SOURCE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_STAGED_CONTENT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ContentStagingStore {
    metadata_path: PathBuf,
    content_dir: PathBuf,
    lock_path: PathBuf,
    consume_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StagedContentStatus {
    Available,
    Consumed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedContentRecord {
    pub staging_id: Uuid,
    pub target: String,
    pub content_sha256: String,
    pub byte_length: usize,
    pub issuer: String,
    pub subject: String,
    pub oauth_client: Option<String>,
    pub forgejo_login: String,
    pub forgejo_user_id: Option<i64>,
    pub created_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub status: StagedContentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_by_forgejo_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StagedContentGrant {
    pub staging_id: Uuid,
    pub target: String,
    pub content_sha256: String,
    pub byte_length: usize,
    pub expires_at_epoch: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedStagedContent {
    pub staging_id: Uuid,
    pub content_sha256: String,
    pub byte_length: usize,
    pub content_base64: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ContentStagingError {
    #[error("commit {resource} exceeds the configured {limit} limit")]
    BatchBudgetExceeded {
        resource: &'static str,
        limit: usize,
    },
    #[error("content staging store is not configured")]
    NotConfigured,
    #[error("staging target is required")]
    MissingTarget,
    #[error("staging body must contain bounded base64 content")]
    MissingContent,
    #[error("staged content is not valid base64")]
    InvalidBase64,
    #[error("content_encoding must be identity or gzip")]
    InvalidEncoding,
    #[error("gzip staged content is invalid")]
    InvalidCompression,
    #[error("staged content exceeds the 8 MiB decoded limit")]
    ContentTooLarge,
    #[error("content_sha256 does not match staged bytes")]
    ContentHashMismatch,
    #[error("staging_id is required")]
    MissingStagingId,
    #[error("staging_id is not a valid UUID")]
    InvalidStagingId,
    #[error("staging_id is duplicated in one consumption batch")]
    DuplicateStagingId,
    #[error("staged content record was not found")]
    NotFound,
    #[error("staged content record has already been consumed")]
    AlreadyConsumed,
    #[error("staged content target does not match this request")]
    TargetMismatch,
    #[error("staged content hash does not match this request")]
    HashMismatch,
    #[error("content staging store I/O failed: {0}")]
    Io(String),
    #[error("content staging record is invalid JSON: {0}")]
    Json(String),
}

impl ContentStagingStore {
    pub fn new(base_dir: PathBuf) -> Self {
        let metadata_path = base_dir.join("staging.jsonl");
        let content_dir = base_dir.join("blobs");
        let lock_path = base_dir.join("staging.lock");
        Self {
            metadata_path,
            content_dir,
            lock_path,
            consume_lock: Arc::new(Mutex::new(())),
        }
    }

    #[cfg(test)]
    pub fn stage(
        &self,
        target: &str,
        content_base64: &str,
        expected_sha256: Option<&str>,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<StagedContentGrant, ContentStagingError> {
        self.stage_encoded(
            target,
            content_base64,
            None,
            expected_sha256,
            principal,
            mapping,
        )
    }

    pub fn stage_encoded(
        &self,
        target: &str,
        content_base64: &str,
        content_encoding: Option<&str>,
        expected_sha256: Option<&str>,
        principal: &Principal,
        mapping: &PrincipalMapping,
    ) -> Result<StagedContentGrant, ContentStagingError> {
        let target = target.trim();
        if target.is_empty() {
            return Err(ContentStagingError::MissingTarget);
        }
        let compact = content_base64
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        if compact.is_empty() {
            return Err(ContentStagingError::MissingContent);
        }
        let encoded_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            compact.as_bytes(),
        )
        .map_err(|_| ContentStagingError::InvalidBase64)?;
        let decoded = match content_encoding.unwrap_or("identity") {
            "identity" => encoded_bytes,
            "gzip" => {
                let mut decoder = GzDecoder::new(encoded_bytes.as_slice());
                let mut output = Vec::new();
                decoder
                    .by_ref()
                    .take((MAX_STAGED_CONTENT_BYTES + 1) as u64)
                    .read_to_end(&mut output)
                    .map_err(|_| ContentStagingError::InvalidCompression)?;
                output
            }
            _ => return Err(ContentStagingError::InvalidEncoding),
        };
        if decoded.len() > MAX_STAGED_CONTENT_BYTES {
            return Err(ContentStagingError::ContentTooLarge);
        }
        let content_sha256 = sha256_hex(&decoded);
        if let Some(expected) = expected_sha256
            && expected.trim().to_ascii_lowercase() != content_sha256
        {
            return Err(ContentStagingError::ContentHashMismatch);
        }
        // Metadata records are newline-delimited JSON. Serialize staging with
        // consumption across threads and processes so two append writers can
        // never interleave a record and its trailing newline.
        let _process_guard = self.consume_lock.lock().map_err(|_| {
            ContentStagingError::Io("staging mutation lock is poisoned".to_string())
        })?;
        let _file_guard = self.lock_consumption()?;
        let staging_id = Uuid::now_v7();
        let now = now_epoch();
        std::fs::create_dir_all(&self.content_dir)
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        let blob_path = self.blob_path(staging_id);
        std::fs::write(&blob_path, &decoded)
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        let record = StagedContentRecord {
            staging_id,
            target: target.to_string(),
            content_sha256: content_sha256.clone(),
            byte_length: decoded.len(),
            issuer: principal.issuer.clone(),
            subject: principal.subject.clone(),
            oauth_client: principal.oauth_client.clone(),
            forgejo_login: mapping.forgejo_login.clone(),
            forgejo_user_id: mapping.forgejo_user_id,
            created_at_epoch: now,
            expires_at_epoch: 0,
            status: StagedContentStatus::Available,
            consumed_by_forgejo_login: None,
            consumed_at_epoch: None,
        };
        self.append_metadata(&record)?;
        Ok(StagedContentGrant {
            staging_id,
            target: record.target,
            content_sha256,
            byte_length: record.byte_length,
            expires_at_epoch: record.expires_at_epoch,
        })
    }

    pub fn inspect(
        &self,
        staging_id: &str,
        target: &str,
        content_sha256: &str,
    ) -> Result<ResolvedStagedContent, ContentStagingError> {
        let record = self.load_available_record(staging_id, target, content_sha256)?;
        let bytes = std::fs::read(self.blob_path(record.staging_id))
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        if sha256_hex(&bytes) != record.content_sha256 {
            return Err(ContentStagingError::ContentHashMismatch);
        }
        let content_base64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes.as_slice());
        Ok(ResolvedStagedContent {
            staging_id: record.staging_id,
            content_sha256: record.content_sha256,
            byte_length: record.byte_length,
            content_base64,
        })
    }

    pub fn consume(
        &self,
        staging_id: &str,
        target: &str,
        content_sha256: &str,
    ) -> Result<(), ContentStagingError> {
        self.consume_batch(&[(staging_id, target, content_sha256)])
    }

    pub fn consume_batch(&self, entries: &[(&str, &str, &str)]) -> Result<(), ContentStagingError> {
        if entries.is_empty() {
            return Ok(());
        }
        let _process_guard = self
            .consume_lock
            .lock()
            .map_err(|_| ContentStagingError::Io("staging consume lock is poisoned".to_string()))?;
        let _file_guard = self.lock_consumption()?;
        let mut ids = Vec::with_capacity(entries.len());
        let mut unique = HashSet::with_capacity(entries.len());
        for (staging_id, _, _) in entries {
            let staging_id = staging_id
                .trim()
                .parse::<Uuid>()
                .map_err(|_| ContentStagingError::InvalidStagingId)?;
            if !unique.insert(staging_id) {
                return Err(ContentStagingError::DuplicateStagingId);
            }
            ids.push(staging_id);
        }
        let mut latest = self.find_latest_many(&unique)?;
        let consumed_at = now_epoch();
        let mut consumed = Vec::with_capacity(entries.len());
        for ((_, target, content_sha256), staging_id) in entries.iter().zip(ids) {
            let mut record = latest
                .remove(&staging_id)
                .ok_or(ContentStagingError::NotFound)?;
            if record.status == StagedContentStatus::Consumed {
                return Err(ContentStagingError::AlreadyConsumed);
            }
            if record.target != *target {
                return Err(ContentStagingError::TargetMismatch);
            }
            if record.content_sha256 != content_sha256.trim().to_ascii_lowercase() {
                return Err(ContentStagingError::HashMismatch);
            }
            let bytes = std::fs::read(self.blob_path(staging_id))
                .map_err(|err| ContentStagingError::Io(err.to_string()))?;
            if sha256_hex(&bytes) != record.content_sha256 {
                return Err(ContentStagingError::ContentHashMismatch);
            }
            record.status = StagedContentStatus::Consumed;
            record.consumed_at_epoch = Some(consumed_at);
            consumed.push(record);
        }
        self.append_metadata_batch(&consumed)
    }

    pub fn purge_blob(
        &self,
        staging_id: &str,
        content_sha256: &str,
    ) -> Result<(), ContentStagingError> {
        let staging_id = staging_id
            .trim()
            .parse::<Uuid>()
            .map_err(|_| ContentStagingError::InvalidStagingId)?;
        let record = self
            .find_latest(staging_id)?
            .ok_or(ContentStagingError::NotFound)?;
        if record.content_sha256 != content_sha256.trim().to_ascii_lowercase() {
            return Err(ContentStagingError::HashMismatch);
        }
        let blob_path = self.blob_path(staging_id);
        if blob_path.exists() {
            std::fs::remove_file(blob_path)
                .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        }
        Ok(())
    }

    /// Resolve many staged records with ONE ledger pass.
    ///
    /// `find_latest_many` reads staging.jsonl from the beginning, so resolving per
    /// file turns a multi-thousand-file commit into thousands of full scans. This
    /// performs the same validation as `inspect`, in the same order, for a batch.
    pub fn inspect_batch_limited(
        &self,
        entries: &[(&str, &str, &str)],
        max_files: usize,
        max_bytes: usize,
    ) -> Result<Vec<ResolvedStagedContent>, ContentStagingError> {
        if entries.len() > max_files {
            return Err(ContentStagingError::BatchBudgetExceeded {
                resource: "file count",
                limit: max_files,
            });
        }
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = HashSet::with_capacity(entries.len());
        let mut parsed = Vec::with_capacity(entries.len());
        for (staging_id, _, _) in entries {
            let staging_id = staging_id
                .trim()
                .parse::<Uuid>()
                .map_err(|_| ContentStagingError::InvalidStagingId)?;
            ids.insert(staging_id);
            parsed.push(staging_id);
        }
        let latest = self.find_latest_many(&ids)?;
        let mut records = Vec::with_capacity(entries.len());
        let mut total_bytes = 0usize;
        for ((_, target, content_sha256), staging_id) in entries.iter().zip(parsed) {
            let record = latest
                .get(&staging_id)
                .cloned()
                .ok_or(ContentStagingError::NotFound)?;
            if record.status == StagedContentStatus::Consumed {
                return Err(ContentStagingError::AlreadyConsumed);
            }
            if record.target != *target {
                return Err(ContentStagingError::TargetMismatch);
            }
            if record.content_sha256 != content_sha256.trim().to_ascii_lowercase() {
                return Err(ContentStagingError::HashMismatch);
            }
            total_bytes = total_bytes.checked_add(record.byte_length).ok_or_else(|| {
                ContentStagingError::BatchBudgetExceeded {
                    resource: "source bytes",
                    limit: max_bytes,
                }
            })?;
            if total_bytes > max_bytes || record.byte_length > MAX_STAGED_CONTENT_BYTES {
                return Err(ContentStagingError::BatchBudgetExceeded {
                    resource: "source bytes",
                    limit: max_bytes,
                });
            }
            let size = std::fs::metadata(self.blob_path(staging_id))
                .map_err(|error| ContentStagingError::Io(error.to_string()))?
                .len();
            if size != record.byte_length as u64 {
                return Err(ContentStagingError::ContentHashMismatch);
            }
            records.push(record);
        }
        let mut resolved = Vec::with_capacity(records.len());
        for record in records {
            let mut bytes = Vec::with_capacity(record.byte_length);
            File::open(self.blob_path(record.staging_id))
                .map_err(|error| ContentStagingError::Io(error.to_string()))?
                .take(record.byte_length as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| ContentStagingError::Io(error.to_string()))?;
            if bytes.len() != record.byte_length {
                return Err(ContentStagingError::ContentHashMismatch);
            }
            if sha256_hex(&bytes) != record.content_sha256 {
                return Err(ContentStagingError::ContentHashMismatch);
            }
            let content_base64 = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                bytes.as_slice(),
            );
            resolved.push(ResolvedStagedContent {
                staging_id: record.staging_id,
                content_sha256: record.content_sha256,
                byte_length: record.byte_length,
                content_base64,
            });
        }
        Ok(resolved)
    }

    /// Remove staged blobs for a batch with ONE ledger pass.
    pub fn purge_batch(&self, entries: &[(&str, &str)]) -> Result<(), ContentStagingError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut ids = HashSet::with_capacity(entries.len());
        let mut parsed = Vec::with_capacity(entries.len());
        for (staging_id, _) in entries {
            let staging_id = staging_id
                .trim()
                .parse::<Uuid>()
                .map_err(|_| ContentStagingError::InvalidStagingId)?;
            ids.insert(staging_id);
            parsed.push(staging_id);
        }
        let latest = self.find_latest_many(&ids)?;
        for ((_, content_sha256), staging_id) in entries.iter().zip(parsed) {
            let record = latest
                .get(&staging_id)
                .ok_or(ContentStagingError::NotFound)?;
            if record.content_sha256 != content_sha256.trim().to_ascii_lowercase() {
                return Err(ContentStagingError::HashMismatch);
            }
            let blob_path = self.blob_path(staging_id);
            if blob_path.exists() {
                std::fs::remove_file(blob_path)
                    .map_err(|err| ContentStagingError::Io(err.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn resolve(
        &self,
        staging_id: &str,
        target: &str,
        content_sha256: &str,
    ) -> Result<ResolvedStagedContent, ContentStagingError> {
        let resolved = self.inspect(staging_id, target, content_sha256)?;
        self.consume(staging_id, target, content_sha256)?;
        Ok(resolved)
    }

    fn load_available_record(
        &self,
        staging_id: &str,
        target: &str,
        content_sha256: &str,
    ) -> Result<StagedContentRecord, ContentStagingError> {
        let staging_id = staging_id
            .trim()
            .parse::<Uuid>()
            .map_err(|_| ContentStagingError::InvalidStagingId)?;
        let record = self
            .find_latest(staging_id)?
            .ok_or(ContentStagingError::NotFound)?;
        if record.status == StagedContentStatus::Consumed {
            return Err(ContentStagingError::AlreadyConsumed);
        }
        if record.target != target {
            return Err(ContentStagingError::TargetMismatch);
        }
        if record.content_sha256 != content_sha256.trim().to_ascii_lowercase() {
            return Err(ContentStagingError::HashMismatch);
        }
        Ok(record)
    }

    fn blob_path(&self, staging_id: Uuid) -> PathBuf {
        self.content_dir.join(format!("{staging_id}.bin"))
    }

    fn lock_consumption(&self) -> Result<File, ContentStagingError> {
        if let Some(parent) = self.lock_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        file.lock()
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        Ok(file)
    }

    fn append_metadata(&self, record: &StagedContentRecord) -> Result<(), ContentStagingError> {
        self.append_metadata_batch(std::slice::from_ref(record))
    }

    fn append_metadata_batch(
        &self,
        records: &[StagedContentRecord],
    ) -> Result<(), ContentStagingError> {
        if let Some(parent) = self.metadata_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.metadata_path)
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        let mut lines = Vec::new();
        for record in records {
            serde_json::to_writer(&mut lines, record)
                .map_err(|err| ContentStagingError::Json(err.to_string()))?;
            lines.push(b'\n');
        }
        file.write_all(&lines)
            .map_err(|err| ContentStagingError::Io(err.to_string()))
    }

    fn find_latest(
        &self,
        staging_id: Uuid,
    ) -> Result<Option<StagedContentRecord>, ContentStagingError> {
        let records = self.find_latest_many(&HashSet::from([staging_id]))?;
        Ok(records.get(&staging_id).cloned())
    }

    fn find_latest_many(
        &self,
        staging_ids: &HashSet<Uuid>,
    ) -> Result<HashMap<Uuid, StagedContentRecord>, ContentStagingError> {
        if !Path::new(&self.metadata_path).exists() {
            return Ok(HashMap::new());
        }
        let file = File::open(&self.metadata_path)
            .map_err(|err| ContentStagingError::Io(err.to_string()))?;
        let reader = BufReader::new(file);
        let mut latest = HashMap::with_capacity(staging_ids.len());
        for line in reader.lines() {
            let line = line.map_err(|err| ContentStagingError::Io(err.to_string()))?;
            if line.trim().is_empty() {
                continue;
            }
            let record: StagedContentRecord = serde_json::from_str(&line)
                .map_err(|err| ContentStagingError::Json(err.to_string()))?;
            if staging_ids.contains(&record.staging_id) {
                latest.insert(record.staging_id, record);
            }
        }
        Ok(latest)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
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
    use flate2::{Compression, write::GzEncoder};
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};

    fn principal(subject: &str) -> Principal {
        Principal {
            issuer: "https://sso.example/realms/main".to_string(),
            subject: subject.to_string(),
            oauth_client: Some("agent".to_string()),
            scopes: BTreeSet::new(),
            preferred_username: Some("agent".to_string()),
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

    #[test]
    fn staged_content_is_bound_to_target_and_hash() {
        let dir = std::env::temp_dir().join(format!("staging-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let payload = vec![b'a'; 727_000];
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            payload.as_slice(),
        );
        let grant = store
            .stage(
                "rawholding/example:uv.lock",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        assert_eq!(grant.byte_length, 727_000);
        assert!(matches!(
            store.resolve(
                &grant.staging_id.to_string(),
                "rawholding/other:uv.lock",
                &grant.content_sha256,
            ),
            Err(ContentStagingError::TargetMismatch)
        ));
        let resolved = store
            .resolve(
                &grant.staging_id.to_string(),
                "rawholding/example:uv.lock",
                &grant.content_sha256,
            )
            .unwrap();
        assert_eq!(resolved.byte_length, 727_000);
        assert!(matches!(
            store.resolve(
                &grant.staging_id.to_string(),
                "rawholding/example:uv.lock",
                &grant.content_sha256,
            ),
            Err(ContentStagingError::AlreadyConsumed)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn staged_content_rejects_hash_tamper() {
        let dir = std::env::temp_dir().join(format!("staging-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"tamper-test");
        let grant = store
            .stage(
                "rawholding/example:README.md",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        assert!(matches!(
            store.resolve(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            Err(ContentStagingError::HashMismatch)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn available_record_remains_inspectable_after_former_ttl_boundary() {
        let dir = std::env::temp_dir().join(format!("staging-ttl-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"ttl-test");
        let grant = store
            .stage(
                "rawholding/example:README.md",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let metadata_path = dir.join("staging.jsonl");
        let line = std::fs::read_to_string(&metadata_path).unwrap();
        let mut record: StagedContentRecord = serde_json::from_str(line.trim()).unwrap();
        record.expires_at_epoch = record.created_at_epoch.saturating_sub(1);
        std::fs::write(
            &metadata_path,
            format!("{}\n", serde_json::to_string(&record).unwrap()),
        )
        .unwrap();
        store
            .inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                &grant.content_sha256,
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn staged_payload_above_one_mib_stages_and_rehashes() {
        let dir = std::env::temp_dir().join(format!("staging-large-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let payload = vec![b'x'; 1024 * 1024 + 1];
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            payload.as_slice(),
        );
        let grant = store
            .stage(
                "rawholding/example:large.bin",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        assert_eq!(grant.byte_length, payload.len());
        let resolved = store
            .inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:large.bin",
                &grant.content_sha256,
            )
            .unwrap();
        assert_eq!(resolved.byte_length, payload.len());
        assert_eq!(resolved.content_sha256, grant.content_sha256);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gzip_staging_hashes_and_records_decompressed_bytes() {
        let dir = std::env::temp_dir().join(format!("staging-gzip-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let payload = vec![b'x'; 776_023];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, compressed);
        let expected_hash = sha256_hex(&payload);
        let grant = store
            .stage_encoded(
                "rawholding/example:pnpm-lock.yaml",
                &encoded,
                Some("gzip"),
                Some(&expected_hash),
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        assert_eq!(grant.byte_length, payload.len());
        assert_eq!(grant.content_sha256, expected_hash);
        let resolved = store
            .inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:pnpm-lock.yaml",
                &grant.content_sha256,
            )
            .unwrap();
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            resolved.content_base64,
        )
        .unwrap();
        assert_eq!(decoded, payload);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn encoded_staging_rejects_invalid_or_oversized_content() {
        let dir = std::env::temp_dir().join(format!("staging-bounds-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"not-gzip");
        let actor = principal("executor");
        let actor_mapping = mapping("executor-user");
        assert!(matches!(
            store.stage_encoded(
                "rawholding/example:file",
                &encoded,
                Some("brotli"),
                None,
                &actor,
                &actor_mapping,
            ),
            Err(ContentStagingError::InvalidEncoding)
        ));
        assert!(matches!(
            store.stage_encoded(
                "rawholding/example:file",
                &encoded,
                Some("gzip"),
                None,
                &actor,
                &actor_mapping,
            ),
            Err(ContentStagingError::InvalidCompression)
        ));
        let oversized = vec![0_u8; MAX_STAGED_CONTENT_BYTES + 1];
        let oversized =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, oversized);
        assert!(matches!(
            store.stage(
                "rawholding/example:file",
                &oversized,
                None,
                &actor,
                &actor_mapping,
            ),
            Err(ContentStagingError::ContentTooLarge)
        ));
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&vec![0_u8; MAX_STAGED_CONTENT_BYTES + 1])
            .unwrap();
        let oversized_gzip = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            encoder.finish().unwrap(),
        );
        assert!(matches!(
            store.stage_encoded(
                "rawholding/example:file",
                &oversized_gzip,
                Some("gzip"),
                None,
                &actor,
                &actor_mapping,
            ),
            Err(ContentStagingError::ContentTooLarge)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn consumed_records_still_reject_reuse() {
        let dir = std::env::temp_dir().join(format!("staging-consumed-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let encoded =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"consume-once");
        let grant = store
            .stage(
                "rawholding/example:README.md",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        store
            .consume(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                &grant.content_sha256,
            )
            .unwrap();
        assert!(matches!(
            store.inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                &grant.content_sha256,
            ),
            Err(ContentStagingError::AlreadyConsumed)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn batch_consumption_validates_every_entry_before_one_ledger_append() {
        let dir = std::env::temp_dir().join(format!("staging-batch-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let first = store
            .stage(
                "rawholding/example:first.txt",
                &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"first"),
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let second = store
            .stage(
                "rawholding/example:second.txt",
                &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"second"),
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let first_id = first.staging_id.to_string();
        let second_id = second.staging_id.to_string();
        assert!(matches!(
            store.consume_batch(&[
                (
                    &first_id,
                    "rawholding/example:first.txt",
                    &first.content_sha256
                ),
                (
                    &second_id,
                    "rawholding/example:second.txt",
                    &first.content_sha256
                ),
            ]),
            Err(ContentStagingError::HashMismatch)
        ));
        store
            .inspect(
                &first_id,
                "rawholding/example:first.txt",
                &first.content_sha256,
            )
            .unwrap();
        store
            .consume_batch(&[
                (
                    &first_id,
                    "rawholding/example:first.txt",
                    &first.content_sha256,
                ),
                (
                    &second_id,
                    "rawholding/example:second.txt",
                    &second.content_sha256,
                ),
            ])
            .unwrap();
        let lines = std::fs::read_to_string(dir.join("staging.jsonl"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(lines, 4);
        assert!(matches!(
            store.inspect(
                &first_id,
                "rawholding/example:first.txt",
                &first.content_sha256,
            ),
            Err(ContentStagingError::AlreadyConsumed)
        ));
        assert!(matches!(
            store.consume_batch(&[
                (
                    &second_id,
                    "rawholding/example:second.txt",
                    &second.content_sha256
                ),
                (
                    &second_id,
                    "rawholding/example:second.txt",
                    &second.content_sha256
                ),
            ]),
            Err(ContentStagingError::DuplicateStagingId)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn staged_content_rejects_missing_stage() {
        let dir = std::env::temp_dir().join(format!("staging-missing-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        assert!(matches!(
            store.resolve(
                "01932f4a-7b6e-7000-8000-000000000099",
                "rawholding/example:README.md",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            Err(ContentStagingError::NotFound)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn inspect_leaves_staging_available_when_commit_fails() {
        let dir = std::env::temp_dir().join(format!("staging-inspect-{}", Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"atomic-failure",
        );
        let grant = store
            .stage(
                "rawholding/example:README.md",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        store
            .inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                &grant.content_sha256,
            )
            .unwrap();
        store
            .inspect(
                &grant.staging_id.to_string(),
                "rawholding/example:README.md",
                &grant.content_sha256,
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_staged_content_consumers_allow_exactly_one_resolution() {
        let dir = std::env::temp_dir().join(format!("staging-concurrent-{}", Uuid::now_v7()));
        let first_store = ContentStagingStore::new(dir.clone());
        let second_store = ContentStagingStore::new(dir.clone());
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"concurrent-staging",
        );
        let grant = first_store
            .stage(
                "rawholding/example:README.md",
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let run_resolver = |store: ContentStagingStore, barrier: Arc<Barrier>| {
            let staging_id = grant.staging_id.to_string();
            let hash = grant.content_sha256.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.resolve(&staging_id, "rawholding/example:README.md", &hash)
            })
        };
        let first = run_resolver(first_store, Arc::clone(&barrier));
        let second = run_resolver(second_store, barrier);
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(ContentStagingError::AlreadyConsumed)))
                .count(),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_stage_writers_keep_every_metadata_record_valid() {
        const WRITERS: usize = 24;
        let dir = std::env::temp_dir().join(format!("staging-writers-{}", Uuid::now_v7()));
        let barrier = Arc::new(Barrier::new(WRITERS));
        let mut writers = Vec::with_capacity(WRITERS);

        for index in 0..WRITERS {
            let store = ContentStagingStore::new(dir.clone());
            let barrier = Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || {
                let payload = vec![b'a' + (index % 26) as u8; 32_768];
                let encoded = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    payload.as_slice(),
                );
                barrier.wait();
                store
                    .stage(
                        &format!("rawholding/example:file-{index}.bin"),
                        &encoded,
                        None,
                        &principal(&format!("executor-{index}")),
                        &mapping(&format!("executor-user-{index}")),
                    )
                    .unwrap()
            }));
        }

        let grants = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(grants.len(), WRITERS);

        let metadata = std::fs::read_to_string(dir.join("staging.jsonl")).unwrap();
        let records = metadata
            .lines()
            .map(|line| serde_json::from_str::<StagedContentRecord>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), WRITERS);
        assert_eq!(
            records
                .iter()
                .map(|record| record.staging_id)
                .collect::<BTreeSet<_>>()
                .len(),
            WRITERS
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn batch_limits_preflight_decoded_lengths_before_loading_any_content() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!("staging-budget-{}", Uuid::now_v7()));
        let _cleanup = Cleanup(dir.clone());
        let store = ContentStagingStore::new(dir);
        let first = store
            .stage(
                "owner/repo:first",
                &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"same"),
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![b'a'; 10_000]).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < 100);
        let second = store
            .stage_encoded(
                "owner/repo:second",
                &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &compressed),
                Some("gzip"),
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        let first_id = first.staging_id.to_string();
        let second_id = second.staging_id.to_string();
        let entries = [
            (
                first_id.as_str(),
                "owner/repo:first",
                first.content_sha256.as_str(),
            ),
            (
                second_id.as_str(),
                "owner/repo:second",
                second.content_sha256.as_str(),
            ),
        ];
        // A content read would fail this hash. Budget rejection must precede it.
        std::fs::write(store.blob_path(first.staging_id), b"evil").unwrap();
        assert!(matches!(
            store.inspect_batch_limited(&entries, 1, 20_000),
            Err(ContentStagingError::BatchBudgetExceeded {
                resource: "file count",
                ..
            })
        ));
        assert!(matches!(
            store.inspect_batch_limited(&entries, 2, 4096),
            Err(ContentStagingError::BatchBudgetExceeded {
                resource: "source bytes",
                ..
            })
        ));
        assert!(matches!(
            store.inspect_batch_limited(&entries, 2, 20_000),
            Err(ContentStagingError::ContentHashMismatch)
        ));
    }
}
