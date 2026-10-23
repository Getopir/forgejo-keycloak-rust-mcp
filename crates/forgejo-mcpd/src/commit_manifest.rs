// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::content_staging::{ContentStagingError, ContentStagingStore};
use crate::forgejo::{ChangeFileOperation, ChangeFilesOptions, ForgejoError, RepositoryTarget};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommitFileEntry {
    pub operation: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositoryCommitManifest {
    pub branch: String,
    pub sha: String,
    pub message: String,
    pub files: Vec<CommitFileEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signoff: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ResolvedCommitFile {
    pub operation: ChangeFileOperation,
}

impl RepositoryCommitManifest {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let body = body.ok_or(ForgejoError::InvalidCommitManifest)?;
        let manifest =
            serde_json::from_str::<Self>(body).map_err(|_| ForgejoError::InvalidCommitManifest)?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), ForgejoError> {
        if self.branch.trim().is_empty() || self.branch.len() > 255 {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        if self.sha.trim().is_empty() || self.sha.len() > 128 {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        if self.message.trim().is_empty() || self.message.len() > 4096 {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        if self.files.is_empty() {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        if self
            .new_branch
            .as_ref()
            .is_some_and(|branch| branch.trim().is_empty() || branch.len() > 255)
        {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        for entry in &self.files {
            entry.validate()?;
        }
        Ok(())
    }

    pub fn inspect_staged_files(
        &self,
        store: &ContentStagingStore,
        repository: &RepositoryTarget,
    ) -> Result<Vec<ResolvedCommitFile>, ContentStagingError> {
        // Resolve every staged entry with a single ledger pass. `find_latest_many`
        // scans the whole append-only metadata file, so resolving per file made a
        // large manifest take thousands of full scans.
        let mut requests = Vec::new();
        for entry in &self.files {
            if !entry.is_staged() {
                continue;
            }
            let staging_id = entry
                .staging_id
                .as_deref()
                .ok_or(ContentStagingError::MissingStagingId)?;
            let content_sha256 = entry
                .content_sha256
                .as_deref()
                .ok_or(ContentStagingError::HashMismatch)?;
            requests.push((
                staging_id.to_string(),
                entry.staging_target(repository),
                content_sha256.to_string(),
            ));
        }
        let refs = requests
            .iter()
            .map(|(staging_id, target, content_sha256)| {
                (staging_id.as_str(), target.as_str(), content_sha256.as_str())
            })
            .collect::<Vec<_>>();
        let mut resolved = store.inspect_batch(&refs)?.into_iter();
        let mut operations = Vec::with_capacity(self.files.len());
        for entry in &self.files {
            let operation = match entry.operation.as_str() {
                "delete" => ChangeFileOperation {
                    operation: "delete".to_string(),
                    path: entry.path.clone(),
                    sha: entry.sha.clone(),
                    content: None,
                    from_path: None,
                },
                "create" | "update" => {
                    let inspected = resolved
                        .next()
                        .ok_or(ContentStagingError::NotFound)?;
                    ChangeFileOperation {
                        operation: entry.operation.clone(),
                        path: entry.path.clone(),
                        sha: entry.sha.clone(),
                        content: Some(inspected.content_base64),
                        from_path: None,
                    }
                }
                _ => {
                    return Err(ContentStagingError::Io(
                        "invalid file operation".to_string(),
                    ));
                }
            };
            operations.push(ResolvedCommitFile { operation });
        }
        Ok(operations)
    }

    pub fn consume_staged_files(
        &self,
        store: &ContentStagingStore,
        repository: &RepositoryTarget,
    ) -> Result<(), ContentStagingError> {
        let mut staged = Vec::new();
        for entry in &self.files {
            if !entry.is_staged() {
                continue;
            }
            let staging_id = entry
                .staging_id
                .as_deref()
                .ok_or(ContentStagingError::MissingStagingId)?;
            let content_sha256 = entry
                .content_sha256
                .as_deref()
                .ok_or(ContentStagingError::HashMismatch)?;
            staged.push((staging_id, entry.staging_target(repository), content_sha256));
        }
        let requests = staged
            .iter()
            .map(|(staging_id, target, content_sha256)| {
                (*staging_id, target.as_str(), *content_sha256)
            })
            .collect::<Vec<_>>();
        store.consume_batch(&requests)
    }

    pub fn purge_staged_blobs(
        &self,
        store: &ContentStagingStore,
    ) -> Result<(), ContentStagingError> {
        let mut requests = Vec::new();
        for entry in &self.files {
            if let (Some(staging_id), Some(content_sha256)) =
                (entry.staging_id.as_deref(), entry.content_sha256.as_deref())
            {
                requests.push((staging_id.to_string(), content_sha256.to_string()));
            }
        }
        let refs = requests
            .iter()
            .map(|(staging_id, content_sha256)| (staging_id.as_str(), content_sha256.as_str()))
            .collect::<Vec<_>>();
        store.purge_batch(&refs)
    }

    pub fn to_change_files_options(&self, resolved: &[ResolvedCommitFile]) -> ChangeFilesOptions {
        ChangeFilesOptions {
            branch: Some(self.branch.clone()),
            new_branch: self.new_branch.clone(),
            message: Some(self.message.clone()),
            signoff: self.signoff,
            files: resolved
                .iter()
                .map(|entry| entry.operation.clone())
                .collect(),
        }
    }

    pub fn readback_expectation(
        &self,
        resolved: &[ResolvedCommitFile],
    ) -> Result<crate::forgejo::ChangeFilesReadbackExpectation, ForgejoError> {
        let options = self.to_change_files_options(resolved);
        crate::forgejo::ChangeFilesReadbackExpectation::from_options(
            self.sha.clone(),
            self.message.clone(),
            &options,
        )
    }
}

impl CommitFileEntry {
    fn validate(&self) -> Result<(), ForgejoError> {
        if !valid_repository_path(&self.path) {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        match self.operation.as_str() {
            "create" => {
                let staged = self.is_staged();
                if !staged {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
                if self.sha.is_some() {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
            }
            "update" => {
                let sha = self
                    .sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or(ForgejoError::InvalidCommitManifest)?;
                if sha.len() > 128 {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
                if !self.is_staged() {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
            }
            "delete" => {
                let sha = self
                    .sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or(ForgejoError::InvalidCommitManifest)?;
                if sha.len() > 128 || self.is_staged() {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
            }
            _ => return Err(ForgejoError::InvalidCommitManifest),
        }
        if self.is_staged() {
            let staging_id = self
                .staging_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(ForgejoError::InvalidCommitManifest)?;
            uuid::Uuid::parse_str(staging_id).map_err(|_| ForgejoError::InvalidCommitManifest)?;
            let content_sha256 = self
                .content_sha256
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or(ForgejoError::InvalidCommitManifest)?;
            if content_sha256.len() != 64
                || !content_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(ForgejoError::InvalidCommitManifest);
            }
        }
        Ok(())
    }

    fn is_staged(&self) -> bool {
        self.staging_id
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty())
            || self
                .content_sha256
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty())
    }

    fn staging_target(&self, repository: &RepositoryTarget) -> String {
        format!("{}/{}:{}", repository.owner, repository.repo, self.path)
    }

    fn inspect_staged(
        &self,
        store: &ContentStagingStore,
        repository: &RepositoryTarget,
    ) -> Result<ResolvedCommitFile, ContentStagingError> {
        let operation = match self.operation.as_str() {
            "delete" => ChangeFileOperation {
                operation: "delete".to_string(),
                path: self.path.clone(),
                sha: self.sha.clone(),
                content: None,
                from_path: None,
            },
            "create" | "update" => {
                let staging_id = self
                    .staging_id
                    .as_deref()
                    .ok_or(ContentStagingError::MissingStagingId)?;
                let content_sha256 = self
                    .content_sha256
                    .as_deref()
                    .ok_or(ContentStagingError::HashMismatch)?;
                let inspected =
                    store.inspect(staging_id, &self.staging_target(repository), content_sha256)?;
                ChangeFileOperation {
                    operation: self.operation.clone(),
                    path: self.path.clone(),
                    sha: self.sha.clone(),
                    content: Some(inspected.content_base64),
                    from_path: None,
                }
            }
            _ => {
                return Err(ContentStagingError::Io(
                    "invalid file operation".to_string(),
                ));
            }
        };
        Ok(ResolvedCommitFile { operation })
    }
}

fn valid_repository_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && !path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_staging::ContentStagingStore;
    use crate::principal::{PrincipalKind, PrincipalMapping};
    use identity::Principal;
    use std::collections::BTreeSet;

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

    fn stage_file(
        store: &ContentStagingStore,
        repository: &RepositoryTarget,
        path: &str,
        bytes: &[u8],
    ) -> (String, String) {
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
        let target = format!("{}/{}:{path}", repository.owner, repository.repo);
        let grant = store
            .stage(
                &target,
                &encoded,
                None,
                &principal("executor"),
                &mapping("executor-user"),
            )
            .unwrap();
        (grant.staging_id.to_string(), grant.content_sha256)
    }

    #[test]
    fn manifest_rejects_tampered_branch_or_base_sha() {
        let manifest = RepositoryCommitManifest {
            branch: "main".to_string(),
            sha: "abc123".to_string(),
            message: "update".to_string(),
            files: vec![CommitFileEntry {
                operation: "delete".to_string(),
                path: "README.md".to_string(),
                sha: Some("deadbeef".to_string()),
                staging_id: None,
                content_sha256: None,
            }],
            new_branch: None,
            signoff: None,
        };
        manifest.validate().unwrap();
        let mut tampered = manifest.clone();
        tampered.branch = "".to_string();
        assert!(tampered.validate().is_err());
        tampered = manifest.clone();
        tampered.sha = "".to_string();
        assert!(tampered.validate().is_err());
    }

    #[test]
    fn manifest_inspect_and_consume_are_separate() {
        let dir = std::env::temp_dir().join(format!("commit-manifest-{}", uuid::Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let (staging_id, content_sha256) =
            stage_file(&store, &repository, "docs/readme.md", b"hello");
        let manifest = RepositoryCommitManifest {
            branch: "main".to_string(),
            sha: "base123".to_string(),
            message: "add readme".to_string(),
            files: vec![CommitFileEntry {
                operation: "create".to_string(),
                path: "docs/readme.md".to_string(),
                sha: None,
                staging_id: Some(staging_id.clone()),
                content_sha256: Some(content_sha256.clone()),
            }],
            new_branch: None,
            signoff: None,
        };
        let resolved = manifest.inspect_staged_files(&store, &repository).unwrap();
        assert_eq!(resolved.len(), 1);
        manifest.inspect_staged_files(&store, &repository).unwrap();
        manifest.consume_staged_files(&store, &repository).unwrap();
        assert!(matches!(
            store.inspect(
                &staging_id,
                "rawholding/example:docs/readme.md",
                &content_sha256
            ),
            Err(ContentStagingError::AlreadyConsumed)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn manifest_supports_large_file_count_without_truncation() {
        let dir = std::env::temp_dir().join(format!("commit-561-{}", uuid::Uuid::now_v7()));
        let store = ContentStagingStore::new(dir.clone());
        let repository = RepositoryTarget::parse("rawholding/example").unwrap();
        let mut files = Vec::with_capacity(561);
        for index in 0..561 {
            let path = format!("generated/file-{index:04}.txt");
            let (staging_id, content_sha256) = stage_file(
                &store,
                &repository,
                &path,
                format!("payload-{index}").as_bytes(),
            );
            files.push(CommitFileEntry {
                operation: "create".to_string(),
                path,
                sha: None,
                staging_id: Some(staging_id),
                content_sha256: Some(content_sha256),
            });
        }
        let manifest = RepositoryCommitManifest {
            branch: "main".to_string(),
            sha: "base123".to_string(),
            message: "bulk create".to_string(),
            files,
            new_branch: None,
            signoff: None,
        };
        let resolved = manifest.inspect_staged_files(&store, &repository).unwrap();
        assert_eq!(resolved.len(), 561);
        let options = manifest.to_change_files_options(&resolved);
        assert_eq!(options.files.len(), 561);
        let _ = std::fs::remove_dir_all(dir);
    }
}
