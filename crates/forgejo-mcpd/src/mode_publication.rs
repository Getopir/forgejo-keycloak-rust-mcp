// SPDX-License-Identifier: AGPL-3.0-or-later

//! Mode-preserving writes derived exclusively from the staged commit manifest.
use super::*;
use flate2::{Compression, write::ZlibEncoder};
use std::{
    collections::{BTreeSet, HashMap},
    io::Write,
};

const MODES: [&str; 3] = ["100644", "100755", "120000"];

pub(crate) fn validate_modes(
    operation: &str,
    prior: Option<&str>,
    desired: Option<&str>,
    required: bool,
) -> Result<(), ForgejoError> {
    if !required && prior.is_none() && desired.is_none() {
        return Ok(());
    }
    let valid = |value: Option<&str>| value.is_some_and(|mode| MODES.contains(&mode));
    let accepted = match operation {
        "create" => prior.is_none() && valid(desired),
        "update" => valid(prior) && valid(desired),
        "delete" => valid(prior) && desired.is_none(),
        _ => false,
    };
    if !accepted {
        return Err(ForgejoError::InvalidCommitManifest);
    }
    Ok(())
}

fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.starts_with('/')
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && !path
            .split('/')
            .any(|part| matches!(part, "" | "." | ".." | ".git"))
}

/// Validate target text without reading or following any filesystem symlink.
fn symlink_target(path: &str, bytes: &[u8]) -> Result<String, ForgejoError> {
    let target = std::str::from_utf8(bytes).map_err(|_| ForgejoError::InvalidCommitManifest)?;
    if target.is_empty()
        || target.len() > 4096
        || target.starts_with('/')
        || target.contains(['\\', ':'])
        || target.chars().any(char::is_control)
    {
        return Err(ForgejoError::InvalidCommitManifest);
    }
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or(ForgejoError::InvalidCommitManifest)?;
            }
            ".git" => return Err(ForgejoError::InvalidCommitManifest),
            _ => parts.push(part),
        }
    }
    let resolved = parts.join("/");
    if !safe_path(&resolved) {
        return Err(ForgejoError::InvalidCommitManifest);
    }
    Ok(resolved)
}

fn quoted_path(prefix: &str, path: &str) -> String {
    let mut result = format!("\"{prefix}/");
    for byte in path.bytes() {
        match byte {
            b'"' | b'\\' => {
                result.push('\\');
                result.push(char::from(byte));
            }
            32..=126 => result.push(char::from(byte)),
            _ => result.push_str(&format!("\\{byte:03o}")),
        }
    }
    result.push('"');
    result
}

/// Git binary literals keep file bytes independent of text/whitespace rules.
fn literal(bytes: &[u8]) -> Result<String, ForgejoError> {
    const DIGITS: &[u8] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(bytes)
        .map_err(|_| ForgejoError::InvalidCommitManifest)?;
    let compressed = encoder
        .finish()
        .map_err(|_| ForgejoError::InvalidCommitManifest)?;
    let mut out = format!("literal {}\n", bytes.len());
    for line in compressed.chunks(52) {
        let count = u8::try_from(line.len()).map_err(|_| ForgejoError::InvalidCommitManifest)?;
        out.push(char::from(if count <= 26 {
            b'A' + count - 1
        } else {
            b'a' + count - 27
        }));
        for group in line.chunks(4) {
            let mut word = [0; 4];
            word[..group.len()].copy_from_slice(group);
            let mut number = u32::from_be_bytes(word);
            let mut digits = [0; 5];
            for digit in digits.iter_mut().rev() {
                *digit = DIGITS[(number % 85) as usize];
                number /= 85;
            }
            for digit in digits {
                out.push(char::from(digit));
            }
        }
        out.push('\n');
    }
    out.push('\n');
    Ok(out)
}

fn append_patch(
    out: &mut String,
    file: &ChangeFileOperation,
    bytes: &[u8],
    limit: usize,
) -> Result<(), ForgejoError> {
    if file.operation == "update"
        && (file.expected_prior_mode.as_deref() == Some("120000"))
            != (file.mode.as_deref() == Some("120000"))
    {
        // Git represents a type replacement as a delete followed by a create.
        let mut deleted = file.clone();
        deleted.operation = "delete".into();
        deleted.mode = None;
        append_patch(out, &deleted, &[], limit)?;
        let mut created = file.clone();
        created.operation = "create".into();
        created.expected_prior_mode = None;
        created.sha = None;
        return append_patch(out, &created, bytes, limit);
    }
    let old = file
        .sha
        .as_deref()
        .unwrap_or("0000000000000000000000000000000000000000");
    let new = if file.operation == "delete" {
        "0000000000000000000000000000000000000000".to_string()
    } else {
        git_blob_oid(bytes)
    };
    out.push_str(&format!(
        "diff --git {} {}\n",
        quoted_path("a", &file.path),
        quoted_path("b", &file.path)
    ));
    match (file.expected_prior_mode.as_deref(), file.mode.as_deref()) {
        (None, Some(mode)) => out.push_str(&format!("new file mode {mode}\n")),
        (Some(mode), None) => out.push_str(&format!("deleted file mode {mode}\n")),
        (Some(old), Some(new)) if old != new => {
            out.push_str(&format!("old mode {old}\nnew mode {new}\n"))
        }
        _ => {}
    }
    // A pure chmod needs no content body. All other changes use whole binary literals.
    if old != new {
        let mode = if file.expected_prior_mode == file.mode {
            file.mode
                .as_deref()
                .map(|value| format!(" {value}"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        out.push_str(&format!("index {old}..{new}{mode}\nGIT binary patch\n"));
        out.push_str(&literal(bytes)?);
    }
    if out.len() > limit {
        return Err(ForgejoError::ResponseTooLarge { limit });
    }
    Ok(())
}

#[derive(Deserialize)]
struct CompleteTreePage {
    sha: String,
    page: usize,
    total_count: usize,
    truncated: bool,
    #[serde(deserialize_with = "nullable_tree_entries")]
    tree: Vec<ForgejoGitTreeEntry>,
}

fn nullable_tree_entries<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Vec<ForgejoGitTreeEntry>, D::Error> {
    Ok(Option::<Vec<ForgejoGitTreeEntry>>::deserialize(decoder)?.unwrap_or_default())
}

#[derive(Default)]
pub(super) struct TreeCache {
    entries: HashMap<String, Vec<ForgejoGitTreeEntry>>,
    aliases: HashMap<String, String>,
}
impl TreeCache {
    pub(super) fn resolved<'a>(&'a self, selector: &'a str) -> &'a str {
        self.aliases.get(selector).map_or(selector, String::as_str)
    }
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl ForgejoClient {
    /// Enable only for a backend verified to enforce `sha` as exact diffpatch parent CAS.
    pub fn with_strict_diffpatch_cas(mut self, enabled: bool) -> Self {
        self.strict_diffpatch_cas = enabled;
        self
    }

    pub fn with_commit_limits(mut self, files: usize, bytes: usize) -> Result<Self, ForgejoError> {
        if files == 0 || files > 100_000 || bytes == 0 || bytes > 1024 * 1024 * 1024 {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        self.commit_files_limit = files;
        self.commit_source_limit = bytes;
        Ok(self)
    }
    pub fn commit_limits(&self) -> (usize, usize) {
        (self.commit_files_limit, self.commit_source_limit)
    }

    pub fn with_mode_patch_limit(mut self, limit: usize) -> Result<Self, ForgejoError> {
        if !(1024..=512 * 1024 * 1024).contains(&limit) {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        self.mode_patch_limit = limit;
        Ok(self)
    }

    /// Check every mode write; deployment configuration alone is not backend proof.
    pub(crate) async fn verify_mode_backend(&self) -> Result<(), ForgejoError> {
        if !self.strict_diffpatch_cas {
            return Err(ForgejoError::ModePublicationUnavailable {
                reason: "strict diffpatch CAS is not enabled",
            });
        }
        let response = self
            .http
            .get(format!("{}/api/v1/version", self.base_url))
            .send()
            .await
            .map_err(|_| ForgejoError::ModePublicationUnavailable {
                reason: "backend capability could not be read",
            })?;
        let supported = response.status().is_success()
            && response
                .headers()
                .get("X-Forgejo-Diffpatch-CAS")
                .is_some_and(|value| value == "commit-sha-v1");
        let _ = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await?;
        if !supported {
            return Err(ForgejoError::ModePublicationUnavailable {
                reason: "backend does not advertise commit-sha-v1 CAS",
            });
        }
        Ok(())
    }

    async fn complete_tree(
        &self,
        token: &str,
        repo: &RepositoryTarget,
        sha: &str,
        allow_commit_selector: bool,
    ) -> Result<(String, Vec<ForgejoGitTreeEntry>), ForgejoError> {
        let mut resolved_sha: Option<String> = None;
        let mut entries = Vec::new();
        let mut names = BTreeSet::new();
        let mut total = None;
        let mut bytes = 0usize;
        let mut page = 1usize;
        let mut page_size = 0usize;
        loop {
            let url = format!(
                "{}/api/v1/repos/{}/{}/git/trees/{}",
                self.base_url,
                repo.owner,
                repo.repo,
                percent_encode_path_segment(resolved_sha.as_deref().unwrap_or(sha))
            );
            let (response, _) = self
                .get_json_bounded::<CompleteTreePage>(
                    token,
                    url,
                    &[("page", page.to_string()), ("per_page", "100".into())],
                    Self::MAX_STATUS_RESPONSE_BYTES,
                )
                .await?;
            if (page == 1 && !allow_commit_selector && response.sha != sha)
                || !matches!(response.sha.len(), 40 | 64)
                || !response.sha.bytes().all(|byte| byte.is_ascii_hexdigit())
                || resolved_sha
                    .as_ref()
                    .is_some_and(|sha| sha != &response.sha)
                || response.page != page
                || total.is_some_and(|count| count != response.total_count)
                || response.total_count > self.mode_patch_limit / 128
            {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            resolved_sha.get_or_insert_with(|| response.sha.clone());
            total = Some(response.total_count);
            if page == 1 {
                page_size = response.tree.len();
            }
            if response.tree.len() > page_size
                || (response.tree.is_empty() && entries.len() < response.total_count)
            {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            for entry in response.tree {
                if entry.path.is_empty()
                    || entry.path.contains('/')
                    || !names.insert(entry.path.clone())
                {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
                bytes = bytes
                    .checked_add(entry.path.len() + entry.sha.len() + 128)
                    .ok_or(ForgejoError::InvalidCommitManifest)?;
                if bytes > self.mode_patch_limit {
                    return Err(ForgejoError::ResponseTooLarge {
                        limit: self.mode_patch_limit,
                    });
                }
                entries.push(entry);
            }
            if entries.len() > response.total_count {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            if entries.len() == response.total_count {
                // Forgejo 17 sets truncated on every page when the whole tree
                // exceeds per_page. Exact total coverage, not that flag, proves completion.
                if response.truncated && response.total_count <= page_size {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
                return Ok((response.sha, entries));
            }
            if !response.truncated
                || entries.len()
                    != page
                        .checked_mul(page_size)
                        .ok_or(ForgejoError::InvalidCommitManifest)?
            {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            page = page
                .checked_add(1)
                .ok_or(ForgejoError::InvalidCommitManifest)?;
        }
    }

    /// Walk immutable Git tree objects only; absence is distinguished from request failure.
    pub(super) async fn mode_entry(
        &self,
        token: &str,
        repo: &RepositoryTarget,
        root: &str,
        path: &str,
        cache: &mut TreeCache,
    ) -> Result<Option<ForgejoGitTreeEntry>, ForgejoError> {
        let mut tree_sha = root.to_string();
        let segments: Vec<_> = path.split('/').collect();
        for (i, segment) in segments.iter().enumerate() {
            let key = cache.aliases.get(&tree_sha).unwrap_or(&tree_sha).clone();
            if !cache.entries.contains_key(&key) {
                let (resolved, entries) =
                    self.complete_tree(token, repo, &tree_sha, i == 0).await?;
                if !cache.entries.contains_key(&resolved) {
                    let bytes: usize = cache
                        .entries
                        .values()
                        .flatten()
                        .chain(entries.iter())
                        .map(|entry| entry.path.len() + entry.sha.len() + 128)
                        .sum();
                    if bytes > self.mode_patch_limit {
                        return Err(ForgejoError::ResponseTooLarge {
                            limit: self.mode_patch_limit,
                        });
                    }
                    cache.entries.insert(resolved.clone(), entries);
                }
                cache.aliases.insert(tree_sha.clone(), resolved);
            }
            let key = cache.aliases.get(&tree_sha).unwrap_or(&tree_sha);
            let Some(entry) = cache
                .entries
                .get(key)
                .and_then(|entries| entries.iter().find(|entry| entry.path == *segment))
                .cloned()
            else {
                return Ok(None);
            };
            if i == segments.len() - 1 {
                return Ok(Some(entry));
            }
            if entry.entry_type != "tree" {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            tree_sha = entry.sha;
        }
        Err(ForgejoError::InvalidCommitManifest)
    }

    pub(super) async fn change_repository_modes(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &ChangeFilesOptions,
        expectation: &ChangeFilesReadbackExpectation,
    ) -> Result<(RepositoryCommitSummary, u16), ForgejoError> {
        let candidate_branch = change_files_diagnostic_branch(options).unwrap_or_default();
        let trace = ChangeFilesTrace::default();
        match tokio::time::timeout(
            self.request_timeout + CHANGE_FILES_RECONCILIATION_ALLOWANCE,
            self.change_repository_modes_owned(token, target, options, expectation, &trace),
        )
        .await
        {
            Ok(result) => result,
            Err(_) if trace.submitted() => Err(change_files_outcome_pending(
                target,
                &candidate_branch,
                "the single mode-publication deadline elapsed after possible submission; the commit may still complete",
                trace.diagnostic(&candidate_branch),
            )),
            Err(_) => Err(ForgejoError::ModePublicationUnavailable {
                reason: "mode validation deadline elapsed before submission",
            }),
        }
    }

    async fn change_repository_modes_owned(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &ChangeFilesOptions,
        expectation: &ChangeFilesReadbackExpectation,
        trace: &ChangeFilesTrace,
    ) -> Result<(RepositoryCommitSummary, u16), ForgejoError> {
        self.verify_mode_backend().await?;
        let base = &expectation.base_sha;
        if base.len() != 40 || !base.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ForgejoError::InvalidCommitManifest);
        }
        let tree = self.git_commit_tree_sha(token, target, base).await?;
        let mut seen = BTreeSet::new();
        let mut cache = TreeCache::default();
        let mut patch = String::new();
        let symlinks: BTreeSet<_> = options
            .files
            .iter()
            .filter(|file| file.mode.as_deref() == Some("120000"))
            .map(|file| file.path.as_str())
            .collect();
        let replacements: HashMap<_, _> = options
            .files
            .iter()
            .map(|file| (file.path.as_str(), file))
            .collect();
        for file in &options.files {
            validate_modes(
                &file.operation,
                file.expected_prior_mode.as_deref(),
                file.mode.as_deref(),
                true,
            )?;
            if !safe_path(&file.path) || !seen.insert(&file.path) || file.from_path.is_some() {
                return Err(ForgejoError::InvalidCommitManifest);
            }
            // No batch may write below a path it creates or converts to a symlink.
            for (index, _) in file.path.match_indices('/') {
                if symlinks.contains(&file.path[..index]) {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
            }
            let prior = self
                .mode_entry(token, target, &tree, &file.path, &mut cache)
                .await?;
            match (&prior, &file.expected_prior_mode, &file.sha) {
                (None, None, None) if file.operation == "create" => {}
                (Some(entry), Some(mode), Some(sha))
                    if entry.entry_type == "blob"
                        && entry.mode.as_ref() == Some(mode)
                        && &entry.sha == sha => {}
                _ => return Err(ForgejoError::InvalidCommitManifest),
            }
            let bytes = match file.content.as_deref() {
                Some(content) => base64::engine::general_purpose::STANDARD
                    .decode(content)
                    .map_err(|_| ForgejoError::InvalidCommitManifest)?,
                None if file.operation == "delete" => Vec::new(),
                None => return Err(ForgejoError::InvalidCommitManifest),
            };
            if file.mode.as_deref() == Some("120000") {
                let destination = symlink_target(&file.path, &bytes)?;
                for (index, _) in destination.match_indices('/') {
                    if symlinks.contains(&destination[..index]) {
                        return Err(ForgejoError::InvalidCommitManifest);
                    }
                }
                // Resolve tree metadata only, never dereference a link. Link chains are refused.
                if let Some(replacement) = replacements.get(destination.as_str()) {
                    if replacement.mode.as_deref() == Some("120000") {
                        return Err(ForgejoError::InvalidCommitManifest);
                    }
                } else if self
                    .mode_entry(token, target, &tree, &destination, &mut cache)
                    .await?
                    .is_some_and(|entry| entry.mode.as_deref() == Some("120000"))
                {
                    return Err(ForgejoError::InvalidCommitManifest);
                }
            }
            append_patch(&mut patch, file, &bytes, self.mode_patch_limit)?;
        }
        let body = serde_json::json!({ "branch": options.branch, "new_branch": options.new_branch,
            "sha": base, "message": options.message, "signoff": options.signoff, "content": patch });
        self.verify_mode_backend().await?;
        let url = format!(
            "{}/api/v1/repos/{}/{}/diffpatch-cas",
            self.base_url, target.owner, target.repo
        );
        trace.mark_dispatch();
        let response = match self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .json(&body)
            .send()
            .await
        {
            Ok(response) => {
                trace.record_response(response.status(), response.headers());
                Some(response)
            }
            Err(error) if transport_error_is_ambiguous(&error) => {
                trace.mark_reconciliation();
                None
            }
            Err(error) => return Err(ForgejoError::Request(error.to_string())),
        };
        let read_options = ChangeFilesOptions {
            branch: options.branch.clone(),
            new_branch: options.new_branch.clone(),
            message: options.message.clone(),
            signoff: options.signoff,
            files: options
                .files
                .iter()
                .map(|file| ChangeFileOperation {
                    operation: file.operation.clone(),
                    path: file.path.clone(),
                    sha: file.sha.clone(),
                    expected_prior_mode: file.expected_prior_mode.clone(),
                    mode: file.mode.clone(),
                    content: None,
                    from_path: None,
                })
                .collect(),
        };
        let returned_commit = match response {
            Some(response) if response.status().is_success() => {
                // Read the bounded response before independent exact tree reconciliation.
                match extract_commit_sha_from_file_write_response(
                    response,
                    Self::MAX_FILE_WRITE_PARSE_BYTES,
                )
                .await
                {
                    Ok(commit) => commit,
                    // Any read failure after a 2xx may hide a completed write.
                    Err(ForgejoError::Request(_)) => {
                        trace.mark_reconciliation();
                        None
                    }
                    Err(error) => return Err(error),
                }
            }
            Some(response) => {
                let status = response.status();
                let bytes = read_bounded_body(response, Self::MAX_STATUS_RESPONSE_BYTES).await;
                if status.is_server_error() || status == reqwest::StatusCode::REQUEST_TIMEOUT {
                    trace.mark_reconciliation();
                    None
                } else {
                    let bytes = bytes?;
                    return Err(ForgejoError::Api {
                        status,
                        body: bounded_utf8(&bytes, 4096),
                    });
                }
            }
            None => None,
        };
        trace.mark_reconciliation();
        let verified = self
            .reconcile_change_files_commit(token, target, &read_options, expectation, trace)
            .await?;
        if returned_commit
            .as_ref()
            .is_some_and(|commit| Some(commit) != verified.0.commit_sha.as_ref())
        {
            let candidate_branch = change_files_candidate_branch(options)?;
            return Err(change_files_readback_no_match(
                target,
                &candidate_branch,
                "candidate branch advanced after the mode commit response",
                trace.diagnostic(&candidate_branch),
            ));
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modes_require_complete_supported_pairs() {
        assert!(validate_modes("update", Some("100644"), Some("120000"), true).is_ok());
        for (operation, prior, mode) in [
            ("create", None, Some("160000")),
            ("update", None, Some("100755")),
            ("delete", Some("100644"), Some("100644")),
        ] {
            assert!(validate_modes(operation, prior, mode, true).is_err());
        }
    }
    #[test]
    fn symlink_targets_are_relative_and_contained_without_dereference() {
        assert_eq!(
            symlink_target("sdk/case/schema.json", b"../../session/base/schema.json").unwrap(),
            "session/base/schema.json"
        );
        for target in [
            b"../../../outside".as_slice(),
            b"/etc/config",
            b"C:\\config",
            b"../.git/config",
            b"x\n",
        ] {
            assert!(symlink_target("sdk/schema", target).is_err());
        }
    }
    struct GitFixture(std::path::PathBuf);
    impl Drop for GitFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl GitFixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mcp-mode-patch-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir(&path).unwrap();
            let fixture = Self(path);
            fixture.git(&["init", "--quiet"]);
            let tree = String::from_utf8(fixture.git(&["write-tree"])).unwrap();
            let commit = String::from_utf8(fixture.git(&[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit-tree",
                tree.trim(),
                "-m",
                "base",
            ]))
            .unwrap();
            fixture.git(&["update-ref", "HEAD", commit.trim()]);
            fixture
        }
        fn git(&self, args: &[&str]) -> Vec<u8> {
            let output = std::process::Command::new("git")
                .args(args)
                .current_dir(&self.0)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        }
        fn apply(&self, file: &ChangeFileOperation, bytes: &[u8]) {
            let mut patch = String::new();
            append_patch(&mut patch, file, bytes, 1024 * 1024).unwrap();
            let path = self.0.join("input.patch");
            std::fs::write(&path, &patch).unwrap();
            self.git(&[
                "apply",
                "--index",
                "--recount",
                "--cached",
                "--ignore-whitespace",
                "--whitespace=fix",
                "--binary",
                "-3",
                path.to_str().unwrap(),
            ]);
        }
        fn assert_entry(&self, path: &str, bytes: &[u8], mode: &str) {
            assert_eq!(self.git(&["show", &format!(":{path}")]), bytes);
            let entries =
                String::from_utf8(self.git(&["ls-files", "--stage", "--", path])).unwrap();
            assert!(
                entries.starts_with(&format!("{mode} {} ", git_blob_oid(bytes))),
                "{entries}"
            );
        }
    }
    fn operation(
        path: &str,
        prior: Option<&str>,
        mode: Option<&str>,
        old: &[u8],
    ) -> ChangeFileOperation {
        ChangeFileOperation {
            operation: if prior.is_none() {
                "create"
            } else if mode.is_none() {
                "delete"
            } else {
                "update"
            }
            .into(),
            path: path.into(),
            expected_prior_mode: prior.map(str::to_string),
            mode: mode.map(str::to_string),
            sha: prior.map(|_| git_blob_oid(old)),
            content: None,
            from_path: None,
        }
    }
    #[test]
    fn binary_literals_preserve_empty_crlf_spaces_nul_and_non_utf8_with_backend_flags() {
        let fixture = GitFixture::new();
        for (i, bytes) in [
            b"".as_slice(),
            b"a",
            b"\r\n",
            b"trailing spaces  \n",
            b"binary\0bytes\xff\r\n",
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("space name {i}.bin");
            fixture.apply(&operation(&name, None, Some("100755"), &[]), bytes);
            fixture.assert_entry(&name, bytes, "100755");
            fixture.apply(&operation(&name, Some("100755"), None, bytes), &[]);
            assert!(fixture.git(&["ls-files", "--", &name]).is_empty());
        }
    }
    #[test]
    fn binary_literal_handles_compressed_51_52_53_byte_boundaries() {
        let fixture = GitFixture::new();
        for size in [51, 52, 53] {
            let bytes = (1..256)
                .map(|length| {
                    (0..length)
                        .map(|i| ((i * 37) % 251) as u8)
                        .collect::<Vec<_>>()
                })
                .find(|bytes| {
                    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(bytes).unwrap();
                    encoder.finish().unwrap().len() == size
                })
                .expect("fixture must exercise the exact compressed chunk boundary");
            let name = format!("boundary-{size}");
            fixture.apply(&operation(&name, None, Some("100644"), &[]), &bytes);
            fixture.assert_entry(&name, &bytes, "100644");
        }
    }
    #[test]
    fn mode_only_type_replacement_and_delete_preserve_exact_git_tree() {
        let fixture = GitFixture::new();
        let name = "alias";
        let original = b"regular contents  \r\n";
        fixture.apply(&operation(name, None, Some("100644"), &[]), original);
        fixture.apply(
            &operation(name, Some("100644"), Some("100755"), original),
            original,
        );
        fixture.assert_entry(name, original, "100755");
        let target = b"nearby-file";
        fixture.apply(
            &operation(name, Some("100755"), Some("120000"), original),
            target,
        );
        fixture.assert_entry(name, target, "120000");
        fixture.apply(
            &operation(name, Some("120000"), Some("100644"), target),
            original,
        );
        fixture.assert_entry(name, original, "100644");
        let parent = String::from_utf8(fixture.git(&["rev-parse", "HEAD"])).unwrap();
        let tree = String::from_utf8(fixture.git(&["write-tree"])).unwrap();
        let commit = String::from_utf8(fixture.git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit-tree",
            tree.trim(),
            "-p",
            parent.trim(),
            "-m",
            "mode candidate",
        ]))
        .unwrap();
        let ancestry =
            String::from_utf8(fixture.git(&["rev-list", "--parents", "-n", "1", commit.trim()]))
                .unwrap();
        assert_eq!(
            ancestry.trim(),
            format!("{} {}", commit.trim(), parent.trim())
        );
        fixture.apply(&operation(name, Some("100644"), None, original), &[]);
        assert!(fixture.git(&["ls-files", "--", name]).is_empty());
    }
}

#[cfg(test)]
#[path = "mode_publication_http_tests.rs"]
mod http_tests;
