// SPDX-License-Identifier: AGPL-3.0-or-later

//! Approved, bounded collaborator grants. Forgejo remains the repository ACL authority.

use super::{ForgejoClient, ForgejoError, RepositoryTarget, read_bounded_body};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CollaboratorPermission {
    Read,
    Write,
}

impl CollaboratorPermission {
    fn rank(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRepositoryCollaboratorAccessOptions {
    pub username: String,
    pub permission: CollaboratorPermission,
}

impl GrantRepositoryCollaboratorAccessOptions {
    pub fn from_body(body: Option<&str>) -> Result<Self, ForgejoError> {
        let raw = body
            .filter(|value| value.len() <= 1024)
            .ok_or_else(|| invalid("a bounded collaborator body is required"))?;
        let value: Self = serde_json::from_str(raw)
            .map_err(|_| invalid("body requires username and permission read or write only"))?;
        let name = value.username.as_bytes();
        if name.is_empty()
            || name.len() > 40
            || !name[0].is_ascii_alphanumeric()
            || !name[name.len() - 1].is_ascii_alphanumeric()
            || !name
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(invalid(
                "username must be 1-40 ASCII login characters with alphanumeric ends",
            ));
        }
        Ok(value)
    }
}

#[derive(Deserialize)]
struct PermissionReadback {
    permission: String,
    user: super::ForgejoUser,
}

fn invalid(reason: &str) -> ForgejoError {
    ForgejoError::Request(reason.to_string())
}

fn permission_rank(permission: &str) -> Result<u8, ForgejoError> {
    match permission {
        "none" => Ok(0),
        "read" => Ok(1),
        "write" => Ok(2),
        "admin" | "owner" => Ok(3),
        _ => Err(invalid(
            "unknown Forgejo permission; no collaborator mutation permitted",
        )),
    }
}

impl ForgejoClient {
    async fn collaborator_get<T: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        url: String,
    ) -> Result<T, ForgejoError> {
        let response = self
            .collaborator_http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|_| invalid("collaborator preflight unavailable"))?;
        let status = response.status();
        let body = read_bounded_body(response, 16384).await?;
        if status != reqwest::StatusCode::OK {
            return Err(ForgejoError::Api {
                status,
                body: "collaborator permission preflight refused".into(),
            });
        }
        serde_json::from_slice(&body)
            .map_err(|_| invalid("collaborator preflight returned invalid JSON"))
    }

    async fn collaborator_permission(
        &self,
        token: &str,
        url: String,
        username: &str,
    ) -> Result<String, ForgejoError> {
        let value = self
            .collaborator_get::<PermissionReadback>(token, url)
            .await?;
        if !value
            .user
            .login
            .as_deref()
            .is_some_and(|login| login.eq_ignore_ascii_case(username))
        {
            return Err(invalid(
                "collaborator permission user does not match requested username",
            ));
        }
        permission_rank(&value.permission)?;
        Ok(value.permission)
    }

    /// Return whether the login is an explicit repository collaborator.
    ///
    /// Forgejo projects branch-protection whitelist names through
    /// `GetRepoReaders`, which reads the explicit access table. A user who is
    /// only an organization owner or team member can therefore be stored in the
    /// whitelist while the API response omits the name.
    pub(crate) async fn repo_user_is_collaborator(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        username: &str,
    ) -> Result<bool, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/collaborators/{}",
            self.base_url,
            owner,
            repo,
            super::percent_encode_path_segment(username)
        );
        let response = self
            .collaborator_http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
            .send()
            .await
            .map_err(|_| invalid("repository collaborator preflight unavailable"))?;
        match response.status() {
            reqwest::StatusCode::NO_CONTENT => Ok(true),
            reqwest::StatusCode::NOT_FOUND => Ok(false),
            status => Err(ForgejoError::Api {
                status,
                body: "repository collaborator preflight refused".into(),
            }),
        }
    }

    /// Return the effective repository permission for a login.
    pub(crate) async fn repo_user_permission(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        username: &str,
    ) -> Result<String, ForgejoError> {
        let url = format!(
            "{}/api/v1/repos/{}/{}/collaborators/{}/permission",
            self.base_url,
            owner,
            repo,
            super::percent_encode_path_segment(username)
        );
        let value = self
            .collaborator_get::<PermissionReadback>(token, url)
            .await?;
        if !value
            .user
            .login
            .as_deref()
            .is_some_and(|login| login.eq_ignore_ascii_case(username))
        {
            return Err(invalid(
                "repository permission user does not match requested username",
            ));
        }
        Ok(value.permission)
    }

    /// Grant one existing user read or write access without reducing observed stronger access.
    /// A failed mutation/readback is not replayed; external administrators must coordinate writes.
    pub async fn grant_repository_collaborator_access(
        &self,
        token: &str,
        target: &RepositoryTarget,
        options: &GrantRepositoryCollaboratorAccessOptions,
        dry_run: bool,
    ) -> Result<(serde_json::Value, u16), ForgejoError> {
        tokio::time::timeout(self.request_timeout, async {
            let _guard = self.collaborator_gate.lock().await;
            let base = format!("{}/api/v1/repos/{}/{}", self.base_url, target.owner, target.repo);
            let repository = self.collaborator_get::<super::ForgejoRepository>(token, base.clone()).await?;
            if !repository.permissions.is_some_and(|permissions| permissions.admin) {
                return Err(invalid("mapped Forgejo identity requires repository administrator access"));
            }
            let user_url = format!("{}/api/v1/users/{}", self.base_url, options.username);
            let user = self.collaborator_get::<super::ForgejoUser>(token, user_url).await?;
            if !user.login.as_deref().is_some_and(|login| login.eq_ignore_ascii_case(&options.username)) {
                return Err(invalid("Forgejo username readback mismatch"));
            }
            let url = format!("{base}/collaborators/{}", options.username);
            let permission_url = format!("{url}/permission");
            // 403/404 is ambiguous, never evidence of absent access.
            let before = self.collaborator_permission(token, permission_url.clone(), &options.username).await?;
            let would_change = permission_rank(&before)? < options.permission.rank();
            if dry_run {
                return Ok((serde_json::json!({"username": options.username,
                    "requested_permission": options.permission, "before_permission": before,
                    "dry_run": true, "would_change": would_change,
                    "already_satisfied": !would_change, "forgejo_access_checked": true,
                    "changed": false}), 200));
            }
            if !would_change {
                return Ok((serde_json::json!({"username": options.username, "requested_permission": options.permission,
                    "before_permission": before, "after_permission": before, "changed": false, "already_satisfied": true}), 200));
            }
            let response = self.collaborator_http.put(url)
                .header(reqwest::header::AUTHORIZATION, format!("token {token}"))
                .json(&serde_json::json!({"permission": options.permission})).send().await
                .map_err(|_| invalid("collaborator grant outcome unknown; inspect access before any new approval"))?;
            let status = response.status();
            read_bounded_body(response, 16384).await.map_err(|_| invalid("collaborator grant response unreadable; inspect access before any new approval"))?;
            if status != reqwest::StatusCode::NO_CONTENT {
                return Err(ForgejoError::Api{status, body:"Forgejo did not confirm collaborator grant; inspect access before any new approval".into()});
            }
            let after = self.collaborator_permission(token, permission_url, &options.username).await
                .map_err(|_| invalid("collaborator grant submitted but readback unavailable; do not replay"))?;
            if permission_rank(&after)? < options.permission.rank() {
                return Err(invalid("collaborator grant submitted but readback differs; do not replay"));
            }
            Ok((serde_json::json!({"username": options.username, "requested_permission": options.permission,
                "before_permission": before, "after_permission": after, "changed": true, "already_satisfied": false}), 204))
        }).await.map_err(|_| invalid("collaborator operation deadline expired; outcome may be unknown, inspect before retry"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collaborator_options_are_bounded_and_never_allow_admin() {
        for body in [
            r#"{"username":"worker","permission":"admin"}"#,
            r#"{"username":"../root","permission":"write"}"#,
            r#"{"username":"worker","permission":"write","token":"bad"}"#,
            r#"{"username":"worker","permission":"owner"}"#,
            r#"{"username":"","permission":"read"}"#,
        ] {
            assert!(GrantRepositoryCollaboratorAccessOptions::from_body(Some(body)).is_err());
        }
        for permission in ["read", "write"] {
            assert!(
                GrantRepositoryCollaboratorAccessOptions::from_body(Some(&format!(
                    r#"{{"username":"worker-1","permission":"{permission}"}}"#
                )))
                .is_ok()
            );
        }
        assert!(GrantRepositoryCollaboratorAccessOptions::from_body(None).is_err());
        assert!(permission_rank("custom").is_err());
        assert!(permission_rank("admin").unwrap() > CollaboratorPermission::Write.rank());
    }
}
