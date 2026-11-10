// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

enum Reply {
    Json(u16, String),
    Drop,
    Hold,
}

#[derive(Debug)]
struct Request {
    line: String,
    authorized: bool,
    body: String,
}

fn server(
    replies: Vec<Reply>,
    timeout: Duration,
) -> (ForgejoClient, std::thread::JoinHandle<Vec<Request>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let join = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for reply in replies {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "expected fixture request absent"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("fixture accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut authorized = false;
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
                let lower = header.to_ascii_lowercase();
                authorized |= lower.trim() == "authorization: token fixture-only";
                if let Some(value) = lower.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            captured.push(Request {
                line: line.trim().to_string(),
                authorized,
                body: String::from_utf8(body).unwrap(),
            });
            match reply {
                Reply::Json(status, body) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
                Reply::Drop => {}
                // Exceed the whole-operation deadline after observing the selected request.
                Reply::Hold => std::thread::sleep(timeout + Duration::from_millis(200)),
            }
        }
        captured
    });
    (
        ForgejoClient::with_timeouts(format!("http://{address}"), Duration::from_secs(2), timeout)
            .unwrap(),
        join,
    )
}

fn request() -> WorkflowDispatchRequest {
    WorkflowDispatchRequest::from_body(Some(
        &serde_json::json!({
            "workflow":"ci.yml", "ref":"feature/ready", "expected_head_sha":HEAD,
            "inputs":{"environment":"test"}
        })
        .to_string(),
    ))
    .unwrap()
}

fn target() -> RepositoryTarget {
    RepositoryTarget::parse("example/project").unwrap()
}

fn preflight() -> Reply {
    Reply::Json(200, serde_json::json!({"sha":HEAD}).to_string())
}

fn created() -> Reply {
    Reply::Json(
        201,
        r#"{"id":44,"run_number":7,"jobs":["gate"]}"#.to_string(),
    )
}

fn run(head: &str, repo: &str) -> Reply {
    Reply::Json(
        200,
        serde_json::json!({"id":44,"commit_sha":head,"repository":{"full_name":repo}}).to_string(),
    )
}

#[test]
fn dispatch_request_rejects_unsupported_fields_refs_paths_and_bounds() {
    let good = serde_json::to_value(request()).unwrap();
    for (key, value) in [
        ("workflow", serde_json::json!("../ci.yml")),
        ("workflow", serde_json::json!("ci.txt")),
        ("ref", serde_json::json!("..")),
        ("ref", serde_json::json!("refs/heads/../main")),
        ("ref", serde_json::json!("main\n")),
        ("expected_head_sha", serde_json::json!("main")),
        ("inputs", serde_json::json!({"": "value"})),
        ("inputs", serde_json::json!({"valid": "x".repeat(4097)})),
        ("inputs", serde_json::json!({"valid": "\u{0}"})),
        ("return_run_info", serde_json::json!(false)),
    ] {
        let mut invalid = good.clone();
        invalid[key] = value;
        assert_eq!(
            WorkflowDispatchRequest::from_body(Some(&invalid.to_string())).unwrap_err(),
            WorkflowDispatchError::InvalidRequest
        );
    }
    let mut many = good.clone();
    many["inputs"] = serde_json::to_value(
        (0..11)
            .map(|n| (format!("key{n}"), String::new()))
            .collect::<BTreeMap<_, _>>(),
    )
    .unwrap();
    assert!(WorkflowDispatchRequest::from_body(Some(&many.to_string())).is_err());
    assert!(WorkflowDispatchRequest::from_body(Some(&" ".repeat(MAX_BODY_BYTES + 1))).is_err());
}

#[test]
fn dispatch_commit_expression_cannot_be_shadowed_by_a_branch_or_tag_named_after_the_sha() {
    use std::process::{Command, Stdio};

    struct Fixture {
        parent: std::path::PathBuf,
        path: std::path::PathBuf,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only the newly created absolute fixture directory is eligible for cleanup.
            if self.path.parent() == Some(self.parent.as_path())
                && self.path.file_name().is_some_and(|name| {
                    name.to_string_lossy().starts_with("workflow-dispatch-git-")
                })
            {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }
    let parent = std::env::temp_dir().canonicalize().unwrap();
    let fixture = Fixture {
        path: parent.join(format!("workflow-dispatch-git-{}", uuid::Uuid::now_v7())),
        parent,
    };
    std::fs::create_dir(&fixture.path).unwrap();
    std::fs::create_dir(fixture.path.join("empty-hooks")).unwrap();
    let git = |args: &[&str], input: Option<&str>| {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&fixture.path)
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-c")
            .arg(format!(
                "core.hooksPath={}",
                fixture.path.join("empty-hooks").display()
            ))
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(input) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
        } else {
            drop(child.stdin.take());
        }
        child.wait_with_output().unwrap()
    };
    let success = |args: &[&str]| {
        let output = git(args, None);
        assert!(
            output.status.success(),
            "local Git fixture failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    success(&["init", "--initial-branch=main"]);
    success(&["commit", "--allow-empty", "-m", "expected"]);
    let expected = success(&["rev-parse", "HEAD"]);
    success(&["commit", "--allow-empty", "-m", "shadow"]);
    let shadow = success(&["rev-parse", "HEAD"]);
    assert_ne!(expected, shadow);
    for prefix in ["refs/heads/", "refs/tags/"] {
        let raw = format!("{prefix}{expected}");
        success(&["update-ref", &raw, &shadow]);
        assert_eq!(success(&["rev-parse", &raw]), shadow);
        let expression_ref = format!("{raw}^{{commit}}");
        assert!(
            !git(&["check-ref-format", &expression_ref], None)
                .status
                .success()
        );
    }
    let expression = format!("{expected}^{{commit}}");
    success(&["cat-file", "-e", &expression]);
    let output = git(
        &["cat-file", "--batch-check"],
        Some(&format!("{expression}\n")),
    );
    assert!(output.status.success());
    let resolved = String::from_utf8(output.stdout).unwrap();
    assert!(
        resolved.starts_with(&format!("{expected} commit ")),
        "{resolved}"
    );
}

#[tokio::test]
async fn dispatch_resolves_ref_then_posts_immutable_sha_and_verifies_created_run() {
    let (client, server) = server(
        vec![preflight(), created(), run(HEAD, "EXAMPLE/project")],
        Duration::from_secs(3),
    );
    let (summary, status) = client
        .dispatch_workflow("fixture-only", &target(), &request())
        .await
        .unwrap();
    let requests = server.join().unwrap();
    assert_eq!(summary.outcome, WorkflowDispatchOutcome::Accepted);
    assert_eq!(summary.run_id, Some(44));
    assert_eq!(summary.run_number, Some(7));
    assert!(summary.run_identity_verified);
    assert!(!summary.retry_safe);
    assert_eq!(status, Some(201));
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|request| request.authorized));
    assert_eq!(
        requests[0].line,
        "GET /api/v1/repos/example/project/git/commits/feature%2Fready?stat=false&verification=false&files=false HTTP/1.1"
    );
    assert_eq!(
        requests[1].line,
        "POST /api/v1/repos/example/project/actions/workflows/ci.yml/dispatches HTTP/1.1"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&requests[1].body).unwrap(),
        serde_json::json!({"ref":format!("{HEAD}^{{commit}}"),"inputs":{"environment":"test"},"return_run_info":true})
    );
    assert_eq!(
        requests[2].line,
        "GET /api/v1/repos/example/project/actions/runs/44 HTTP/1.1"
    );
}

#[tokio::test]
async fn dispatch_stale_ref_or_denied_preflight_never_submits_post() {
    for (reply, expected) in [
        (
            Reply::Json(200, serde_json::json!({"sha":"a".repeat(40)}).to_string()),
            WorkflowDispatchError::StaleRevision,
        ),
        (
            Reply::Json(403, "private-upstream-marker".to_string()),
            WorkflowDispatchError::Preflight { status: Some(403) },
        ),
    ] {
        let (client, server) = server(vec![reply], Duration::from_secs(3));
        let error = client
            .dispatch_workflow("fixture-only", &target(), &request())
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert!(!error.to_string().contains("private-upstream-marker"));
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn dispatch_accepts_204_without_inventing_a_run_identity() {
    let (client, server) = server(
        vec![preflight(), Reply::Json(204, String::new())],
        Duration::from_secs(3),
    );
    let (summary, status) = client
        .dispatch_workflow("fixture-only", &target(), &request())
        .await
        .unwrap();
    assert_eq!(summary.outcome, WorkflowDispatchOutcome::Accepted);
    assert!(!summary.run_identity_verified);
    assert_eq!(summary.run_id, None);
    assert_eq!(status, Some(204));
    assert_eq!(server.join().unwrap().len(), 2);
}

#[tokio::test]
async fn dispatch_never_accepts_a_readback_from_another_repo_or_revision() {
    for reply in [
        run(&"a".repeat(40), "example/project"),
        run(HEAD, "example/other"),
    ] {
        let (client, server) = server(vec![preflight(), created(), reply], Duration::from_secs(3));
        let (summary, _) = client
            .dispatch_workflow("fixture-only", &target(), &request())
            .await
            .unwrap();
        assert_eq!(summary.outcome, WorkflowDispatchOutcome::Unknown);
        assert!(!summary.run_identity_verified);
        assert!(!summary.retry_safe);
        assert_eq!(server.join().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn dispatch_ambiguous_post_and_oversized_reply_are_not_retried() {
    for reply in [
        Reply::Drop,
        Reply::Json(500, "private-upstream-marker".to_string()),
        Reply::Json(302, String::new()),
        Reply::Json(201, "x".repeat(MAX_RESPONSE_BYTES + 1)),
    ] {
        let (client, server) = server(vec![preflight(), reply], Duration::from_secs(3));
        let (summary, _) = client
            .dispatch_workflow("fixture-only", &target(), &request())
            .await
            .unwrap();
        assert_eq!(summary.outcome, WorkflowDispatchOutcome::Unknown);
        assert!(!summary.retry_safe);
        assert!(
            !serde_json::to_string(&summary)
                .unwrap()
                .contains("private-upstream-marker")
        );
        assert_eq!(server.join().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn dispatch_post_denial_is_structured_without_upstream_body() {
    let (client, server) = server(
        vec![
            preflight(),
            Reply::Json(403, "private-upstream-marker".to_string()),
        ],
        Duration::from_secs(3),
    );
    let error = client
        .dispatch_workflow("fixture-only", &target(), &request())
        .await
        .unwrap_err();
    assert_eq!(error, WorkflowDispatchError::Rejected { status: 403 });
    assert!(!error.to_string().contains("private-upstream-marker"));
    assert_eq!(server.join().unwrap().len(), 2);
}

#[tokio::test]
async fn dispatch_deadline_distinguishes_preflight_from_possibly_submitted_post() {
    for submitted in [false, true] {
        let replies = if submitted {
            vec![preflight(), Reply::Hold]
        } else {
            vec![Reply::Hold]
        };
        let (client, server) = server(replies, Duration::from_secs(2));
        let result = client
            .dispatch_workflow("fixture-only", &target(), &request())
            .await;
        let captured = server.join().unwrap();
        if submitted {
            let (summary, _) = result.unwrap();
            assert_eq!(summary.outcome, WorkflowDispatchOutcome::Unknown);
            assert!(!summary.retry_safe);
            assert_eq!(captured.len(), 2);
        } else {
            assert_eq!(result.unwrap_err(), WorkflowDispatchError::PreflightTimeout);
            assert_eq!(captured.len(), 1);
        }
    }
}
