// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

enum Reply {
    Json(serde_json::Value),
    Status(u16, &'static str),
    Drop,
    Hold,
    Redirect(String),
}
#[derive(Debug)]
struct Request {
    line: String,
    authorized: bool,
    body: Vec<u8>,
}

fn server(replies: Vec<Reply>) -> (ForgejoClient, std::thread::JoinHandle<Vec<Request>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let join = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for reply in replies {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "missing expected rerun fixture request"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("fixture accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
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
            requests.push(Request {
                line: line.trim().to_string(),
                authorized,
                body,
            });
            let response = match reply {
                Reply::Json(value) => Some((200, value.to_string(), String::new())),
                Reply::Status(status, body) => Some((status, body.to_string(), String::new())),
                Reply::Redirect(url) => Some((302, String::new(), format!("Location: {url}\r\n"))),
                Reply::Drop => None,
                Reply::Hold => {
                    std::thread::sleep(Duration::from_millis(600));
                    None
                }
            };
            if let Some((status, body, extra)) = response {
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        }
        requests
    });
    (
        ForgejoClient::with_timeouts(
            format!("http://{address}"),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap(),
        join,
    )
}

fn limits() -> ActionLogLimits {
    ActionLogLimits {
        input_bytes: 32768,
        output_bytes: 4096,
        max_jobs: 3,
        timeout: Duration::from_secs(2),
    }
}
fn request() -> ActionRerunRequest {
    ActionRerunRequest::from_body(
        Some(
            &serde_json::json!({"expected_head_sha":HEAD,
        "expected_attempt":2,"expected_status":"failure"})
            .to_string(),
        ),
        4096,
    )
    .unwrap()
}
fn target() -> NumberedTarget {
    NumberedTarget::parse("example/project#44").unwrap()
}
fn version(value: &str) -> Reply {
    Reply::Json(serde_json::json!({"version":value}))
}
fn run() -> serde_json::Value {
    serde_json::json!({"id":44,"commit_sha":HEAD,"repository":{"id":7,"full_name":"example/project"},"status":"failure"})
}
fn jobs() -> serde_json::Value {
    serde_json::json!([{"id":91,"run_id":44,"repo_id":7,"attempt":2,
        "handle":"private-attempt-handle","name":"CI gate","status":"failure"}])
}
fn proof() -> Vec<Reply> {
    vec![
        version("17.0.1+gitea-1.22.0"),
        Reply::Json(run()),
        Reply::Json(jobs()),
        Reply::Json(run()),
        Reply::Json(jobs()),
    ]
}

#[test]
fn rerun_inputs_require_exact_bounded_terminal_evidence() {
    let valid = serde_json::to_value(request()).unwrap();
    for (field, value) in [
        ("expected_head_sha", serde_json::json!("main")),
        ("expected_attempt", serde_json::json!(0)),
        ("expected_attempt", serde_json::json!(-1)),
        ("expected_status", serde_json::json!("running")),
        ("expected_status", serde_json::json!("failed")),
        ("url", serde_json::json!("https://other.invalid")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert_eq!(
            ActionRerunRequest::from_body(Some(&invalid.to_string()), 4096).unwrap_err(),
            ActionRerunError::InvalidRequest
        );
    }
    for field in ["expected_head_sha", "expected_attempt", "expected_status"] {
        let mut invalid = valid.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(ActionRerunRequest::from_body(Some(&invalid.to_string()), 4096).is_err());
    }
    assert!(ActionRerunRequest::from_body(None, 4096).is_err());
    assert!(ActionRerunRequest::from_body(Some(&valid.to_string()), 1).is_err());
}

#[tokio::test]
async fn rerun_uses_same_api_run_and_reports_only_accepted_prior_evidence() {
    for terminal in [
        TerminalRunStatus::Success,
        TerminalRunStatus::Failure,
        TerminalRunStatus::Cancelled,
        TerminalRunStatus::Skipped,
    ] {
        let mut replies = proof();
        for index in [1, 3] {
            let mut value = run();
            value["status"] = serde_json::json!(terminal.as_str());
            replies[index] = Reply::Json(value);
        }
        replies.push(Reply::Status(204, ""));
        let (client, server) = server(replies);
        let mut input = request();
        input.expected_status = terminal;
        let (result, status) = client
            .rerun_action_run("fixture-only", &target(), &input, limits())
            .await
            .unwrap();
        assert_eq!(status, Some(204));
        assert_eq!(result.outcome, ActionRerunOutcome::Accepted);
        assert_eq!(result.run_id, 44);
        assert_eq!(result.commit_sha, HEAD);
        assert_eq!(result.prior_attempt, 2);
        assert_eq!(result.prior_status, terminal);
        assert!(!result.retry_safe);
        let encoded = serde_json::to_string(&result).unwrap();
        assert!(!encoded.contains("private-attempt-handle"));
        assert!(!encoded.contains("new_attempt"));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 6);
        assert!(requests.iter().all(|request| request.authorized));
        let posts: Vec<_> = requests
            .iter()
            .filter(|request| request.line.starts_with("POST "))
            .collect();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].line,
            "POST /api/v1/repos/example/project/actions/runs/44/rerun HTTP/1.1"
        );
        assert!(posts[0].body.is_empty());
        assert!(
            !requests
                .iter()
                .any(|request| request.line.contains("dispatches"))
        );
    }
}

#[tokio::test]
async fn rerun_refuses_unreviewed_server_lines_before_reading_the_run_or_posting() {
    for unsupported in [
        "16.0.9",
        "17.0.0",
        "17.1.0",
        "18.0.0",
        "17.0.2-rc.1",
        "invalid",
    ] {
        let (client, server) = server(vec![version(unsupported)]);
        assert_eq!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .unwrap_err(),
            ActionRerunError::UnsupportedServer
        );
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn rerun_refuses_identity_attempt_state_and_job_proof_drift_without_post() {
    let cases = [
        ("/id", serde_json::json!(45)),
        ("/commit_sha", serde_json::json!("f".repeat(40))),
        ("/repository/id", serde_json::json!(0)),
        ("/repository/full_name", serde_json::json!("other/project")),
        ("/status", serde_json::json!("running")),
        ("/status", serde_json::json!("cancelled")),
        ("/status", serde_json::Value::Null),
    ];
    for (field, value) in cases {
        let mut changed = run();
        *changed.pointer_mut(field).unwrap() = value;
        let mut replies = vec![version("17.0.1"), Reply::Json(changed)];
        if field == "/status" {
            replies.push(Reply::Json(jobs()));
        }
        let (client, server) = server(replies);
        assert!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .is_err()
        );
        assert!(
            server
                .join()
                .unwrap()
                .iter()
                .all(|request| !request.line.starts_with("POST "))
        );
    }
    for (field, value) in [
        ("id", serde_json::json!(0)),
        ("run_id", serde_json::json!(45)),
        ("repo_id", serde_json::json!(8)),
        ("attempt", serde_json::json!(0)),
        ("attempt", serde_json::json!(3)),
        ("handle", serde_json::json!("")),
        ("status", serde_json::json!("waiting")),
    ] {
        let mut changed = jobs();
        changed[0][field] = value;
        let (client, server) = server(vec![
            version("17.0.1"),
            Reply::Json(run()),
            Reply::Json(changed),
        ]);
        assert!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .is_err()
        );
        assert_eq!(server.join().unwrap().len(), 3);
    }
    for changed in [
        serde_json::json!([]),
        serde_json::json!([jobs()[0], jobs()[0]]),
        serde_json::json!([jobs()[0], jobs()[0], jobs()[0], jobs()[0]]),
    ] {
        let (client, server) = server(vec![
            version("17.0.1"),
            Reply::Json(run()),
            Reply::Json(changed),
        ]);
        assert!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .is_err()
        );
        assert_eq!(server.join().unwrap().len(), 3);
    }
    for field in ["id", "handle", "attempt", "status"] {
        let mut replies = proof();
        let mut changed = jobs();
        changed[0][field] = match field {
            "id" => serde_json::json!(92),
            "attempt" => serde_json::json!(3),
            "status" => serde_json::json!("cancelled"),
            _ => serde_json::json!("another-attempt"),
        };
        replies[4] = Reply::Json(changed);
        let (client, server) = server(replies);
        assert_eq!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .unwrap_err(),
            ActionRerunError::StaleIdentity
        );
        assert_eq!(server.join().unwrap().len(), 5);
    }
}

#[tokio::test]
async fn rerun_keeps_missing_malformed_and_oversized_preflight_responses_private() {
    for reply in [
        Reply::Status(403, "private-upstream-marker"),
        Reply::Status(404, "private-upstream-marker"),
        Reply::Status(200, "not-json-private-marker"),
        Reply::Json(serde_json::json!({"private":"x".repeat(33000)})),
    ] {
        let (client, server) = server(vec![reply]);
        let error = client
            .rerun_action_run("fixture-only", &target(), &request(), limits())
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("private"));
        assert_eq!(server.join().unwrap().len(), 1);
    }
    let (client, server) = server(vec![]);
    let mut bounded = limits();
    bounded.output_bytes = 1;
    assert_eq!(
        client
            .rerun_action_run("fixture-only", &target(), &request(), bounded)
            .await
            .unwrap_err(),
        ActionRerunError::TooLarge
    );
    assert!(server.join().unwrap().is_empty());
}

#[tokio::test]
async fn rerun_unknown_post_outcomes_never_replay_and_never_expose_upstream_bodies() {
    let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
    redirect.set_nonblocking(true).unwrap();
    for reply in [
        Reply::Status(500, "private-upstream-marker"),
        Reply::Status(200, "private-upstream-marker"),
        Reply::Drop,
        Reply::Hold,
        Reply::Redirect(format!("http://{}/private", redirect.local_addr().unwrap())),
    ] {
        let mut replies = proof();
        replies.push(reply);
        let (client, server) = server(replies);
        let mut bounded = limits();
        bounded.timeout = Duration::from_millis(300);
        let (summary, _) = client
            .rerun_action_run("fixture-only", &target(), &request(), bounded)
            .await
            .unwrap();
        assert_eq!(summary.outcome, ActionRerunOutcome::Unknown);
        assert!(!summary.retry_safe);
        assert!(
            !serde_json::to_string(&summary)
                .unwrap()
                .contains("private-upstream-marker")
        );
        assert_eq!(
            server
                .join()
                .unwrap()
                .iter()
                .filter(|request| request.line.starts_with("POST "))
                .count(),
            1
        );
    }
    assert_eq!(
        redirect.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let (client, server) = server(vec![Reply::Hold]);
    let mut bounded = limits();
    bounded.timeout = Duration::from_millis(300);
    assert_eq!(
        client
            .rerun_action_run("fixture-only", &target(), &request(), bounded)
            .await
            .unwrap_err(),
        ActionRerunError::PreflightTimeout
    );
    assert_eq!(server.join().unwrap().len(), 1);
}

#[tokio::test]
async fn rerun_definite_acl_rejection_does_not_claim_acceptance() {
    for status in [401, 403, 404, 409, 422] {
        let mut replies = proof();
        replies.push(Reply::Status(status, "private-upstream-marker"));
        let (client, server) = server(replies);
        assert_eq!(
            client
                .rerun_action_run("fixture-only", &target(), &request(), limits())
                .await
                .unwrap_err(),
            ActionRerunError::Rejected { status }
        );
        assert_eq!(server.join().unwrap().len(), 6);
    }
}
