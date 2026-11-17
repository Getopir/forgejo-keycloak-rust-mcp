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
    Hold {
        entered: tokio::sync::oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    },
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
                Reply::Hold { entered, release } => {
                    let _ = entered.send(());
                    let _ = release.recv();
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

fn failed_job_request() -> ActionJobRerunRequest {
    ActionJobRerunRequest::from_body(
        Some(
            &serde_json::json!({"expected_head_sha":HEAD,
        "expected_attempt":2,"job_id":91,"allow_run_artifact_reset":true})
            .to_string(),
        ),
        4096,
    )
    .unwrap()
}

fn pr_run() -> serde_json::Value {
    let mut value = run();
    value["prettyref"] = serde_json::json!("#8");
    value["event"] = serde_json::json!("pull_request");
    value["trigger_event"] = serde_json::json!("pull_request");
    value
}

fn pr() -> serde_json::Value {
    serde_json::json!({"number":8,"state":"open","merged":false,"head":{"sha":HEAD,"repo":{"id":7,"full_name":"example/project"}},
        "base":{"repo":{"id":7,"full_name":"example/project"}}})
}

fn failed_job_proof() -> Vec<Reply> {
    vec![
        version("17.0.1"),
        Reply::Json(pr_run()),
        Reply::Json(jobs()),
        Reply::Json(pr()),
        Reply::Json(pr_run()),
        Reply::Json(jobs()),
        Reply::Json(pr()),
    ]
}

#[test]
fn failed_job_inputs_require_explicit_artifact_reset_and_exact_job_identity() {
    let valid = serde_json::to_value(failed_job_request()).unwrap();
    for (field, value) in [
        ("job_id", serde_json::json!(0)),
        ("expected_attempt", serde_json::json!(0)),
        ("expected_head_sha", serde_json::json!("main")),
        ("allow_run_artifact_reset", serde_json::json!(false)),
        ("allow_run_artifact_reset", serde_json::json!("true")),
        ("expected_status", serde_json::json!("failure")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert_eq!(
            ActionJobRerunRequest::from_body(Some(&invalid.to_string()), 4096).unwrap_err(),
            ActionRerunError::InvalidRequest
        );
    }
    for field in [
        "job_id",
        "expected_attempt",
        "expected_head_sha",
        "allow_run_artifact_reset",
    ] {
        let mut invalid = valid.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(ActionJobRerunRequest::from_body(Some(&invalid.to_string()), 4096).is_err());
    }
    assert!(ActionJobRerunRequest::from_body(None, 4096).is_err());
    assert!(ActionJobRerunRequest::from_body(Some(&valid.to_string()), 1).is_err());
}

#[tokio::test]
async fn failed_job_rerun_targets_the_job_and_reports_artifact_and_dependency_effects() {
    let mut replies = failed_job_proof();
    // A different job may already have a higher attempt: selected-job identity is authoritative.
    for index in [2, 5] {
        if let Reply::Json(value) = &mut replies[index] {
            value
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"id":92,"run_id":44,"repo_id":7,
                "attempt":7,"handle":"other-private-handle","name":"source","status":"success"}));
        }
    }
    replies.push(Reply::Status(204, ""));
    let (client, join) = server(replies);
    let (result, _) = client
        .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
        .await
        .unwrap();
    assert_eq!(result.outcome, ActionRerunOutcome::Accepted);
    assert_eq!(result.job_id, Some(91));
    assert_eq!(result.run_artifact_reset_authorized, Some(true));
    assert_eq!(result.dependent_jobs_may_rerun, Some(true));
    assert_eq!(result.prior_attempt, 2);
    assert!(!result.retry_safe);
    let requests = join.join().unwrap();
    assert_eq!(requests.len(), 8);
    assert_eq!(
        requests[7].line,
        "POST /api/v1/repos/example/project/actions/jobs/91/rerun HTTP/1.1"
    );
    assert!(requests.iter().all(|request| request.authorized));
    assert!(requests[7].body.is_empty());
    let output = serde_json::to_string(&result).unwrap();
    assert!(!output.contains("private"));
}

#[tokio::test]
async fn failed_job_rerun_refuses_live_cancelled_wrong_attempt_and_unrelated_jobs() {
    for case in [
        "running-run",
        "waiting-run",
        "blocked-run",
        "unknown-run",
        "success-run",
        "skipped-run",
        "cancelled-run",
        "running-job",
        "waiting-job",
        "blocked-job",
        "unknown-job",
        "success-job",
        "skipped-job",
        "cancelled-job",
        "other-cancelled",
        "wrong-attempt",
        "wrong-job",
    ] {
        let mut run = pr_run();
        let mut list = jobs();
        match case {
            "running-run" | "waiting-run" | "blocked-run" | "unknown-run" | "success-run" | "skipped-run" | "cancelled-run" => run["status"] = serde_json::json!(case.strip_suffix("-run").unwrap()),
            "running-job" | "waiting-job" | "blocked-job" | "unknown-job" | "success-job" | "skipped-job" => list[0]["status"] = serde_json::json!(case.strip_suffix("-job").unwrap()),
            "cancelled-job"=>list[0]["status"]=serde_json::json!("cancelled"),
            "other-cancelled"=>list.as_array_mut().unwrap().push(serde_json::json!({"id":92,"run_id":44,"repo_id":7,"attempt":1,"handle":"other","name":"cancelled","status":"cancelled"})),
            "wrong-attempt"=>list[0]["attempt"]=serde_json::json!(3),
            "wrong-job"=>list[0]["id"]=serde_json::json!(92),
            _=>unreachable!(),
        }
        let (client, join) = server(vec![version("17.0.1"), Reply::Json(run), Reply::Json(list)]);
        assert!(
            client
                .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
                .await
                .is_err(),
            "{case}"
        );
        assert!(
            join.join()
                .unwrap()
                .iter()
                .all(|request| request.line.starts_with("GET "))
        );
    }
}

#[tokio::test]
async fn failed_job_rerun_refuses_push_target_events_and_unbound_pull_requests() {
    for field in ["prettyref", "event", "trigger_event"] {
        let mut run = pr_run();
        run.as_object_mut().unwrap().remove(field);
        let (client, join) = server(vec![
            version("17.0.1"),
            Reply::Json(run),
            Reply::Json(jobs()),
        ]);
        assert!(
            client
                .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
                .await
                .is_err()
        );
        assert_eq!(join.join().unwrap().len(), 3);
    }
    for (field, value) in [
        ("prettyref", "refs/heads/main"),
        ("event", "push"),
        ("trigger_event", "pull_request_target"),
    ] {
        let mut run = pr_run();
        run[field] = serde_json::json!(value);
        let (client, join) = server(vec![
            version("17.0.1"),
            Reply::Json(run),
            Reply::Json(jobs()),
        ]);
        assert!(
            client
                .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
                .await
                .is_err()
        );
        assert_eq!(join.join().unwrap().len(), 3);
    }
    for case in ["closed", "merged", "new-head", "wrong-number", "wrong-repo"] {
        let mut pr = pr();
        match case {
            "closed" => pr["state"] = serde_json::json!("closed"),
            "merged" => pr["merged"] = serde_json::json!(true),
            "new-head" => {
                pr["head"]["sha"] = serde_json::json!("ffffffffffffffffffffffffffffffffffffffff")
            }
            "wrong-number" => pr["number"] = serde_json::json!(9),
            "wrong-repo" => pr["base"]["repo"]["id"] = serde_json::json!(8),
            _ => unreachable!(),
        }
        let (client, join) = server(vec![
            version("17.0.1"),
            Reply::Json(pr_run()),
            Reply::Json(jobs()),
            Reply::Json(pr),
        ]);
        assert!(
            client
                .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
                .await
                .is_err(),
            "{case}"
        );
        assert_eq!(join.join().unwrap().len(), 4);
    }
}

#[tokio::test]
async fn failed_job_rerun_rechecks_head_attempt_and_handle_before_post() {
    for case in ["head", "attempt", "handle"] {
        let mut replies = failed_job_proof();
        match case {
            "head" => {
                if let Reply::Json(value) = &mut replies[6] {
                    value["head"]["sha"] =
                        serde_json::json!("ffffffffffffffffffffffffffffffffffffffff")
                }
            }
            "attempt" => {
                if let Reply::Json(value) = &mut replies[5] {
                    value[0]["attempt"] = serde_json::json!(3);
                    replies.pop();
                }
            }
            "handle" => {
                if let Reply::Json(value) = &mut replies[5] {
                    value[0]["handle"] = serde_json::json!("changed")
                }
            }
            _ => unreachable!(),
        }
        let (client, join) = server(replies);
        assert!(
            client
                .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
                .await
                .is_err(),
            "{case}"
        );
        assert!(
            join.join()
                .unwrap()
                .iter()
                .all(|request| request.line.starts_with("GET "))
        );
    }
}

#[tokio::test]
async fn failed_job_rerun_never_replays_an_uncertain_post() {
    for reply in [
        Reply::Drop,
        Reply::Status(500, "private downstream body"),
        Reply::Redirect("http://elsewhere.invalid".into()),
    ] {
        let mut replies = failed_job_proof();
        replies.push(reply);
        let (client, join) = server(replies);
        let (result, _) = client
            .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
            .await
            .unwrap();
        assert_eq!(result.outcome, ActionRerunOutcome::Unknown);
        assert!(!result.retry_safe);
        assert_eq!(
            join.join()
                .unwrap()
                .iter()
                .filter(|request| request.line.starts_with("POST "))
                .count(),
            1
        );
    }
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
        Reply::Redirect(format!("http://{}/private", redirect.local_addr().unwrap())),
    ] {
        let mut replies = proof();
        replies.push(reply);
        let (client, server) = server(replies);
        let (summary, _) = client
            .rerun_action_run("fixture-only", &target(), &request(), limits())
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

#[tokio::test]
async fn rerun_deadline_distinguishes_held_preflight_from_possibly_submitted_post() {
    for after_post in [false, true] {
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let mut replies = if after_post { proof() } else { vec![] };
        replies.push(Reply::Hold {
            entered,
            release: held,
        });
        let (client, server) = server(replies);
        // Keep the transport timer distinct so this exercises the whole-operation deadline.
        let client = ForgejoClient::with_timeouts(
            client.base_url.clone(),
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .unwrap();
        let target = target();
        let request = request();
        let operation = client.rerun_action_run("fixture-only", &target, &request, limits());
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => panic!("operation finished before the held phase: {result:?}"),
            entered = waiting => entered.unwrap(),
        }
        // Advance only once the expected network phase is held, independent of host load.
        tokio::time::pause();
        tokio::time::advance(limits().timeout + Duration::from_millis(1)).await;
        let result = operation.await;
        tokio::time::resume();
        release.send(()).unwrap();
        let requests = server.join().unwrap();
        if after_post {
            let (summary, _) = result.unwrap();
            assert_eq!(summary.outcome, ActionRerunOutcome::Unknown);
            assert!(!summary.retry_safe);
            assert_eq!(requests.len(), 6);
            assert_eq!(
                requests
                    .iter()
                    .filter(|r| r.line.starts_with("POST "))
                    .count(),
                1
            );
        } else {
            assert_eq!(result.unwrap_err(), ActionRerunError::PreflightTimeout);
            assert_eq!(requests.len(), 1);
        }
    }
}

#[tokio::test]
async fn rerun_entrypoints_share_a_bounded_per_run_gate_across_client_clones() {
    let mut replies = proof();
    replies.push(Reply::Status(204, ""));
    let (client, server) = server(replies);
    let held = client.acquire_rerun(&target()).await.unwrap();
    let clone = client.clone();
    let same_run = NumberedTarget::parse("EXAMPLE/PROJECT#44").unwrap();
    let full_request = request();
    let job_request = failed_job_request();
    let original_target = target();
    let (full, job) = tokio::join!(
        client.rerun_action_run("fixture-only", &original_target, &full_request, limits()),
        clone.rerun_failed_action_job("fixture-only", &same_run, &job_request, limits()),
    );
    // A different run can acquire its gate while this run remains owned.
    let other = NumberedTarget::parse("example/project#45").unwrap();
    let independent = tokio::time::timeout(limits().timeout, clone.acquire_rerun(&other)).await;
    drop(held);
    let accepted = client
        .rerun_action_run("fixture-only", &original_target, &full_request, limits())
        .await;
    let requests = server.join().unwrap();
    assert_eq!(full.unwrap_err(), ActionRerunError::PreflightTimeout);
    assert_eq!(job.unwrap_err(), ActionRerunError::PreflightTimeout);
    assert!(independent.unwrap().is_ok());
    assert_eq!(accepted.unwrap().0.outcome, ActionRerunOutcome::Accepted);
    assert_eq!(
        requests.len(),
        6,
        "queued callers must not start upstream preflight"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.line.starts_with("POST "))
            .count(),
        1
    );
}

#[tokio::test]
async fn failed_job_rerun_refuses_a_different_open_pr_with_the_same_head_between_reads() {
    let mut replies = failed_job_proof();
    if let Reply::Json(run) = &mut replies[4] {
        run["prettyref"] = serde_json::json!("#9");
    }
    if let Reply::Json(pr) = &mut replies[6] {
        pr["number"] = serde_json::json!(9);
    }
    let (client, server) = server(replies);
    let result = client
        .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
        .await;
    let requests = server.join().unwrap();
    assert_eq!(result.unwrap_err(), ActionRerunError::StaleIdentity);
    assert_eq!(requests.len(), 7);
    assert!(requests.iter().all(|r| !r.line.starts_with("POST ")));
}

#[tokio::test]
async fn failed_job_rerun_refuses_fork_and_missing_head_repository_proof() {
    for repo in [
        serde_json::json!({"id":10,"full_name":"other/project"}),
        serde_json::Value::Null,
    ] {
        let mut replies = failed_job_proof();
        if let Reply::Json(pr) = &mut replies[3] {
            pr["head"]["repo"] = repo;
        }
        replies.truncate(4);
        let (client, server) = server(replies);
        let result = client
            .rerun_failed_action_job("fixture-only", &target(), &failed_job_request(), limits())
            .await;
        let requests = server.join().unwrap();
        assert!(result.is_err());
        assert_eq!(requests.len(), 4);
        assert!(requests.iter().all(|r| !r.line.starts_with("POST ")));
    }
}
