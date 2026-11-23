// SPDX-License-Identifier: AGPL-3.0-or-later

//! Real managed-server shutdown regressions for the durable receipt path.
//!
//! These tests bind an actual TCP listener, serve the production router, hold a
//! real upstream merge request, disconnect the caller, signal shutdown, and
//! assert that accepted work drains before the server exits. They also prove a
//! forced drain deadline exits without promoting a dispatched receipt to a
//! terminal success and without releasing the lease.

use super::*;
use crate::tests::{
    MOCK_HEAD_SHA, MergeMock, MergeResponse, issue_merge_approval, merge_regression_state,
};
use axum::body::to_bytes;
use axum::extract::State;
use base64::Engine;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn test_path(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()))
}

struct TestAuth {
    validator: Arc<identity::JwtValidator>,
    executor_token: String,
}

fn test_auth() -> TestAuth {
    use ring::signature::KeyPair;
    let random = ring::rand::SystemRandom::new();
    let document = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &random,
    )
    .unwrap();
    let key = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        document.as_ref(),
        &random,
    )
    .unwrap();
    let public = key.public_key().as_ref();
    let validator = Arc::new(identity::JwtValidator::from_jwks(
        crate::tests::TEST_ISSUER,
        "forgejo-mcp",
        serde_json::from_value(serde_json::json!({"keys":[{
            "kty":"EC","kid":"shutdown-fixture","alg":"ES256","use":"sig","crv":"P-256",
            "x":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[1..33]),
            "y":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public[33..65])
        }]}))
        .unwrap(),
    ));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("shutdown-fixture".to_string());
    let executor_token = jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss": crate::tests::TEST_ISSUER,
            "sub": "merge-executor",
            "aud": "forgejo-mcp",
            "exp": now + 300,
            "iat": now,
            "scope": "forgejo:pr:merge",
            "preferred_username": "merge-executor"
        }),
        &jsonwebtoken::EncodingKey::from_ec_der(document.as_ref()),
    )
    .unwrap();
    TestAuth {
        validator,
        executor_token,
    }
}

fn read_receipt_status(directory: &Path) -> String {
    let entry = std::fs::read_dir(directory)
        .unwrap()
        .flatten()
        .find(|entry| {
            entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension == "json")
        })
        .expect("operation receipt file");
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap();
    record["status"].as_str().unwrap().to_string()
}

fn operation_lease(operation_id: &str) -> OperationLease {
    OperationLease {
        operation_id: operation_id.to_string(),
        broker_payload_digest: None,
        lease_id: "rq-lease-shutdown".to_string(),
        fence: 3,
        host_id: "shutdown-test-host".to_string(),
        instance_id: "shutdown-test-host@test".to_string(),
    }
}

fn receipt_principal() -> ReceiptPrincipal {
    ReceiptPrincipal {
        issuer: crate::tests::TEST_ISSUER.to_string(),
        subject: "merge-executor".to_string(),
        oauth_client: None,
    }
}

struct RunningServer {
    address: std::net::SocketAddr,
    lifecycle: ServiceLifecycle,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<ShutdownOutcome>>,
}

async fn start_server(state: AppState, drain_timeout: Duration) -> RunningServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let lifecycle = state.lifecycle.clone();
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(serve_gateway(
        listener,
        gateway_router(state, 2_097_152),
        lifecycle.clone(),
        drain_timeout,
        async move {
            let _ = shutdown_rx.await;
        },
    ));
    RunningServer {
        address,
        lifecycle,
        shutdown,
        task,
    }
}

fn merge_request(approval_id: &str) -> serde_json::Value {
    serde_json::json!({
        "operation": "merge_pull_request",
        "target": "Rawholding/example#7",
        "body": format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#),
        "approval_id": approval_id
    })
}

async fn open_merge_request(
    address: std::net::SocketAddr,
    token: &str,
    lease: &OperationLease,
    body: &serde_json::Value,
) -> tokio::net::TcpStream {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let payload = serde_json::to_string(body).unwrap();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nX-Punch-Operation-Lease: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        serde_json::to_string(lease).unwrap(),
        payload.len(),
        payload
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    socket.flush().await.unwrap();
    socket
}

struct Fixture {
    mock: MergeMock,
    state: AppState,
    auth: TestAuth,
    approval_path: PathBuf,
    receipt_dir: PathBuf,
}

impl Fixture {
    fn new(response: MergeResponse, receipt_prefix: &str, approval_prefix: &str) -> Self {
        let mock = MergeMock::spawn(response);
        let approval_path = test_path(approval_prefix).with_extension("jsonl");
        let receipt_dir = test_path(receipt_prefix);
        let mut state = merge_regression_state(&mock, &approval_path);
        state.operation_receipts =
            OperationReceiptStore::new(Some(receipt_dir.clone()), "shutdown-test-gateway").unwrap();
        let auth = test_auth();
        state.validator = auth.validator.clone();
        Self {
            mock,
            state,
            auth,
            approval_path,
            receipt_dir,
        }
    }

    async fn approval(&self, body: &str) -> String {
        issue_merge_approval(self.state.clone(), body).await
    }

    fn body() -> String {
        format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#)
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.receipt_dir);
        let _ = std::fs::remove_file(&self.approval_path);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_merge_work_drains_and_persists_a_terminal_receipt_before_exit() {
    let fixture = Fixture::new(
        MergeResponse::HoldMerge,
        "shutdown-receipts",
        "shutdown-approval",
    );
    let body = Fixture::body();
    let approval_id = fixture.approval(&body).await;
    let lease = operation_lease(&format!("op-detached-{}", Uuid::now_v7()));
    let running = start_server(fixture.state.clone(), Duration::from_secs(10)).await;

    let socket = open_merge_request(
        running.address,
        &fixture.auth.executor_token,
        &lease,
        &merge_request(&approval_id),
    )
    .await;
    assert!(
        tokio::task::block_in_place(|| fixture.mock.wait_for_hold(Duration::from_secs(10))),
        "the upstream merge request never arrived"
    );
    assert_eq!(read_receipt_status(&fixture.receipt_dir), "dispatched");
    drop(socket);
    tokio::time::sleep(Duration::from_millis(100)).await;

    running.shutdown.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(running.lifecycle.is_draining());
    assert!(
        !running.task.is_finished(),
        "the server exited before the detached operation drained"
    );
    assert_eq!(
        fixture.mock.merge_attempts(),
        1,
        "no new dispatch after shutdown"
    );

    fixture.mock.release_hold();
    let outcome = tokio::time::timeout(Duration::from_secs(10), running.task)
        .await
        .expect("graceful shutdown did not finish")
        .expect("server task panicked")
        .expect("server returned an error");
    assert_eq!(outcome, ShutdownOutcome::Drained);
    assert_eq!(
        fixture.state.lifecycle.outstanding(),
        0,
        "drain completed with outstanding work"
    );
    assert_eq!(read_receipt_status(&fixture.receipt_dir), "succeeded");
    assert!(fixture.mock.is_merged());
    fixture.cleanup();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forced_drain_deadline_does_not_promote_or_release_dispatched_work() {
    let fixture = Fixture::new(
        MergeResponse::HoldMerge,
        "shutdown-forced-receipts",
        "shutdown-forced-approval",
    );
    let body = Fixture::body();
    let approval_id = fixture.approval(&body).await;
    let lease = operation_lease(&format!("op-forced-{}", Uuid::now_v7()));
    let running = start_server(fixture.state.clone(), Duration::from_millis(150)).await;

    let socket = open_merge_request(
        running.address,
        &fixture.auth.executor_token,
        &lease,
        &merge_request(&approval_id),
    )
    .await;
    assert!(tokio::task::block_in_place(|| fixture
        .mock
        .wait_for_hold(Duration::from_secs(10))));
    drop(socket);

    running.shutdown.send(()).unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(5), running.task)
        .await
        .expect("forced drain did not return")
        .expect("server task panicked")
        .expect("server returned an error");
    assert_eq!(outcome, ShutdownOutcome::ForcedTimeout);
    assert_eq!(
        read_receipt_status(&fixture.receipt_dir),
        "dispatched",
        "a forced timeout must leave the outcome ambiguous"
    );
    let store =
        OperationReceiptStore::new(Some(fixture.receipt_dir.clone()), "shutdown-test-gateway")
            .unwrap();
    let released = store.release(&lease.operation_id, &receipt_principal());
    assert!(
        matches!(
            released,
            Err(ReceiptError::ReleaseRefused {
                status: ReceiptStatus::Dispatched
            })
        ),
        "dispatched work must refuse release: {released:?}"
    );

    fixture.mock.release_hold();
    tokio::time::sleep(Duration::from_millis(200)).await;
    fixture.cleanup();
}

#[tokio::test]
async fn new_work_is_refused_once_draining_starts_and_health_reports_it() {
    let fixture = Fixture::new(
        MergeResponse::Success,
        "shutdown-gate-receipts",
        "shutdown-gate-approval",
    );
    fixture.state.lifecycle.begin_shutdown();

    let response = mcp_handler(
        State(fixture.state.clone()),
        HeaderMap::new(),
        Json(serde_json::json!({
            "operation": "get_pull_request_operation_receipt",
            "target": "Rawholding/example#7"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("shutting down")
    );

    let Json(health) = super::health(State(fixture.state.clone())).await;
    assert_eq!(health.status, "draining");
    assert_eq!(health.operation_receipts, "configured");
    assert_eq!(health.shutdown_drain_timeout_seconds, 75);
    fixture.cleanup();
}

#[tokio::test]
async fn operation_receipts_remain_optional_for_unrelated_operations() {
    let mut fixture = Fixture::new(
        MergeResponse::Success,
        "shutdown-optional-receipts",
        "shutdown-optional-approval",
    );
    fixture.state.operation_receipts = OperationReceiptStore::default();
    let Json(health) = super::health(State(fixture.state.clone())).await;
    assert_eq!(health.operation_receipts, "disabled");
    assert_eq!(health.status, "ok");
    fixture.cleanup();
}
