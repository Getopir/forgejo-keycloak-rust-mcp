// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exercise the production durable operation receipt path: the in-process MCP
//! executor, the real persistent store and an isolated HTTP upstream.

use super::*;
use crate::tests::{
    MOCK_HEAD_SHA, MergeMock, MergeResponse, TEST_ISSUER, issue_merge_approval,
    merge_regression_state,
};

const RECEIPT_TARGET: &str = "forgejo://pull/Rawholding/example/7";
const RECEIPT_DIGEST: &str = "2b1091c1c2b9d9a3fc19c6d6af0f3a8c3f0b5b1e5b0e3c3c9f7c1d4a6b8e0f2a";

fn lease(operation_id: &str, digest: &str) -> OperationLease {
    OperationLease {
        operation_id: operation_id.to_string(),
        request_digest: digest.to_string(),
        lease_id: "rq-lease-77".to_string(),
        fence: 7,
        host_id: "punch-ceo-agent".to_string(),
        instance_id: "punch-ceo-agent@mcp-governance".to_string(),
    }
}

fn merge_body() -> String {
    format!(r#"{{"head_commit_id":"{MOCK_HEAD_SHA}"}}"#)
}

fn merge_digest(body: &str) -> String {
    operation_receipt::payload_digest(
        &serde_json::from_str::<serde_json::Value>(body).expect("merge body"),
    )
}

fn executor() -> identity::Principal {
    identity::Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: "merge-executor".to_string(),
        oauth_client: Some("merge-test".to_string()),
        scopes: BTreeSet::from(["forgejo:pr:merge".to_string()]),
        preferred_username: Some("merge-executor".to_string()),
    }
}

fn reader() -> identity::Principal {
    identity::Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: "merge-executor".to_string(),
        oauth_client: Some("merge-test".to_string()),
        scopes: BTreeSet::from(["forgejo:pr:read".to_string()]),
        preferred_username: Some("merge-executor".to_string()),
    }
}

fn other_reader() -> identity::Principal {
    identity::Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: "approver-two".to_string(),
        oauth_client: Some("merge-test".to_string()),
        scopes: BTreeSet::from(["forgejo:pr:read".to_string()]),
        preferred_username: Some("approver-two".to_string()),
    }
}

fn request(operation: &str, lease: Option<OperationLease>) -> McpProbeRequest {
    McpProbeRequest {
        operation: operation.to_string(),
        requested_operation: None,
        target: Some("Rawholding/example#7".to_string()),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        commit_id: None,
        body: None,
        approval_id: None,
        operation_lease: lease,
        takeover_reason: None,
        dry_run: false,
        unknown_fields: Default::default(),
    }
}

async fn execute_merge_with_lease(
    state: AppState,
    approval_id: &str,
    body: &str,
    operation_lease: OperationLease,
) -> (StatusCode, serde_json::Value) {
    let mut merge_request = request("merge_pull_request", Some(operation_lease));
    merge_request.body = Some(body.to_string());
    merge_request.approval_id = Some(approval_id.to_string());
    call(state, executor(), merge_request).await
}

async fn call(
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
) -> (StatusCode, serde_json::Value) {
    let response =
        execute_mcp_operation_for_principal(Uuid::now_v7(), state, principal, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    let payload = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
    (status, payload)
}

struct Fixture {
    mock: MergeMock,
    state: AppState,
    approval_path: PathBuf,
    receipt_dir: PathBuf,
}

impl Fixture {
    async fn new(response: MergeResponse) -> Self {
        let approval_path =
            std::env::temp_dir().join(format!("merge-receipt-{}.jsonl", Uuid::now_v7()));
        let receipt_dir =
            std::env::temp_dir().join(format!("merge-receipt-store-{}", Uuid::now_v7()));
        let mock = MergeMock::spawn(response);
        let mut state = merge_regression_state(&mock, &approval_path);
        state.operation_receipts =
            OperationReceiptStore::new(Some(receipt_dir.clone()), "test-gateway").unwrap();
        Self {
            mock,
            state,
            approval_path,
            receipt_dir,
        }
    }

    async fn with_probe(response: MergeResponse) -> Self {
        let approval_path =
            std::env::temp_dir().join(format!("merge-receipt-{}.jsonl", Uuid::now_v7()));
        let receipt_dir =
            std::env::temp_dir().join(format!("merge-receipt-store-{}", Uuid::now_v7()));
        let mock = MergeMock::spawn_with_receipt_probe(response, receipt_dir.clone());
        let mut state = merge_regression_state(&mock, &approval_path);
        state.operation_receipts =
            OperationReceiptStore::new(Some(receipt_dir.clone()), "test-gateway").unwrap();
        Self {
            mock,
            state,
            approval_path,
            receipt_dir,
        }
    }

    fn restarted_state(&self) -> AppState {
        let mut state = merge_regression_state(&self.mock, &self.approval_path);
        state.operation_receipts =
            OperationReceiptStore::new(Some(self.receipt_dir.clone()), "test-gateway").unwrap();
        state
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.receipt_dir);
        let _ = std::fs::remove_file(&self.approval_path);
    }
}

#[tokio::test]
async fn a_completed_merge_returns_a_terminal_receipt_that_survives_a_gateway_restart() {
    let fixture = Fixture::new(MergeResponse::Success).await;
    let body = merge_body();
    let digest = merge_digest(&body);
    let operation_lease = lease("op-restart-1", &digest);
    let approval = issue_merge_approval(fixture.state.clone(), &body).await;
    let (status, payload) = execute_merge_with_lease(
        fixture.state.clone(),
        &approval,
        &body,
        operation_lease.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let receipt = &payload["result"]["operation_receipt"];
    assert_eq!(receipt["status"], "succeeded");
    assert_eq!(receipt["observed_by"], "test-gateway");
    assert!(
        receipt["readback_ref"]
            .as_str()
            .unwrap()
            .contains("merged=true"),
        "{receipt}"
    );

    let (status, payload) = call(
        fixture.restarted_state(),
        reader(),
        request(
            "get_pull_request_operation_receipt",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        payload["result"]["operation_receipt"]["status"],
        "succeeded"
    );
    assert_eq!(payload["result"]["terminal"], true);
    assert_eq!(payload["result"]["reconciled"], false);
}

#[tokio::test]
async fn the_merge_intent_is_persisted_as_dispatched_before_the_upstream_call() {
    let fixture = Fixture::with_probe(MergeResponse::Success).await;
    let body = merge_body();
    let digest = merge_digest(&body);
    let operation_lease = lease("op-before-dispatch", &digest);
    let approval = issue_merge_approval(fixture.state.clone(), &body).await;
    let (status, payload) =
        execute_merge_with_lease(fixture.state.clone(), &approval, &body, operation_lease).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        fixture.mock.observed_receipt_status().as_deref(),
        Some("dispatched")
    );
}

#[tokio::test]
async fn a_dispatched_operation_is_never_dispatched_twice_and_release_is_refused() {
    let fixture = Fixture::new(MergeResponse::Success).await;
    let body = merge_body();
    let digest = merge_digest(&body);
    let operation_lease = lease("op-dispatched", &digest);
    let principal = receipt_principal(&executor());
    fixture
        .state
        .operation_receipts
        .record_intent(
            &operation_lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            &digest,
        )
        .unwrap();
    fixture
        .state
        .operation_receipts
        .claim_dispatch(&operation_lease.operation_id, &principal)
        .unwrap();

    let approval = issue_merge_approval(fixture.state.clone(), &body).await;
    let (status, payload) = execute_merge_with_lease(
        fixture.state.clone(),
        &approval,
        &body,
        operation_lease.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{payload}");
    assert_eq!(fixture.mock.merge_attempts(), 0);

    let (status, payload) = call(
        fixture.restarted_state(),
        executor(),
        request(
            "release_pull_request_operation",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("cannot be released")
    );
}

#[tokio::test]
async fn an_unmerged_readback_stays_non_terminal_and_a_later_merge_reconciles_once() {
    let fixture = Fixture::new(MergeResponse::Success).await;
    let body = merge_body();
    let digest = merge_digest(&body);
    let operation_lease = lease("op-unknown", &digest);
    let principal = receipt_principal(&executor());
    fixture
        .state
        .operation_receipts
        .record_intent(
            &operation_lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            &digest,
        )
        .unwrap();
    fixture
        .state
        .operation_receipts
        .claim_dispatch(&operation_lease.operation_id, &principal)
        .unwrap();

    let (status, payload) = call(
        fixture.restarted_state(),
        reader(),
        request(
            "get_pull_request_operation_receipt",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["result"]["operation_receipt"]["status"], "unknown");
    assert_eq!(payload["result"]["terminal"], false);

    let (status, payload) = call(
        fixture.restarted_state(),
        executor(),
        request(
            "release_pull_request_operation",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{payload}");

    fixture.mock.mark_merged_by_another_party();
    let (status, payload) = call(
        fixture.restarted_state(),
        reader(),
        request(
            "get_pull_request_operation_receipt",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        payload["result"]["operation_receipt"]["status"],
        "succeeded"
    );
    assert_eq!(payload["result"]["reconciled"], true);
    assert_eq!(payload["result"]["terminal"], true);

    let (status, payload) = call(
        fixture.restarted_state(),
        reader(),
        request("get_pull_request_operation_receipt", Some(operation_lease)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        payload["result"]["operation_receipt"]["status"],
        "succeeded"
    );
    assert_eq!(payload["result"]["reconciled"], false);
}

#[tokio::test]
async fn the_receipt_is_bound_to_the_principal_target_digest_lease_and_fence() {
    let fixture = Fixture::new(MergeResponse::Success).await;
    let body = merge_body();
    let digest = merge_digest(&body);
    let operation_lease = lease("op-binding", &digest);
    let approval = issue_merge_approval(fixture.state.clone(), &body).await;
    let (status, payload) = execute_merge_with_lease(
        fixture.state.clone(),
        &approval,
        &body,
        operation_lease.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");

    // A different authenticated principal cannot learn that the operation exists.
    let (status, payload) = call(
        fixture.restarted_state(),
        other_reader(),
        request(
            "get_pull_request_operation_receipt",
            Some(operation_lease.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{payload}");

    for mutated in [
        OperationLease {
            fence: operation_lease.fence + 1,
            ..operation_lease.clone()
        },
        OperationLease {
            host_id: "another-host".to_string(),
            ..operation_lease.clone()
        },
        OperationLease {
            instance_id: "another-instance".to_string(),
            ..operation_lease.clone()
        },
        OperationLease {
            lease_id: "another-lease".to_string(),
            ..operation_lease.clone()
        },
        OperationLease {
            request_digest: "0".repeat(64),
            ..operation_lease.clone()
        },
    ] {
        let (status, payload) = call(
            fixture.restarted_state(),
            reader(),
            request("get_pull_request_operation_receipt", Some(mutated.clone())),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{mutated:?}: {payload}");
    }
}

#[tokio::test]
async fn a_receipt_bearing_merge_fails_closed_without_a_configured_store() {
    let approval_path =
        std::env::temp_dir().join(format!("merge-receipt-{}.jsonl", Uuid::now_v7()));
    let mock = MergeMock::spawn(MergeResponse::Success);
    let state = merge_regression_state(&mock, &approval_path);
    let body = merge_body();
    let operation_lease = lease("op-no-store", &merge_digest(&body));
    let approval = issue_merge_approval(state.clone(), &body).await;
    let (status, payload) =
        execute_merge_with_lease(state, &approval, &body, operation_lease).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{payload}");
    assert_eq!(mock.merge_attempts(), 0);
    let _ = std::fs::remove_file(&approval_path);
}

struct StoreFixture(PathBuf);

impl StoreFixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("operation-receipts-{}", Uuid::now_v7())))
    }

    fn store(&self, observer: &str) -> OperationReceiptStore {
        OperationReceiptStore::new(Some(self.0.clone()), observer).unwrap()
    }
}

impl Drop for StoreFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store_principal() -> ReceiptPrincipal {
    ReceiptPrincipal {
        issuer: TEST_ISSUER.to_string(),
        subject: "merge-executor".to_string(),
        oauth_client: Some("merge-test".to_string()),
    }
}

fn readback(merged: bool) -> ReceiptReadback {
    ReceiptReadback {
        resource: RECEIPT_TARGET.to_string(),
        merged,
        state: Some(if merged { "closed" } else { "open" }.to_string()),
        head_sha: Some(MOCK_HEAD_SHA.to_string()),
        merge_commit_sha: merged.then(|| "b".repeat(40)),
        readback_ref: format!("{RECEIPT_TARGET}?merged={merged}"),
    }
}

#[test]
fn a_recorded_intent_survives_a_new_store_instance_and_releases_only_before_dispatch() {
    let fixture = StoreFixture::new();
    let store = fixture.store("gateway-a");
    let lease = lease("store-op-1", RECEIPT_DIGEST);
    let principal = store_principal();
    let recorded = store
        .record_intent(
            &lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            RECEIPT_DIGEST,
        )
        .unwrap();
    assert_eq!(recorded.status, ReceiptStatus::Recorded);
    assert_eq!(recorded.observed_by, "gateway-a");

    let restarted = fixture.store("gateway-b");
    assert_eq!(
        restarted
            .get_bound(&lease, &principal, "merge_pull_request", RECEIPT_TARGET)
            .unwrap()
            .status,
        ReceiptStatus::Recorded
    );
    let cancelled = restarted.release(&lease.operation_id, &principal).unwrap();
    assert_eq!(cancelled.status, ReceiptStatus::Cancelled);
    assert!(matches!(
        restarted.claim_dispatch(&lease.operation_id, &principal),
        Err(ReceiptError::Binding(_))
    ));
    // A repeated release is idempotent and never dispatches.
    assert_eq!(
        restarted
            .release(&lease.operation_id, &principal)
            .unwrap()
            .status,
        ReceiptStatus::Cancelled
    );
}

#[test]
fn a_dispatched_operation_requires_terminal_readback_and_never_releases_early() {
    let fixture = StoreFixture::new();
    let store = fixture.store("gateway-a");
    let lease = lease("store-op-2", RECEIPT_DIGEST);
    let principal = store_principal();
    store
        .record_intent(
            &lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            RECEIPT_DIGEST,
        )
        .unwrap();
    store
        .claim_dispatch(&lease.operation_id, &principal)
        .unwrap();
    assert!(matches!(
        store.release(&lease.operation_id, &principal),
        Err(ReceiptError::ReleaseRefused {
            status: ReceiptStatus::Dispatched
        })
    ));
    assert!(matches!(
        store.record_success(&lease.operation_id, &principal, readback(false)),
        Err(ReceiptError::Invalid(_))
    ));
    let unknown = store
        .record_unknown(
            &lease.operation_id,
            &principal,
            Some(readback(false)),
            "readback shows no merge",
        )
        .unwrap();
    assert_eq!(unknown.status, ReceiptStatus::Unknown);
    assert!(!unknown.status.is_terminal());
    assert!(matches!(
        store.release(&lease.operation_id, &principal),
        Err(ReceiptError::ReleaseRefused {
            status: ReceiptStatus::Unknown
        })
    ));
    let succeeded = store
        .record_success(&lease.operation_id, &principal, readback(true))
        .unwrap();
    assert_eq!(succeeded.status, ReceiptStatus::Succeeded);
    assert!(succeeded.status.is_terminal());
    // A repeated terminal observation returns the same record.
    assert_eq!(
        store
            .record_success(&lease.operation_id, &principal, readback(true))
            .unwrap()
            .revision,
        succeeded.revision + 1
    );
}

#[test]
fn a_changed_binding_is_refused_as_a_replay_and_cannot_dispatch_or_release() {
    let fixture = StoreFixture::new();
    let store = fixture.store("gateway-a");
    let lease = lease("store-op-3", RECEIPT_DIGEST);
    let principal = store_principal();
    store
        .record_intent(
            &lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            RECEIPT_DIGEST,
        )
        .unwrap();
    for mutated in [
        OperationLease {
            fence: lease.fence + 1,
            ..lease.clone()
        },
        OperationLease {
            host_id: "another-host".to_string(),
            ..lease.clone()
        },
        OperationLease {
            lease_id: "another-lease".to_string(),
            ..lease.clone()
        },
        OperationLease {
            request_digest: "0".repeat(64),
            ..lease.clone()
        },
    ] {
        assert!(matches!(
            store.record_intent(
                &mutated,
                &principal,
                "merge_pull_request",
                RECEIPT_TARGET,
                &mutated.request_digest,
            ),
            Err(ReceiptError::Binding(_))
        ));
        assert!(matches!(
            store.get_bound(&mutated, &principal, "merge_pull_request", RECEIPT_TARGET),
            Err(ReceiptError::Binding(_))
        ));
    }
    let other = ReceiptPrincipal {
        subject: "approver-two".to_string(),
        ..principal.clone()
    };
    assert!(matches!(
        store.get_bound(&lease, &other, "merge_pull_request", RECEIPT_TARGET),
        Err(ReceiptError::ForeignPrincipal)
    ));
}

#[test]
fn a_corrupt_record_fails_closed() {
    let fixture = StoreFixture::new();
    let store = fixture.store("gateway-a");
    let lease = lease("store-op-4", RECEIPT_DIGEST);
    let principal = store_principal();
    store
        .record_intent(
            &lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            RECEIPT_DIGEST,
        )
        .unwrap();
    let entry = std::fs::read_dir(&fixture.0)
        .unwrap()
        .flatten()
        .find(|entry| {
            entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension == "json")
        })
        .unwrap();
    std::fs::write(entry.path(), b"not a receipt").unwrap();
    assert!(matches!(
        store.get_bound(&lease, &principal, "merge_pull_request", RECEIPT_TARGET),
        Err(ReceiptError::Storage(_))
    ));
}

#[test]
fn the_request_digest_is_independent_of_json_key_order_and_whitespace() {
    let first: serde_json::Value =
        serde_json::from_str(r#"{"b":2,"a":{"y":true,"x":[1,"z"]}}"#).unwrap();
    let second: serde_json::Value =
        serde_json::from_str(r#"{ "a": { "x": [1, "z"], "y": true }, "b": 2 }"#).unwrap();
    assert_eq!(
        operation_receipt::payload_digest(&first),
        operation_receipt::payload_digest(&second)
    );
    assert_eq!(
        operation_receipt::canonical_json(&first),
        r#"{"a":{"x":[1,"z"],"y":true},"b":2}"#
    );
}

#[test]
#[ignore = "invoked by the abrupt-process-exit receipt test"]
fn interrupted_receipt_helper() {
    let directory = std::env::var("FORGEJO_RECEIPT_TEST_DIR").unwrap();
    let operation_id = std::env::var("FORGEJO_RECEIPT_TEST_OPERATION").unwrap();
    let store =
        OperationReceiptStore::new(Some(std::path::PathBuf::from(&directory)), "helper-gateway")
            .unwrap();
    let operation_lease = lease(&operation_id, RECEIPT_DIGEST);
    let principal = store_principal();
    store
        .record_intent(
            &operation_lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
            RECEIPT_DIGEST,
        )
        .unwrap();
    store
        .claim_dispatch(&operation_lease.operation_id, &principal)
        .unwrap();
    // Model the caller or gateway process disappearing after the durable
    // dispatch record and before any terminal observation.
    std::process::exit(0);
}

#[test]
fn a_process_terminating_after_dispatch_leaves_a_reconcilable_non_terminal_receipt() {
    let fixture = StoreFixture::new();
    let operation_id = format!("op-process-{}", Uuid::now_v7());
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "operation_receipt_tests::interrupted_receipt_helper",
        ])
        .env("FORGEJO_RECEIPT_TEST_DIR", &fixture.0)
        .env("FORGEJO_RECEIPT_TEST_OPERATION", &operation_id)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );

    let store = fixture.store("restarted-gateway");
    let operation_lease = lease(&operation_id, RECEIPT_DIGEST);
    let principal = store_principal();
    let record = store
        .get_bound(
            &operation_lease,
            &principal,
            "merge_pull_request",
            RECEIPT_TARGET,
        )
        .unwrap();
    assert_eq!(record.status, ReceiptStatus::Dispatched);
    assert!(!record.status.is_terminal());
    assert!(matches!(
        store.release(&operation_id, &principal),
        Err(ReceiptError::ReleaseRefused {
            status: ReceiptStatus::Dispatched
        })
    ));
    let unknown = store
        .record_unknown(
            &operation_id,
            &principal,
            Some(readback(false)),
            "readback after restart shows no merge",
        )
        .unwrap();
    assert_eq!(unknown.status, ReceiptStatus::Unknown);
    let succeeded = store
        .record_success(&operation_id, &principal, readback(true))
        .unwrap();
    assert_eq!(succeeded.status, ReceiptStatus::Succeeded);
    assert!(succeeded.status.is_terminal());
}

#[tokio::test]
async fn operation_lease_is_rejected_on_unrelated_operations() {
    let fixture = Fixture::new(MergeResponse::Success).await;
    let mut request = request(
        "get_branch_status",
        Some(lease("op-unrelated", RECEIPT_DIGEST)),
    );
    request.target = Some("Rawholding/example@main".to_string());
    let (status, payload) = call(fixture.state.clone(), reader(), request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("operation_lease is only accepted")
    );
}
