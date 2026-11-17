// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exercise admission through the production MCP executor and an isolated HTTP upstream.

use super::*;
use crate::tests::{RecordingForgejoBoundary, TEST_ISSUER, TEST_SUBJECT, review_test_state};
use axum::extract::Query;
use serde_json::{Value, json};
use std::sync::Mutex;
use tokio::sync::Notify;

#[derive(Default)]
struct Upstream {
    open: usize,
    posts: usize,
    patches: usize,
    pages: Vec<usize>,
    reject: Option<u16>,
    invalid_page: bool,
    sparse_page: bool,
    repeated_page: bool,
    wrong_total: bool,
    changing_total: bool,
    deny_read: bool,
    commit_started: Option<Arc<Notify>>,
    response_gate: Option<Arc<Notify>>,
    fail_readback: bool,
    existing_open: bool,
    existing_title: String,
    existing_draft: bool,
    existing_reads: usize,
    fail_existing_read_at: Option<usize>,
}

struct Fixture {
    upstream: Arc<Mutex<Upstream>>,
    state: AppState,
    directory: PathBuf,
    server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new(open: usize) -> Self {
        let upstream = Arc::new(Mutex::new(Upstream {
            open,
            ..Default::default()
        }));
        let app = Router::new()
            .route("/api/v1/repos/{owner}/{repo}/pulls", get(list).post(create))
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}",
                get(existing).patch(update),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/commits",
                get(readback),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/files",
                get(readback),
            )
            .with_state(upstream.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut state = review_test_state(&RecordingForgejoBoundary::bind());
        state.forgejo = Some(
            ForgejoClient::with_timeouts(&url, Duration::from_secs(2), Duration::from_secs(5))
                .unwrap(),
        );
        let directory =
            std::env::temp_dir().join(format!("forgejo-queue-executor-{}", Uuid::now_v7()));
        state.pr_queue =
            PrQueueStore::new(Some(directory.clone()), &["owner/repo=5".into()]).unwrap();
        Self {
            upstream,
            state,
            directory,
            server,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn list(
    State(state): State<Arc<Mutex<Upstream>>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let mut upstream = state.lock().unwrap();
    if upstream.deny_read {
        return StatusCode::FORBIDDEN.into_response();
    }
    let page: usize = query["page"].parse().unwrap();
    assert_eq!(query["state"], "open");
    upstream.pages.push(page);
    if upstream.invalid_page {
        return Json(json!({"unexpected":"not a page"})).into_response();
    }
    if upstream.sparse_page {
        return Json(json!([{"title":"missing number and state"}])).into_response();
    }
    let start = if upstream.repeated_page {
        0
    } else {
        (page - 1) * 2
    };
    let pulls: Vec<_> = (start..(start + 2).min(upstream.open))
        .map(|index| json!({"number":index+1,"state":"open","draft":index%2==0}))
        .collect();
    let total = if upstream.wrong_total || (upstream.changing_total && page > 1) {
        upstream.open + 1
    } else {
        upstream.open
    };
    ([("x-total-count", total.to_string())], Json(pulls)).into_response()
}

async fn create(State(state): State<Arc<Mutex<Upstream>>>, Json(_body): Json<Value>) -> Response {
    let (number, signal, gate) = {
        let mut upstream = state.lock().unwrap();
        upstream.posts += 1;
        if let Some(status) = upstream.reject {
            return StatusCode::from_u16(status).unwrap().into_response();
        }
        upstream.open += 1;
        (
            upstream.open,
            upstream.commit_started.clone(),
            upstream.response_gate.clone(),
        )
    };
    if let Some(signal) = signal {
        signal.notify_one();
    }
    if let Some(gate) = gate {
        gate.notified().await;
    }
    (
        StatusCode::CREATED,
        Json(json!({"number":number,"state":"open","title":"candidate","html_url":"https://forgejo.example/owner/repo/pulls/5"})),
    )
        .into_response()
}

async fn existing(State(state): State<Arc<Mutex<Upstream>>>) -> Response {
    let mut upstream = state.lock().unwrap();
    upstream.existing_reads += 1;
    if upstream.fail_existing_read_at == Some(upstream.existing_reads) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let title = if upstream.existing_title.is_empty() {
        "existing".to_string()
    } else {
        upstream.existing_title.clone()
    };
    Json(json!({
        "number":42,
        "state":if upstream.existing_open {"open"} else {"closed"},
        "title":title,
        "draft":upstream.existing_draft,
        "html_url":"https://forgejo.example/owner/repo/pulls/42"
    }))
    .into_response()
}

async fn update(State(state): State<Arc<Mutex<Upstream>>>) -> Json<Value> {
    let mut upstream = state.lock().unwrap();
    upstream.patches += 1;
    if !upstream.existing_open {
        upstream.open += 1;
        upstream.existing_open = true;
    }
    Json(
        json!({"number":42,"state":"open","title":"existing","html_url":"https://forgejo.example/owner/repo/pulls/42"}),
    )
}

async fn readback(State(state): State<Arc<Mutex<Upstream>>>) -> Response {
    if state.lock().unwrap().fail_readback {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(json!([{}])).into_response()
}

fn request(operation: &str, dry_run: bool) -> McpProbeRequest {
    let payload = if operation == "create_pull_request" {
        json!({"head":"feature","base":"main","title":"candidate","draft":true})
    } else {
        json!({"state":"open"})
    };
    mcp_operation_from_tool_call(serde_json::from_value::<ToolsCallParams>(json!({
        "name":operation,"arguments": {
            "target":if operation == "create_pull_request" {"owner/repo"} else {"owner/repo#42"},
            "body":payload.to_string(),"dry_run":dry_run
        }
    })).unwrap()).unwrap()
}

fn update_request(payload: Value) -> McpProbeRequest {
    mcp_operation_from_tool_call(
        serde_json::from_value::<ToolsCallParams>(json!({
            "name":"update_pull_request","arguments": {
                "target":"owner/repo#42",
                "body":payload.to_string()
            }
        }))
        .unwrap(),
    )
    .unwrap()
}

async fn execute(
    state: AppState,
    operation: &str,
    dry_run: bool,
    scope: &str,
) -> (StatusCode, Value) {
    execute_request(state, request(operation, dry_run), scope).await
}

async fn execute_request(
    state: AppState,
    request: McpProbeRequest,
    scope: &str,
) -> (StatusCode, Value) {
    let response = execute_mcp_operation_for_principal(
        Uuid::now_v7(),
        state,
        identity::Principal {
            issuer: TEST_ISSUER.into(),
            subject: TEST_SUBJECT.into(),
            oauth_client: None,
            preferred_username: None,
            scopes: BTreeSet::from([scope.into()]),
        },
        request,
    )
    .await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn competing_clients_cannot_both_take_the_fifth_slot() {
    let fixture = Fixture::new(4).await;
    let mut second = fixture.state.clone();
    // Separate store objects, not a shared process-local mutex.
    second.pr_queue =
        PrQueueStore::new(Some(fixture.directory.clone()), &["OWNER/REPO=5".into()]).unwrap();
    let (first, second) = tokio::join!(
        execute(
            fixture.state.clone(),
            "create_pull_request",
            false,
            "forgejo:pr:write"
        ),
        execute(second, "create_pull_request", false, "forgejo:pr:write")
    );
    let statuses = [first.0, second.0];
    assert!(statuses.contains(&StatusCode::OK), "{first:?} {second:?}");
    assert!(statuses.contains(&StatusCode::CONFLICT));
    let receipt = if first.0 == StatusCode::OK {
        first.1
    } else {
        second.1
    };
    assert_eq!(receipt["result"]["queue_admission"]["open_before"], 4);
    assert_eq!(receipt["result"]["queue_admission"]["limit"], 5);
    assert_eq!(fixture.upstream.lock().unwrap().posts, 1);
    assert_eq!(fixture.upstream.lock().unwrap().open, 5);
    let retry = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(retry.0, StatusCode::CONFLICT);
    assert_eq!(fixture.upstream.lock().unwrap().posts, 1);
    assert_eq!(
        fixture.upstream.lock().unwrap().pages,
        vec![1, 2, 3, 1, 2, 3, 4]
    );
}

#[tokio::test]
async fn dry_run_is_not_a_reservation_and_scopes_still_gate_execution() {
    let fixture = Fixture::new(4).await;
    let preview = execute(
        fixture.state.clone(),
        "create_pull_request",
        true,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(preview.0, StatusCode::OK);
    assert_eq!(preview.1["result"]["queue_admission"]["reserved"], false);
    assert_eq!(
        preview.1["result"]["queue_admission"]["capacity_checked"],
        false
    );
    assert_eq!(
        preview.1["result"]["queue_admission"]["configured_limit"],
        5
    );
    let denied = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:repo:read",
    )
    .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    assert!(fixture.upstream.lock().unwrap().pages.is_empty());
    assert_eq!(fixture.upstream.lock().unwrap().posts, 0);
}

#[tokio::test]
async fn reopen_requires_capacity_but_updating_an_open_pr_does_not_take_another_slot() {
    let fixture = Fixture::new(5).await;
    let denied = execute(
        fixture.state.clone(),
        "update_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(denied.0, StatusCode::CONFLICT);
    assert_eq!(fixture.upstream.lock().unwrap().patches, 0);
    fixture.upstream.lock().unwrap().existing_open = true;
    let allowed = execute(
        fixture.state.clone(),
        "update_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(allowed.0, StatusCode::OK, "{allowed:?}");
    assert_eq!(fixture.upstream.lock().unwrap().open, 5);
    fixture.upstream.lock().unwrap().existing_open = false;
    fixture.upstream.lock().unwrap().open = 4;
    let allowed = execute(
        fixture.state.clone(),
        "update_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(allowed.0, StatusCode::OK, "{allowed:?}");
    assert_eq!(fixture.upstream.lock().unwrap().open, 5);
}

#[tokio::test]
async fn malformed_sparse_repeated_or_incomplete_pages_never_reach_post() {
    for mode in 0..5 {
        let fixture = Fixture::new(4).await;
        {
            let mut upstream = fixture.upstream.lock().unwrap();
            upstream.invalid_page = mode == 0;
            upstream.sparse_page = mode == 1;
            upstream.repeated_page = mode == 2;
            upstream.wrong_total = mode == 3;
            upstream.deny_read = mode == 4;
        }
        let result = execute(
            fixture.state.clone(),
            "create_pull_request",
            false,
            "forgejo:pr:write",
        )
        .await;
        assert_eq!(result.0, StatusCode::BAD_GATEWAY, "mode {mode}: {result:?}");
        assert_eq!(fixture.upstream.lock().unwrap().posts, 0);
    }
}

#[tokio::test]
async fn changing_totals_stop_enumeration_before_any_mutation() {
    let fixture = Fixture::new(4).await;
    fixture.upstream.lock().unwrap().changing_total = true;
    let result = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(result.0, StatusCode::BAD_GATEWAY, "{result:?}");
    assert!(
        result
            .1
            .to_string()
            .contains("PR queue changed during enumeration")
    );
    let upstream = fixture.upstream.lock().unwrap();
    assert_eq!(upstream.pages, vec![1, 2]);
    assert_eq!(upstream.posts, 0);
}

#[tokio::test]
async fn definitive_rejection_releases_its_slot_but_failed_success_readback_does_not() {
    let fixture = Fixture::new(4).await;
    fixture.upstream.lock().unwrap().reject = Some(422);
    let rejected = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(rejected.0, StatusCode::UNPROCESSABLE_ENTITY);
    fixture.upstream.lock().unwrap().reject = None;
    fixture.upstream.lock().unwrap().fail_readback = true;
    let ambiguous = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(ambiguous.0, StatusCode::BAD_GATEWAY);
    let retry = execute(
        fixture.state.clone(),
        "create_pull_request",
        false,
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(retry.0, StatusCode::CONFLICT);
    assert_eq!(fixture.upstream.lock().unwrap().posts, 2);
    assert!(retry.1.to_string().contains("unresolved=1"));
}

#[tokio::test]
async fn draft_prefix_refusal_releases_the_reopen_reservation() {
    let fixture = Fixture::new(0).await;
    let mut state = fixture.state.clone();
    state.pr_queue =
        PrQueueStore::new(Some(fixture.directory.clone()), &["owner/repo=1".into()]).unwrap();
    {
        let mut upstream = fixture.upstream.lock().unwrap();
        upstream.existing_open = false;
        upstream.existing_draft = true;
        upstream.existing_title = "Draft: existing".into();
    }
    let failed = execute_request(
        state.clone(),
        update_request(json!({"state":"open","draft":false})),
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(failed.0, StatusCode::UNPROCESSABLE_ENTITY, "{failed:?}");
    assert_eq!(fixture.upstream.lock().unwrap().patches, 0);

    fixture.upstream.lock().unwrap().existing_title = "WIP: existing".into();
    let retry = execute_request(
        state,
        update_request(json!({"state":"open","draft":false})),
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(retry.0, StatusCode::OK, "{retry:?}");
    assert_eq!(fixture.upstream.lock().unwrap().patches, 1);
}

#[tokio::test]
async fn draft_pre_read_rejection_releases_the_reopen_reservation() {
    let fixture = Fixture::new(0).await;
    let mut state = fixture.state.clone();
    state.pr_queue =
        PrQueueStore::new(Some(fixture.directory.clone()), &["owner/repo=1".into()]).unwrap();
    {
        let mut upstream = fixture.upstream.lock().unwrap();
        upstream.existing_open = false;
        upstream.fail_existing_read_at = Some(2);
    }
    let failed = execute_request(
        state.clone(),
        update_request(json!({"state":"open","draft":false})),
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(failed.0, StatusCode::NOT_FOUND, "{failed:?}");
    assert_eq!(fixture.upstream.lock().unwrap().patches, 0);

    fixture.upstream.lock().unwrap().fail_existing_read_at = None;
    let retry = execute_request(
        state,
        update_request(json!({"state":"open","draft":false})),
        "forgejo:pr:write",
    )
    .await;
    assert_eq!(retry.0, StatusCode::OK, "{retry:?}");
    assert_eq!(fixture.upstream.lock().unwrap().patches, 1);
}

#[tokio::test]
async fn mutation_timeout_retains_its_slot_after_gateway_restart() {
    let fixture = Fixture::new(4).await;
    let started = Arc::new(Notify::new());
    let response_gate = Arc::new(Notify::new());
    fixture.upstream.lock().unwrap().commit_started = Some(started.clone());
    fixture.upstream.lock().unwrap().response_gate = Some(response_gate.clone());
    let state = fixture.state.clone();
    let mut caller = tokio::spawn(async move {
        execute(state, "create_pull_request", false, "forgejo:pr:write").await
    });
    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .unwrap();
    // The production client's five-second request deadline must finish this call.
    let result = tokio::time::timeout(Duration::from_secs(10), &mut caller).await;
    response_gate.notify_one();
    let timed_out = match result {
        Ok(result) => result.unwrap(),
        Err(error) => {
            caller.abort();
            let _ = caller.await;
            panic!("mutation exceeded its outer test deadline: {error}");
        }
    };
    assert_eq!(timed_out.0, StatusCode::BAD_GATEWAY, "{timed_out:?}");
    let mut restarted = fixture.state.clone();
    restarted.pr_queue =
        PrQueueStore::new(Some(fixture.directory.clone()), &["owner/repo=5".into()]).unwrap();
    let retry = execute(restarted, "create_pull_request", false, "forgejo:pr:write").await;
    assert_eq!(retry.0, StatusCode::CONFLICT);
    assert!(retry.1.to_string().contains("unresolved=1"));
    assert_eq!(fixture.upstream.lock().unwrap().posts, 1);
}

#[tokio::test]
async fn cancellation_and_gateway_restart_do_not_release_a_possible_upstream_creation() {
    let fixture = Fixture::new(4).await;
    let started = Arc::new(Notify::new());
    let response_gate = Arc::new(Notify::new());
    fixture.upstream.lock().unwrap().commit_started = Some(started.clone());
    fixture.upstream.lock().unwrap().response_gate = Some(response_gate.clone());
    let state = fixture.state.clone();
    let caller = tokio::spawn(async move {
        execute(state, "create_pull_request", false, "forgejo:pr:write").await
    });
    tokio::time::timeout(Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    response_gate.notify_one();
    let mut restarted = fixture.state.clone();
    restarted.pr_queue =
        PrQueueStore::new(Some(fixture.directory.clone()), &["owner/repo=5".into()]).unwrap();
    let result = execute(restarted, "create_pull_request", false, "forgejo:pr:write").await;
    assert_eq!(result.0, StatusCode::CONFLICT);
    assert!(result.1.to_string().contains("unresolved=1"));
    assert_eq!(fixture.upstream.lock().unwrap().posts, 1);
}
