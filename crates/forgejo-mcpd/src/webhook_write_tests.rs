// SPDX-License-Identifier: AGPL-3.0-or-later

// End-to-end tests for the reviewed webhook write surface.

use crate::webhook_write::WebhookWriteConfig;

const WEBHOOK_SECRET_VALUE: &str = "hook-secret-value";
const WEBHOOK_HEADER_VALUE: &str = "Bearer stored-authorization-header";

#[derive(Debug, Clone)]
struct Captured {
    line: String,
    body: String,
}

struct WebhookHarness {
    state: AppState,
    captured: Arc<Mutex<Vec<Captured>>>,
    join: Option<std::thread::JoinHandle<()>>,
    audit_path: std::path::PathBuf,
}

impl WebhookHarness {
    fn with_allowlist(allowlist: &[&str]) -> Self {
        Self::build(
            allowlist,
            Vec::new(),
            3,
            60,
            WebhookWriteConfig::new(
                &allowlist.iter().map(|entry| entry.to_string()).collect::<Vec<_>>(),
                None,
                3,
                60,
            )
            .unwrap(),
        )
    }

    fn build_with_responses(
        allowlist: &[&str],
        responses: Vec<(u16, String)>,
        test_limit_requests: u32,
    ) -> Self {
        let config = WebhookWriteConfig::new(
            &allowlist.iter().map(|entry| entry.to_string()).collect::<Vec<_>>(),
            None,
            test_limit_requests,
            60,
        )
        .unwrap();
        Self::build(allowlist, responses, test_limit_requests, 60, config)
    }

    fn build(
        _allowlist: &[&str],
        responses: Vec<(u16, String)>,
        _test_limit_requests: u32,
        _window: u64,
        config: WebhookWriteConfig,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink_captured = Arc::clone(&captured);
        let join = std::thread::spawn(move || {
            for (status, body) in responses {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "missing upstream webhook request"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("webhook fixture accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut length = 0usize;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header == "\r\n" || header.is_empty() {
                        break;
                    }
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body_bytes = vec![0u8; length];
                reader.read_exact(&mut body_bytes).unwrap();
                let captured_body = String::from_utf8(body_bytes).unwrap_or_default();
                sink_captured.lock().unwrap().push(Captured {
                    line: line.trim().to_string(),
                    body: captured_body,
                });
                write!(
                    stream,
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let boundary = RecordingForgejoBoundary::bind();
        let mut state = review_test_state(&boundary);
        state.forgejo = Some(
            ForgejoClient::with_timeouts(url, Duration::from_secs(2), Duration::from_secs(2))
                .unwrap(),
        );
        state.webhook_write = config;
        let approval_path =
            std::env::temp_dir().join(format!("webhook-approval-{}.jsonl", Uuid::now_v7()));
        state.approval_store = Some(ApprovalStore::new(approval_path, 60));
        let audit_path =
            std::env::temp_dir().join(format!("webhook-audit-{}.jsonl", Uuid::now_v7()));
        let sink = audit::JsonlAuditSink::open(&audit_path).unwrap();
        state.action_audit_recorder = Arc::new(move |event| sink.record(event).unwrap());
        Self {
            state,
            captured,
            join: Some(join),
            audit_path,
        }
    }

    async fn call(
        mut self,
        principal: Principal,
        request: McpProbeRequest,
    ) -> (
        StatusCode,
        serde_json::Value,
        Vec<Captured>,
        Vec<audit::AuditEvent>,
        String,
    ) {
        let response =
            execute_mcp_operation_for_principal(Uuid::now_v7(), self.state.clone(), principal, request)
                .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
        let captured = std::mem::take(&mut *self.captured.lock().unwrap());
        let audit_text = std::fs::read_to_string(&self.audit_path).unwrap_or_default();
        let events = audit_text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let _ = std::fs::remove_file(&self.audit_path);
        let payload = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, payload, captured, events, audit_text)
    }
}

fn executor() -> Principal {
    Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: TEST_SUBJECT.to_string(),
        oauth_client: Some("webhook-test".to_string()),
        scopes: BTreeSet::from([policy::WEBHOOK_WRITE_SCOPE.to_string()]),
        preferred_username: Some("review-agent".to_string()),
    }
}

fn approver_principal() -> Principal {
    Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: "approver-two".to_string(),
        oauth_client: Some("webhook-approval".to_string()),
        scopes: BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]),
        preferred_username: Some("approver-two".to_string()),
    }
}

fn webhook_request(
    operation: &str,
    target: &str,
    body: serde_json::Value,
) -> McpProbeRequest {
    McpProbeRequest {
        operation: operation.to_string(),
        requested_operation: None,
        target: Some(target.to_string()),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        commit_id: None,
        body: Some(body.to_string()),
        approval_id: None,
        operation_lease: None,
        call_path: CallPath::Direct,
        takeover_reason: None,
        dry_run: false,
        unknown_fields: Default::default(),
    }
}

fn approve(state: &AppState, request: &McpProbeRequest) -> String {
    let approver = approver_principal();
    let mapping = state
        .principal_mapper
        .as_ref()
        .unwrap()
        .resolve(&approver)
        .unwrap()
        .clone();
    state
        .approval_store
        .as_ref()
        .unwrap()
        .create(&request.operation, request, &approver, &mapping)
        .unwrap()
        .approval_id
        .to_string()
}

fn approved(state: &AppState, mut request: McpProbeRequest) -> McpProbeRequest {
    let approval_id = approve(state, &request);
    request.approval_id = Some(approval_id);
    request
}

fn hook_document() -> String {
    serde_json::json!({
        "id": 17,
        "type": "forgejo",
        "url": "https://hooks.example.net/forgejo",
        "content_type": "json",
        "events": ["push"],
        "active": true,
        "branch_filter": "",
        "config": {
            "url": "https://hooks.example.net/forgejo",
            "content_type": "json",
            "secret": WEBHOOK_SECRET_VALUE
        },
        "authorization_header": WEBHOOK_HEADER_VALUE,
        "metadata": {"unknown": "metadata-value"},
        "created_at": "2026-11-22T00:00:00Z",
        "updated_at": "2026-11-22T00:00:00Z"
    })
    .to_string()
}

fn hook_document_with_branch_filter(branch_filter: &str) -> String {
    let mut hook: serde_json::Value = serde_json::from_str(&hook_document()).unwrap();
    hook["branch_filter"] = serde_json::Value::String(branch_filter.to_string());
    hook.to_string()
}

fn visible_forbidden_values() -> [&'static str; 4] {
    [
        WEBHOOK_SECRET_VALUE,
        WEBHOOK_HEADER_VALUE,
        "metadata-value",
        "\"secret\"",
    ]
}

fn assert_no_secret_leak(
    payload: &serde_json::Value,
    audit_text: &str,
    forbidden: &[&str],
) {
    let response = payload.to_string();
    for value in forbidden {
        assert!(
            !response.contains(value),
            "{value:?} leaked into the MCP response"
        );
        assert!(
            !audit_text.contains(value),
            "{value:?} leaked into the audit record"
        );
    }
}

#[test]
fn webhook_write_tools_require_the_dedicated_scope() {
    let tools = mcp_tool_descriptors(
        &OperationRegistry::current(),
        &BTreeSet::from([policy::WEBHOOK_READ_SCOPE.to_string()]),
    );
    for name in [
        "create_webhook",
        "update_webhook",
        "delete_webhook",
        "test_webhook",
    ] {
        assert!(
            !tools.iter().any(|tool| tool["name"] == name),
            "{name} must stay hidden without the write scope"
        );
    }
    let write_tools = mcp_tool_descriptors(
        &OperationRegistry::current(),
        &BTreeSet::from([policy::WEBHOOK_WRITE_SCOPE.to_string()]),
    );
    for name in [
        "create_webhook",
        "update_webhook",
        "delete_webhook",
        "test_webhook",
    ] {
        let tool = write_tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("{name} must be listed with the write scope"));
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert_eq!(tool["inputSchema"]["required"][0], "target");
        assert_eq!(tool["inputSchema"]["required"][1], "body");
    }
    assert!(
        !write_tools
            .iter()
            .any(|tool| tool["name"] == "list_webhooks")
    );
}

#[tokio::test]
async fn create_webhook_requires_an_independent_single_use_approval() {
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let state = harness.state.clone();
    let request = webhook_request(
        "create_webhook",
        "Rawholding/example",
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true
        }),
    );
    let (status, payload, requests, _events, _audit) =
        harness.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{payload}");
    assert!(requests.is_empty());

    // An approval granted by the executing principal is not independent.
    let self_approval = {
        let mapping = state
            .principal_mapper
            .as_ref()
            .unwrap()
            .resolve(&executor())
            .unwrap()
            .clone();
        state
            .approval_store
            .as_ref()
            .unwrap()
            .create("create_webhook", &request, &executor(), &mapping)
            .unwrap()
            .approval_id
            .to_string()
    };
    let mut self_approved = request.clone();
    self_approved.approval_id = Some(self_approval);
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let (status, payload, requests, _, _) = harness.call(executor(), self_approved).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());
}

#[tokio::test]
async fn create_webhook_validates_the_url_before_any_forgejo_call() {
    for (allowlist, url) in [
        (&[][..], "https://hooks.example.net/forgejo"),
        (&["other.example.net"][..], "https://hooks.example.net/forgejo"),
        (&["hooks.example.net"][..], "https://127.0.0.1/forgejo"),
        (&["hooks.example.net"][..], "file:///etc/passwd"),
        (&["hooks.example.net"][..], "https://user:pass@hooks.example.net/"),
        (&["hooks.example.net"][..], "https://hooks.example.net/forgejo#fragment"),
    ] {
        let harness = WebhookHarness::with_allowlist(allowlist);
        let request = approved(
            &harness.state,
            webhook_request(
                "create_webhook",
                "Rawholding/example",
                serde_json::json!({
                    "url": url,
                    "events": ["push"],
                    "active": true
                }),
            ),
        );
        let (status, payload, requests, events, audit_text) =
            harness.call(executor(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {payload}");
        assert!(requests.is_empty(), "{url} reached Forgejo");
        assert_eq!(events.last().unwrap().decision, audit::AuditDecision::Deny);
        assert!(!audit_text.contains("pass"));
    }
}

#[tokio::test]
async fn create_webhook_rejects_raw_and_unresolvable_secret_references() {
    for body in [
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true,
            "secret": "raw-secret-value"
        }),
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true,
            "secret_ref": "plain-value"
        }),
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true,
            "secret_ref": "env:WEBHOOK_TEST_ABSENT_REFERENCE"
        }),
    ] {
        let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
        let request = approved(
            &harness.state,
            webhook_request("create_webhook", "Rawholding/example", body),
        );
        let (status, payload, requests, _, _) = harness.call(executor(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert!(requests.is_empty());
    }
}

#[tokio::test]
async fn webhook_validation_failures_do_not_consume_the_approval() {
    // A non-allowlisted destination is rejected before the approval is used.
    let harness = WebhookHarness::with_allowlist(&["other.example.net"]);
    let state = harness.state.clone();
    let request = approved(
        &state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true
            }),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(requests.is_empty());
    assert_approval_unconsumed(&state, &request);

    // An unresolved secret reference is rejected before the approval is used.
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let state = harness.state.clone();
    let request = approved(
        &state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true,
                "secret_ref": "env:WEBHOOK_TEST_ABSENT_REFERENCE_5DB1AC0"
            }),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(requests.is_empty());
    assert_approval_unconsumed(&state, &request);
}

fn assert_approval_unconsumed(state: &AppState, request: &McpProbeRequest) {
    let mapping = state
        .principal_mapper
        .as_ref()
        .unwrap()
        .resolve(&executor())
        .unwrap()
        .clone();
    assert!(
        state
            .approval_store
            .as_ref()
            .unwrap()
            .validate(request, &executor(), &mapping)
            .is_ok(),
        "the rejected call must not consume the approval"
    );
}

#[tokio::test]
async fn organization_webhook_create_and_delete_are_governed() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (201, serde_json::json!({"id": 17}).to_string()),
            (200, hook_document_with_branch_filter("main")),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "create_webhook",
            "Rawholding",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true
            }),
        ),
    );
    let (status, payload, requests, events, audit_text) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        requests.iter().map(|request| request.line.as_str()).collect::<Vec<_>>(),
        vec![
            "POST /api/v1/orgs/Rawholding/hooks HTTP/1.1",
            "GET /api/v1/orgs/Rawholding/hooks/17 HTTP/1.1",
        ]
    );
    assert_eq!(
        payload["result"]["webhook"]["resource_uri"],
        "forgejo://organization-webhook/Rawholding/17"
    );
    let allow = events.last().unwrap();
    assert_eq!(
        allow.resource_uri.as_deref(),
        Some("forgejo://organization-webhook/Rawholding/17")
    );
    assert_no_secret_leak(&payload, &audit_text, &visible_forbidden_values());

    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (200, hook_document()),
            (204, String::new()),
            (404, String::new()),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "delete_webhook",
            "Rawholding",
            serde_json::json!({"hook_id": 17}),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        requests.iter().map(|request| request.line.as_str()).collect::<Vec<_>>(),
        vec![
            "GET /api/v1/orgs/Rawholding/hooks/17 HTTP/1.1",
            "DELETE /api/v1/orgs/Rawholding/hooks/17 HTTP/1.1",
            "GET /api/v1/orgs/Rawholding/hooks/17 HTTP/1.1",
        ]
    );
    assert_eq!(payload["result"]["deleted"], true);
}

#[tokio::test]
async fn create_webhook_sends_the_reference_value_and_returns_a_redacted_readback() {
    let secret_dir = std::env::temp_dir().join(format!("webhook-files-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::write(secret_dir.join("hook-secret.txt"), WEBHOOK_SECRET_VALUE).unwrap();
    std::fs::write(secret_dir.join("hook-header.txt"), WEBHOOK_HEADER_VALUE).unwrap();
    let mut harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (201, serde_json::json!({"id": 17}).to_string()),
            (200, hook_document_with_branch_filter("main")),
        ],
        3,
    );
    harness.state.webhook_write = WebhookWriteConfig::new(
        &["hooks.example.net".to_string()],
        Some(secret_dir.clone()),
        3,
        60,
    )
    .unwrap();
    let state = harness.state.clone();
    let request = approved(
        &state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true,
                "secret_ref": "file:hook-secret.txt",
                "authorization_header_ref": "file:hook-header.txt"
            }),
        ),
    );
    let captured = webhook_log_capture();
    captured.lock().unwrap().clear();
    let (status, payload, requests, events, audit_text) =
        harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let log = String::from_utf8_lossy(&captured.lock().unwrap().clone()).to_string();
    for value in visible_forbidden_values() {
        assert!(
            !log.contains(value),
            "{value:?} leaked into the application log"
        );
    }
    assert_eq!(
        requests.iter().map(|request| request.line.as_str()).collect::<Vec<_>>(),
        vec![
            "POST /api/v1/repos/Rawholding/example/hooks HTTP/1.1",
            "GET /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1",
        ]
    );
    assert!(
        requests[0].body.contains(WEBHOOK_SECRET_VALUE),
        "the resolved secret must be sent to Forgejo"
    );
    assert!(requests[0].body.contains(WEBHOOK_HEADER_VALUE));
    assert_eq!(payload["result"]["readback"]["verified"], true);
    assert_eq!(payload["result"]["webhook"]["id"], 17);
    assert_no_secret_leak(&payload, &audit_text, &visible_forbidden_values());
    let allow = events.last().unwrap();
    assert_eq!(allow.decision, audit::AuditDecision::Allow);
    assert_eq!(allow.url.as_deref(), Some("https://hooks.example.net/forgejo"));
    assert_eq!(
        allow.resource_uri.as_deref(),
        Some("forgejo://repository-webhook/Rawholding/example/17")
    );
    assert_eq!(allow.forgejo_status, Some(201));
    assert!(allow.approval_id.is_some());
    std::fs::remove_dir_all(secret_dir).unwrap();
}

#[tokio::test]
async fn create_approval_then_execute_matches_the_canonical_payload() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (201, serde_json::json!({"id": 17}).to_string()),
            (200, hook_document_with_branch_filter("main")),
        ],
        3,
    );
    let state = harness.state.clone();
    let approval_body = McpProbeRequest {
        operation: "create_approval".to_string(),
        requested_operation: Some("create_webhook".to_string()),
        target: Some("Rawholding/example".to_string()),
        query: None,
        limit: None,
        cursor: None,
        state: None,
        commit_id: None,
        body: Some(
            r#"{"url":"https://hooks.example.net/forgejo","events":["push"],"branch_filter":"main","active":true}"#
                .to_string(),
        ),
        approval_id: None,
        operation_lease: None,
        call_path: CallPath::Direct,
        takeover_reason: None,
        dry_run: false,
        unknown_fields: Default::default(),
    };
    let approval_decision = policy_decision_for_request(
        &state.registry,
        &approval_body,
        &BTreeSet::from([policy::APPROVAL_GRANT_SCOPE.to_string()]),
    )
    .unwrap();
    let response = create_approval_response(
        Uuid::now_v7(),
        state.clone(),
        approver_principal(),
        approval_body,
        approval_decision,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    let approval: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let approval_id = approval["result"]["approval_id"].as_str().unwrap().to_string();

    // A different key order and an explicit default value must bind the same
    // canonical payload the approver saw.
    let request = {
        let mut request = webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "active": true,
                "branch_filter": "main",
                "content_type": "json",
                "events": ["push"],
                "url": "https://hooks.example.net/forgejo"
            }),
        );
        request.approval_id = Some(approval_id);
        request
    };
    let (status, payload, requests, _, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn webhook_approval_matrix_rejects_wrong_payload_wrong_operation_and_reuse() {
    // Wrong payload: the approval is for a different branch filter.
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let approved_body = webhook_request(
        "create_webhook",
        "Rawholding/example",
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "branch_filter": "main",
            "active": true
        }),
    );
    let mut wrong_body = approved_body.clone();
    wrong_body.body = Some(
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "branch_filter": "release/*",
            "active": true
        })
        .to_string(),
    );
    let request = approved(&harness.state, approved_body);
    wrong_body.approval_id = request.approval_id.clone();
    let (status, payload, requests, _, _) = harness.call(executor(), wrong_body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());

    // Wrong operation: a delete approval cannot authorize a create.
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let delete_request = webhook_request(
        "delete_webhook",
        "Rawholding/example",
        serde_json::json!({"hook_id": 17}),
    );
    let approval_id = approve(&harness.state, &delete_request);
    let mut create_request = webhook_request(
        "create_webhook",
        "Rawholding/example",
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true
        }),
    );
    create_request.approval_id = Some(approval_id);
    let (status, payload, requests, _, _) = harness.call(executor(), create_request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());

    // Reused approval: one successful create consumes the record.
    let path = std::env::temp_dir().join(format!("webhook-reuse-{}.jsonl", Uuid::now_v7()));
    let mut first = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (201, serde_json::json!({"id": 17}).to_string()),
            (200, hook_document_with_branch_filter("main")),
        ],
        3,
    );
    first.state.approval_store = Some(ApprovalStore::new(path.clone(), 60));
    let request = approved(
        &first.state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true
            }),
        ),
    );
    let (status, payload, _, _, _) = first.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let mut second = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    second.state.approval_store = Some(ApprovalStore::new(path, 60));
    let (status, payload, requests, _, _) = second.call(executor(), request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());

    // Expired approval: the record is valid but past its expiry epoch.
    let path = std::env::temp_dir().join(format!("webhook-expired-{}.jsonl", Uuid::now_v7()));
    let mut expired = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    expired.state.approval_store = Some(ApprovalStore::new(path.clone(), 60));
    let request = approved(
        &expired.state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true
            }),
        ),
    );
    expire_approval(&path, request.approval_id.as_deref().unwrap());
    let (status, payload, requests, _, _) = expired.call(executor(), request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());
}

fn expire_approval(path: &std::path::Path, approval_id: &str) {
    let contents = std::fs::read_to_string(path).unwrap();
    let rewritten = contents
        .lines()
        .map(|line| {
            let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
            if record["approval_id"].as_str() == Some(approval_id) {
                record["expires_at_epoch"] = serde_json::json!(0);
            }
            record.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, rewritten + "\n").unwrap();
}

#[tokio::test]
async fn create_webhook_reports_a_readback_mismatch_instead_of_success() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (201, serde_json::json!({"id": 17}).to_string()),
            (200, {
                let mut hook: serde_json::Value = serde_json::from_str(&hook_document()).unwrap();
                hook["active"] = serde_json::Value::Bool(false);
                hook.to_string()
            }),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "create_webhook",
            "Rawholding/example",
            serde_json::json!({
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "active": true
            }),
        ),
    );
    let (status, payload, requests, events, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
    assert_eq!(requests.len(), 2);
    assert!(payload["error"].as_str().unwrap().contains("active"));
    let last = events.last().unwrap();
    assert_eq!(last.decision, audit::AuditDecision::DownstreamFailure);
    assert_eq!(last.forgejo_status, Some(201));
}

#[tokio::test]
async fn update_webhook_preserves_an_omitted_header_and_verifies_the_named_fields() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (200, hook_document()),
            (200, hook_document_with_branch_filter("main")),
            (200, hook_document_with_branch_filter("main")),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "update_webhook",
            "Rawholding/example",
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "main",
                "active": true
            }),
        ),
    );
    let (status, payload, requests, events, audit_text) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[1].line,
        "PATCH /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1"
    );
    assert!(
        requests[1].body.contains(WEBHOOK_HEADER_VALUE),
        "an omitted header must be resent: {}",
        requests[1].body
    );
    assert!(requests[1].body.contains("\"branch_filter\":\"main\""));
    assert_eq!(payload["result"]["readback"]["verified"], true);
    assert_no_secret_leak(&payload, &audit_text, &visible_forbidden_values());
    let allow = events.last().unwrap();
    assert_eq!(allow.decision, audit::AuditDecision::Allow);
    assert_eq!(allow.forgejo_status, Some(200));
}

#[tokio::test]
async fn update_webhook_can_explicitly_clear_the_header() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (200, hook_document()),
            (200, hook_document_with_branch_filter("")),
            (200, hook_document_with_branch_filter("")),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "update_webhook",
            "Rawholding/example",
            serde_json::json!({
                "hook_id": 17,
                "url": "https://hooks.example.net/forgejo",
                "events": ["push"],
                "branch_filter": "",
                "active": true,
                "clear_authorization_header": true
            }),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(!requests[1].body.contains(WEBHOOK_HEADER_VALUE));
}

#[tokio::test]
async fn update_webhook_rejects_resets_and_unknown_fields_before_forgejo() {
    for body in [
        serde_json::json!({
            "hook_id": 17,
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true,
            "secret_ref": "env:ROTATED"
        }),
        serde_json::json!({
            "hook_id": 17,
            "url": "https://hooks.example.net/forgejo",
            "branch_filter": "main",
            "active": true
        }),
        serde_json::json!({
            "hook_id": 17,
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "branch_filter": "main",
            "active": true,
            "title": "not a webhook field"
        }),
    ] {
        let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
        let request = approved(
            &harness.state,
            webhook_request("update_webhook", "Rawholding/example", body),
        );
        let (status, payload, requests, _, _) = harness.call(executor(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert!(requests.is_empty());
    }
}

#[tokio::test]
async fn delete_webhook_proves_existence_and_requires_a_404_readback() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (200, hook_document()),
            (204, String::new()),
            (404, String::new()),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "delete_webhook",
            "Rawholding/example",
            serde_json::json!({"hook_id": 17}),
        ),
    );
    let (status, payload, requests, events, audit_text) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        requests.iter().map(|request| request.line.as_str()).collect::<Vec<_>>(),
        vec![
            "GET /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1",
            "DELETE /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1",
            "GET /api/v1/repos/Rawholding/example/hooks/17 HTTP/1.1",
        ]
    );
    assert_eq!(payload["result"]["deleted"], true);
    assert_eq!(payload["result"]["already_absent"], false);
    assert_no_secret_leak(&payload, &audit_text, &visible_forbidden_values());
    let allow = events.last().unwrap();
    assert_eq!(allow.url.as_deref(), Some("https://hooks.example.net/forgejo"));
    assert_eq!(allow.forgejo_status, Some(204));
    assert!(allow.approval_id.is_some());
}

#[tokio::test]
async fn delete_webhook_reports_an_absent_hook_without_consuming_the_approval() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![(404, String::new())],
        3,
    );
    let state = harness.state.clone();
    let request = approved(
        &state,
        webhook_request(
            "delete_webhook",
            "Rawholding/example",
            serde_json::json!({"hook_id": 17}),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(requests.len(), 1);
    assert_eq!(payload["result"]["already_absent"], true);
    assert_eq!(payload["result"]["deleted"], false);
    assert_eq!(payload["result"]["approval_consumed"], false);
    let mapping = state
        .principal_mapper
        .as_ref()
        .unwrap()
        .resolve(&executor())
        .unwrap()
        .clone();
    assert!(
        state
            .approval_store
            .as_ref()
            .unwrap()
            .validate(&request, &executor(), &mapping)
            .is_ok(),
        "the approval must remain usable after an already-absent delete"
    );
}

#[tokio::test]
async fn delete_webhook_fails_when_the_hook_is_still_readable_after_the_delete() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![
            (200, hook_document()),
            (204, String::new()),
            (200, hook_document()),
        ],
        3,
    );
    let request = approved(
        &harness.state,
        webhook_request(
            "delete_webhook",
            "Rawholding/example",
            serde_json::json!({"hook_id": 17}),
        ),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{payload}");
    assert_eq!(requests.len(), 3);
    assert!(payload["error"].as_str().unwrap().contains("still readable"));
}

#[tokio::test]
async fn test_webhook_is_repository_only_bounded_and_rate_limited() {
    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![(200, hook_document()), (204, String::new())],
        1,
    );
    let request = webhook_request(
        "test_webhook",
        "Rawholding/example",
        serde_json::json!({"hook_id": 17}),
    );
    let (status, payload, requests, events, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].line,
        "POST /api/v1/repos/Rawholding/example/hooks/17/tests HTTP/1.1"
    );
    assert!(requests[1].body.is_empty(), "test_webhook takes no payload");
    assert_eq!(payload["result"]["test_requested"], true);
    assert_eq!(payload["result"]["upstream_status"], 204);
    assert_eq!(events.last().unwrap().decision, audit::AuditDecision::Allow);

    let harness = WebhookHarness::build_with_responses(
        &["hooks.example.net"],
        vec![(200, hook_document()), (204, String::new())],
        1,
    );
    let state = harness.state.clone();
    let request = webhook_request(
        "test_webhook",
        "Rawholding/example",
        serde_json::json!({"hook_id": 17}),
    );
    let (status, _, _, _, _) = harness.call(executor(), request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let mut harness = WebhookHarness::build_with_responses(&["hooks.example.net"], Vec::new(), 1);
    harness.state.webhook_write = state.webhook_write.clone();
    // Forgejo resolves owner/repo case-insensitively, so a different case must
    // hit the same per-hook bucket instead of minting a second allowance.
    let mixed_case = webhook_request(
        "test_webhook",
        "rawholding/EXAMPLE",
        serde_json::json!({"hook_id": 17}),
    );
    let (status, payload, requests, _, _) = harness.call(executor(), mixed_case).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{payload}");
    assert!(requests.is_empty());
}

#[tokio::test]
async fn test_webhook_rejects_organization_targets_and_payloads() {
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let (status, payload, requests, _, _) = harness
        .call(
            executor(),
            webhook_request(
                "test_webhook",
                "Rawholding",
                serde_json::json!({"hook_id": 17}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(requests.is_empty());

    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let (status, payload, requests, _, _) = harness
        .call(
            executor(),
            webhook_request(
                "test_webhook",
                "Rawholding/example",
                serde_json::json!({
                    "hook_id": 17,
                    "events": ["push"],
                    "url": "https://attacker.example/"
                }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(requests.is_empty());

    let mutations: [fn(&mut McpProbeRequest); 4] = [
        |request: &mut McpProbeRequest| request.approval_id = Some("ignored".to_string()),
        |request: &mut McpProbeRequest| request.dry_run = true,
        |request: &mut McpProbeRequest| request.limit = Some(1),
        |request: &mut McpProbeRequest| {
            request
                .unknown_fields
                .insert("unexpected".to_string(), serde_json::json!(true));
        },
    ];
    for mutate in mutations {
        let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
        let mut request = webhook_request(
            "test_webhook",
            "Rawholding/example",
            serde_json::json!({"hook_id": 17}),
        );
        mutate(&mut request);
        let (status, payload, requests, _, _) = harness.call(executor(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert!(requests.is_empty());
    }
}

#[tokio::test]
async fn webhook_writes_reject_request_fields_outside_the_reviewed_surface() {
    let mutations: [fn(&mut McpProbeRequest); 8] = [
        |request: &mut McpProbeRequest| request.limit = Some(1),
        |request: &mut McpProbeRequest| request.cursor = Some("2".to_string()),
        |request: &mut McpProbeRequest| request.state = Some("open".to_string()),
        |request: &mut McpProbeRequest| request.query = Some("q".to_string()),
        |request: &mut McpProbeRequest| request.commit_id = Some("abc".to_string()),
        |request: &mut McpProbeRequest| request.takeover_reason = Some("reason".to_string()),
        |request: &mut McpProbeRequest| request.requested_operation = Some("create_webhook".to_string()),
        |request: &mut McpProbeRequest| {
            request
                .unknown_fields
                .insert("unexpected".to_string(), serde_json::json!(true));
        },
    ];
    for mutate in mutations {
        let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
        let mut request = approved(
            &harness.state,
            webhook_request(
                "create_webhook",
                "Rawholding/example",
                serde_json::json!({
                    "url": "https://hooks.example.net/forgejo",
                    "events": ["push"],
                    "active": true
                }),
            ),
        );
        mutate(&mut request);
        let (status, payload, requests, _, _) = harness.call(executor(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
        assert!(requests.is_empty());
    }
}

#[tokio::test]
async fn test_webhook_revalidates_the_stored_url() {
    let harness = WebhookHarness::build_with_responses(
        &["other.example.net"],
        vec![(200, hook_document())],
        3,
    );
    let (status, payload, requests, _, _) = harness
        .call(
            executor(),
            webhook_request(
                "test_webhook",
                "Rawholding/example",
                serde_json::json!({"hook_id": 17}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert_eq!(requests.len(), 1, "only the stored-hook read may occur");
}

#[tokio::test]
async fn dry_run_previews_without_an_approval_or_forgejo_call() {
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let mut request = webhook_request(
        "create_webhook",
        "Rawholding/example",
        serde_json::json!({
            "url": "https://hooks.example.net/forgejo",
            "events": ["push"],
            "active": true,
            "secret_ref": "env:WEBHOOK_TEST_DRY_RUN_SECRET"
        }),
    );
    request.dry_run = true;
    let (status, payload, requests, events, _) = harness.call(executor(), request).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(requests.is_empty());
    assert_eq!(payload["result"]["would_execute"], false);
    assert_eq!(
        payload["target"],
        "forgejo://repository/Rawholding/example"
    );
    assert_eq!(
        payload["result"]["payload"]["secret_ref"],
        "env:WEBHOOK_TEST_DRY_RUN_SECRET"
    );
    assert_eq!(events.last().unwrap().decision, audit::AuditDecision::Allow);
}

#[tokio::test]
async fn webhook_writes_deny_a_read_only_scope_before_any_forgejo_call() {
    let harness = WebhookHarness::with_allowlist(&["hooks.example.net"]);
    let read_principal = Principal {
        issuer: TEST_ISSUER.to_string(),
        subject: TEST_SUBJECT.to_string(),
        oauth_client: Some("webhook-test".to_string()),
        scopes: BTreeSet::from([policy::WEBHOOK_READ_SCOPE.to_string()]),
        preferred_username: Some("review-agent".to_string()),
    };
    let (status, payload, requests, _, _) = harness
        .call(
            read_principal,
            webhook_request(
                "create_webhook",
                "Rawholding/example",
                serde_json::json!({
                    "url": "https://hooks.example.net/forgejo",
                    "events": ["push"],
                    "active": true
                }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");
    assert!(requests.is_empty());
}
