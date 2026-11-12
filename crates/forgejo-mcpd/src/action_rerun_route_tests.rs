// SPDX-License-Identifier: AGPL-3.0-or-later

fn rerun_body() -> serde_json::Value {
    serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "expected_attempt":2,"expected_status":"failure"})
}

fn rerun_proof() -> Vec<(u16, &'static str, String)> {
    let mut run = action_run_response();
    let mut value: serde_json::Value = serde_json::from_str(&run.2).unwrap();
    value["status"] = serde_json::json!("failure");
    run.2 = value.to_string();
    vec![
        (
            200,
            "application/json",
            serde_json::json!({"version":"17.0.1"}).to_string(),
        ),
        run.clone(),
        action_jobs_response(2),
        run,
        action_jobs_response(2),
    ]
}

#[tokio::test]
async fn rerun_rpc_authenticates_repo_write_and_audits_only_exact_prior_evidence() {
    let mut replies = rerun_proof();
    replies.push((204, "application/json", String::new()));
    let fixture = ActionDispatcherFixture::with_scope(replies, 4096, "forgejo:repo:write");
    let (_, bytes, requests, events, audit) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], false);
    let result = &rpc["result"]["structuredContent"];
    assert_eq!(result["approval_required"], false);
    assert_eq!(result["required_scope"], "forgejo:repo:write");
    assert_eq!(result["result"]["outcome"], "accepted");
    assert_eq!(result["result"]["run_id"], 44);
    assert_eq!(result["result"]["prior_attempt"], 2);
    assert_eq!(result["result"]["retry_safe"], false);
    assert_eq!(requests.len(), 6);
    assert!(requests.iter().all(|(_, authorized)| *authorized));
    assert_eq!(
        requests
            .iter()
            .filter(|(line, _)| line.starts_with("POST "))
            .count(),
        1
    );
    assert_eq!(
        requests[5].0,
        "POST /api/v1/repos/rawholding/example/actions/runs/44/rerun HTTP/1.1"
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::Allow);
    assert_eq!(
        events[0].target.as_deref(),
        Some(
            "forgejo://action-rerun/rawholding/example/44?head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&attempt=2&status=failure"
        )
    );
    assert!(!audit.contains("task-2"));
    assert!(!String::from_utf8_lossy(&bytes).contains("task-2"));
    assert!(serde_json::to_vec(result).unwrap().len() <= 4096);
}

#[tokio::test]
async fn rerun_rpc_rejects_read_only_invalid_jwt_and_malformed_requests_before_upstream() {
    let fixture = ActionDispatcherFixture::new(vec![], 4096);
    let (_, bytes, requests, _, _) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    let denied: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(denied["result"]["structuredContent"]["allowed"], false);
    assert_eq!(
        denied["result"]["structuredContent"]["required_scope"],
        "forgejo:repo:write"
    );
    assert!(requests.is_empty());
    let mut fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    fixture.headers.insert(
        header::AUTHORIZATION,
        "Bearer invalid-private-jwt-marker".parse().unwrap(),
    );
    let (status, bytes, requests, _, audit) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(requests.is_empty());
    assert!(!audit.contains("invalid-private-jwt-marker"));
    assert!(!String::from_utf8_lossy(&bytes).contains("invalid-private-jwt-marker"));
    for field in [
        "query",
        "state",
        "approval_id",
        "limit",
        "cursor",
        "unknown",
    ] {
        let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
        let mut args = serde_json::json!({"target":"rawholding/example#44","body":rerun_body()});
        args[field] = if field == "limit" {
            serde_json::json!(1)
        } else {
            serde_json::json!("private-input-marker")
        };
        let (_, bytes, requests, events, audit) =
            fixture.call_arguments("rerun_action_run", args, true).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
            true
        );
        assert!(requests.is_empty());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Deny);
        assert!(!audit.contains("private-input-marker"));
    }
    let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    let mut invalid = rerun_body();
    invalid["expected_head_sha"] = serde_json::json!("private-input-marker");
    let (_, bytes, requests, events, audit) =
        fixture.call_mode("rerun_action_run", invalid, true).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert!(requests.is_empty());
    assert!(events[0].target.is_none());
    assert!(!audit.contains("private-input-marker"));
}

#[tokio::test]
async fn rerun_rpc_unknown_is_audited_failure_with_bounded_nonreplayable_receipt() {
    let mut replies = rerun_proof();
    replies.push((
        500,
        "application/json",
        "private-upstream-marker".to_string(),
    ));
    let fixture = ActionDispatcherFixture::with_scope(replies, 4096, "forgejo:repo:write");
    let (_, bytes, requests, events, audit) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], true);
    let result = &rpc["result"]["structuredContent"]["result"];
    assert_eq!(result["outcome"], "unknown");
    assert_eq!(result["retry_safe"], false);
    assert_eq!(result["run_id"], 44);
    assert_eq!(requests.len(), 6);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
    assert!(!audit.contains("private-upstream-marker"));
    assert!(!String::from_utf8_lossy(&bytes).contains("private-upstream-marker"));
}

#[tokio::test]
async fn rerun_preview_and_small_receipt_budget_never_submit_upstream() {
    let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    let (_, bytes, requests, events, _) = fixture
        .call_arguments(
            "rerun_action_run",
            serde_json::json!({
        "target":"rawholding/example#44","body":rerun_body(),"dry_run":true}),
            true,
        )
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["structuredContent"]
            ["result"]["would_execute"],
        false
    );
    assert!(requests.is_empty());
    assert_eq!(events[0].decision, audit::AuditDecision::Allow);
    let fixture = ActionDispatcherFixture::with_scope(vec![], 1, "forgejo:repo:write");
    let (_, bytes, requests, _, _) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert!(requests.is_empty());
}

#[tokio::test]
async fn rerun_on_16_is_hidden_from_discovery_and_refused_before_post_even_when_called_directly() {
    let mut fixture = ActionDispatcherFixture::with_scope(
        vec![(
            200,
            "application/json",
            r#"{"version":"16.0.9"}"#.to_string(),
        )],
        4096,
        "forgejo:repo:write",
    );
    let scopes = BTreeSet::from(["forgejo:repo:write".to_string()]);
    let names = |tools: Vec<serde_json::Value>| {
        tools
            .into_iter()
            .map(|tool| tool["name"].as_str().unwrap().to_string())
            .collect::<BTreeSet<_>>()
    };
    let all = names(mcp_tool_descriptors(&fixture.state.registry, &scopes));
    let available = super::available_mcp_tools(&fixture.state, &scopes).await;
    let commit = available.iter().find(|tool| tool["name"] == "commit_repository_files").unwrap();
    let fields = &commit["inputSchema"]["properties"]["body"]["properties"]["files"]["items"]["properties"];
    assert!(fields.get("mode").is_none());
    assert!(fields.get("expected_prior_mode").is_none());
    let on_16 = names(available);
    assert_eq!(
        all.difference(&on_16).cloned().collect::<Vec<_>>(),
        vec!["rerun_action_run"]
    );
    fixture.state.forgejo_server_version = Some("17.0.1+gitea-1.22.0".to_string());
    assert_eq!(
        names(super::available_mcp_tools(&fixture.state, &scopes).await),
        all
    );
    let (_, bytes, requests, _, _) = fixture
        .call_mode("rerun_action_run", rerun_body(), true)
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert!(String::from_utf8_lossy(&bytes).contains("17.0.1"));
    assert_eq!(requests.len(), 1);
}

#[test]
fn rerun_schema_policy_and_pin_expose_only_the_reviewed_terminal_operation() {
    let registry = OperationRegistry::current();
    let scopes = BTreeSet::from(["forgejo:repo:write".to_string()]);
    let policy = registry.decide("rerun_action_run", &scopes).unwrap();
    assert!(policy.allowed);
    assert!(!policy.approval_required);
    let tools = mcp_tool_descriptors(&registry, &scopes);
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "rerun_action_run")
        .unwrap();
    assert_eq!(tool["_meta"]["forgejo/minimumVersion"], "17.0.1");
    assert!(
        tool["inputSchema"]["properties"]
            .get("approval_id")
            .is_none()
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["body"]["required"],
        serde_json::json!(["expected_head_sha", "expected_attempt", "expected_status"])
    );
    let catalog = policy::ForgejoApiCatalog::current().unwrap();
    let endpoint = catalog
        .endpoints
        .iter()
        .find(|endpoint| endpoint.operation_id.as_deref() == Some("RerunActionRun"))
        .unwrap();
    assert_eq!(
        endpoint.semantic_operation.as_deref(),
        Some("rerun_action_run")
    );
    assert!(!endpoint.approval_required);
}
