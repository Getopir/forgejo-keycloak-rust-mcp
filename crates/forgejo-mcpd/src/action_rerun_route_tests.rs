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
        vec!["rerun_action_run", "rerun_failed_action_job"]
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

fn failed_job_rerun_body() -> serde_json::Value {
    serde_json::json!({"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "expected_attempt":2,"job_id":91,"allow_run_artifact_reset":true})
}

fn failed_job_rerun_proof() -> Vec<(u16, &'static str, String)> {
    let mut proof = rerun_proof();
    let pr = serde_json::json!({"number":8,"state":"open","merged":false,
        "head":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "repo":{"id":9,"full_name":"rawholding/example"}},
        "base":{"repo":{"id":9,"full_name":"rawholding/example"}}});
    for index in [1, 3] {
        let mut run: serde_json::Value = serde_json::from_str(&proof[index].2).unwrap();
        run["prettyref"] = serde_json::json!("#8");
        run["event"] = serde_json::json!("pull_request");
        run["trigger_event"] = serde_json::json!("pull_request");
        proof[index].2 = run.to_string();
    }
    proof.insert(3, (200, "application/json", pr.to_string()));
    proof.push((200, "application/json", pr.to_string()));
    proof
}

#[tokio::test]
async fn failed_job_rerun_rpc_audits_explicit_artifact_reset_and_never_replays_unknown_post() {
    for status in [204, 500, 401, 403, 404] {
        let mut proof = failed_job_rerun_proof();
        proof.push((
            status,
            "application/json",
            "private-upstream-marker".to_string(),
        ));
        let fixture = ActionDispatcherFixture::with_scope(proof, 4096, "forgejo:repo:write");
        let (http_status, bytes, requests, events, audit) = fixture
            .call_mode("rerun_failed_action_job", failed_job_rerun_body(), true)
            .await;
        let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if status == 401 {
            assert_eq!(http_status, StatusCode::UNAUTHORIZED);
            assert_eq!(rpc["error"]["code"], -32001);
            assert!(
                rpc["error"]["data"]["error"]
                    .as_str()
                    .unwrap()
                    .contains("Forgejo rejected")
            );
        } else {
            assert_eq!(http_status, StatusCode::OK);
            assert_eq!(rpc["result"]["isError"], status != 204);
        }
        if ![401, 403, 404].contains(&status) {
            let result = &rpc["result"]["structuredContent"]["result"];
            assert_eq!(result["job_id"], 91);
            assert_eq!(result["run_artifact_reset_authorized"], true);
            assert_eq!(result["dependent_jobs_may_rerun"], true);
            assert_eq!(result["retry_safe"], false);
            assert_eq!(
                result["outcome"],
                if status == 204 { "accepted" } else { "unknown" }
            );
        }
        assert_eq!(requests.len(), 8);
        assert!(requests.iter().all(|(_, authorized)| *authorized));
        assert_eq!(
            requests[7].0,
            "POST /api/v1/repos/rawholding/example/actions/jobs/91/rerun HTTP/1.1"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|(line, _)| line.starts_with("POST "))
                .count(),
            1
        );
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].decision,
            if status == 204 {
                audit::AuditDecision::Allow
            } else {
                audit::AuditDecision::DownstreamFailure
            }
        );
        assert!(
            events[0]
                .target
                .as_ref()
                .unwrap()
                .ends_with("&job_id=91&run_artifact_reset=true&dependent_jobs_may_rerun=true")
        );
        assert!(!audit.contains("private-upstream-marker"));
        assert!(!String::from_utf8_lossy(&bytes).contains("private-upstream-marker"));
    }
}

#[tokio::test]
async fn failed_job_rerun_rpc_requires_scope_mapping_reset_and_supported_server() {
    for scope in ["forgejo:repo:read", "forgejo:repo:write"] {
        for reset in [false, true] {
            let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, scope);
            let mut body = failed_job_rerun_body();
            body["allow_run_artifact_reset"] = reset.into();
            let (_, bytes, requests, events, _) = fixture.call_arguments("rerun_failed_action_job", serde_json::json!({"target":"rawholding/example#44","body":body,"dry_run":true}), true).await;
            let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                rpc["result"]["isError"],
                scope != "forgejo:repo:write" || !reset
            );
            if scope == "forgejo:repo:write" && reset {
                let preview = &rpc["result"]["structuredContent"]["result"];
                assert_eq!(preview["would_execute"], false);
                assert_eq!(preview["run_artifact_reset_authorized"], true);
                assert_eq!(preview["dependent_jobs_may_rerun"], true);
            }
            assert!(requests.is_empty());
            // Registry scope denial uses the common dispatcher audit sink, before this route.
            assert_eq!(events.len(), usize::from(scope == "forgejo:repo:write"));
        }
    }
    let fixture = ActionDispatcherFixture::with_scope(vec![], 1, "forgejo:repo:write");
    let (_, bytes, requests, events, _) = fixture
        .call_mode("rerun_failed_action_job", failed_job_rerun_body(), true)
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert!(requests.is_empty());
    assert_eq!(events.len(), 1);
    let mut fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    fixture.state.principal_mapper = None;
    let (_, bytes, requests, events, _) = fixture
        .call_mode("rerun_failed_action_job", failed_job_rerun_body(), true)
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert!(requests.is_empty());
    assert_eq!(events.len(), 1);
    let fixture = ActionDispatcherFixture::with_scope(
        vec![(
            200,
            "application/json",
            r#"{"version":"16.0.9"}"#.to_string(),
        )],
        4096,
        "forgejo:repo:write",
    );
    let (_, bytes, requests, _, _) = fixture
        .call_mode("rerun_failed_action_job", failed_job_rerun_body(), true)
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["result"]["isError"],
        true
    );
    assert_eq!(requests.len(), 1);
}

#[test]
fn failed_job_rerun_schema_and_policy_require_reset_without_new_authority() {
    let registry = OperationRegistry::current();
    let scopes = BTreeSet::from(["forgejo:repo:write".to_string()]);
    let decision = registry.decide("rerun_failed_action_job", &scopes).unwrap();
    assert!(decision.allowed);
    assert!(!decision.approval_required);
    assert!(
        !registry
            .decide(
                "rerun_failed_action_job",
                &BTreeSet::from(["forgejo:repo:read".to_string()])
            )
            .unwrap()
            .allowed
    );
    let tools = mcp_tool_descriptors(&registry, &scopes);
    let tool = tools
        .iter()
        .find(|tool| tool["name"] == "rerun_failed_action_job")
        .unwrap();
    assert_eq!(tool["_meta"]["forgejo/minimumVersion"], "17.0.1");
    assert_eq!(
        tool["inputSchema"]["properties"]["body"]["required"],
        serde_json::json!([
            "expected_head_sha",
            "expected_attempt",
            "job_id",
            "allow_run_artifact_reset"
        ])
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["body"]["properties"]["allow_run_artifact_reset"]["const"],
        true
    );
    assert!(
        tool["inputSchema"]["properties"]
            .get("approval_id")
            .is_none()
    );
    let catalog = policy::ForgejoApiCatalog::current().unwrap();
    let endpoint = catalog
        .endpoints
        .iter()
        .find(|e| e.operation_id.as_deref() == Some("repoRerunActionJob"))
        .unwrap();
    assert_eq!(
        endpoint.semantic_operation.as_deref(),
        Some("rerun_failed_action_job")
    );
    assert!(!endpoint.approval_required);
}
