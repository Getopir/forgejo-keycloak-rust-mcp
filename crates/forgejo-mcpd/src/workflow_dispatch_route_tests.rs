// SPDX-License-Identifier: AGPL-3.0-or-later

fn workflow_dispatch_body() -> serde_json::Value {
    serde_json::json!({"workflow":"ci.yml","ref":"main",
        "expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "inputs":{"private_config":"private-input-marker"}})
}

#[tokio::test]
async fn workflow_dispatch_rpc_uses_repo_write_without_extra_approval_and_audits_exact_head() {
    let fixture = ActionDispatcherFixture::with_scope(vec![
        (200,"application/json",serde_json::json!({"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}).to_string()),
        (201,"application/json",serde_json::json!({"id":44,"run_number":7}).to_string()),
        action_run_response(),
    ], 4096, "forgejo:repo:write");
    let (status, bytes, requests, events, audit) = fixture.call_arguments("dispatch_workflow", serde_json::json!({"target":"rawholding/example", "body":workflow_dispatch_body()}), true).await;
    assert_eq!(status, StatusCode::OK);
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], false);
    let content = &rpc["result"]["structuredContent"];
    assert_eq!(content["approval_required"], false);
    assert_eq!(content["required_scope"], "forgejo:repo:write");
    assert_eq!(content["result"]["outcome"], "accepted");
    assert_eq!(content["result"]["run_id"], 44);
    assert_eq!(content["result"]["run_identity_verified"], true);
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|(_, authorized)| *authorized));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::Allow);
    assert_eq!(events[0].target.as_deref(), Some("forgejo://workflow-dispatch/rawholding/example/ci.yml?head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(!audit.contains("private-input-marker"));
    assert!(!String::from_utf8_lossy(&bytes).contains("private-input-marker"));
}

#[tokio::test]
async fn workflow_dispatch_rpc_denies_read_only_principal_before_upstream() {
    let fixture = ActionDispatcherFixture::new(vec![], 4096);
    let (_, bytes, requests, _, _) = fixture.call_arguments("dispatch_workflow", serde_json::json!({"target":"rawholding/example", "body":workflow_dispatch_body()}), true).await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], true);
    assert!(requests.is_empty());
    assert!(!String::from_utf8_lossy(&bytes).contains("private-input-marker"));
}

#[tokio::test]
async fn workflow_dispatch_rpc_returns_unknown_as_error_without_replaying_post() {
    let fixture = ActionDispatcherFixture::with_scope(vec![
        (200,"application/json",serde_json::json!({"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}).to_string()),
        (500,"application/json","private-upstream-marker".to_string()),
    ], 4096, "forgejo:repo:write");
    let (_, bytes, requests, events, audit) = fixture.call_arguments("dispatch_workflow", serde_json::json!({"target":"rawholding/example", "body":workflow_dispatch_body()}), true).await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], true);
    assert_eq!(rpc["result"]["structuredContent"]["result"]["outcome"], "unknown");
    assert_eq!(rpc["result"]["structuredContent"]["result"]["retry_safe"], false);
    assert_eq!(requests.len(), 2);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
    assert!(!audit.contains("private-input-marker"));
    assert!(!audit.contains("private-upstream-marker"));
    assert!(!String::from_utf8_lossy(&bytes).contains("private-upstream-marker"));
}

#[tokio::test]
async fn workflow_dispatch_rpc_rejects_invalid_schema_before_upstream() {
    let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    let mut body = workflow_dispatch_body();
    body["unexpected"] = serde_json::json!("private-input-marker");
    let (_, bytes, requests, events, audit) = fixture.call_arguments("dispatch_workflow", serde_json::json!({"target":"rawholding/example", "body":body}), true).await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], true);
    assert!(requests.is_empty());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::Deny);
    assert!(!audit.contains("private-input-marker"));
}

#[test]
fn workflow_dispatch_schema_and_policy_have_exact_source_inputs_and_no_approval_field() {
    let registry = OperationRegistry::current();
    let read = registry.decide("dispatch_workflow", &BTreeSet::from(["forgejo:repo:read".to_string()])).unwrap();
    assert!(!read.allowed);
    let write = registry.decide("dispatch_workflow", &BTreeSet::from(["forgejo:repo:write".to_string()])).unwrap();
    assert!(write.allowed);
    assert!(!write.approval_required);
    let tools = mcp_tool_descriptors(&registry, &BTreeSet::from(["forgejo:repo:write".to_string()]));
    let schema = &tools.iter().find(|tool| tool["name"] == "dispatch_workflow").unwrap()["inputSchema"];
    assert_eq!(schema["required"], serde_json::json!(["target","body"]));
    assert_eq!(schema["properties"]["body"]["required"], serde_json::json!(["workflow","ref","expected_head_sha"]));
    assert!(schema["properties"].get("approval_id").is_none());
    assert_eq!(schema["properties"]["body"]["properties"]["inputs"]["maxProperties"], 10);
    let coverage = policy::ForgejoApiCatalog::current().unwrap();
    let endpoint = coverage.endpoints.iter().find(|endpoint| endpoint.semantic_operation.as_deref() == Some("dispatch_workflow")).unwrap();
    assert!(!endpoint.approval_required);
}

#[tokio::test]
async fn workflow_dispatch_dry_run_has_no_upstream_side_effect_or_input_echo() {
    let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    let (status, bytes, requests, events, audit) = fixture.call_arguments("dispatch_workflow",
        serde_json::json!({"target":"rawholding/example","body":workflow_dispatch_body(),"dry_run":true}), true).await;
    assert_eq!(status, StatusCode::OK);
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], false);
    assert_eq!(rpc["result"]["structuredContent"]["result"]["would_execute"], false);
    assert!(requests.is_empty());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::Allow);
    assert!(!audit.contains("private-input-marker"));
    assert!(!String::from_utf8_lossy(&bytes).contains("private-input-marker"));
}

#[tokio::test]
async fn workflow_dispatch_missing_configuration_is_an_audited_technical_failure() {
    let mut fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
    fixture.state.forgejo = None;
    let (_, bytes, requests, events, _) = fixture.call_arguments("dispatch_workflow",
        serde_json::json!({"target":"rawholding/example","body":workflow_dispatch_body()}), true).await;
    let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rpc["result"]["isError"], true);
    assert!(requests.is_empty());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
    assert!(!String::from_utf8_lossy(&bytes).contains("approval_required"));
}

#[tokio::test]
async fn workflow_dispatch_rejects_unrelated_top_level_fields_before_upstream() {
    for field in ["query", "state", "approval_id", "unknown"] {
        let fixture = ActionDispatcherFixture::with_scope(vec![], 4096, "forgejo:repo:write");
        let mut arguments = serde_json::json!({"target":"rawholding/example","body":workflow_dispatch_body()});
        arguments[field] = serde_json::json!("private-input-marker");
        let (_, bytes, requests, events, audit) = fixture.call_arguments("dispatch_workflow", arguments, true).await;
        let rpc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(rpc["result"]["isError"], true);
        assert!(requests.is_empty());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].decision, audit::AuditDecision::Deny);
        assert!(!audit.contains("private-input-marker"));
    }
}
