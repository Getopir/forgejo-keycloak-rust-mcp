// SPDX-License-Identifier: AGPL-3.0-or-later

#[test]
fn action_identifier_descriptions_resolve_runs_then_jobs() {
    let tools = mcp_tool_descriptors(
        &OperationRegistry::current(),
        &BTreeSet::from(["forgejo:repo:read".to_string()]),
    );
    let mut previous = tools.clone();
    for operation in ["list_action_run_jobs", "get_action_job_logs", "list_action_run_artifacts"] {
        let tool = tools.iter().find(|tool| tool["name"] == operation).unwrap();
        let description = tool["inputSchema"]["properties"]["target"]["description"].as_str().unwrap();
        assert!(description.contains("list_action_runs id"));
        assert!(description.contains("index_in_repo"));
        assert!(description.contains("PR number"));
        previous.iter_mut().find(|tool| tool["name"] == operation).unwrap()
            ["inputSchema"]["properties"]["target"]["description"] =
            serde_json::json!("Typed Forgejo target for this operation.");
    }
    let log = tools.iter().find(|tool| tool["name"] == "get_action_job_logs").unwrap();
    for field in ["job_id", "attempt"] {
        assert!(log["inputSchema"]["properties"]["body"]["properties"][field]["description"]
            .as_str().unwrap().contains("list_action_run_jobs"));
        previous.iter_mut().find(|tool| tool["name"] == "get_action_job_logs").unwrap()
            ["inputSchema"]["properties"]["body"]["properties"][field].as_object_mut().unwrap().remove("description");
    }
    let branch = tools.iter().find(|tool| tool["name"] == "get_branch_status").unwrap();
    assert_eq!(branch["inputSchema"]["properties"]["target"]["description"],
        "Typed Forgejo target for this operation.");
    eprintln!("repository-read tool descriptor bytes: {} -> {}",
        serde_json::to_vec(&previous).unwrap().len(), serde_json::to_vec(&tools).unwrap().len());
}

#[tokio::test]
async fn action_identifier_not_found_explains_lookup_without_upstream_body() {
    let fixture = ActionDispatcherFixture::new(
        vec![(404, "application/json", "private-upstream-marker".to_string())], 4096,
    );
    let (status, bytes, requests, events, audit) = fixture.call_arguments(
        "list_action_run_jobs", serde_json::json!({"target":"rawholding/example#44",
            "body":{"expected_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}), true,
    ).await;
    assert_eq!(status, StatusCode::OK);
    let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["result"]["isError"], true);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("list_action_runs id"));
    assert!(text.contains("list_action_run_jobs job id and attempt"));
    assert!(!text.contains("private-upstream-marker"));
    assert!(!audit.contains("private-upstream-marker"));
    assert_eq!(requests.len(), 1);
    assert!(requests[0].0.starts_with("GET /api/v1/repos/rawholding/example/actions/runs/44 "));
    assert!(requests[0].1);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
}

#[tokio::test]
async fn action_identifier_stale_candidate_refuses_before_listing_jobs() {
    let fixture = ActionDispatcherFixture::new(vec![action_run_response()], 4096);
    let (status, bytes, requests, events, _) = fixture.call_arguments(
        "list_action_run_jobs", serde_json::json!({"target":"rawholding/example#44",
            "body":{"expected_head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}), true,
    ).await;
    assert_eq!(status, StatusCode::OK);
    let result: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["result"]["isError"], true);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("does not match"));
    assert!(text.contains("list_action_runs id"));
    assert_eq!(requests.len(), 1);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, audit::AuditDecision::DownstreamFailure);
}
