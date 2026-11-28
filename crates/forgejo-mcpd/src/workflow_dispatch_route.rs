// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authenticated workflow dispatch with exact-candidate audit identity.

use super::*;
use forgejo::{WorkflowDispatchError, WorkflowDispatchOutcome, WorkflowDispatchRequest};

pub(super) async fn dispatch_response(
    request_id: Uuid,
    state: AppState,
    principal: identity::Principal,
    body: McpProbeRequest,
    decision: policy::PolicyDecision,
) -> Response {
    let mut audit_body = body.clone();
    audit_body.target = None;
    audit_body.approval_id = None;
    let record = |body: &McpProbeRequest, mapping: Option<&PrincipalMapping>, verdict, status| {
        (state.action_audit_recorder)(&decision_audit_event(
            request_id, &principal, mapping, body, &decision, verdict, status, None,
        ));
    };
    let parsed = (|| {
        if body.requested_operation.is_some()
            || body.query.is_some()
            || body.state.is_some()
            || body.limit.is_some()
            || body.cursor.is_some()
            || body.approval_id.is_some()
            || !body.unknown_fields.is_empty()
        {
            return Err(WorkflowDispatchError::InvalidRequest);
        }
        let target = RepositoryTarget::parse(body.target.as_deref().unwrap_or_default())
            .map_err(|_| WorkflowDispatchError::InvalidRequest)?;
        let request = WorkflowDispatchRequest::from_body(body.body.as_deref())?;
        Ok((target, request))
    })();
    let (target, request) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            record(&audit_body, None, AuditDecision::Deny, None);
            return error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string());
        }
    };
    audit_body.target = Some(format!(
        "forgejo://workflow-dispatch/{}/{}/{}?head={}",
        target.owner, target.repo, request.workflow, request.expected_head_sha,
    ));
    let access = match forgejo_access(&state, &principal, request_id) {
        Ok(access) => access,
        Err(response) => {
            let mapping = state
                .principal_mapper
                .as_ref()
                .and_then(|mapper| mapper.resolve(&principal).ok());
            record(
                &audit_body,
                mapping,
                if response.status().is_server_error() {
                    AuditDecision::DownstreamFailure
                } else {
                    AuditDecision::Deny
                },
                None,
            );
            return response;
        }
    };
    let mut envelope = McpResponse {
        request_id,
        subject: principal.subject.clone(),
        oauth_client: principal.oauth_client.clone(),
        preferred_username: principal.preferred_username.clone(),
        forgejo_login: Some(access.mapping.forgejo_login.clone()),
        call_path: body.call_path,
        forgejo_user_id: access.mapping.forgejo_user_id,
        trusted_delegation_headers: state.trusted_headers.delegated_headers(&access.mapping),
        operation: body.operation.clone(),
        allowed: true,
        reason: "workflow dispatch preview; no Forgejo request sent".to_string(),
        required_scope: decision.required_scope.to_string(),
        approval_required: false,
        target: body.target.clone(),
        repository: None,
        result: None,
        limit: None,
        next_cursor: None,
    };
    if body.dry_run {
        envelope.result = Some(serde_json::json!({
            "dry_run": true, "would_execute": false,
            "workflow": request.workflow, "source_ref": request.r#ref,
            "expected_head_sha": request.expected_head_sha, "input_count": request.inputs.len(),
        }));
        record(
            &audit_body,
            Some(&access.mapping),
            AuditDecision::Allow,
            None,
        );
        return (StatusCode::OK, Json(envelope)).into_response();
    }
    match access
        .forgejo
        .dispatch_workflow(&access.token, &target, &request)
        .await
    {
        Ok((summary, upstream_status)) => {
            let unknown = summary.outcome == WorkflowDispatchOutcome::Unknown;
            record(
                &audit_body,
                Some(&access.mapping),
                if unknown {
                    AuditDecision::DownstreamFailure
                } else {
                    AuditDecision::Allow
                },
                upstream_status,
            );
            envelope.reason = summary.reason.to_string();
            envelope.result =
                Some(serde_json::to_value(summary).expect("typed dispatch receipt serializes"));
            (
                if unknown {
                    StatusCode::BAD_GATEWAY
                } else {
                    StatusCode::OK
                },
                Json(envelope),
            )
                .into_response()
        }
        Err(error) => {
            record(
                &audit_body,
                Some(&access.mapping),
                AuditDecision::DownstreamFailure,
                error.upstream_status(),
            );
            let status = match error {
                WorkflowDispatchError::InvalidRequest => StatusCode::BAD_REQUEST,
                WorkflowDispatchError::StaleRevision => StatusCode::CONFLICT,
                WorkflowDispatchError::PreflightTimeout => StatusCode::GATEWAY_TIMEOUT,
                WorkflowDispatchError::Preflight {
                    status: Some(status),
                }
                | WorkflowDispatchError::Rejected { status }
                    if matches!(status, 401 | 403 | 404) =>
                {
                    StatusCode::from_u16(status).expect("known HTTP status")
                }
                _ => StatusCode::BAD_GATEWAY,
            };
            error_response(status, request_id, &error.to_string())
        }
    }
}
