// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authenticated same-event rerun with exact preflight attribution and no implicit replay.

use super::*;
use forgejo::{ActionJobRerunRequest, ActionRerunError, ActionRerunOutcome, ActionRerunRequest};

pub(super) async fn rerun_response(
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
            return Err(ActionRerunError::InvalidRequest);
        }
        let target = NumberedTarget::parse(body.target.as_deref().unwrap_or_default())
            .map_err(|_| ActionRerunError::InvalidRequest)?;
        let (request, job_request) = if body.operation == "rerun_failed_action_job" {
            let job = ActionJobRerunRequest::from_body(
                body.body.as_deref(),
                state.action_log_limits.input_bytes,
            )?;
            (job.run_request(), Some(job))
        } else {
            (
                ActionRerunRequest::from_body(
                    body.body.as_deref(),
                    state.action_log_limits.input_bytes,
                )?,
                None,
            )
        };
        Ok((target, request, job_request))
    })();
    let (target, request, job_request) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            record(&audit_body, None, AuditDecision::Deny, None);
            return error_response(StatusCode::BAD_REQUEST, request_id, &error.to_string());
        }
    };
    audit_body.target = Some(format!(
        "forgejo://action-rerun/{}/{}/{}?head={}&attempt={}&status={}",
        target.repository.owner,
        target.repository.repo,
        target.number,
        request.expected_head_sha,
        request.expected_attempt,
        request.expected_status.as_str()
    ));
    if let Some(job) = &job_request {
        audit_body.target = audit_body.target.map(|target| {
            format!(
                "{target}&job_id={}&run_artifact_reset=true&dependent_jobs_may_rerun=true",
                job.job_id
            )
        });
    }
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
        reason: "same-run rerun result".to_string(),
        required_scope: decision.required_scope.to_string(),
        approval_required: false,
        target: body.target.clone(),
        repository: None,
        result: Some(serde_json::Value::Null),
        limit: None,
        next_cursor: None,
    };
    let mut limits = state.action_log_limits;
    // The outer envelope stays fixed; its result carries the accepted or uncertain outcome.
    let envelope_bytes = serde_json::to_vec(&envelope)
        .expect("typed rerun envelope serializes")
        .len()
        - 4;
    limits.output_bytes = limits.output_bytes.saturating_sub(envelope_bytes);
    if limits.output_bytes == 0 {
        record(
            &audit_body,
            Some(&access.mapping),
            AuditDecision::Deny,
            None,
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            request_id,
            "Actions rerun envelope exceeds configured output bytes",
        );
    }
    if body.dry_run {
        envelope.result = Some(serde_json::json!({"dry_run":true,"would_execute":false,
            "run_id":target.number,"expected_head_sha":request.expected_head_sha,
            "expected_attempt":request.expected_attempt,"expected_status":request.expected_status}));
        if let Some(job) = &job_request {
            let preview = envelope.result.as_mut().expect("preview is present");
            preview["job_id"] = job.job_id.into();
            preview["run_artifact_reset_authorized"] = true.into();
            preview["dependent_jobs_may_rerun"] = true.into();
        }
        if serde_json::to_vec(&envelope)
            .expect("typed rerun preview serializes")
            .len()
            > state.action_log_limits.output_bytes
        {
            record(
                &audit_body,
                Some(&access.mapping),
                AuditDecision::Deny,
                None,
            );
            return error_response(
                StatusCode::BAD_REQUEST,
                request_id,
                "Actions rerun preview exceeds configured output bytes",
            );
        }
        record(
            &audit_body,
            Some(&access.mapping),
            AuditDecision::Allow,
            None,
        );
        return (StatusCode::OK, Json(envelope)).into_response();
    }
    let outcome = match job_request {
        Some(job) => {
            access
                .forgejo
                .rerun_failed_action_job(&access.token, &target, &job, limits)
                .await
        }
        None => {
            access
                .forgejo
                .rerun_action_run(&access.token, &target, &request, limits)
                .await
        }
    };
    match outcome {
        Ok((summary, upstream)) => {
            let unknown = summary.outcome == ActionRerunOutcome::Unknown;
            record(
                &audit_body,
                Some(&access.mapping),
                if unknown {
                    AuditDecision::DownstreamFailure
                } else {
                    AuditDecision::Allow
                },
                upstream,
            );
            envelope.result =
                Some(serde_json::to_value(summary).expect("typed rerun receipt serializes"));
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
                ActionRerunError::InvalidRequest => StatusCode::BAD_REQUEST,
                ActionRerunError::StaleIdentity | ActionRerunError::Nonterminal => {
                    StatusCode::CONFLICT
                }
                ActionRerunError::PreflightTimeout => StatusCode::GATEWAY_TIMEOUT,
                ActionRerunError::UnsupportedServer => StatusCode::NOT_IMPLEMENTED,
                ActionRerunError::Preflight {
                    status: Some(status),
                }
                | ActionRerunError::Rejected { status }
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
