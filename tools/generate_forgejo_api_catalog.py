#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Generate the Forgejo API coverage report from the pinned Swagger spec."""

from __future__ import annotations

import collections
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "vendor" / "forgejo-api" / "forgejo-17.0.1-swagger.v1.json"
REPORT_PATH = ROOT / "docs" / "generated" / "forgejo-api-coverage.md"
REVIEW_PATH = ROOT / "docs" / "generated" / "forgejo-api-coverage-review-17.0.1.md"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head"}


SEMANTIC_OVERLAY = {
    ("GET", "/repos/{owner}/{repo}"): "list_repository_metadata",
    ("GET", "/repos/{owner}/{repo}/branches/{branch}"): "get_branch_status",
    ("GET", "/repos/{owner}/{repo}/branches"): "list_repository_branches",
    ("POST", "/repos/{owner}/{repo}/branches"): "create_branch",
    ("DELETE", "/repos/{owner}/{repo}/branches/{branch}"): "delete_branch",
    ("PATCH", "/repos/{owner}/{repo}/branch_protections/{name}"): "update_branch_protection",
    ("POST", "/repos/{owner}/{repo}/branch_protections"): "update_branch_protection",
    ("GET", "/repos/{owner}/{repo}/contents/{filepath}"): "get_repository_file",
    ("POST", "/repos/{owner}/{repo}/contents"): "commit_repository_files",
    ("POST", "/repos/{owner}/{repo}/contents/{filepath}"): "create_repository_file",
    ("PUT", "/repos/{owner}/{repo}/contents/{filepath}"): "update_repository_file",
    ("PUT", "/repos/{owner}/{repo}/collaborators/{collaborator}"): "grant_repository_collaborator_access",
    ("PATCH", "/repos/{owner}/{repo}"): "update_repository",
    ("DELETE", "/repos/{owner}/{repo}"): "delete_repository",
    ("POST", "/orgs/{org}/teams"): "create_organization_team",
    ("GET", "/repos/{owner}/{repo}/commits/{ref}/status"): "get_branch_status",
    ("GET", "/repos/{owner}/{repo}/issues"): "list_repository_issues",
    ("POST", "/repos/{owner}/{repo}/issues"): "create_issue",
    ("POST", "/repos/{owner}/{repo}/issues/{index}/comments"): "create_issue_comment",
    ("GET", "/repos/{owner}/{repo}/issues/{index}/comments"): "list_issue_comments",
    ("PATCH", "/repos/{owner}/{repo}/issues/{index}"): "update_issue_state",
    ("POST", "/repos/{owner}/{repo}/milestones"): "create_repository_milestone",
    ("PATCH", "/repos/{owner}/{repo}/milestones/{id}"): "update_repository_milestone",
    ("DELETE", "/repos/{owner}/{repo}/milestones/{id}"): "delete_repository_milestone",
    ("GET", "/repos/{owner}/{repo}/assignees"): "list_repository_assignees",
    ("GET", "/repos/{owner}/{repo}/milestones"): "list_repository_milestones",
    ("GET", "/repos/{owner}/{repo}/milestones/{id}"): "get_repository_milestone",
    ("GET", "/repos/{owner}/{repo}/pulls"): "list_pull_requests",
    ("POST", "/repos/{owner}/{repo}/pulls"): "create_pull_request",
    ("PATCH", "/repos/{owner}/{repo}/pulls/{index}"): "update_pull_request",
    ("POST", "/repos/{owner}/{repo}/pulls/{index}/update"): "update_pull_request_branch",
    ("POST", "/repos/{owner}/{repo}/pulls/{index}/requested_reviewers"): "request_reviewers",
    ("GET", "/repos/{owner}/{repo}/pulls/{index}/reviews"): "list_pull_request_reviews",
    ("POST", "/repos/{owner}/{repo}/pulls/{index}/reviews"): "submit_pull_request_review",
    ("POST", "/repos/{owner}/{repo}/pulls/{index}/reviews/{id}"): "submit_pull_request_review",
    ("GET", "/repos/{owner}/{repo}/pulls/{index}.{diffType}"): "get_pull_request_diff",
    ("GET", "/repos/{owner}/{repo}/releases"): "list_releases",
    ("POST", "/repos/{owner}/{repo}/actions/workflows/{workflowfilename}/dispatches"): "dispatch_workflow",
    ("GET", "/repos/{owner}/{repo}/actions/runs"): "list_action_runs",
    ("POST", "/repos/{owner}/{repo}/actions/runs/{run_id}/rerun"): "rerun_action_run",
    ("POST", "/repos/{owner}/{repo}/actions/jobs/{job_id}/rerun"): "rerun_failed_action_job",
    ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}"): "list_action_run_jobs",
    ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/jobs"): "list_action_run_jobs",
    ("GET", "/repos/{owner}/{repo}/actions/jobs/{job_id}/logs"): "get_action_job_logs",
    ("GET", "/repos/{owner}/{repo}/actions/runs/{run_id}/artifacts"): "list_action_run_artifacts",
    ("GET", "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}"): "download_action_artifact",
    ("GET", "/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/zip"): "download_action_artifact",
    ("GET", "/repos/{owner}/{repo}/actions/runners"): "list_action_runners",
    ("GET", "/orgs/{org}/actions/runners"): "list_action_runners",
    ("GET", "/admin/actions/runners"): "list_action_runners",
    ("GET", "/repos/{owner}/{repo}/actions/runners/registration-token"): "get_action_runner_registration_token",
    ("GET", "/orgs/{org}/actions/runners/registration-token"): "get_action_runner_registration_token",
    ("GET", "/admin/actions/runners/registration-token"): "get_action_runner_registration_token",
    ("DELETE", "/repos/{owner}/{repo}/actions/runners/{runner_id}"): "delete_action_runner",
    ("DELETE", "/orgs/{org}/actions/runners/{runner_id}"): "delete_action_runner",
    ("DELETE", "/admin/actions/runners/{runner_id}"): "delete_action_runner",
    ("POST", "/repos/{owner}/{repo}/releases"): "create_release",
    ("POST", "/repos/{owner}/{repo}/releases/{id}/assets"): "upload_release_asset",
    ("GET", "/repos/{owner}/{repo}/wiki/pages"): "list_wiki_pages",
    ("GET", "/repos/{owner}/{repo}/wiki/page/{pageName}"): "get_wiki_page",
    ("POST", "/repos/{owner}/{repo}/wiki/new"): "create_wiki_page",
    ("PATCH", "/repos/{owner}/{repo}/wiki/page/{pageName}"): "update_wiki_page",
    ("GET", "/notifications"): "list_notifications",
    ("GET", "/repos/{owner}/{repo}/hooks"): "list_webhooks",
    ("GET", "/repos/{owner}/{repo}/hooks/{id}"): "get_webhook",
    ("POST", "/repos/{owner}/{repo}/hooks"): "create_webhook",
    ("PATCH", "/repos/{owner}/{repo}/hooks/{id}"): "update_webhook",
    ("DELETE", "/repos/{owner}/{repo}/hooks/{id}"): "delete_webhook",
    ("POST", "/repos/{owner}/{repo}/hooks/{id}/tests"): "test_webhook",
    ("GET", "/orgs/{org}/hooks"): "list_webhooks",
    ("GET", "/orgs/{org}/hooks/{id}"): "get_webhook",
    ("POST", "/orgs/{org}/hooks"): "create_webhook",
    ("PATCH", "/orgs/{org}/hooks/{id}"): "update_webhook",
    ("DELETE", "/orgs/{org}/hooks/{id}"): "delete_webhook",
    ("POST", "/repos/{owner}/{repo}/pulls/{index}/merge"): "merge_pull_request",
}


# Reviewed MCP operations that share one endpoint with its primary operation.
# The endpoint row stays single so 512 endpoints stay 512 rows; the semantic
# table names every reviewed operation on that row.
ADDITIONAL_SEMANTIC_OVERLAY = {
    ("PATCH", "/repos/{owner}/{repo}/issues/{index}"): "update_issue_milestone",
}


def target_type(path: str, tags: list[str]) -> str:
    if "/admin" in path or "admin" in tags:
        return "admin"
    if path.startswith("/activitypub") or "activitypub" in tags:
        return "activity_pub"
    if "/pulls" in path:
        return "pull_request"
    if "/issues" in path:
        return "issue"
    if "/releases" in path:
        return "release"
    if "/notifications" in path:
        return "notification"
    if "/orgs" in path:
        return "organization"
    if "/repos" in path or "repository" in tags:
        return "repository"
    if "/settings" in path:
        return "settings"
    if "/user" in path or "/users" in path:
        return "user"
    return "unknown"


def risk(method: str, path: str, operation_id: str, kind: str) -> str:
    operation_id = operation_id.lower()
    path = path.lower()
    if kind == "admin" or "/sudo" in path:
        return "site_admin"
    if method == "DELETE" or "delete" in operation_id or "purge" in operation_id:
        return "destructive"
    if any(token in path for token in ("token", "secret", "/keys", "/hooks", "/oauth2")):
        return "secret"
    if kind == "activity_pub" and method != "GET":
        return "network_egress"
    if method in {"GET", "HEAD"}:
        return "read_private"
    if "/comments" in path or "comment" in operation_id:
        return "write_additive"
    return "write_mutating"


def approval_required(risk_name: str) -> bool:
    return risk_name in {
        "write_mutating",
        "destructive",
        "network_egress",
        "secret",
        "site_admin",
        "long_running",
    }


def endpoints(spec: dict) -> list[dict]:
    rows = []
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            if method not in HTTP_METHODS:
                continue
            method_name = method.upper()
            tags = operation.get("tags") or []
            op_id = operation.get("operationId") or ""
            kind = target_type(path, tags)
            semantic = SEMANTIC_OVERLAY.get((method_name, path))
            additional = ADDITIONAL_SEMANTIC_OVERLAY.get((method_name, path))
            risk_name = risk(method_name, path, op_id, kind)
            if semantic == "create_repository_milestone":
                risk_name = "write_additive"
            elif semantic in {"create_webhook", "update_webhook"}:
                risk_name = "write_mutating"
            elif semantic == "test_webhook":
                risk_name = "network_egress"
            rows.append(
                {
                    "method": method_name,
                    "path": path,
                    "operation_id": op_id,
                    "target_type": kind,
                    "risk": risk_name,
                    "approval_required": semantic
                    not in {
                        "dispatch_workflow",
                        "rerun_action_run",
                        "rerun_failed_action_job",
                        "list_action_runners",
                        "get_action_runner_registration_token",
                        "list_webhooks",
                        "get_webhook",
                        "test_webhook",
                    }
                    and approval_required(risk_name),
                    "exposure": "semantic_overlay" if semantic else "disabled",
                    "semantic_operation": semantic or "",
                    "additional_semantic_operation": additional or "",
                }
            )
    return sorted(rows, key=lambda row: (row["path"], row["method"]))


def main() -> None:
    raw = SPEC_PATH.read_bytes()
    spec = json.loads(raw.decode("utf-8"))
    rows = endpoints(spec)
    by_risk = collections.Counter(row["risk"] for row in rows)
    by_target = collections.Counter(row["target_type"] for row in rows)
    semantic = [row for row in rows if row["exposure"] == "semantic_overlay"]
    destructive = [row for row in rows if row["risk"] == "destructive"]
    admin = [row for row in rows if row["target_type"] == "admin"]
    sha256 = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()

    lines = [
        "# Forgejo API Coverage",
        "",
        "Generated from the pinned Forgejo Swagger document.",
        "",
        f"- Source version: `{spec.get('info', {}).get('version', 'unknown')}`",
        f"- Pinned spec: `{SPEC_PATH.relative_to(ROOT).as_posix()}`",
        f"- SHA-256: `{sha256}`",
        f"- Refresh review: `{REVIEW_PATH.relative_to(ROOT).as_posix()}`",
        f"- Total operations: `{len(rows)}`",
        f"- Semantic overlay operations: `{len(semantic)}`",
        f"- Disabled metadata-only operations: `{len(rows) - len(semantic)}`",
        f"- Approval-required operations: `{sum(1 for row in rows if row['approval_required'])}`",
        f"- Destructive operations: `{len(destructive)}`",
        f"- Admin operations: `{len(admin)}`",
        "",
        "## Policy",
        "",
        "Generated coverage does not mean generic execution. Only endpoints with",
        "`semantic_overlay` exposure are reachable through named MCP tools. Every other",
        "endpoint remains disabled until it receives a reviewed semantic operation,",
        "scope, risk class, output limit, and approval policy.",
        "",
        "## Risk Counts",
        "",
        "| Risk | Count |",
        "| --- | ---: |",
    ]
    lines.extend(f"| `{name}` | {count} |" for name, count in sorted(by_risk.items()))
    lines.extend(["", "## Target Counts", "", "| Target | Count |", "| --- | ---: |"])
    lines.extend(f"| `{name}` | {count} |" for name, count in sorted(by_target.items()))
    lines.extend(
        [
            "",
            "## Semantic Overlay",
            "",
            "| MCP operation | Method | Path | Forgejo operationId | Risk | Approval |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for row in semantic:
        operations = " / ".join(
            f"`{operation}`"
            for operation in (
                row["semantic_operation"],
                row["additional_semantic_operation"],
            )
            if operation
        )
        lines.append(
            "| {operations} | `{method}` | `{path}` | `{operation_id}` | `{risk}` | `{approval}` |".format(
                **row,
                operations=operations,
                approval="yes" if row["approval_required"] else "no",
            )
        )
    lines.extend(
        [
            "",
            "## Disabled Destructive/Admin Examples",
            "",
            "| Method | Path | operationId | Risk | Target |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for row in sorted(destructive + admin, key=lambda row: (row["path"], row["method"]))[:40]:
        lines.append(
            f"| `{row['method']}` | `{row['path']}` | `{row['operation_id']}` | `{row['risk']}` | `{row['target_type']}` |"
        )

    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {REPORT_PATH.relative_to(ROOT)} from {len(rows)} operations")


if __name__ == "__main__":
    main()
