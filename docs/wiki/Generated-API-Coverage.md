# Generated API Coverage

Version `3.0.0` uses the pinned Forgejo API metadata and classifies it before
any generated endpoint can become an MCP tool.

## Pinned Source

- Forgejo version: `17.0.1`
- Pinned file: `vendor/forgejo-api/forgejo-17.0.1-swagger.v1.json`
- SHA-256: `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`
- Coverage report: `docs/generated/forgejo-api-coverage.md`
- Refresh review: `docs/generated/forgejo-api-coverage-review-17.0.1.md`

## Current Coverage

- Total operations: 512
- Semantic-overlay operations: 75
- Disabled metadata-only operations: 437

The semantic overlay connects reviewed Forgejo endpoints to named MCP
operations such as `list_repository_metadata`, `get_branch_status`, `list_repository_issues`,
`list_repository_milestones`, `get_repository_milestone`,
`create_issue`, `list_pull_requests`, `create_pull_request`, `list_releases`,
`create_release`, `list_wiki_pages`, `get_wiki_page`, `create_wiki_page`,
`update_wiki_page`, `merge_pull_request`, repository content commits,
repository-file and action-run reads, PR updates, reviewer requests, branch
deletion, governed repository lifecycle operations, and repository milestone
create/update/delete. The milestone-only issue link is a second reviewed
operation on the existing issue PATCH endpoint, so it adds no endpoint.

## Safety Rule

Generated coverage is not generic endpoint forwarding. Endpoints are classified
for review and reporting, but they are disabled unless a reviewed semantic
operation exists. Unknown, admin, destructive, secret-bearing, and
network-egress endpoints stay unavailable to normal agents.

## Agent Readback

Agents can inspect the generated catalog with:

```sh
forgejo-mcpctl api-coverage --filter semantic_overlay --limit 25
forgejo-mcpctl api-coverage --filter destructive --query repo --limit 25
forgejo-mcpctl api-coverage --filter admin --limit 25
```

The MCP operation is `forgejo_api_coverage`. It requires
`forgejo:repo:read`, returns bounded pages, and supports `cursor` and `limit`.
