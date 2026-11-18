# Forgejo Keycloak Rust MCP

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13642/badge)](https://www.bestpractices.dev/projects/13642)

This wiki explains the public `forgejo-keycloak-rust-mcp` project for humans and agents.

## Purpose

The gateway lets agents prove identity through Keycloak before receiving policy decisions for Forgejo-related operations. Forgejo remains the final authority for repository and organization access.

## Start Here

- [Install](Install.md)
- [Configuration](Configuration.md)
- [Features](Features.md)
- [Crates.io Install](Crates-IO-Install.md)
- [MCP Functions](MCP-Functions.md)
- [Generated API Coverage](Generated-API-Coverage.md)
- [Forgejo 16 Release Plan](Forgejo-16-Release-Plan.md)
- [Agent Setup](Agent-Setup.md)
- [Security Model](Security-Model.md)
- [Threat Model](Threat-Model.md)
- [JWKS Cache Limits And Key Rotation](JWKS-Cache-Limits-And-Key-Rotation.md)
- [Credential Rotation And Incident Response](Credential-Rotation-And-Incident-Response.md)
- [Release Artifact Verification](Release-Artifact-Verification.md)
- [Testing And Coverage](Testing-And-Coverage.md)
- [Contributing](Contributing.md)
- [Project Status](Roadmap.md)
- [Remaining Maintainer Backlog](Further-Planned-Improvements.md)

## Source-Controlled Wiki

The canonical wiki source lives in `docs/wiki` in the repository. Hosted Forgejo or Codeberg wiki repositories should be synchronized from these Markdown files.

## Release

Current source candidate: `4.9.0`. Publication and deployment are verified as
separate release operations.

The `1.x` line is the pre-Forgejo-16 compatibility line. Release `4.0.0`
supports stable Forgejo `16.0.x`; `4.9.0` also supports `17.0.x` from `17.0.1`.
Current source candidate: `4.10.0`. Publication and deployment are verified as
separate release operations.

The `1.x` line is the pre-Forgejo-16 compatibility line. Release `4.0.0`
supports stable Forgejo `16.0.x`; `4.10.0` also supports `17.0.x` from `17.0.1`.
Both retain final stateless MCP `2026-07-28` and a
bounded `2025-03-26` client-migration profile.

Release `4.4.0` extends the independently approved branch-protection operation with required CI checks, administrator enforcement and safe creation of an absent exact `main` rule. Existing unrelated settings remain unchanged. See [MCP Functions](MCP-Functions.md).

The 4.7 candidate adds bounded same-event action-run rerun without a new human
approval step. It does not claim a rerun is green CI. See [MCP Functions](MCP-Functions.md).

The 4.8 candidate adds guarded failed-PR job retry with explicit whole-run artifact reset and dependent-job rerun effects. See [MCP Functions](MCP-Functions.md#failed-pr-job-rerun).

The 4.9 candidate adds bounded issue-assignee read and write. `update_issue_state` accepts a reviewed `assignees` replacement (empty clears it) and fails when Forgejo drops it; `list_repository_assignees` exposes the generated assignee read under `forgejo:issue:read`. See [MCP Functions](MCP-Functions.md).
