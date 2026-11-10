# Forgejo API Spec Pin

This directory contains the pinned Forgejo OpenAPI document used for generated
endpoint classification and coverage reporting.

## Current Pin

- Source tag: `https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1`
- Source commit: `363f3dc30beef902b187af5a5244ff7af44901e6`
- OpenAPI template: `templates/swagger/v1_json.tmpl`
- Rendered version: `17.0.1`
- Rendered base path: `/api/v1`
- Pinned file: `forgejo-17.0.1-swagger.v1.json`
- SHA-256: `dc84d216e852f0eed59b29db80e0bcebd91e7b127d62ba31ebd0ed9432a60bc3`
- Retrieved: `2026-11-10`

The UTF-8 public release template is rendered with an empty application sub-URL.
Both root and policy-crate copies have identical LF bytes. The current contract
review is `docs/generated/forgejo-api-coverage-review-17.0.1.md`.

## Historical 16.0.0 Pin

- Source tag: `https://codeberg.org/forgejo/forgejo/src/tag/v16.0.0`
- Source commit: `07ba27a02b8db81be78e336f8597a355c04adb18`
- OpenAPI template: `templates/swagger/v1_json.tmpl`
- Rendered version: `16.0.0`
- Rendered base path: `/api/v1`
- Pinned file: `forgejo-16.0.0-swagger.v1.json`
- SHA-256: `a41f976f1d616e273c0a1855a625928e59e758f324f0b02fc247a25a5469be84`
- Retrieved: `2026-07-17`

Forgejo documents the Swagger UI at `/api/swagger` and the OpenAPI document at
`/swagger.v1.json`.

## Refresh Rule

When refreshing this pin:

1. Resolve and record the intended Forgejo release tag and commit.
2. Render the release's `templates/swagger/v1_json.tmpl` with the release
   version and an empty application sub-URL.
3. Update this file with the version, source URL, retrieval date, byte-for-byte
   filename, and SHA-256.
4. Run `python tools/generate_forgejo_api_catalog.py`.
5. Review classification changes before exposing any endpoint as an MCP tool.

Unknown endpoints are not executable. The generator is allowed to classify them
for review and reporting, but generated execution must stay blocked unless a
reviewed semantic classification exists.
