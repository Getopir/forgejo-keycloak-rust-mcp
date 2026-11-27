# Install

Install from crates.io after publication:

```sh
cargo install forgejo-keycloak-rust-mcp --locked
```

This installs:

```text
forgejo-keycloak-rust-mcpd
forgejo-mcpctl
```

Build:

```sh
cargo test --workspace
cargo build --release -p forgejo-keycloak-rust-mcp
cargo build --release -p forgejo-keycloak-rust-mcp --bin forgejo-mcpctl
```

Run:

```sh
forgejo-keycloak-rust-mcpd \
  --issuer https://keycloak.example.org/realms/forgejo-agents \
  --discovery-url https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration \
  --audience forgejo-mcp \
  --resource https://mcp.example.org/mcp \
  --tls \
  --bind 127.0.0.1:7080 \
  --forgejo-url https://forgejo.example.org \
  --principal-map /etc/forgejo-mcpd/principals.json \
  --max-page-limit 50
```

Warning: for an HTTPS Forgejo deployment, set both the MCP public resource and
Forgejo base URL to `https://` and add `--tls` or `--ssl`. The flag makes setup
fail if `--resource` or `--forgejo-url` is accidentally left as `http://`.
Using a plain local bind such as `127.0.0.1:7080` is still valid behind a trusted
TLS reverse proxy.

HTTPS Forgejo setup command:

```sh
forgejo-keycloak-rust-mcpd \
  --issuer https://keycloak.example.org/realms/forgejo-agents \
  --discovery-url https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration \
  --audience forgejo-mcp \
  --resource https://forgejo.example.org/mcp \
  --ssl \
  --forgejo-url https://forgejo.example.org \
  --principal-map /etc/forgejo-mcpd/principals.json \
  --approval-store /var/lib/forgejo-mcpd/approvals.jsonl \
  --bind 127.0.0.1:7080
```

Keep Forgejo token values in runtime environment variables named by the principal map. Do not store token values in the map or in source control.

Set `FORGEJO_MCPD_OPERATION_RECEIPT_DIR` to a persistent directory shared by every gateway process, and keep `FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` below the service manager's `TimeoutStopSec`. On `SIGTERM` the daemon refuses new MCP work, drains accepted handlers and tracked detached operations, and exits only after they reach durable outcomes. See [Release Artifacts And Restart](Release-Artifacts-And-Restart.md).

## Upgrade To 4.0.0 And Roll Back

Confirm Forgejo is on the supported stable `16.0.x` line and verify its
`/api/v1/version` response. Back up the gateway binary, service configuration,
approval store, and audit log, install `4.0.0`, restart, and confirm `/health`
reports the required and verified Forgejo versions. Then verify modern
`2026-07-28` discovery, the documented negative protocol cases, an authorized
read, and a legacy `2025-03-26` client canary.

There is no state or configuration migration. Version `3.0.1` was not
published to crates.io, so keep the verified pre-upgrade executable until the
acceptance window closes and restore that executable to roll back.

Restart and repeat the health, capability, denial, and authorized-read checks.
Rolling back the gateway does not roll back Forgejo.

CLI wrapper:

```sh
export FORGEJO_MCPCTL_GATEWAY=http://127.0.0.1:7080/mcp
export FORGEJO_MCPCTL_TOKEN_ENV=ACCESS_JWT
export ACCESS_JWT="<keycloak-access-token-from-your-token-broker>"
forgejo-mcpctl repository-metadata forgejo://repository/GetOpir/forgejo-keycloak-rust-mcp
```

## Artifact Finalization Proxy

The nginx include routes the exact Actions `FinalizeArtifact` endpoint to Forgejo on `127.0.0.1:3000`, with 900-second read and send timeouts for finalizing large uploads. Keep this route directed at Forgejo rather than the MCP gateway, and adapt its upstream to the deployed Forgejo bind when necessary. Other routes retain their own timeout settings. CI runs `python3 tools/test_nginx_forgejo_locations.py -v` to reject missing or broadened routes, the gateway upstream, reduced timeouts and missing forwarded headers.

The maintained Forgejo backend adapter also checks Actions task permissions on private attachment downloads. Build and qualify it using the [backend adapter guide](../../deploy/forgejo-mode-cas/README.md), including task repository isolation and draft-release restrictions. A successful API upload alone does not verify the downloaded release bytes.
