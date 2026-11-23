# Install Guide

## Install From Crates.io

After the crates.io release is published, users can install both binaries with:

```sh
cargo install forgejo-keycloak-rust-mcp --locked
```

Installed binaries:

```text
forgejo-keycloak-rust-mcpd
forgejo-mcpctl
```

## Build From Source

```sh
git clone https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp.git
cd forgejo-keycloak-rust-mcp
cargo test --workspace
cargo build --release -p forgejo-keycloak-rust-mcp
cargo build --release -p forgejo-keycloak-rust-mcp --bin forgejo-mcpctl
```

The release binary is:

```text
target/release/forgejo-keycloak-rust-mcpd
target/release/forgejo-mcpctl
```

## Runtime Service

Create an unprivileged service user and run the daemon behind TLS or a trusted reverse proxy:

```sh
FORGEJO_MCPD_ISSUER=https://keycloak.example.org/realms/forgejo-agents
FORGEJO_MCPD_DISCOVERY_URL=https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration
FORGEJO_MCPD_AUDIENCE=forgejo-mcp
FORGEJO_MCPD_RESOURCE=https://mcp.example.org/mcp
FORGEJO_MCPD_TLS=true
FORGEJO_MCPD_BIND=127.0.0.1:7080
FORGEJO_MCPD_OPERATION_RECEIPT_DIR=/var/lib/forgejo-mcpd/operation-receipts
FORGEJO_MCPD_OPERATION_OBSERVER_ID=forgejo-mcpd-gateway
FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS=75
```

The operation-receipt directory must be persistent and shared by every gateway
process. Without it a receipt-bearing merge fails closed with `503`; see
[durable operation receipts](mcp-functions.md#durable-operation-receipts).

Warning: when Forgejo or the MCP public route is HTTPS, the public URLs must use
`https://`. Add `--tls` or `--ssl` to the daemon command, or set
`FORGEJO_MCPD_TLS=true`, so setup fails instead of advertising or calling an
accidental `http://` URL. The daemon may still bind to `127.0.0.1:7080` over
plain HTTP when TLS is terminated by a local reverse proxy.

For Phase 1 and Phase 2 Forgejo-backed tools, add:

```sh
FORGEJO_MCPD_FORGEJO_URL=https://forgejo.example.org
FORGEJO_MCPD_PRINCIPAL_MAP=/etc/forgejo-mcpd/principals.json
FORGEJO_MCPD_MAX_PAGE_LIMIT=50
FORGEJO_AGENT_READER_TOKEN=...
```

Equivalent HTTPS Forgejo daemon command:

```sh
forgejo-keycloak-rust-mcpd \
  --issuer https://keycloak.example.org/realms/forgejo-agents \
  --discovery-url https://keycloak.example.org/realms/forgejo-agents/.well-known/openid-configuration \
  --audience forgejo-mcp \
  --resource https://forgejo.example.org/mcp \
  --tls \
  --forgejo-url https://forgejo.example.org \
  --principal-map /etc/forgejo-mcpd/principals.json \
  --approval-store /var/lib/forgejo-mcpd/approvals.jsonl \
  --bind 127.0.0.1:7080
```

The principal map stores `api_token_env` names, not token values. Keep `/etc/forgejo-mcpd/forgejo-mcpd.env` and `/etc/forgejo-mcpd/principals.json` out of source control if they contain production identities or runtime token names. The `api_token_env` values must use ASCII letters, digits, and underscore only.

## Systemd Example

```ini
[Unit]
Description=Forgejo Keycloak Rust MCP gateway
After=network-online.target
Wants=network-online.target

[Service]
User=forgejo-mcp
Group=forgejo-mcp
EnvironmentFile=/etc/forgejo-mcpd/forgejo-mcpd.env
ExecStart=/usr/local/bin/forgejo-keycloak-rust-mcpd
KillSignal=SIGTERM
TimeoutStopSec=90
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Keep `/etc/forgejo-mcpd/forgejo-mcpd.env` out of source control. The daemon
drains accepted HTTP work and tracked operation tasks on `SIGTERM`, and keeps
`FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` below `TimeoutStopSec`. See
[release binaries, graceful shutdown and host activation](operations/release-artifacts-and-restart.md)
for source-bound artifacts and the separate host coordinator procedure.

## Upgrade To 4.0.0

1. Confirm Forgejo is on the supported stable `16.0.x` line and
   `GET /api/v1/version` reports a version at or above `16.0.0`.
2. Back up the gateway executable, service unit, non-secret configuration,
   approval store, and audit log according to their retention policies.
3. Install `forgejo-keycloak-rust-mcp` `4.0.0` and restart the service.
4. Confirm `/health` reports `required_forgejo_version` as `16.0.0` and a
   non-null matching `verified_forgejo_version`.
5. Verify modern `2026-07-28` discovery, one authorized read, and the documented
   negative protocol cases. Also run a legacy `2025-03-26` client canary before
   enabling normal traffic.

There is no configuration or state-file migration. Existing clients may remain
on the bounded `2025-03-26` profile while their transport adopts the modern
per-request headers and metadata.

## Roll Back To 3.0.1

Stop the service, restore the backed-up `3.0.1` executable, and restart it with
the unchanged configuration and state files. Version `3.0.1` was not published
to crates.io, so keep the verified pre-upgrade executable until the acceptance
window closes; it is the supported rollback artifact.

Confirm health, capability metadata, an expected denial, and an authorized
read before restoring normal traffic. Rolling back the gateway does not roll
back Forgejo and does not require approval-store or audit-log conversion.

## CLI Wrapper

`forgejo-mcpctl` is optional. It reads the gateway URL from `FORGEJO_MCPCTL_GATEWAY` and reads the bearer token from the environment variable named by `FORGEJO_MCPCTL_TOKEN_ENV`.

```sh
export FORGEJO_MCPCTL_GATEWAY=http://127.0.0.1:7080/mcp
export FORGEJO_MCPCTL_TOKEN_ENV=ACCESS_JWT
export ACCESS_JWT="<keycloak-access-token-from-your-token-broker>"

forgejo-mcpctl repository-metadata forgejo://repository/GetOpir/forgejo-keycloak-rust-mcp
forgejo-mcpctl repository-issues GetOpir/forgejo-keycloak-rust-mcp --state open --limit 25
```

## Reverse Proxy Routes

The public reverse proxy must send the exact MCP endpoint, protected-resource metadata, capability metadata, and every `/artifacts/` request to the gateway bind. Install `deploy/nginx/forgejo-mcp-locations.conf` and include it inside the TLS `server` block before the general Forgejo `location /` route.

The nginx include routes the exact Actions `FinalizeArtifact` endpoint to Forgejo on `127.0.0.1:3000`, with 900-second read and send timeouts for finalizing large uploads. Keep this route directed at Forgejo rather than the MCP gateway, and adapt its upstream to the deployed Forgejo bind when necessary. Other routes retain their own timeout settings. CI runs `python3 tools/test_nginx_forgejo_locations.py -v` to reject missing or broadened routes, the gateway upstream, reduced timeouts and missing forwarded headers.

After each gateway or reverse-proxy deployment, run `nginx -t`, reload nginx, and verify one complete artifact download with a mapped Keycloak identity. A request without a bearer token must be rejected by the gateway. An authenticated request must stream the archive, and the archive's checksum manifest must match its release tarball.
