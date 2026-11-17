# forgejo-keycloak-rust-mcp

Clean-room Rust MCP gateway for Forgejo with Keycloak identity and Forgejo ACL
enforcement.

The 4.8 candidate adds `rerun_failed_action_job` for one failed job in a terminal
failed same-repository PR run at the current open PR head. It requires explicit
authorization to invalidate ALL run artifacts and rerun dependent jobs. Both rerun
operations use existing repository-write authority, bounded exact-run/job proof
and explicit unknown outcomes. Forgejo 16 remains supported for older operations; rerun is available
only on reviewed stable Forgejo 17.0.x from 17.0.1. See the
[operation reference](../../docs/mcp-functions.md#failed-pr-job-rerun).

Release `4.4.0` extends `update_branch_protection` with independently approved required CI checks, administrator enforcement and safe creation of an absent exact `main` rule. See [operation settings and approval requirements](../../docs/mcp-functions.md#branch-protection).

Release `4.3.0` adds bounded action artifact metadata and Keycloak-authenticated HTTP streaming without exposing Forgejo credentials or binary payloads through MCP. The stream uses an artifact-specific policy and audit target, sends a private non-cacheable response, and emits one terminal audit record at EOF, stream failure, byte-cap termination, or client drop. Release `4.0.0` implements final stateless MCP `2026-07-28`, including
`server/discover`, per-request protocol metadata, Streamable HTTP routing-header
validation, private scope-aware discovery caching, and bounded legacy
`2025-03-26` initialization compatibility.

Keycloak authenticates the caller. The Rust gateway authorizes the requested
operation class. Forgejo remains the final authority for repository and
organization access.

CI diagnostics bind one candidate run and real terminal job attempt, redact complete bounded UTF-8 logs, and return explicit truncation and diagnostic-byte digests. Audit records contain validated repository/run/job/attempt/head identity, never raw invalid candidate input or log content. Dispatcher and authenticated JSON-RPC tests cover mapped identity, upstream ACL denial, redaction, response budgets and rerun rejection using isolated durable audit files. Review reads preserve exact upstream commit IDs and complete verdict bodies. Configured whole-operation deadlines and safe phase logs support timeout diagnosis without exposing credentials. See [MCP functions](../../docs/mcp-functions.md#exact-attempt-ci-diagnostics) and [configuration](../../docs/configuration.md).

The package installs two binaries:

```text
forgejo-keycloak-rust-mcpd
forgejo-mcpctl
```

Install from crates.io:

```sh
cargo install forgejo-keycloak-rust-mcp --locked
```

For an HTTPS Forgejo deployment, run the daemon with HTTPS public URLs and add
`--tls` or `--ssl` so setup fails if a public URL is accidentally left as
`http://`:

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

The local bind can remain plain HTTP when a trusted reverse proxy terminates TLS.

Source, issues, releases, and documentation are hosted on Codeberg:

https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp
