# Codeberg Release Text - v4.0.0

Title: `v4.0.0 - MCP 2026-07-28 dual-era gateway`

`v4.0.0` adopts final stateless MCP `2026-07-28` while retaining a bounded
`2025-03-26` compatibility profile for existing clients.

## Highlights

- Authenticated `server/discover` with supported versions, server identity,
  instructions, and private finite cache metadata.
- Per-request protocol metadata and matching `MCP-Protocol-Version`,
  `Mcp-Method`, and conditional `Mcp-Name` routing headers.
- Exact JSON plus SSE Accept validation and required string/number JSON-RPC IDs
  before any operation dispatch.
- JSON Schema 2020-12 tool inputs and scope-filtered tool discovery.
- Existing Keycloak identity, mapped Forgejo principals, Forgejo ACLs,
  exact-payload approvals, audit, bounds, and rate limits remain enforced.
- Legacy initialize, ping, tools/list, and tools/call compatibility remains
  available without session IDs.

Install from crates.io:

```sh
cargo install forgejo-keycloak-rust-mcp --version 4.0.0 --locked
```

See `docs/release-notes/4.0.0.md` for protocol details and upgrade guidance.
No publicly known vulnerability with an assigned CVE was fixed in this
release.
