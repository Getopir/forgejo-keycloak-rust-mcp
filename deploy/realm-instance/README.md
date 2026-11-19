# One gateway instance per identity realm

`forgejo-mcpd` validates exactly one JWT issuer and one JWKS per process. A fleet
whose agents authenticate through more than one Keycloak realm therefore runs one
instance per realm, each on its own public origin. This directory holds the
reviewed deployment shape for that second instance; it adds no code path and does
not change the existing instance.

## Why a second origin, not a path prefix

The daemon serves MCP at `/mcp` and its metadata at
`/.well-known/oauth-protected-resource` and
`/.well-known/oauth-protected-resource/mcp` at the root of its own origin. The MCP
client reads the protected-resource document from the origin of the configured
server URL. Two realms therefore need two origins — for example two TLS ports on
the same host, or two hostnames. A path prefix on the existing origin would need
path-aware discovery and is not supported.

Keep the existing instance unchanged. It stays the identity of every client it
already authenticates.

## Instance environment

Each instance has its own issuer, audience, resource, principal map, approval
store and audit log. Do not point two instances at one approval store: approvals
are bound to a mapped principal and a realm-local identity.

```text
FORGEJO_MCPD_ISSUER=<canonical issuer URL of the second realm>
FORGEJO_MCPD_DISCOVERY_URL=<issuer>/.well-known/openid-configuration
FORGEJO_MCPD_AUDIENCE=<audience the realm puts in the access token>
FORGEJO_MCPD_RESOURCE=<public https URL of this instance, ending in /mcp>
FORGEJO_MCPD_BIND=127.0.0.1:<private port of this instance>
FORGEJO_MCPD_TLS=true
FORGEJO_MCPD_FORGEJO_URL=<canonical https URL of the Forgejo instance>
FORGEJO_MCPD_PRINCIPAL_MAP=<path to this instance's principal map>
FORGEJO_MCPD_APPROVAL_STORE=<path to this instance's approval JSONL>
FORGEJO_MCPD_AUDIT_LOG=<path to this instance's audit JSONL>
```

`FORGEJO_MCPD_AUDIENCE` must match the audience the realm actually issues. When a
realm has no dedicated MCP client scope, the default token audience is the only
value the gateway can require; use it explicitly rather than disabling audience
validation, and rely on the principal map to admit only enumerated subjects.

## Principal map

Copy [`principal-map.example.json`](principal-map.example.json) and replace every
placeholder. Each `subject` is the immutable Keycloak subject of that agent's
service account. `api_token_env` names an environment variable in the gateway
service's own environment; the Forgejo token value never belongs in this file,
the repository, a model context or a log.

An agent with no mapping is denied before any Forgejo call. An agent mapped for one
instance is not admitted by another instance.

## Reverse proxy

[`nginx-locations.conf`](nginx-locations.conf) is the include for the second
origin's TLS server block. It forwards `/mcp`, the protected-resource metadata and
`/capabilities` to the second instance. Artifact streams use a distinct
`/artifacts/` route only when the instance exposes action artifacts; copy that
location from [`../nginx/forgejo-mcp-locations.conf`](../nginx/forgejo-mcp-locations.conf)
and point it at the same private port. Keep the existing origin's routes untouched.

## Verification before admission

1. `GET <resource-origin>/.well-known/oauth-protected-resource` returns the second
   realm as `authorization_servers` and the exact public resource URL.
2. A client-credentials token from that realm, held in memory, completes
   `initialize` and returns `allowed: true` from `gateway_probe` as the mapped
   Forgejo login.
3. The same probe is denied for an unmapped subject.
4. A read through the mapped identity returns the repository the caller may read,
   and a repository it may not read returns the gateway's authorization refusal.
5. Restart the second instance only, then repeat 1 and 2 to prove the mapping and
   token environment persist.

A successful probe is not a delivery or approval receipt. Publication, review,
CI and merge keep their own evidence.
