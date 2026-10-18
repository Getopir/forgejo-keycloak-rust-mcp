# Security Model

Security layers:

1. Keycloak authenticates the caller.
2. The Rust gateway validates issuer, audience, signature, and expiry.
3. The policy registry checks the operation scope and risk class.
4. Forgejo ACL enforcement is the final authority for future repository operations.

The gateway rejects missing tokens, invalid tokens, wrong-audience tokens, unknown operations, and valid tokens that lack required scopes.

The reviewed dependency lockfile selects at least `rustls 0.23.46` and `quinn-proto 0.11.18`. CI checks the complete lockfile against RustSec without advisory exceptions, then enforces dependency licenses and registry-source restrictions.

The maintained [Threat Model](Threat-Model.md) documents protected assets, trust boundaries, attacker profiles, controls, residual risks, operator assumptions, and review triggers.

Pull requests and pushes are scanned with a checksum-verified, pinned Gitleaks binary before Rust CI checks run. Structured audit events can be exported to an append-only JSONL file on durable storage with `FORGEJO_MCPD_AUDIT_LOG`. Enabled mapped agents are protected by bounded per-identity token buckets; reverse-proxy limits remain required for aggregate and non-agent traffic.

Internal CI and release-SBOM jobs copy the runner-provided system roots into job-owned CA bundles, append the fingerprint-verified Forgejo intermediate, and export those bundles for OpenSSL, curl, Git, Cargo, and Node. They do not modify the container system trust store and therefore support a read-only `/etc/ssl/certs` runner mount. The current runner supplies its populated ambient bundle at `/etc/ssl/certs/ca-certificates.crt`; an equivalent configuration may provide that file without a bind mount.

Report suspected vulnerabilities to the monitored `info@getopir.com` project
role address rather than a maintainer's personal address. Do not use a public
issue. The complete [security policy](https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp/src/branch/main/SECURITY.md)
defines the seven-day acknowledgement target, restricted handling, encrypted
follow-up, coordinated disclosure, status updates, and retention policy.

See [JWKS Cache Limits And Key Rotation](JWKS-Cache-Limits-And-Key-Rotation.md) for the current startup-only JWKS lifecycle and safe signing-key rollover procedure.
