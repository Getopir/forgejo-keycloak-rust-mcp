# Security Checks

Run these checks before a public release.

## Rust Checks

```sh
cargo fmt --check
cargo check --workspace
cargo test --workspace
```

## Dependency Audit

Install and run `cargo-audit`:

```sh
cargo install --locked cargo-audit
cargo audit
```

`cargo-audit` checks `Cargo.lock` against the RustSec advisory database.

The lockfile selects at least `rustls 0.23.46` and `quinn-proto 0.11.18` to exclude their known vulnerable predecessors. Validate dependency updates with the complete audit and workspace checks; do not suppress advisories to make an update pass.

## Dependency Policy

Install and run `cargo-deny`:

```sh
cargo install --locked cargo-deny
cargo deny check bans licenses sources
```

The repository policy lives in `deny.toml`. CI uses `cargo-audit` as the sole RustSec advisory check, then uses `cargo-deny` for licenses, duplicate dependency warnings, and registry source restrictions. Keeping advisory retrieval in one command prevents a second network fetch from turning an otherwise successful job into a DNS-dependent failure.

## SBOM

Install and run the CycloneDX Cargo plugin:

```sh
cargo install --locked cargo-cyclonedx
cargo cyclonedx --format json
```

This produces one `*.cdx.json` document beside each workspace crate manifest. CI validates SBOM generation on every push and pull request. Publishing a Forgejo release triggers `.forgejo/workflows/release-sbom.yml`, which verifies the released commit and its required CI status, builds locked production binaries, generates the source-bound manifest and attaches the binaries, manifest and SBOM set to that hosted release. The signed local release builder includes those documents in `SHA256SUMS` for publication to Codeberg and other release hosts.

Do not commit generated SBOM files. Attach them to hosted release artifacts.

## CI

`.forgejo/workflows/ci.yml` runs on the attached self-hosted Forgejo Actions runner. Every push and pull request is scanned with the pinned Gitleaks release before the Rust checks run. CI verifies the downloaded scanner archive against its published SHA-256 digest and scans the complete checked-out Git history with redacted findings.

The internal CI and release-SBOM jobs preserve the runner-provided system roots in job-owned CA bundles, append the fingerprint-verified Forgejo intermediate, and export those bundles for OpenSSL, curl, Git, Cargo, and Node. The workflows do not update the container system trust store, so they remain compatible with runners that mount `/etc/ssl/certs` read-only. The current runner provides its populated ambient bundle at `/etc/ssl/certs/ca-certificates.crt`; an equivalent runner configuration may supply that file without a bind mount.

Run the same scan locally with Gitleaks `8.30.1`:

```sh
gitleaks git --redact --no-banner .
```

`.forgejo/workflows/dependency-updates.yml` runs Renovate weekly and opens dependency pull requests; those pull requests must pass the same secret scan, format, check, test, audit, dependency-policy, and SBOM jobs before review.
