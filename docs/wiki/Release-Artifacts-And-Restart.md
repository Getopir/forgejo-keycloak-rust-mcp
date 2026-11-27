# Release Artifacts And Restart

Production releases publish `forgejo-keycloak-rust-mcpd`, `forgejo-mcpctl`, a
source-bound `manifest.json` and `SHA256SUMS`. The artifact job installs its own
Node/CA checkout runtime and repeats the pinned internal-CA bootstrap before
the first checkout; a focused workflow regression fails on missing Node or
missing/reordered CA preparation. The manifest binds the exact Git
commit and tree, clean checkout, locked dependency digest, release profile,
target platform, per-artifact size/SHA-256/mode and the required CI checks.
Internal pull requests and main pushes run the same production build and artifact verification after the Rust checks. Both jobs must pass before merge; production activation still requires the exact main artifact. The job verifies the base image's existing read-only system CA bundle and creates a private pinned-CA bundle instead of upgrading the system trust store. The locked build uses one compiler worker.

Deployment identity is the source commit and tree, the producing run URL recorded in manifest `checks[].detail`, and authenticated Actions artifact metadata for that exact accepted main push run. An artifact name alone is not deployment authority. A pull-request artifact is never relabeled as a main release.

The upload step uses the maintained SHA-pinned Forgejo-compatible action from `Rawholding/Punch`; generic GitHub `upload-artifact@v4` and mutable action references fail validation. A successful compile or manifest check without successful upload does not qualify delivery.

Verify a downloaded set before staging:

```sh
python3 tools/release_artifact.py verify \
  --manifest dist/manifest.json \
  --directory dist \
  --sums dist/SHA256SUMS \
  --expect commit=<source-commit> \
  --expect tree=<source-tree> \
  --expect target=x86_64-unknown-linux-gnu
```

A wrong revision, tree, platform, size, digest or file name is rejected.

## Graceful Shutdown

On `SIGTERM` or `SIGINT` the gateway refuses new MCP operations with `503`,
stops accepting connections, drains accepted HTTP handlers and tracked detached
operation tasks, and exits only after they reach durable receipt outcomes.
`--shutdown-drain-timeout-seconds` (default `75`) bounds the drain and must stay
below the service manager's `TimeoutStopSec`. On expiry the process exits
non-zero and leaves a dispatched receipt ambiguous; restart reconciliation
reports it as `unknown` and never fabricates success.

`/health` reports `version`, `build_commit`, `build_tree`,
`operation_receipts` (`configured` or `disabled`), the drain timeout and
`status` (`ok` or `draining`).

## Host Activation

The gateway service never updates itself. A separate host coordinator uses
`tools/host_release_update.py` to stage a verified artifact, record a staging
receipt, stop the service, atomically replace the binary, start the service and
wait for `/health` to confirm the expected build and `operation_receipts=configured`.
Staging refuses a wrong host platform/architecture/target before creating host
state, and a dry run does not rewrite an existing receipt. Activation fsyncs the
previous binary backup and every newly created directory entry before the
first stop, then persists an operation intent and each phase before mutating
the service; rollback quiesces the failed daemon, restores and verifies the
previous binary and previous health/PID before recording `rolled_back`.
Receipt, pointer, staging and fallback directory chains receive the required
per-entry directory fsync; a failed parent/own-directory barrier leaves the
entry unpublished, and a retry re-fsyncs the previously failed containing
parent before success. This is local ordering evidence, not a power-loss
qualification. A stop request is
consequential before invocation: a nonzero result or timeout inspects the
actual unit state, recovers only when quiescence is proved, and otherwise
records `unknown` without retry. If `active.json` cannot be published after a
healthy start, the daemon is preserved, the command returns non-zero and a
durable pointer-reconciliation action is recorded. Durable activation,
rollback and reconciliation receipts are written under the release root. The tool preserves
the environment file, principal map, PAT references, approval/PR queue stores
and operation receipts by digest only; activation refuses unresolved operation
receipts until an operator explicitly acknowledges them.

The full command sequence, preserved paths and rollback behavior are documented
in the repository at
[docs/operations/release-artifacts-and-restart.md](https://codeberg.org/GetOpir/forgejo-keycloak-rust-mcp/src/branch/main/docs/operations/release-artifacts-and-restart.md).
