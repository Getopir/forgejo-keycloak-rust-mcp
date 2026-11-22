# Release Binaries, Graceful Shutdown And Host Activation

This runbook separates three roles:

- CI builds a source-bound production binary and manifest.
- A separate host coordinator stages, activates and reconciles that artifact.
- The gateway process drains its own accepted work on `SIGTERM`; it never
  updates, restarts or observes its own restart.

The source writer does not install a toolchain on a production host, does not
restart a live service and does not edit configuration or state stores while
delivering a source change.

## Source-Bound Artifact

`.forgejo/workflows/ci.yml` builds `forgejo-keycloak-rust-mcpd` and
`forgejo-mcpctl` with `cargo build --locked --release` only after the `rust`
job passed for an internal pull request or a push to `main`. Both checks must
pass before merge. The `release-artifact` job records the exact
`HEAD` commit and tree, refuses a dirty checkout and publishes:

```text
dist/manifest.json
dist/SHA256SUMS
dist/forgejo-keycloak-rust-mcpd
dist/forgejo-mcpctl
```

The `release-artifact` job runs in a fresh container and therefore installs
its own checkout runtime (`curl`, `git`, `nodejs`,
`openssl`, `python3`) and repeats the pinned internal-CA bootstrap before the
first JavaScript checkout action. Environment from the `rust` job is not
inherited. `tools/test_release_artifact_workflow.py` asserts that missing Node,
missing/reordered CA preparation or a checkout before prerequisites fails.

The runner's system certificate store is read-only. The producer verifies and copies the base image's existing CA bundle into its private pinned-CA bundle; it does not upgrade `ca-certificates` or run `update-ca-certificates`. Pull-request artifacts qualify the real producer but are not main releases. Production activation requires the artifact from the exact accepted main revision. The locked build uses one compiler worker to bound per-job memory while CI schedules other jobs.

Deployment identity is the source commit and tree, the producing run URL recorded in manifest `checks[].detail`, and authenticated Actions artifact metadata for that exact accepted main push run. An artifact name alone is not deployment authority. A pull-request artifact is never relabeled as a main release.

Artifact upload uses the maintained Forgejo-compatible action pinned to `0441a3eddb0571b096a347c033b5ffb4f1bde2b2` in `Rawholding/Punch`. The generic GitHub `upload-artifact@v4` action rejects this Forgejo runtime. The workflow regression rejects the generic action and mutable replacement references; the real PR producer must also complete upload successfully.

A published hosted release is handled by
`.forgejo/workflows/release-sbom.yml`. It verifies that the release tag is on
`main`, that the commit's required CI status is `success`, builds in the
pinned `rust:1.95` container and attaches the binaries, manifest and SBOMs to
the release.

`manifest.json` binds:

- product and version;
- source `commit` and `tree`, a clean checkout and the `Cargo.lock` digest;
- release profile, build target, platform, architecture and `rustc` version;
- every required check that succeeded, with its producing run URL in `checks[].detail`;
- each artifact name, byte size, SHA-256 and file mode.

Verify a downloaded artifact set before staging:

```sh
python3 tools/release_artifact.py verify \
  --manifest dist/manifest.json \
  --directory dist \
  --sums dist/SHA256SUMS \
  --expect commit=<40-hex-source-commit> \
  --expect tree=<40-hex-source-tree> \
  --expect target=x86_64-unknown-linux-gnu
```

The verifier rejects a wrong revision, tree, platform, architecture, size,
digest, mode, unsafe or duplicate name, an unknown manifest field and a
`SHA256SUMS` file that disagrees with the manifest. The regression suite is:

```sh
python3 tools/test_release_artifact.py
```

## Graceful Shutdown

The daemon serves through `axum::serve(...).with_graceful_shutdown(...)`.
`SIGTERM` or `SIGINT`:

1. Closes the operation gate, so a new MCP operation is refused with `503`
   instead of being accepted after the drain started.
2. Stops accepting new TCP connections through the HTTP server's graceful
   shutdown.
3. Lets accepted handlers finish and lets detached operation tasks reach their
   durable receipt outcome. An MCP operation runs in a tracked task, so a
   client disconnect does not abort an upstream mutation that already has a
   dispatched receipt.
4. Waits up to `--shutdown-drain-timeout-seconds` (default `75`) for both the
   HTTP server and the tracked tasks.
5. Exits `0` after a complete drain. On expiry it logs the remaining task
   count and exits non-zero without promoting a dispatched receipt to
   `succeeded` and without releasing it. The next process reconciles that
   receipt as `unknown` from authoritative readback; a forced stop never
   fabricates a terminal outcome.

`/health` reports the release identity and drain state:

```json
{
  "service": "forgejo-mcpd",
  "status": "ok",
  "version": "4.14.0",
  "build_commit": "<40-hex>",
  "build_tree": "<40-hex>",
  "operation_receipts": "configured",
  "shutdown_drain_timeout_seconds": 75,
  "required_forgejo_version": "16.0.0",
  "verified_forgejo_version": "16.0.0"
}
```

`status` changes to `draining` once shutdown starts. Keep the drain deadline
below the service manager's stop timeout. The maintained unit example uses:

```ini
[Service]
EnvironmentFile=/etc/forgejo-mcpd/forgejo-mcpd.env
ExecStart=/usr/local/bin/forgejo-keycloak-rust-mcpd
KillSignal=SIGTERM
TimeoutStopSec=90
Restart=on-failure
RestartSec=5
```

The CI artifact build embeds `FORGEJO_MCPD_BUILD_COMMIT` and
`FORGEJO_MCPD_BUILD_TREE`. `build_commit` and `build_tree` therefore identify
the bytes that are running, not the checkout an operator believes is running.

## Host-Supervised Staging And Activation

`tools/host_release_update.py` is for the separate host coordinator. Run it
from a checkout that contains the verified tool; never from the gateway
service account and never as part of a source PR.

Stage a verified artifact under a versioned directory and write a durable
staging receipt:

```sh
python3 tools/host_release_update.py stage \
  --artifact-dir /srv/releases/incoming \
  --release-root /var/lib/forgejo-mcpd \
  --expect-commit <40-hex-source-commit> \
  --expect-tree <40-hex-source-tree> \
  --actor <operator> \
  --apply
```

The release id is `<version>-<commit-prefix>`; staged files live under
`/var/lib/forgejo-mcpd/releases/<release-id>/` with
`staging-receipt.json`. Staging verifies the manifest against the actual host
platform, architecture and target (`linux`, `x86_64`/`aarch64`) before creating
any host state, so a correctly hashed artifact for another platform is refused.
A dry run on an already staged release verifies and reports it without
rewriting its receipt.

Inspect the activation plan without changing the host:

```sh
python3 tools/host_release_update.py activate \
  --release-root /var/lib/forgejo-mcpd \
  --release-id <release-id> \
  --binary-target /usr/local/bin/forgejo-keycloak-rust-mcpd \
  --service forgejo-keycloak-rust-mcpd.service \
  --health-url http://127.0.0.1:7080/health \
  --operation-receipt-dir /var/lib/forgejo-mcpd/operation-receipts \
  --preserve /etc/forgejo-mcpd/forgejo-mcpd.env \
  --preserve /etc/forgejo-mcpd/principals.json \
  --preserve /var/lib/forgejo-mcpd/approvals.jsonl \
  --preserve /var/lib/forgejo-mcpd/operation-receipts \
  --actor <operator>
```

Add `--apply` only after an independent review of the plan. With `--apply` the
tool takes an exclusive host lock, copies the current binary into a versioned
`previous/` directory, fsyncs the copied file, its directory and every newly
created parent/ancestor directory entry, then verifies the digest and persists
and fsyncs an activation intent with an operation id and the verified previous
digest. Any backup file or directory barrier failure aborts before the service
is touched. Only then does it stop the service. It records each consequential phase (`prepared`, `stopping`,
`stopped`, `installing`, `installed`, `starting`, `active`) so an interrupted
or failed process can be reconstructed.

Activation refuses to proceed without a ready pre-activation health baseline,
so rollback always has a previous identity to verify. A failed start is never
reported as success while the replacement daemon may still be running. Rollback first stops and quiesces the failed unit under the
finite stop policy, restores the previous binary, verifies its digest, starts
it and verifies the previous health/build identity and a changed main PID.
Only that complete proof records `rolled_back`. Missing proof records
`rollback_failed` with a recovery stage.

Receipt, pointer and fallback directory chains are created with per-entry
directory fsync. A directory created by a call whose parent or own-directory
barrier failed is not treated as published: a fail-then-retry re-fsyncs the
previously failed containing parent before it can report success, including
pre-existing intermediate entries. Staging fsyncs both the target parent and
the source release root after its cross-directory rename. These barriers establish local
filesystem ordering evidence, not a power-loss qualification.

A stop request is treated as consequential before it is invoked. A nonzero
stop result, `OSError` or service-manager timeout causes the tool to inspect
the actual unit state under the host lock: if the unit is proved inactive or
failed, verified previous-release recovery proceeds; otherwise the receipt
records `unknown` with `stop-requested-state-unproven` and the stop is never
blindly retried.

If the healthy new daemon starts but `active.json` cannot be published, the
daemon is preserved and the command returns non-zero with
`incomplete_publication=active-pointer` and a durable
`active-pointer-reconciliation` receipt naming the required publication
action. A failed activation-receipt write goes to an independent
`activation-fallback.jsonl` diagnostic line.

Durable receipts are written atomically under
`/var/lib/forgejo-mcpd/receipts/` and the current release is recorded in
`active.json`. The tool records only the existence and digest of preserved
paths. It never edits the environment file, the principal map, PAT environment
references, the approval store, PR queue state or operation receipts, and it
does not run Git, reset a source checkout or modify existing source changes.

### Ambiguous Operation Receipts

Before activation, the tool scans the configured operation-receipt directory
for `recorded`, `dispatched` or `unknown` records. Those are not modified or
released. Activation refuses to continue until an operator inspects them and
passes `--acknowledge-ambiguous-receipts`. A generic readback, including
`merged=true`, remains resolution evidence and does not attribute the effect
to the exact operation.

### Reconciliation

After activation, or after an interrupted host update, record the running
digest and any drift:

```sh
python3 tools/host_release_update.py reconcile \
  --release-root /var/lib/forgejo-mcpd \
  --release-id <release-id> \
  --binary-target /usr/local/bin/forgejo-keycloak-rust-mcpd \
  --health-url http://127.0.0.1:7080/health \
  --operation-receipt-dir /var/lib/forgejo-mcpd/operation-receipts \
  --actor <operator>
```

The command exits `2` when the installed binary digest, health build commit or
receipt configuration drifts from the staged manifest, and writes a durable
reconciliation receipt. It does not restart the service.

## Required Environment

Deploy the gateway with an explicit durable receipt store rather than accepting
an accidental `503` for receipt-bearing calls after activation:

```sh
FORGEJO_MCPD_OPERATION_RECEIPT_DIR=/var/lib/forgejo-mcpd/operation-receipts
FORGEJO_MCPD_OPERATION_OBSERVER_ID=<deployment-observer-id>
FORGEJO_MCPD_SHUTDOWN_DRAIN_TIMEOUT_SECONDS=75
```

The receipt directory must be persistent, shared by every gateway process and
restricted to the gateway service account. The host coordinator verifies that
`/health` reports `operation_receipts=configured` after activation.

## Host Update Sequence

1. Confirm the release artifact verifies against the expected source commit and
   tree.
2. Stage it with `stage --apply`.
3. Review the `activate` plan, including preserved paths and ambiguous
   receipts.
4. Confirm the current service is healthy and that no unrelated coordinator
   update holds the host lock.
5. Run `activate --apply`; keep the recorded activation or rollback receipt.
6. Run `reconcile` and retain its receipt with the deployment evidence.
7. Perform the independent live readback required by the deployment process.

The source writer owns the PR, tests and artifact evidence. The host coordinator
owns activation and the live restart.
