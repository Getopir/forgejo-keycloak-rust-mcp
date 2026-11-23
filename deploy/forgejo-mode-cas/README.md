<!-- SPDX-FileCopyrightText: 2026 GetOPIR contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Forgejo mode-preserving publication backend

This adapter adds an authenticated `/diffpatch-cas` route to the hash-pinned Forgejo source in `source.lock.json`. It preserves Forgejo repository permissions, archive and quota checks, receive hooks, and commit creation. The route requires a complete expected commit and atomically compares the destination reference when Git receives the commit. Creating a new branch requires that destination to remain absent.

The ordinary upstream route is not a compatibility fallback. A stock or rolled-back backend has no `/diffpatch-cas` route and cannot perform these writes. The `X-Forgejo-Diffpatch-CAS: commit-sha-v1` response header advertises support; the unique route and reference lease enforce it. The backend reports its real build version.

The adapter also normalizes API list pagination at the API boundary and at the root cause in `models/db/list.go`: `FindAndCount` now applies the `page < 1 -> 1` guard its sibling `Find` already had, and `GetListOptions` keeps the normalized page for API callers. An absent `limit` uses the documented default page size. Without that normalization `GET /repos/{owner}/{repo}/actions/runs` and `.../actions/tasks` skipped the query limit and scanned the whole action table, loading attributes for every row until the request timed out. The image build runs regression tests for both endpoints with an absent, zero and negative page and with an absent limit, plus a direct `FindAndCount` page-zero test.

Actions artifact retention is enforced in both cleanup phases. The deletion selection accepts every record whose `expired_unix` has passed as well as a record a user marked for deletion or an earlier run marked deleted. Cleanup removes the storage object and then the database row, keeping the row for the next run when storage deletion fails, and a batch that deletes nothing stops the run instead of spinning on the same rows. The image build runs `TestCleanupArtifactRetention`, which fails when an expired artifact record survives a cleanup run and also verifies that an artifact within retention is kept.

Readback returns the actual tree object ID from the tree API and includes file-type changes in the commit's modified-file list. Acceptance independently reconstructs the complete root tree digest and compares the exact changed paths, modes and blob bytes; a commit ID presented as a tree ID or an omitted type change fails acceptance.

## Build and acceptance

Download the source archive named in `source.lock.json` into this directory as `forgejo-v17.0.1.tar.gz`. The archive is intentionally excluded from source control. The preparation and verification scripts require Python 3.12 or newer. `prepare.py` verifies the archive digest and every changed upstream file before writing reviewed replacements into a new directory. `verify.py --archive forgejo-v17.0.1.tar.gz` also corrupts the last checked source input and verifies rejection leaves every source file unchanged. CI runs this gate. An upstream change fails preparation until the source and adapter are reviewed together.

Build with the Dockerfile and an explicit `forgejo-runtime` named build context containing the approved runtime image. Record the runtime image digest, source archive digest, adapter input hashes and resulting image digest. The builder needs Git, Bash, Python, the frontend toolchain and the pinned Go image; Bash is required by Forgejo receive hooks. Bound build memory, CPU and duration externally. The Dockerfile runs the expected-reference regression tests before compiling the server; a failed test prevents creation of the runtime image.

Run the resulting image in an isolated, loopback-bound fixture with private temporary storage, an independent test identity, SQLite and outbound mail disabled. Acceptance must verify executable and symlink modes, exact binary bytes, mode-only changes, file type replacement, exact parent and changed paths, stale-commit refusal, and concurrent existing/new-branch requests with exactly one winner. Also test an unpatched image: the CAS route must return 404 without changing the repository. Retain the structured acceptance receipt and remove only the owned fixture resources.

## Promotion and future updates

Keep `FORGEJO_MCPD_STRICT_DIFFPATCH_CAS=false` until the candidate backend passes isolated acceptance. Promote reviewed source and its identified image through the normal delivery process, back up the deployment, and verify the real version and capability header after the externally coordinated restart. Enable the gateway capability only after those checks, then publish and read back a governed fixture commit through MCP.

For every future backend image, repeat source preparation, the Git reference tests and isolated API acceptance before promotion. For every gateway update, verify its CAS-only route, mode-aware schema, byte-preserving patch output and actual-tree receipt. Never replace acceptance with a copied version string or enable fallback to the ordinary patch route. A missing capability leaves mode publication unavailable while ordinary compatible publication remains usable.

Actions attachment downloads resolve the authenticated job task before checking repository units. A task may read attachments only in its own repository; fork tasks retain read-only access and cannot read draft releases. User-token scopes, authorization reducers and ordinary user access checks remain in force. The image build runs `TestActionsReleaseAttachment` against private-repository, cross-repository, fork, draft, anonymous and missing-task cases. The image build also runs the full HTTP integration route with real running, invalid and completed task tokens, stored bytes, cross-repository access and fork draft restrictions. A cached token is rejected after its task completes.

The builder runs source preparation, Go tests and the executable build as the unprivileged `forgejo-build` identity. Its module and compiler caches are owned by that identity; tests never enable Forgejo's unsafe root execution option.

Private Forgejo CI uses the dedicated `ci-ci1` runner label; the public Codeberg lane keeps `codeberg-medium`. The pinned upstream archive download has a connection deadline and bounded retries, and still rejects a different source digest.

## Pinned upstream source cache

Internal CI first tries the exact public-source route declared in `deploy/nginx/forgejo-source-cache.conf` on `https://forgejo.lan`; public CI and other origins use the original source URL. A transport failure falls back to that URL. Every successful transfer still passes `verify.py`, including the archive SHA-256 and locked source-file hashes. Cache requests carry no Actions token. A corrupt cached archive fails verification.

Stage only the public archive named by `source.lock.json` under `/var/lib/punch-upstream-source-cache/`, with the full digest in its filename. Verify its size and SHA-256 before an atomic publication; retain a root-owned regular file with read-only permissions and no external symlink. Include the exact route inside the existing TLS server, validate `nginx -t`, reload gracefully, and verify the HTTPS response hash. GET and HEAD are permitted only for the declared object; private release artifacts keep their existing access checks. Preserve this managed include and source cache during backend updates. For a new upstream pin, add and qualify a new object and exact route before retiring the old one.
