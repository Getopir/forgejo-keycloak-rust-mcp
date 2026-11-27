# Pull-request queue admission

## Configure the shared writer

`create_pull_request` and `update_pull_request` with `state: open` enforce a configured repository limit inside the gateway. Existing open PRs, including drafts, and unresolved reservations consume capacity. Updating an already-open PR does not take another slot. Closing, reviewing and merging existing PRs remain available when the queue is full.

```sh
export FORGEJO_MCPD_PR_QUEUE_DIR=/var/lib/forgejo-mcpd/pr-queue
export FORGEJO_MCPD_PR_QUEUE_LIMITS=example/project=5
```

The equivalent flags are `--pr-queue-dir` and repeatable `--pr-queue-limit owner/repository=count`. Limits accept values from 1 to 1000; duplicate case-insensitive repository names and limits without a directory fail startup. Unlisted repositories keep their existing behavior. Store files contain request IDs, mapped Keycloak issuer/subject, operation, target, create base/head and a payload digest, never credentials or PR bodies. Restrict the persistent directory to the gateway service account.

All cooperating gateway processes must use the same persistent directory and limits. The directory must provide exclusive OS file locks, atomic file replacement and durable file synchronization. Do not use independent container volumes, replace lock files, or run an old unguarded gateway alongside the configured writer. Direct Forgejo API/UI writers do not share this lock and are outside this guarantee: route automated creation and reopen operations exclusively through the configured gateway. A requirement to constrain unrelated direct writers additionally requires enforcement at the Forgejo server.

## Execution and results

The gateway acquires a nonblocking repository lock, enumerates all open PR pages through the mapped identity, persists one reservation, and holds the lock through mutation and settlement. Enumeration includes sparse PR records without discarding them, rejects malformed or repeated records, checks declared totals when provided, and continues to an empty page even when the upstream applies a smaller page size. Each response is byte-bounded and the complete scan has the configured Forgejo request deadline. A failed or incomplete scan cannot authorize a mutation.

A successful response includes `queue_admission` with the request ID, observed open count, unresolved count and configured limit. HTTP `409` reports a busy writer or full queue; finish existing work or wait for the active mutation result before retrying. Storage failures return `503`; upstream enumeration failures return `502`. Keycloak scopes, principal mapping, Forgejo ACLs and protected merge approvals remain unchanged. A dry run reports the configured limit with `reserved: false` and `capacity_checked: false`; it is not admission and does not promise that a later create can proceed.

Reservations are synchronized before any mutation. Successful authoritative readback and definitive pre-mutation 4xx rejection settle the current reservation. Timeouts, server-error replies, incomplete success readback, caller cancellation and gateway restart retain the reservation unless the deterministic reconciliation below settles it. Pending attempts have no expiry: an upstream request might still create its PR after the caller disconnects. Such attempts can conservatively count twice when their PR already appears in the open list.

## Automatic reconciliation

When a create or reopen would exceed the configured limit and the store holds at least one unresolved attempt, the gateway runs one deterministic reconciliation pass before answering. The pass is read-only against Forgejo. It enumerates every pull request in every state — open, closed and merged — in bounded pages, requires the upstream declared total to be present, stable and fully accounted for, and rejects sparse, repeated or changing records. It never replays a mutation and never expires a reservation by age. An incomplete scan fails closed: that admission is refused instead of settling from partial evidence.

Only two outcomes are settled without an operator:

- **`completed`** — a create attempt with no definitive upstream reply is bound to exactly one existing pull request whose head, base and author match the reserved create identity, and no other unresolved attempt shares that head, base and author. One pull request cannot prove two attempts, and the mapped Forgejo author is part of the identity. The reservation is released only after the rest of that scan completed, and the pull-request number, URL, state, merged flag, merge commit and author are recorded as evidence.
- **`not_applied`** — an attempt whose gateway recorded a complete `500 Internal Server Error` reply from the create call is released when the same complete scan finds no pull request matching its create identity. A 500 distinguishes a completed application failure from a timeout or disconnect; the scan proves that failure created nothing, and a creation that committed before the error is found by the scan and retained instead. Timeouts, transport failures, caller disconnects, incomplete readbacks and the availability statuses 502, 503 and 504 stay unknown because the upstream may still be processing.

Every other attempt is retained with a reason and `repair_owner: gateway-operator`. That includes an unknown outcome without a matching pull request (the request may still apply), more than one matching pull request, a matching pull request after a recorded 500 reply (a concurrent writer may own it), a shared head/base/author identity across two unresolved attempts, attempts written before the mapped author and branch were stored, and reopen attempts, which name an existing pull request rather than a create identity. Retained attempts keep holding capacity and never expire.

After any settlement the gateway re-reads the open count before deciding the new admission, so a completed attempt whose PR is still open is counted once as that PR. When the queue is full without any unresolved attempt, no scan runs and the refusal is unchanged.

The pass writes one bounded, atomically replaced evidence file beside the state file: the SHA-256 repository key with the `.reconciliation.json` suffix. It records the triggering request ID, the pass time, the number of scanned pull requests, settled requests with their pull-request evidence, retained requests with reason and repair owner, and whether the entry lists were truncated at the fixed bound. Preserve it with the audit records; it is the durable evidence of an automatic settlement.

## Recover an uncertain attempt

Automatic reconciliation settles only the two provable outcomes above. Use this procedure for each retained attempt, not as an agent-side bypass or an automatic expiry:

1. Read the latest `.reconciliation.json` evidence file for the repository and preserve it with the gateway audit records. A retained reason of `unknown_outcome_without_matching_pull_request`, `ambiguous_multiple_matching_pull_requests`, `ambiguous_concurrent_reservation`, `definitive_error_with_matching_pull_request`, `operation_without_create_identity` or `no_branch_identity` means no automatic settlement was safe. Stop admission traffic to every gateway sharing the store and quiesce the downstream create/reopen requests; stopping only the client does not prove that Forgejo has finished processing them.
2. Inspect the repository's SHA-256-named `.json` file under the configured queue directory. Match the exact request ID, actor, operation, target, payload digest and create base/head. Never delete the store or its `.lock` file to clear capacity.
3. Through the authorized Forgejo MCP read operations, enumerate every open and closed PR page and read the affected PR/branches. Combine this readback with the completed upstream request/audit evidence. Prove either the exact resulting PR identity and final state or that the quiesced attempt did not mutate Forgejo. A missing PR from one open-page response is not sufficient evidence.
4. Obtain independent review of that evidence and the exact reservation ID to settle. If the outcome remains unknown, retain the reservation and resolve the upstream uncertainty first.
5. With all writers still quiesced, back up the exact state file and atomically replace it with a JSON array removing only that reviewed request ID. Synchronize the replacement and parent directory before restarting admission. Preserve the evidence and backup outside the active queue directory; do not modify other reservations or unlink/replace the stable `.lock` inode.
6. Start all writers with the same guarded version, directory and limits. Verify a current-client MCP dry run reports the configured limit, then record one governed creation receipt and the full open-PR readback. Do not create an extra production PR solely to test overflow.

An incomplete temporary file is not authoritative and cannot erase the previous synchronized state. Malformed or oversized authoritative state fails closed and requires the same reviewed recovery procedure.
