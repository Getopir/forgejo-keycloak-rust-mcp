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

Reservations are synchronized before any mutation. Successful authoritative readback and definitive pre-mutation 4xx rejection settle the current reservation. Timeouts, 5xx responses, incomplete success readback, caller cancellation and gateway restart retain the reservation. Pending attempts have no expiry: an upstream request might still create its PR after the caller disconnects. Such attempts can conservatively count twice when their PR already appears in the open list.

## Recover an uncertain attempt

Recovery is an operator procedure, not an agent-side bypass or an automatic expiry:

1. Record the failed request ID and preserve the gateway audit records. Stop admission traffic to every gateway sharing the store and quiesce the downstream create/reopen requests; stopping only the client does not prove that Forgejo has finished processing them.
2. Inspect the repository's SHA-256-named `.json` file under the configured queue directory. Match the exact request ID, actor, operation, target, payload digest and create base/head. Never delete the store or its `.lock` file to clear capacity.
3. Through the authorized Forgejo MCP read operations, enumerate every open and closed PR page and read the affected PR/branches. Combine this readback with the completed upstream request/audit evidence. Prove either the exact resulting PR identity and final state or that the quiesced attempt did not mutate Forgejo. A missing PR from one open-page response is not sufficient evidence.
4. Obtain independent review of that evidence and the exact reservation ID to settle. If the outcome remains unknown, retain the reservation and resolve the upstream uncertainty first.
5. With all writers still quiesced, back up the exact state file and atomically replace it with a JSON array removing only that reviewed request ID. Synchronize the replacement and parent directory before restarting admission. Preserve the evidence and backup outside the active queue directory; do not modify other reservations or unlink/replace the stable `.lock` inode.
6. Start all writers with the same guarded version, directory and limits. Verify a current-client MCP dry run reports the configured limit, then record one governed creation receipt and the full open-PR readback. Do not create an extra production PR solely to test overflow.

An incomplete temporary file is not authoritative and cannot erase the previous synchronized state. Malformed or oversized authoritative state fails closed and requires the same reviewed recovery procedure.
