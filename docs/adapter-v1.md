# Geneva loopback adapter protocol v1

Geneva implements the generic overlay adapter v1 lifecycle over local HTTP. It
has no lantern-cloud or gRPC dependency and must remain bound to loopback or an
equivalently protected management network.

`GET /v1/adapter/descriptor` returns the exact generic descriptor fields:

```json
{
  "adapter_protocol": 1,
  "technique": "geneva",
  "runtime_name": "geneva-engine",
  "runtime_version": "0.0.5",
  "schema_versions": [1],
  "max_live_generations": 3
}
```

`runtime_version` is the Geneva engine compatibility version
(`adapter.RuntimeVersionGeneva`), not the geneva-server package version, which
`/healthz` reports as `version`. Artifacts must require it exactly. It changes
only when the same DNA could behave differently: a grammar change, different
engine semantics, or different action behavior. A release that leaves strategy
interpretation unchanged keeps it, so published artifacts and persisted state
stay valid across the upgrade. Bumping it deliberately invalidates every
artifact built for the previous value, and restart quarantines persisted state
that requires it.

The cap is configurable from 1 through the generic maximum of 32 and defaults
to 3. The independent every-packet cap defaults to 2 so active/previous-known-
good plus a challenger can coexist; operators may lower or raise it explicitly
within the total cap.

## Artifact wire shape

Mutation requests use the generic immutable artifact directly. Numeric kernel
generation IDs are never caller-supplied; Geneva allocates and durably retains a
one-to-one mapping from artifact identity to datapath generation.

```json
{
  "metadata": {
    "technique": "geneva",
    "revision": "overlay-revision-42",
    "content_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "size": 123,
    "adapter_protocol": 1,
    "required_runtime_name": "geneva-engine",
    "required_runtime_version": "0.0.5",
    "schema_version": 1
  },
  "payload": "<base64 Geneva DNA>"
}
```

`content_sha256` and status identity `digest` are bare lowercase 64-character
SHA-256 hex over the exact decoded payload. The decoded artifact may be at most
256 KiB; the bounded HTTP envelope separately allows base64 and metadata
overhead. Preparing the same identity and content reuses its durable mapping.
The same identity with different content, or a second retained mapping for that
identity, is rejected.

## Operations

All mutations are `POST`; `descriptor` and `status` are `GET`.

- `/v1/adapter/prepare` accepts an artifact, validates resource budgets,
  compiles the strategy for both directions, loads the programs (the kernel
  verifier runs here), installs them in the dispatchers' program arrays, and
  durably allocates a private generation. A strategy the datapath cannot run
  (inbound `sleep`, too many outputs for one packet) or the verifier refuses is
  rejected as an invalid artifact (HTTP 400). Prepare never assigns a
  connection.
- `/v1/adapter/verify` accepts the same artifact and confirms its exact prepared
  identity, content, runtime, schema, and digest.
- `/v1/adapter/activate-for-new-connections` accepts a prepared artifact and
  makes its generation the one the inbound dispatcher assigns to new TCP
  connections, from the next client SYN on.
- `/v1/adapter/deactivate-for-new-connections` accepts an `ArtifactIdentity`.
  A delayed request for an identity which is no longer active is an idempotent
  no-op; it cannot deactivate a later artifact.
- `GET /v1/adapter/status` returns generic `active`, `prepared`, and `draining`
  identity lists. Draining entries contain the connection counts read from the
  flow table. Raw DNA and private numeric generations are absent.
  `activity` carries, for every active or draining artifact, its cumulative
  `packets_in`, `bytes_in` and per-outcome counts (`unchanged`, `dropped`,
  `tampered`, `expanded`, `errors`). Counters only grow within one opaque
  `lineage`; a new lineage for the same identity means they restarted from
  zero (process restart, or the artifact was collected and staged again).
  `steering` reports the TCP `port` the datapath acts on and whether a
  generation is serving (`active`), so a control plane can detect a port that
  is not the proxy's listener.
- `/v1/adapter/drain` accepts an identity and returns `complete` plus
  `remaining_connections`: its generation's connections that are still live
  (not reset, not closed by both sides, not idle past `--drain-idle-timeout`).
  A drain that completes moves the generation out of `draining`.
- `/v1/adapter/garbage-collect` accepts `{"keep":[<identity>, ...]}`. Active,
  draining, and explicitly kept artifacts survive; a collected generation with
  live connections is refused. Collection unloads its programs and deletes its
  remaining flow entries. Only GC deletes an identity mapping and permits its
  private generation ID to be reused.
- `/v1/adapter/rollback` accepts the complete previous-known-good artifact. It
  can reactivate a retained artifact or prepare a GC'd one again under the
  lowest free ID, is stable on retry, and also clears an unsafe latch.

Lifecycle mutation, status, drain, and garbage-collection handlers combine
request cancellation with a 30-second timeout.

## Ordering and crash safety

Activation durably records the new intent first, then makes the host settings
the serving generations need (NIC offloads and `gso_max_segs` down, `fq` for a
generation that sleeps), then switches new connections with a single map
update. If either step fails, the previous intent is restored and persisted.
Assignment happens in the inbound dispatcher in the same program run that
reads the active generation, so no connection is assigned to a generation
whose programs are not loaded, and a connection never changes generation.

Connections that predate a generation's activation have no flow entry and
pass unprocessed, so a newly activated strategy cannot widen onto them. A
client SYN retransmission with the same ISN keeps the generation it was first
given, also across an activation in between; a connection opened while no
generation is active is recorded as pass-through and stays unprocessed. A SYN
with another ISN starts a new connection on the tuple only once the old one
has ended (RST, or FIN both ways) or been silent for two minutes, so a live
connection never changes generation.

State durably stores the complete immutable artifact metadata, including the
adapter protocol, schema, and exact required runtime name/version. Restart
recompiles each artifact, validates it against the installed descriptor, and
restores the active generation before attaching. The flow table is pinned
under `--bpffs-dir`, so connections keep their generation across the restart,
unless the start replaces a table that differs from its own, or its sweep
removes their entry (ended, or a generation it did not reload);
while no process is running nothing is attached and traffic passes untouched.
Incompatible or corrupt state, or a strategy the verifier now rejects, is
durably renamed to a quarantine file; the adapter remains reachable but
inactive, unsafe, and unhealthy. The generic
sequence `Prepare` → `Verify` → `ActivateForNewConnections` (or `Rollback`)
recovers it; Prepare and Verify do not clear unsafe health, only a successful
activation does. A restart that cannot read the state or load a generation it
names for an operational reason (memory, permissions) exits nonzero without
changing the state file, the flow table or the host settings, so the next start
resumes them; only a pinned flow table that differs from the one the start
would create (map type, flags, capacity (`--flow-table-size`), key size or entry
size) is replaced, before the state is read.

State replacement requires temporary-file sync, atomic rename, and containing-
directory sync. A failure there is fatal: the process refuses further
mutations and exits nonzero so the shipped `Restart=on-failure` service
restarts and reloads the last durable state. Authoritative production rejects
an empty `--adapter-state-file`. SIGTERM exits cleanly after detaching and
restoring the host settings.

Normal provisioned production starts inactive and is activated solely through
v1 desired state.
