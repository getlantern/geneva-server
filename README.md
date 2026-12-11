# geneva-server

A sidecar that applies [Geneva](https://censorship.ai) strategies to a proxy's
connections at the outer IPv4/TCP packet layer, in the kernel. Each strategy is
compiled to eBPF bytecode and runs at tcx on the proxy's interface. It acts
only on the proxy's TCP port. Only a strategy that matches or tampers `load`
reads or rewrites payload bytes.

It embeds [`getlantern/geneva`](https://github.com/getlantern/geneva) for the
strategy parser and validator, and stays decoupled from the genetic algorithm.
Strategy evolution lives in a separate GA brain; this sidecar only *applies* a
strategy and reports health and overhead.

Scope is **IPv4/TCP only** (no UDP, no IPv6), matching the library. It needs
**Linux 6.6 or later** with BTF.

## How it works

```text
                 tcx ingress / egress on --iface
                              │
                     dispatcher (one per direction)
     clone? ──yes──► apply a clone's delay, pass
        │
   IPv4/TCP to/from PORT? ──no──► pass
        │
   ingress: count the packet for geneva.censor.inbound_tcp
        │
   flow table (pinned LRU hash, 4-tuple → generation)
     inbound SYN: assign the active generation
     no entry: pass (the flow predates activation or was evicted)
        │
   tail call ──► generation program (compiled per strategy and direction)
                   triggers → matched trees → outputs
                   egress: earlier outputs as clones, the last in place
                   ingress: one output in place, or every output as a clone
                            and the packet dropped (passed if no clone left)
                   no output: drop
```

- **Compiled strategies.** `internal/bpfc` lowers a strategy's forest for one
  direction into BPF bytecode in Go (cilium/ebpf `asm`; no clang). Triggers,
  tampers (including options and `load`), `duplicate`, TCP segmentation and IP
  fragmentation, `drop`, `send` and outbound `sleep` reproduce the library's
  `strategy.Apply` byte for byte, with two exceptions: random (`corrupt`)
  values differ by nature, and an options tamper that grows the TCP header
  keeps the payload intact where the library overwrites its first bytes
  with the end of the header (it re-serializes the header into a buffer
  shared with the payload). `make test-bpf` checks this differentially
  against the library for every strategy in `geneva.Strategies`, comparing
  corrupt outputs structurally and accepting only that aliasing difference. Strategies
  the datapath cannot run (inbound `sleep`, more than 16 packet buffers or 64
  outputs per packet, sleeps adding up to more than fq's 10-second horizon)
  are rejected at validate and prepare time.
- **Connection generations.** A strategy is loaded as an immutable generation
  with its own programs, gas counters and statistics. The inbound dispatcher
  assigns the active generation to a connection when it sees the client's SYN,
  in the same program run that reads which generation is active, so a
  connection never switches strategy halfway through. A SYN retransmission with
  the same ISN keeps its generation, and so does a SYN with another ISN while
  the connection is open and has been heard from in the last two minutes: a
  live connection cannot be moved by a spoofed SYN. Only a SYN the kernel
  delivers to this host (checked with `bpf_fib_lookup`) is assigned, so on a
  host that also forwards traffic for the port, forwarded connections are
  never processed. The lookup sees the destination before netfilter, so the
  proxy port must not be DNATed on this host (see `deploy/README.md`). A
  connection opened while no generation is active is recorded as pass-through. Connections that
  predate the flow table have no entry and are never processed, even when a
  new strategy widens its scope. A packet after an RST clears the RST mark, so
  a spoofed RST does not end a connection's drain.
- **Several outputs.** Outputs leave in the library's order: every output but
  the last is a `bpf_clone_redirect` back through the same hook, tagged so the
  dispatcher lets it pass, and the last replaces the packet in place. Inbound,
  a redirected clone waits in the CPU's backlog while the packet itself goes
  up the stack at once, so several inbound outputs are all clones and the
  original is dropped; if no clone could be sent, the original passes and
  counts as an error (it is dropped only if restoring it into the skb fails). Inbound clones are redirected with
  `BPF_F_INGRESS`.
- **Sleep** sets the packet's delivery time (EDT). Only the `fq` qdisc honours
  it, so while a generation that sleeps is serving, the controller installs
  `fq` as the root qdisc if the root is the kernel's default, and removes it
  afterwards. A root an operator configured that does not honour delivery
  times is left alone and the activation fails.
- **Checksums** follow the library: it recomputes them after every edit and
  leaves a checksum a strategy tampers alone. Egress packets with a pending
  checksum offload are finished in the program so the kernel's own fold puts
  exactly the library's value on the wire. The kernel writes that checksum
  into every output at the original packet's checksum offset and cannot be
  told otherwise from BPF, so an output that ends before that offset (an
  outbound IP fragment carrying less than the first 18 bytes of the TCP
  header) cannot be sent: the packet passes untouched and counts as an error.
- **Fail-open.** A packet the program cannot handle (an oversized skb, a GSO
  aggregate of several segments, a verifier-bounded loop running out) passes untouched and is counted as an
  error. When the process exits for any reason, its tcx links close with it
  and traffic passes unprocessed; the flow table stays pinned under
  `--bpffs-dir`, so after a restart open connections continue on their
  generation when the restart reloads it and keeps the table (see below).

## Modes

- **prod** — the assigned strategy on a fleet box.
- **eval** — a candidate on a dedicated test box, plus a per-market **canary**
  that captures real header field values (window, TTL, MSS, options, flags, …)
  so the brain can mutate against values that actually occur. Seeded with a small
  static cold-start corpus.

The only difference is the canary (eval-only). Both modes support the versioned
adapter lifecycle below. A strategy update is prepared as a new immutable
generation and activated only for new TCP connections; existing connections
remain on their original generation through rollback and drain.

## Usage

```console
# Validate a strategy (no privileges; used by the GA pre-screen and CI):
geneva-server validate '[TCP:flags:S]-tamper{TCP:flags:replace:SA}-| \/'

# Run in prod mode. It starts inactive; the v1 adapter activates desired state:
sudo geneva-server run \
  --mode=prod \
  --port=443 --iface=eth0 \
  --control-addr=127.0.0.1:8092
```

Requires `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, a bpffs mount, and
`ethtool`.
See [`deploy/`](deploy/) for the systemd unit and provisioning notes, and
`--help` for the full flag set.

## Control / health surface

The control surface carries only what has to be synchronous against one named
box. Everything else is exported as metrics (below).

| Method + path   | Mode      | Purpose                                                     |
| --------------- | --------- | ----------------------------------------------------------- |
| `GET /healthz`  | both      | liveness + mode, engine/verdict/inbound-TCP stats            |
| `GET /canary`   | eval only | per-market captured field-value pool                        |
| `GET /v1/adapter/descriptor` | both | numeric protocol/schema versions, engine compatibility `runtime_version`, and bounded capabilities |
| `POST /v1/adapter/verify` | both | validate an artifact and immutable identity without mutation |
| `POST /v1/adapter/prepare` | both | persist an identity-bound deployment (256 KiB decoded artifact limit) |
| `POST /v1/adapter/activate-for-new-connections` | both | assign future SYNs to a prepared artifact |
| `POST /v1/adapter/deactivate-for-new-connections` | both | identity-fenced stop of new-SYN assignment |
| `GET /v1/adapter/status` | both | generic active/prepared/draining identities, bounded drain counts, per-artifact activity counters and the steered port |
| `POST /v1/adapter/drain` | both | live connections still on an artifact's generation, from the flow table |
| `POST /v1/adapter/garbage-collect` | both | identity keep-set GC of zero-flow generations |
| `POST /v1/adapter/rollback` | both | restage/reactivate a complete previous-known-good artifact |

All control operations are unauthenticated, so keep `--control-addr` on a
private interface (see [`deploy/`](deploy/)).

The exact numeric v1 wire schema, identity preconditions, and retry semantics
are in [`docs/adapter-v1.md`](docs/adapter-v1.md).

### Generations and the flow table

Generation IDs are 1..4095. The flow table is a BPF LRU hash keyed by the
connection's 4-tuple, holding its generation, the client's ISN, FIN/RST bits
and the time it last saw a packet (`--flow-table-size` entries, 262144 by
default). A connection evicted from a full table passes unprocessed from then
on; it is never given another generation's strategy. A start whose pinned table
differs from the one it would create (map type, flags, capacity
(`--flow-table-size`), key size or entry size) replaces the table before it
reads any state, so every open connection passes unprocessed from then on. So
does a connection whose entry the start's sweep removes: one that has ended, or
whose generation the start did not reload (quarantined or missing state).

A connection counts towards its generation's drain until it is reset (and
sends nothing more), both sides have sent FIN, it has been half-closed and silent for two minutes, or it
has been silent for `--drain-idle-timeout`. A periodic sweep removes ended
flows and flows of unloaded generations. Garbage collection unloads a
generation's programs only once none of its connections is live, and removes
its remaining entries, so a reused ID never inherits flows. A drained
generation's idle connections still run its programs if they wake up, and so
does a reset one until the sweep removes its entry, so NIC offloads and fq stay
as that generation needs them while it has any entry. The drain or sweep that
leaves none restores the offloads and starts a 10-second hold on fq, the
longest delay, as removing it frees the packets it holds; a reconciliation
after the hold removes it.

Activation loads nothing: preparing a generation compiles and verifies its
programs and installs them in the dispatchers' program arrays, and activation
changes the one value the inbound dispatcher reads. The state needed to rebuild
every generation is atomically persisted and file/directory-synced at
`--adapter-state-file` before activation. A restart recompiles every generation
from that state, refills the program arrays, and reattaches; between the two
processes traffic passes unprocessed. A second process cannot attach over the
same `--bpffs-dir`: the directory is held under an exclusive lock.

The descriptor's `runtime_version` is the engine compatibility version
(`adapter.RuntimeVersionGeneva`), independent of the package version that
`/healthz` reports. It is bumped only when strategy interpretation changes
(grammar, engine semantics, action behavior); see
[docs/adapter-v1.md](docs/adapter-v1.md).

State retains the artifact's exact protocol, schema, and required runtime
metadata and revalidates it against the installed descriptor before restart
activation. Corrupt or incompatible state, or a strategy the verifier now
rejects, is durably quarantined; the sidecar stays inactive and reports
unhealthy while the loopback lifecycle remains available, and the next
successful activation clears it. A restart whose first read of the root qdisc
fails, that cannot read the state or load a generation the state names for an
operational reason (memory, permissions), or whose `--iface` is not the one the
recorded offloads belong to, exits with an error and leaves the state file, the
flow table, the offloads and fq for the next start; only an incompatible pinned
table has been replaced by then (see above). One that fails later,
applying the offloads or fq its generations need, tries to restore the
offloads as it stops, logging any failure, and leaves fq for the next start to
remove. Production
authoritative mode requires a nonempty `--adapter-state-file`.

The lifecycle status exposes only the canonical artifact digest: bare lowercase
64-character SHA-256 hex. Raw DNA is retained only in the mode-0600 reconstruction file; it is never added to lifecycle status, logs, or
telemetry. The default
live-generation budget is three (`--max-generations`); preparation refuses a
fourth until one is drained and collected. The independently configurable
`--max-scoped-generations` (default three) and
`--max-every-packet-generations` (default two) admission budgets reflect their
very different packet-processing costs; the operator-only steering snapshot in
`/healthz` reports each private generation's `resource_class`.

## Metrics

The sidecar exports OTLP metrics to the box's local collector, which forwards to
the fleet's backend. It does not serve a scrape endpoint: the pipeline already
exists, and a control plane SSH-ing to each box to read a counter neither scales
with the pool nor aggregates across it. Export is opt-in via the standard
`OTEL_EXPORTER_OTLP_*` environment variables — with none set, the sidecar runs
with metrics disabled and builds no provider.

Every series is labelled `geneva.mode` and, when the box's market is known,
`geo.country.iso_code`. No label carries a strategy DNA or candidate id:
candidate identity lives in the brain's tables behind opaque tokens, and a
per-candidate label would leak it and make cardinality track population size.

| Metric                        | Attributes            | Meaning                                        |
| ----------------------------- | --------------------- | ---------------------------------------------- |
| `geneva.engine.packets_in/out`, `geneva.engine.bytes_in/out` | — | volume through the generation programs |
| `geneva.engine.outcomes`      | `geneva.outcome`      | unchanged / dropped / tampered / expanded      |
| `geneva.engine.packet_overhead`, `geneva.engine.byte_overhead` | — | fan-out and expansion ratios |
| `geneva.engine.errors`        | —                     | packets passed after a failure, and outputs that failed to emit |
| `geneva.runtime.verdicts`     | `geneva.verdict`      | accepted / dropped / modified                  |
| `geneva.runtime.reinjections` | `geneva.reinjection`  | clone outputs emitted ok / failed              |
| `geneva.strategy_swaps`       | —                     | activations that replaced an active generation |
| `geneva.uptime`               | —                     | seconds since start                            |
| `geneva.censor.inbound_tcp`   | `geneva.tcp_event`    | inbound TCP by flags/payload — see below       |

### `geneva.censor.inbound_tcp` — the signal clients cannot send

Clients report what they observe: a session's success and throughput. A
connection the censor kills during the handshake produces **no report at all** —
the client sees a dial failure, indistinguishable from never having dialled,
from a routing fault, or from going offline. Silence is not evidence.

The box sees the censor's work directly. `geneva.censor.inbound_tcp` counts
inbound TCP packets on the proxy's port by `geneva.tcp_event` (`syn`, `rst`,
`fin`, `ack_only`, `data`, plus `fragment` for non-initial IPv4 fragments and
`undecodable` for headers that could not be read), counted in per-CPU BPF
counters by the inbound dispatcher whether or not a strategy is active, so the `syn`-versus-`data`
ratio per market is a usable estimate of the box's IP having been burned — and clean test-box IP
supply is the binding cost of GA exploration, so that estimate is what an
adaptive exploration posture budgets against. Injected resets show up as `rst`.

Every inbound packet on the port increments exactly one bucket — fragments and
truncated headers included — so the counts sum to everything observed and a
ratio between two of them means what it appears to mean. A packet whose ports
cannot be read is not known to be on the port and is not counted. The
classifier does not check the destination address: on a host that forwards
traffic for the same port, that traffic is counted too. `fragment` is worth watching in its
own right: inbound fragmentation is a censor evasion and a middlebox behaviour,
not something a normal proxy flow produces. A non-initial fragment carries no
port, so `fragment` counts every inbound non-initial IPv4 fragment of a TCP
datagram on the interface, whatever its port; a first fragment carries the
ports and is classified like any other packet. A nonzero `undecodable` means a TCP header too short or truncated to read.

The classifier is deliberately stateless — no per-flow table. Tracking handshake
completion by 4-tuple would be a strictly better signal but means unbounded
per-packet state on a box whose job is to stay out of the proxy's way; the ratio
needs nothing but the current packet's header.

## Development

```console
make build       # static binary → bin/geneva-server
make test        # unit tests (root-gated BPF tests self-skip)
make test-bpf    # verifier, differential and veth datapath tests (sudo)
make bench       # per-packet run time of compiled programs (sudo)
make test-race   # with the race detector
make e2e         # full docker-networking end-to-end (see e2e/)
make docker      # build the deployable image
```

Run the root/network-namespace release gate explicitly before staging:

```console
sudo GENEVA_KERNEL_INTEGRATION=1 go test ./e2e -run TestKernelGenerationLifecycle -v
```

The [`e2e/`](e2e/) suite stands up a proxy + sidecar + client over real Docker
networking and asserts the acceptance criteria: normal service survives a valid
strategy, only the intended port is processed, and nothing stays attached after
shutdown.
