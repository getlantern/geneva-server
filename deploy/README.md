# Deploying geneva-server

The sidecar follows the `lantern-box` / `datacap` / `httpproxy` deployment
pattern: a single static binary shipped in a slim image (or as a systemd unit on
a provisioned VPS), running alongside the proxy whose traffic it shapes.

## Host requirements

- **Linux 6.6 or later** with BTF (`/sys/kernel/btf/vmlinux`). The datapath
  attaches with tcx links and reads the skb's checksum state through
  `bpf_cast_to_kern_ctx`; startup refuses an older kernel with an error.
- **bpffs** mounted at `/sys/fs/bpf` (systemd mounts it by default). The flow
  table is pinned under `--bpffs-dir` (default `/sys/fs/bpf/geneva-server`).
- **ethtool**, used to turn off the NIC offloads on `--iface` (see below).
- **No DNAT of the proxy port on this host.** The inbound dispatcher assigns a
  connection only when `bpf_fib_lookup` says the SYN's destination is local,
  so a host that forwards the same port for others leaves their connections
  alone. It runs at tcx, before netfilter, and sees the address the client
  dialled: with a DNAT rule for the port (Docker's `-p`, kube-proxy), a
  connection the host forwards elsewhere passes the check and is processed as
  this host's own. Run the proxy on the host's address, in the network
  namespace the sidecar attaches to.

## Capabilities

The sidecar runs as a non-root user with three capabilities and no more:

| Capability      | Why                                                              |
| --------------- | ---------------------------------------------------------------- |
| `CAP_BPF`       | create maps and load programs                                    |
| `CAP_PERFMON`   | the verifier admits reads of the kernel's skb only with it       |
| `CAP_NET_ADMIN` | attach at tcx, `ethtool`, set `gso_max_segs`, manage the qdisc   |

Under systemd: see `geneva-server.service` (`AmbientCapabilities`). In Docker:
`--cap-add=BPF --cap-add=PERFMON --cap-add=NET_ADMIN`, plus a seccomp profile
that allows `bpf(2)` (Docker's default allows it only with `CAP_SYS_ADMIN`), and
a bpffs volume writable by the sidecar's UID; `e2e/docker-compose.yml` shows
both. No `--privileged`.

## Why `--iface` matters

The datapath attaches to `--iface`, the interface carrying the proxy's
traffic. A Geneva strategy acts on the segments that go on the wire, but the
egress hook runs before segmentation and the ingress hook after receive
coalescing. So while a generation is serving, the sidecar:

- turns off GSO, TSO, GRO, LRO, UFO, scatter-gather and TX checksum offload with
  `ethtool -K`, recording which were on so it restores exactly those;
- lowers the interface's `gso_max_segs` to 1, because TCP builds GSO
  super-segments for software segmentation even with every offload off, and
  a connection reads the value when it is set up.

A super-segment that still reaches a program (a connection from before the
change, or a veth peer's TSO skb) passes unprocessed and counts as an error.
RX checksum verification is left on, including on virtio NICs that report
`rx-checksumming: on [fixed]`: it does not change packet bytes.

The offload changes are persisted in the adapter state before they are made.
Both changes are undone once no active or draining generation needs them and no
drained one has a connection left in the flow table, or at once when the
sidecar stops. A generation stays draining until a drain call finds it empty;
the sweep does not advance it. While the sidecar runs, `fq` is removed only by a reconciliation
(the 30-second sweep, or an activation or rollback that switches generation, a
drain of a known generation, or GC) at least 10 seconds after one first found no
generation needing it, for the packets it still holds. The state does not
record `fq`: its handle `6e76:` marks it as the sidecar's, so a sidecar removes
an fq a previous one installed, only that fq is ever removed, and the sidecar
never replaces a root someone else installed. Run one sidecar per interface:
offloads and `fq` belong to the interface, and a second sidecar on it would
remove the first one's `fq`. A sidecar whose first read of the root qdisc
fails, that cannot read its state or a generation the state names for an
operational reason, or that is configured with another `--iface` than the one
the state records the offloads for, refuses to start and leaves the offloads
and `fq` for the next start. One that fails later, applying the offloads or
`fq` its generations need, tries to restore the offloads as it stops, logging
any failure, and leaves `fq` for the next start to remove. An
`fq` left on an interface the sidecar is no longer configured with stays there;
remove it with `tc qdisc del dev <iface> root handle 6e76:`. A sidecar with no
strategy changes nothing on the NIC, apart from undoing what a previous sidecar
left behind: the offloads its state records, and its `fq`.

A generation that uses `sleep` sets each delayed packet's delivery time, which
only the `fq` qdisc honours. While one is serving, the sidecar installs `fq` as
the root qdisc unless the root already honours delivery times (`fq`, or `mq`
with `fq` children), and removes it afterwards. It refuses to replace a root
qdisc an operator configured.

## Modes

- **prod** — the assigned strategy on a fleet box:

  ```sh
  geneva-server run \
    --mode=prod \
    --port=443 --iface=eth0 \
    --control-addr=127.0.0.1:8092
  ```

- **eval** — a candidate on a dedicated test box, with canary capture. The
  overlay agent assigns candidates through v1 and the GA reads the per-market
  canary pool from `GET /canary`:

  ```sh
  geneva-server run \
    --mode=eval --market=RU \
    --port=443 --iface=eth0 \
    --control-addr=127.0.0.1:8092
  ```

Both modes use immutable per-connection generations. An existing connection
keeps its generation through activation, rollback and drain. Normal production
startup is inactive and accepts desired state through v1.

The control API is unauthenticated, so it must not listen on `0.0.0.0`. If an
overlay agent needs to reach it remotely, bind only a
dedicated management interface (e.g. a WireGuard/VPC address) and gate it with
network ACLs — never the public interface.

## Control / health surface

Bind `--control-addr` to a private address (localhost or a management network).

| Method + path   | Mode      | Purpose                                                     |
| --------------- | --------- | ----------------------------------------------------------- |
| `GET /healthz`  | both      | liveness + mode, engine/verdict/inbound-TCP stats            |
| `GET /canary`   | eval only | per-market captured field-value pool                        |
| `GET /v1/adapter/descriptor` / `POST /v1/adapter/verify` | both | generic numeric v1 capabilities / artifact validation |
| `POST /v1/adapter/prepare` | both | validate and persist an immutable identity-bound deployment |
| `POST /v1/adapter/activate-for-new-connections` | both | assign new SYNs to a prepared generation |
| `POST /v1/adapter/deactivate-for-new-connections` | both | identity-fenced stop of new assignments |
| `GET /v1/adapter/status` | both | generic active/prepared/draining identity state |
| `POST /v1/adapter/drain` / `POST /v1/adapter/garbage-collect` | both | live connections from the flow table, then keep-set collection |
| `POST /v1/adapter/rollback` | both | restage a complete previous-known-good artifact |

There is no scrape endpoint. Counters are exported as OTLP metrics to the box's
local collector and read from the fleet's backend (see "Metric export" below);
the surface here is only what a caller needs synchronously against one named
box. `/healthz` keeps the engine snapshot because the GA pre-screen decides
whether to keep a candidate within seconds of self-dialling it, which is shorter
than an export interval plus query lag.

The versioned lifecycle responses expose only a bare lowercase SHA-256 artifact
digest. Raw DNA remains solely in the mode-0600 reconstruction file. Keep this
surface loopback-only unless an authenticated management network protects it.
See [`../docs/adapter-v1.md`](../docs/adapter-v1.md) for exact request bodies,
numeric fields, keep-set GC, and retry semantics.

## Metric export

Export is opt-in via the standard `OTEL_EXPORTER_OTLP_*` environment variables,
set in `/etc/geneva-server/geneva.env` alongside `GENEVA_ARGS`. With no endpoint
configured the sidecar starts normally with metrics disabled — a box whose
collector is not up yet still serves its strategy.

```sh
OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://127.0.0.1:4318/v1/metrics
OTEL_RESOURCE_ATTRIBUTES=deployment.environment=prod,host.name=<box>
```

Use an **IPv4 literal**, not `localhost`: the systemd unit's
`RestrictAddressFamilies` deliberately omits `AF_INET6`, and `localhost` can
resolve to `::1`.

`service.name` is `geneva-server` and `service.version` is the build's VCS
revision; both can be overridden through `OTEL_SERVICE_NAME` /
`OTEL_RESOURCE_ATTRIBUTES`. Counters export with **delta** temporality, matching
the rest of the fleet — a test box being torn down and replaced (which happens
continuously as IPs burn) then reads as a series ending, not as a negative jump.

## Installing from a release

Tagged builds publish a `.deb` per architecture to GitHub Releases:

```
https://github.com/getlantern/geneva-server/releases/download/v<ver>/geneva-server_<ver>_linux_<arch>.deb
```

The package installs `/usr/local/bin/geneva-server`, the systemd unit at
`/usr/lib/systemd/system/geneva-server.service`, an empty
`/etc/geneva-server` (mode `0750`, group `geneva-server`), and depends on
`ethtool`. Its preinstall script creates the `geneva-server` system account the
unit runs as — without it systemd cannot deliver the ambient capabilities.
Removing the package stops the service and deletes the pinned flow table.

The unit ships **disabled**: it cannot start until the deployment has written
`/etc/geneva-server/geneva.env`. So
install, write the config, then `systemctl enable --now geneva-server`.

`main` auto-tags a patch release on any change to the binary or its packaging
(the workflow's path filter excludes tests, the e2e harness and this file, since
those produce an identical package).
The tag is pushed before the release build runs, so the newest tag is
installable only once its release workflow has published — during a build, or
after a failed one, the tag can exist with no assets. Assets are never
overwritten, so a published tag stays installable forever; there is no mutable
"latest" asset to pin against.

## Provisioning notes (bandit VPS)

Mirror the `lantern-box` provisioning flow:

1. Install the `.deb` for the target tag. `ethtool` comes in as a dependency
   (the `Dockerfile` bakes it into the image path instead).
2. Write `/etc/geneva-server/geneva.env` with `GENEVA_ARGS=...` and the
   `OTEL_EXPORTER_OTLP_*` endpoint. It must be readable by the `geneva-server` account
   (`root:geneva-server`, mode `0640`); the unit's `ProtectSystem=strict` makes
   all of `/etc` read-only to the process, so nothing else is needed to protect
   them.
3. `systemctl enable --now geneva-server.service`. `enable` alone would leave
   the sidecar stopped until the next boot.

In eval mode the sidecar starts with no strategy, processing nothing, until the
overlay agent prepares and activates an artifact through v1.

The systemd unit creates `/var/lib/geneva-server` for the default
`--adapter-state-file`; authoritative production rejects an empty path. This
0600 file holds the DNA, phase, identity, and exact adapter protocol, schema,
and required runtime metadata of every live generation, plus the offload
and `gso_max_segs` changes the sidecar owns. Restart recompiles every
generation from it and validates each artifact against the installed
descriptor before restoring the active one. Incompatible or corrupt state, or
a strategy the verifier now rejects, is durably renamed to a quarantine file: the sidecar starts with no generations,
reports `unsafe`, `/healthz` returns 503, and the lifecycle stays reachable.
The next successful `Prepare` → `Verify` → `ActivateForNewConnections`
clears it.

### Generations, the flow table and drain

Each generation is a pair of compiled programs (one per direction) with its
own gas counters and statistics. The inbound dispatcher gives a connection the
active generation when it sees the client's SYN and records it in the flow
table, a BPF LRU hash of `--flow-table-size` entries (default 262144). Every
later packet of the connection, in both directions, runs that generation's
program. A connection with no entry (one that predates activation, or one the
LRU evicted from a full table) passes unprocessed; it is never given another
generation's strategy. Changing `--flow-table-size` replaces the pinned table
at the next start, so open connections pass unprocessed after it.

The flow table is pinned, so it outlives the process: after a restart or
upgrade, open connections continue on their generation, unless the new process
replaces a table that differs from its own (map type, flags, capacity, key size
or entry size), or its start sweep removes their entry: one that has ended, or
whose generation it did not reload (state missing, or quarantined, for example
after a runtime version change). While no process
is running, nothing is attached and traffic passes untouched. A second process
cannot attach over the same `--bpffs-dir`; the directory is held under an
exclusive lock and the second one exits with an error.

Drain counts a generation's live connections from the flow table. A connection
stops counting once it is reset, both sides have sent FIN, it has been
half-closed and silent for two minutes, or it has been silent for
`--drain-idle-timeout` (default 5m, 0 disables). The idle limit covers
connections the path killed without a FIN: a censor dropping one after the
handshake, or a client that vanished. A sweep every 30 seconds removes ended
flows. GC refuses an active generation or one with live connections; when it
unloads a generation it deletes the generation's remaining entries, so a
reused ID (1..4095) never inherits flows.

At most three generations are retained by default; change this deliberately
with `--max-generations` (1..32). The handshake-scoped and every-packet subsets
also have separate `--max-scoped-generations` (default three) and
`--max-every-packet-generations` (default two) limits. Prepare rejects when any
applicable budget is full, and status exposes the generation resource class.
Lifecycle status reports connection counts and bare lowercase SHA-256 hex
digests, never raw DNA. `/healthz` uses the cached lifecycle view and does not
walk the flow table; an integrity latch returns HTTP 503 while the local
rollback endpoints remain available.

## What a packet costs

The dispatcher runs on every packet of the interface and returns at once for
anything that is not IPv4/TCP to or from the proxy's port. For the port's
traffic it does one flow-table lookup and a tail call. A generation program
evaluates every trigger, then builds and emits only what matched. `make bench`
measures generation programs with `BPF_PROG_TEST_RUN`; on a Ryzen 9 7950X3D, a
segment that matches no trigger costs about 94 ns, a drop 151 ns, a window
tamper 516 ns, an MSS option tamper 675 ns, and an 8-byte TCP segmentation
4.4 µs. `make bench-e2e` measures throughput and host CPU per GiB over Docker
networking.

`/healthz` reports, under `verdicts`, the datapath's own counters:

| Counter | Meaning |
| --- | --- |
| `untracked` | packets on the port of connections with no flow entry |
| `assigned` | connections given a generation |
| `no_program` | packets of a generation with no program loaded (should stay zero) |
| `canary_dropped` | eval-mode canary samples the ring buffer had no room for |
| `inject_fails` | outputs that failed to emit |

### The censor signal

The censor-reachability signal, the inbound SYN-to-data ratio that estimates
whether a box's IP has been burned, is classified by the inbound dispatcher
into per-CPU counters: RST, SYN, FIN, data, ack_only, in that precedence, so
every packet on the port lands in exactly one, plus `undecodable` for TCP
headers too short or truncated to read past the ports. A packet whose ports
cannot be read is not counted. "Data" uses the exact payload length. It counts whenever
the sidecar runs, with or without a strategy, and costs no copy to userspace.
A non-initial fragment carries no port, so `fragment` counts every inbound
non-initial IPv4 fragment of a TCP datagram on the interface, whatever its port;
a first fragment carries the ports and is classified like any other packet.

In eval mode the dispatcher also samples the first 120 bytes of every packet of
a tracked connection into a ring buffer for the canary pool.
