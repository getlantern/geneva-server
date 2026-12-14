#!/usr/bin/env bash
# Sidecar data-plane benchmark.
#
# Answers one question: what does steering cost per packet, and how much of that
# cost survives when the strategy cannot possibly match the traffic? It sweeps
# the sidecar's states (absent, pass-through, handshake-only, tamper-everything)
# in both modes and prints a table.
#
# The headline column is CPU-SEC/GiB, not MiB/s. A docker bridge has no link
# ceiling, so throughput here says more about the host than about the sidecar,
# while CPU per byte moved is the quantity that decides whether a 1-vCPU VPS can
# carry a strategy at line rate. The datapath runs in the kernel's softirq
# context, not in the sidecar process, so CPU is the whole host's busy time;
# the no-sidecar row is the baseline every other row is read against.
#
# Units are binary throughout — GiB and MiB/s — because that is what the byte
# counts actually are.
#
# Usage: bench/run.sh [GiB per condition] [streams]
#        KEEP=1 bench/run.sh    # leave the stack up for inspection
set -euo pipefail

cd "$(dirname "$0")"
COMPOSE=(docker compose -f docker-compose.yml)
source ../scripts/harness-lib.sh

active_identity=''
GIB="${1:-2}"
STREAMS="${2:-1}"
BYTES=$(( GIB * (1 << 30) / STREAMS ))

HANDSHAKE='[TCP:flags:S]-duplicate-| \/'
# One packet in, one packet out, on every data packet: the common manipulation.
TAMPER_ALL='[TCP:flags:PA]-tamper{TCP:window:replace:100}-| \/'
# Two packets out on every data packet: the worst case, since the extra packet
# is a clone that goes through the device queue again.
DUP_ALL='[TCP:flags:PA]-duplicate-| \/'

results=()
# BASELINE_CPU is the no-sidecar row's host CPU seconds.
BASELINE_CPU=''

# SIDECAR_EXPECTED says whether a sidecar should be answering. While it is "1",
# telemetry that cannot be collected aborts the run instead of reading as zero:
# a stopped sidecar reporting 0 packets looks exactly like the ideal result.
SIDECAR_EXPECTED=0

# host_cpu prints the host's cumulative busy CPU seconds (all CPUs, every
# state but idle and iowait) from /proc/stat, which a container reads
# unvirtualised.
host_cpu() {
  local hz
  hz=$(getconf CLK_TCK)
  "${COMPOSE[@]}" exec -T client awk -v hz="$hz" \
    '$1 == "cpu" { printf "%.3f", ($2+$3+$4+$7+$8+$9)/hz; exit }' /proc/stat
}

# packets_in prints the engine's cumulative packet count, or 0 when no sidecar
# is expected to be running.
packets_in() {
  local out
  if ! out=$("${COMPOSE[@]}" exec -T client sh -c \
        'curl -fsS http://server:8092/healthz | jq -r .engine.packets_in' 2>/dev/null); then
    [[ "$SIDECAR_EXPECTED" == "1" ]] && { echo "cannot read the sidecar health surface while a sidecar is expected" >&2; exit 1; }
    out=0
  fi
  echo "${out:-0}"
}

# measure runs one condition and appends a table row: label, MiB/s, host CPU
# seconds per GiB, and nanoseconds of host CPU above the baseline per
# processed packet.
measure() {
  local label="$1"
  local cpu0 cpu1 pkt0 pkt1 mbps cpu_s
  cpu0=$(host_cpu); pkt0=$(packets_in)
  mbps=$("${COMPOSE[@]}" exec -T client /usr/local/bin/bulk \
           -get http://server:8080 -bytes "$BYTES" -streams "$STREAMS" | tail -1)
  cpu1=$(host_cpu); pkt1=$(packets_in)

  cpu_s=$(awk -v a="$cpu0" -v b="$cpu1" 'BEGIN{printf "%.3f", b-a}')
  local per_gb ns_pkt pkts
  per_gb=$(awk -v c="$cpu_s" -v g="$GIB" 'BEGIN{printf "%.3f", (g>0)?c/g:0}')
  pkts=$(( pkt1 - pkt0 ))
  [[ -z "$BASELINE_CPU" ]] && BASELINE_CPU="$cpu_s"
  ns_pkt=$(awk -v c="$cpu_s" -v b="$BASELINE_CPU" -v p="$pkts" 'BEGIN{printf "%.0f", (p>0)?(c-b)*1e9/p:0}')
  printf '  %-26s %8s MiB/s  cpu %6ss   %6s s/GiB  %9s pkts   %5s ns/pkt\n' \
    "$label" "$mbps" "$cpu_s" "$per_gb" "$pkts" "$ns_pkt"
  results+=("$(printf '%-26s|%8s|%7s|%9s|%6s' "$label" "$mbps" "$per_gb" "$pkts" "$ns_pkt")")
}

# put installs a strategy through the versioned adapter lifecycle on a running sidecar.
put() {
  local dna="$1" digest payload body runtime
  if [[ -z "$dna" ]]; then
    printf '%s' "$active_identity" | "${COMPOSE[@]}" exec -T client curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/deactivate-for-new-connections >/dev/null
    active_identity=''
    return
  fi
  digest=$(printf '%s' "$dna" | sha256sum | awk '{print $1}')
  payload=$(printf '%s' "$dna" | base64 -w0)
  runtime=$(runtime_version client)
  body=$(printf '{"metadata":{"technique":"geneva","revision":"bench-%s","content_sha256":"%s","size":%d,"adapter_protocol":1,"required_runtime_name":"geneva-engine","required_runtime_version":"%s","schema_version":1},"payload":"%s"}' "$digest" "$digest" "${#dna}" "$runtime" "$payload")
  printf '%s' "$body" | "${COMPOSE[@]}" exec -T client curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/prepare >/dev/null
  printf '%s' "$body" | "${COMPOSE[@]}" exec -T client curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/activate-for-new-connections >/dev/null
  active_identity=$(printf '%s' "$body" | jq -c '.metadata | {technique, revision, digest: .content_sha256}')
}

start_sidecar() {
	local mode="$1" dna="$2"
  GENEVA_MODE="$mode" "${COMPOSE[@]}" up -d --no-deps sidecar >/dev/null
  if ! wait_healthy client; then
    echo "sidecar control surface never came up" >&2
    "${COMPOSE[@]}" logs sidecar | tail -20 >&2
    exit 1
  fi
  [[ -n "$dna" ]] && put "$dna"
  SIDECAR_EXPECTED=1
}

# stop_sidecar takes the sidecar down and stops expecting telemetry from it.
stop_sidecar() {
  SIDECAR_EXPECTED=0
  "${COMPOSE[@]}" stop -t 10 sidecar >/dev/null
}

# Start from a torn-down stack. An interrupted run can leave the server's
# network namespace de-offloaded, and on a veth pair that alone costs several
# times the throughput — enough to make every row in the table wrong in the
# same direction.
"${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true

step "Build images and start the bulk server (no sidecar yet)"
# The sidecar image is built here rather than on first use: start_sidecar brings
# it up per condition without --build, and a stale image would silently
# benchmark the previous commit.
"${COMPOSE[@]}" build server sidecar >/dev/null
"${COMPOSE[@]}" up -d server >/dev/null
"${COMPOSE[@]}" --profile tools up -d client >/dev/null

# Remove, not stop: a sidecar left behind by an interrupted run would still be
# attached, and the baseline row would silently measure the old build.
"${COMPOSE[@]}" rm -sf sidecar >/dev/null 2>&1 || true

step "Baseline: $GIB GiB over $STREAMS stream(s), sidecar absent"
measure "no-sidecar"

# eval boots with no strategy at all: the state a test box sits in until the GA
# brain assigns it a candidate. It is the case that must cost nothing.
step "mode=eval"
start_sidecar eval ""
measure "eval/no-strategy"
put "$HANDSHAKE"; measure "eval/handshake-only"
put "$TAMPER_ALL"; measure "eval/tamper-every-packet"
put "$DUP_ALL"; measure "eval/duplicate-every-packet"
stop_sidecar

# Prod starts inactive and is activated through the same lifecycle.
# The last row is the rollback path: after deactivation new connections get no
# generation, and the dispatcher only looks them up.
step "mode=prod"
start_sidecar prod "$HANDSHAKE"
measure "prod/handshake-only"
put "$TAMPER_ALL"; measure "prod/tamper-every-packet"
put "$DUP_ALL"; measure "prod/duplicate-every-packet"
put ""; measure "prod/rolled-back-to-empty"
stop_sidecar

step "Summary"
printf '%-26s|%8s|%7s|%9s|%6s\n' "CONDITION" "MiB/s" "host CPU s/GiB" "PACKETS" "ns/pkt over baseline"
printf '%s\n' "${results[@]}"
