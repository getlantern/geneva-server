#!/usr/bin/env bash
# Root-gated kernel release test for the eBPF datapath: per-connection
# generation pinning across activation, crash restart, rollback, drain and GC;
# EDT sleep through an owned fq qdisc; single ownership of the bpffs
# directory; and fail-open when the process is paused or killed.
#
# Which generation a connection runs on is read from the adapter status:
# each serving generation reports the packets it processed, and a held
# connection streams a segment every 100ms.
set -euo pipefail

cd "$(dirname "$0")"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.kernel.yml)

cleanup() {
  "${COMPOSE[@]}" unpause sidecar >/dev/null 2>&1 || true
  "${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
}
failure_diagnostics() {
  local rc=$?
  echo "kernel-gate: FAILED line $1: $2 (exit $rc)" >&2
  "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz >&2 || true
  "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/v1/adapter/status >&2 || true
  "${COMPOSE[@]}" exec -T probe bpftool net show dev eth0 >&2 || true
  "${COMPOSE[@]}" logs --tail=100 sidecar >&2 || true
  return "$rc"
}
trap 'failure_diagnostics "$LINENO" "$BASH_COMMAND"' ERR
trap cleanup EXIT

api() {
  local path=$1 body=$2
  printf '%s' "$body" | "${COMPOSE[@]}" exec -T tester \
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "http://server:8092${path}"
}

status() {
  "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/v1/adapter/status
}

wait_control() {
  for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/v1/adapter/status >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo 'control surface did not come up' >&2
  return 1
}

artifact() {
  local revision=$1 dna=$2 digest size payload
  digest=$(printf '%s' "$dna" | sha256sum | awk '{print $1}')
  size=$(printf '%s' "$dna" | wc -c | tr -d ' ')
  payload=$(printf '%s' "$dna" | base64 -w0)
  jq -cn \
    --arg revision "$revision" --arg digest "$digest" --argjson size "$size" \
    --arg runtime "$runtime_version" --arg payload "$payload" \
    '{metadata:{technique:"geneva",revision:$revision,content_sha256:$digest,size:$size,adapter_protocol:1,required_runtime_name:"geneva-engine",required_runtime_version:$runtime,schema_version:1},payload:$payload}'
}

identity() {
  jq -c '{technique:.metadata.technique,revision:.metadata.revision,digest:.metadata.content_sha256}' <<<"$1"
}

prepare() {
  api /v1/adapter/prepare "$1" >/dev/null
  api /v1/adapter/verify "$1" >/dev/null
}

activate() {
  api /v1/adapter/activate-for-new-connections "$1" >/dev/null
}

# processed <identity> prints the packets the identity's generation processed
# in its current lineage, or 0 when it is not serving.
processed() {
  status | jq --argjson id "$1" '[.activity[]? | select(.identity == $id) | .packets_in] | add // 0'
}

# grows <identity> succeeds when the generation processes packets within 3s.
grows() {
  local before after
  before=$(processed "$1")
  for _ in $(seq 1 15); do
    sleep 0.2
    after=$(processed "$1")
    [[ "$after" -gt "$before" ]] && return 0
  done
  echo "generation $1 processed nothing in 3s (at $before)" >&2
  return 1
}

# hold <port> <seconds> opens a connection from the given client port that
# the server streams a segment on every 100ms.
hold() {
  "${COMPOSE[@]}" exec -d tester sh -c \
    "echo \$\$ >/tmp/hold-$1.pid; exec curl --local-port $1 -fsS --no-buffer 'http://server:8080/hold?duration=$2s' >/tmp/hold-$1.out"
  sleep 0.5
}

release() {
  "${COMPOSE[@]}" exec -T tester sh -c "kill \"\$(cat /tmp/hold-$1.pid)\" 2>/dev/null || true"
}

alive() {
  "${COMPOSE[@]}" exec -T tester sh -c "kill -0 \"\$(cat /tmp/hold-$1.pid)\""
}

# drain_complete <identity> drains the generation, failing unless its last
# connection ends within 10s.
drain_complete() {
  for _ in $(seq 1 50); do
    [[ "$(api /v1/adapter/drain "$1" | jq '.complete')" == true ]] && return 0
    sleep 0.2
  done
  echo "generation $1 did not drain" >&2
  return 1
}

tcx_programs() {
  "${COMPOSE[@]}" exec -T probe bpftool -j net show dev eth0 | jq '[.[0].tc[]? | select(.kind | startswith("tcx"))] | length'
}

dispatch() {
  "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz | jq ".verdicts.$1"
}

echo 'kernel-gate: clean prior state, build, and start inactive'
"${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --build server sidecar
"${COMPOSE[@]}" --profile tools up -d --build tester probe
wait_control
runtime_version=$("${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/v1/adapter/descriptor | jq -r .runtime_version)
[[ -n "$runtime_version" ]]
[[ "$(status | jq '.active == null')" == true ]]
[[ "$(tcx_programs)" -eq 2 ]]

echo 'kernel-gate: keep RX checksum verification enabled'
# Drivers such as virtio report rx-checksumming as fixed; -K fails there even
# though the feature is already on, so only switch it when it is off.
"${COMPOSE[@]}" exec -T probe sh -c 'ethtool -k eth0 | grep -q "^rx-checksumming: on" || ethtool -K eth0 rx on'
gso_before=$("${COMPOSE[@]}" exec -T probe ethtool -k eth0 | awk '/^generic-segmentation-offload:/ {print $2}')

# Generation 1 acts on both directions: it rewrites the TTL of outbound data
# and of inbound SYNs. Generation 2 duplicates every outbound data segment.
dna1='[TCP:flags:PA]-tamper{IP:ttl:replace:63}-| \/ [TCP:flags:S]-tamper{IP:ttl:replace:62}-|'
dna2='[TCP:flags:PA]-duplicate-| \/'
one=$(artifact kernel-r1 "$dna1")
two=$(artifact kernel-r2 "$dna2")
identity_one=$(identity "$one")
identity_two=$(identity "$two")

echo 'kernel-gate: a connection opened before activation is never processed'
hold 39000 55
prepare "$one"
activate "$one"
[[ "$(status | jq --argjson want "$identity_one" '.active == $want')" == true ]]
untracked_before=$(dispatch untracked)
idle_before=$(processed "$identity_one")
sleep 1.5
[[ "$(processed "$identity_one")" -eq "$idle_before" ]]
[[ "$(dispatch untracked)" -gt "$untracked_before" ]]
alive 39000

echo 'kernel-gate: the inbound tree rewrites the client SYN'
# A connection that carries no data: the only packet generation 1 matches
# is its inbound SYN, so tampered grows by exactly one. The held connection
# predates activation and is never processed.
tampered_before=$("${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz | jq '.engine.tampered')
"${COMPOSE[@]}" exec -T tester bash -c 'exec 3<>/dev/tcp/server/8080; exec 3>&-'
sleep 0.5
[[ "$("${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz | jq '.engine.tampered')" -eq $((tampered_before + 1)) ]]

echo 'kernel-gate: a new connection is pinned to generation 1'
tampered_before=$("${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz | jq '.engine.tampered')
hold 39002 50
grows "$identity_one"
[[ "$("${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz | jq '.engine.tampered')" -gt "$tampered_before" ]]

echo 'kernel-gate: a crash keeps the flow table; restart resumes generation 1 on the held flow'
lineage_before=$(status | jq -r --argjson id "$identity_one" '.activity[] | select(.identity == $id) | .lineage')
sidecar_id=$("${COMPOSE[@]}" ps -q sidecar)
docker kill --signal KILL "$sidecar_id" >/dev/null
# The tcx links die with the process, so traffic passes untouched meanwhile.
[[ "$(tcx_programs)" -eq 0 ]]
"${COMPOSE[@]}" exec -T tester curl -fsS http://server:8080/healthz >/dev/null
alive 39002
"${COMPOSE[@]}" start sidecar >/dev/null
wait_control
[[ "$(status | jq --argjson want "$identity_one" '.active == $want')" == true ]]
[[ "$(status | jq -r --argjson id "$identity_one" '.activity[] | select(.identity == $id) | .lineage')" != "$lineage_before" ]]
grows "$identity_one"
alive 39002

echo 'kernel-gate: activate generation 2 while generation 1 remains open'
prepare "$two"
activate "$two"
[[ "$(status | jq --argjson want "$identity_two" '.active == $want')" == true ]]
hold 39003 45
grows "$identity_one"
grows "$identity_two"
[[ "$(status | jq --argjson id "$identity_one" '[.draining[]? | select(.identity == $id) | .remaining_connections] | add // 0')" -ge 1 ]]

echo 'kernel-gate: payload integrity through generation 2'
"${COMPOSE[@]}" exec -T probe ethtool -k eth0 | grep '^rx-checksumming: on'
"${COMPOSE[@]}" exec -T tester sh -c '/usr/local/bin/echo -emit -size 1048576 > /tmp/want && curl --max-time 15 -fsS http://server:8080/ -o /tmp/got && cmp /tmp/want /tmp/got'
[[ "$(dispatch reinjected)" -gt 0 ]]
[[ "$(dispatch inject_fails)" -eq 0 ]]

echo 'kernel-gate: rollback keeps both flows, then drain and keep-set GC'
api /v1/adapter/rollback "$one" >/dev/null
[[ "$(status | jq --argjson want "$identity_one" '.active == $want')" == true ]]
grows "$identity_one"
grows "$identity_two"
drain=$(api /v1/adapter/drain "$identity_two")
[[ "$(jq '.remaining_connections' <<<"$drain")" -gt 0 ]]
release 39003
drain_complete "$identity_two"
api /v1/adapter/garbage-collect "$(jq -cn --argjson one "$identity_one" '{keep:[$one]}')" >/dev/null
[[ "$(status | jq --argjson gone "$identity_two" '[.prepared[]? | select(. == $gone)] | length')" -eq 0 ]]
grows "$identity_one"

echo 'kernel-gate: a sleeping generation installs fq and delays its segments'
dna3='[TCP:flags:SA]-sleep{0.3}-| \/'
three=$(artifact kernel-r3 "$dna3")
identity_three=$(identity "$three")
[[ "$("${COMPOSE[@]}" exec -T probe tc -j qdisc show dev eth0 | jq -r '[.[] | select(.root == true) | .kind] | first')" != fq ]]
prepare "$three"
activate "$three"
[[ "$("${COMPOSE[@]}" exec -T probe tc -j qdisc show dev eth0 | jq -r '[.[] | select(.root == true) | .kind] | first')" == fq ]]
connect=$("${COMPOSE[@]}" exec -T tester curl -fsS -o /dev/null -w '%{time_connect}' http://server:8080/healthz)
awk -v c="$connect" 'BEGIN { exit !(c >= 0.3) }'
api /v1/adapter/deactivate-for-new-connections "$identity_three" >/dev/null
drain_complete "$identity_three"
api /v1/adapter/garbage-collect "$(jq -cn --argjson one "$identity_one" '{keep:[$one]}')" >/dev/null
# fq outlives the generation by the longest delay, so packets it still holds
# can leave; the periodic sweep after that removes it.
fq_gone=0
for _ in $(seq 60); do
  root=$("${COMPOSE[@]}" exec -T probe tc -j qdisc show dev eth0 | jq -r '[.[] | select(.root == true) | .kind] | first')
  echo "kernel-gate: $(date +%T) root qdisc $root"
  if [[ "$root" != fq ]]; then
    fq_gone=1
    break
  fi
  sleep 1
done
[[ $fq_gone -eq 1 ]]
activate "$one"

echo 'kernel-gate: a second process cannot take the bpffs directory'
collision_log=$(mktemp -p "$PWD" collision.XXXXXX)
if "${COMPOSE[@]}" exec -T sidecar /usr/local/bin/geneva-server run \
    --mode=prod --port=8080 --iface=eth0 --control-addr=127.0.0.1:8093 \
    --bpffs-dir=/run/geneva-bpf/geneva-server \
    --adapter-state-file=/tmp/collision-state.json >"$collision_log" 2>&1; then
  echo 'second sidecar unexpectedly started' >&2
  exit 1
fi
grep -q 'in use by another geneva-server' "$collision_log"
rm -f "$collision_log"
[[ "$(tcx_programs)" -eq 2 ]]
grows "$identity_one"

echo 'kernel-gate: a paused process does not stall the datapath'
"${COMPOSE[@]}" pause sidecar >/dev/null
successes=$("${COMPOSE[@]}" exec -T tester sh -c '
  n=0; pids=""
  for i in 1 2 3 4 5 6 7 8; do
    (curl -fsS --max-time 5 http://server:8080/healthz >/dev/null) & pids="$pids $!"
  done
  for p in $pids; do if wait "$p"; then n=$((n+1)); fi; done
  echo "$n"')
[[ "$successes" -eq 8 ]]
"${COMPOSE[@]}" unpause sidecar >/dev/null

echo 'kernel-gate: teardown detaches and restores the host'
"${COMPOSE[@]}" stop -t 15 sidecar >/dev/null
[[ "$(tcx_programs)" -eq 0 ]]
"${COMPOSE[@]}" exec -T probe ethtool -k eth0 | grep '^rx-checksumming: on'
[[ "$("${COMPOSE[@]}" exec -T probe ethtool -k eth0 | awk '/^generic-segmentation-offload:/ {print $2}')" == "$gso_before" ]]
"${COMPOSE[@]}" exec -T probe test -e /run/geneva-bpf/geneva-server/geneva_flows
"${COMPOSE[@]}" exec -T tester curl -fsS http://server:8080/healthz >/dev/null
echo 'kernel-gate: PASS'
