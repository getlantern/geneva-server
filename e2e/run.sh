#!/usr/bin/env bash
# End-to-end test of the geneva-server sidecar over real Docker networking.
#
# Proves the acceptance criteria from getlantern/engineering#3859 on the eBPF
# datapath:
#   1. Normal service survives a valid strategy (byte-for-byte payload integrity
#      through a duplicate strategy that clones every data packet).
#   2. Only the intended proxy TCP traffic is processed (the datapath acts on
#      port 8080; an unrelated :9090 service is untouched and still serves).
#   3. Nothing leaks: after the sidecar stops, no program is attached to the
#      interface and the service still serves.
#
# Usage: e2e/run.sh   (set KEEP=1 to leave containers running for inspection)
set -euo pipefail

cd "$(dirname "$0")"
COMPOSE=(docker compose -f docker-compose.yml)
source ../scripts/harness-lib.sh

active_identity=''

artifact_json() {
  local dna="$1" digest payload runtime
  digest=$(printf '%s' "$dna" | sha256sum | awk '{print $1}')
  payload=$(printf '%s' "$dna" | base64 -w0)
  runtime=$(runtime_version tester)
  printf '{"metadata":{"technique":"geneva","revision":"e2e-%s","content_sha256":"%s","size":%d,"adapter_protocol":1,"required_runtime_name":"geneva-engine","required_runtime_version":"%s","schema_version":1},"payload":"%s"}' \
    "$digest" "$digest" "${#dna}" "$runtime" "$payload"
}

activate_strategy() {
  local body
  body=$(artifact_json "$1")
  printf '%s' "$body" | "${COMPOSE[@]}" exec -T tester curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/prepare >/dev/null
  printf '%s' "$body" | "${COMPOSE[@]}" exec -T tester curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/activate-for-new-connections >/dev/null
  active_identity=$(printf '%s' "$body" | jq -c '.metadata | {technique, revision, digest: .content_sha256}')
}

deactivate_strategy() {
  printf '%s' "$active_identity" | "${COMPOSE[@]}" exec -T tester curl -fsS -X POST --data-binary @- http://server:8092/v1/adapter/deactivate-for-new-connections >/dev/null
  active_identity=''
}

health() { "${COMPOSE[@]}" exec -T tester curl -fsS http://server:8092/healthz; }

# tcx_programs prints the number of programs attached at tcx on eth0.
tcx_programs() {
  "${COMPOSE[@]}" exec -T probe bpftool -j net show dev eth0 | jq '[.[0].tc[]? | select(.kind | startswith("tcx"))] | length'
}

step "Build and start server + sidecar"
"${COMPOSE[@]}" up -d --build server sidecar
"${COMPOSE[@]}" --profile tools up -d --build tester probe

step "Wait for the control/health surface"
wait_healthy tester || fail "control surface never became healthy"
mode=$(health | jq -r .mode)
[[ "$mode" == "prod" ]] && pass "control surface healthy (mode=$mode)" || fail "unexpected mode: $mode"
[[ "$(tcx_programs)" -eq 2 ]] && pass "dispatchers attached at tcx ingress and egress" \
  || fail "expected 2 tcx programs on eth0, found $(tcx_programs)"
activate_strategy "$(tr -d '\n' < strategy.txt)"

step "1. Normal service survives the strategy (payload integrity)"
"${COMPOSE[@]}" exec -T tester sh -c '
  /usr/local/bin/echo -emit -size 1048576 > /tmp/want &&
  curl -fsS http://server:8080/ -o /tmp/got &&
  cmp /tmp/want /tmp/got' \
  && pass "1 MiB payload received byte-for-byte through the duplicate strategy" \
  || fail "payload mismatch: the strategy corrupted normal service"

step "Manipulation actually happened (health snapshot)"
h=$(health)
echo "$h" | jq '{packets_in: .engine.packets_in, expanded: .engine.expanded, reinjected: .verdicts.reinjected, inject_fails: .verdicts.inject_fails}'
pin=$(echo "$h" | jq '.engine.packets_in')
exp=$(echo "$h" | jq '.engine.expanded')
rei=$(echo "$h" | jq '.verdicts.reinjected')
fails=$(echo "$h" | jq '.verdicts.inject_fails')
[[ "$pin" -gt 0 ]]   && pass "the generation processed packets ($pin)" || fail "no packets processed"
[[ "$exp" -gt 0 ]]   && pass "data packets were duplicated ($exp)"     || fail "strategy never fired"
[[ "$rei" -gt 0 ]]   && pass "clones were emitted ($rei)"             || fail "no clone was emitted"
[[ "$fails" -eq 0 ]] && pass "zero emit failures"                     || fail "$fails emit failures"

# The strategy under test is outbound-only. The inbound dispatcher classifies
# every inbound segment to the port in the kernel, whether or not a strategy
# has an inbound tree.
step "Inbound TCP classification from kernel counters (the censor-reachability signal)"
# The sidecar caches counter reads for censorReadInterval (2s), so the first
# /healthz after the transfer can still carry a pre-transfer reading.
for _ in $(seq 1 10); do
  h=$(health)
  [[ "$(echo "$h" | jq '.inbound_tcp.events.syn > 0 and .inbound_tcp.events.data > 0')" == true ]] && break
  sleep 1
done
echo "$h" | jq '.inbound_tcp'
syn=$(echo "$h" | jq '.inbound_tcp.events.syn')
data=$(echo "$h" | jq '.inbound_tcp.events.data')
# The tester completed a real 1 MiB transfer, so the uncensored baseline is syns
# followed by data. A burned box is the same shape with data at zero.
[[ "$syn"  -gt 0 ]] && pass "inbound SYNs counted in the kernel ($syn)"          || fail "no inbound SYNs counted"
[[ "$data" -gt 0 ]] && pass "inbound data segments counted in the kernel ($data)" || fail "no inbound data counted"

step "2. Processing is scoped to the proxy port"
before=$(health | jq '.engine.packets_in')
"${COMPOSE[@]}" exec -T tester sh -c 'curl -fsS http://server:9090/ -o /dev/null' \
  && pass "unrelated :9090 service still serves normally" \
  || fail ":9090 service broke"
after=$(health | jq '.engine.packets_in')
[[ "$after" -eq "$before" ]] && pass "a 64 KiB transfer on :9090 was not processed" \
  || fail "the datapath processed $((after - before)) packets of :9090 traffic"

step "In-place strategy replacement on the running prod sidecar"
newdna='[TCP:flags:S]-tamper{TCP:flags:replace:SA}-| \/'
activate_strategy "$newdna" && pass "v1 lifecycle activated replacement" || fail "v1 lifecycle replacement rejected"
"${COMPOSE[@]}" exec -T tester sh -c 'curl -fsS http://server:8080/healthz' >/dev/null \
  && pass "service still serves after the in-place swap" \
  || fail "service broke after strategy swap"

step "3. Deactivation stops new assignments"
deactivate_strategy && pass "v1 lifecycle deactivated new assignments" || fail "v1 lifecycle deactivation rejected"
[[ "$(tcx_programs)" -eq 2 ]] && pass "dispatchers stay attached for draining flows" \
  || fail "deactivation detached the datapath"
before=$(health | jq '.engine.packets_in')
"${COMPOSE[@]}" exec -T tester sh -c 'curl -fsS http://server:8080/healthz' >/dev/null \
  && pass "service still serves with no active generation" \
  || fail "service broke after the strategy was withdrawn"
after=$(health | jq '.engine.packets_in')
[[ "$after" -eq "$before" ]] && pass "a new connection was not assigned to any generation" \
  || fail "a new connection was processed after deactivation"
activate_strategy "$newdna"

step "4. Clean teardown detaches the datapath"
"${COMPOSE[@]}" stop -t 10 sidecar >/dev/null
[[ "$(tcx_programs)" -eq 0 ]] && pass "no tcx program left on eth0 after shutdown" \
  || fail "tcx programs still attached after shutdown"
"${COMPOSE[@]}" exec -T probe test -e /run/geneva-bpf/geneva-server/geneva_flows \
  && pass "flow table stays pinned for the next start" \
  || fail "flow table pin missing after a clean stop"
"${COMPOSE[@]}" exec -T tester sh -c 'curl -fsS http://server:8080/healthz' >/dev/null \
  && pass "proxy still serves after the sidecar is gone (fail-open)" \
  || fail "proxy broke after sidecar shutdown"

printf '\n\033[1;32mALL E2E CHECKS PASSED\033[0m\n'
