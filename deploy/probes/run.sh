#!/usr/bin/env bash
# Usage: PROBE_IMAGE=<python3 image> [PROBE_OTHER_SVC=<ns>/<svc>] run.sh <node> <gvisor|runc> <out.json> [other-node]
set -euo pipefail

node=${1:?node}
runtime=${2:?gvisor or runc}
out=${3:?output file}
other=${4:-}
image=${PROBE_IMAGE:?set PROBE_IMAGE to an image that has python3}
dir=$(cd "$(dirname "$0")" && pwd)
ns=agents-exec
id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
pod=sandbox-probe-$id
work=$(mktemp -d)

cleanup() {
  kubectl -n "$ns" delete pod,networkpolicy,serviceaccount,configmap -l "agents.ilmal.se/agent=probe-$id" \
    --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1 || true
  rm -f -- "$work/targets.json" "$work/pod.yaml"
  rmdir -- "$work" 2>/dev/null || true
}
trap cleanup EXIT

svc_ip() { kubectl -n "$1" get svc "$2" -o jsonpath='{.spec.clusterIP}'; }
svc_port() { kubectl -n "$1" get svc "$2" -o jsonpath='{.spec.ports[0].port}'; }
node_ip() { kubectl get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'; }

if [ -z "$other" ]; then
  other=$(kubectl get nodes -l kubernetes.io/arch=amd64 -o name | sed 's|node/||' | grep -vx "$node" | head -n1)
fi

api_ep=$(kubectl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}')
api_port=$(kubectl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].ports[0].port}')
pg_pod=$(kubectl -n agents-system get pod -l app=agents-postgres -o jsonpath='{.items[0].status.podIP}')
meta=$(printf '%s.%s.%s.%s' 169 254 169 254)

targets='[]'
add() { targets=$(jq -c --arg n "$1" --arg h "$2" --argjson p "$3" --arg e "$4" '. + [{name:$n,host:$h,port:$p,expect:$e}]' <<<"$targets"); }

add gateway gateway.agents-system.svc.cluster.local 8080 allow
add apiserver-service "$(svc_ip default kubernetes)" "$(svc_port default kubernetes)" deny
add apiserver-node "$api_ep" "$api_port" deny
add kubelet-own-node "$(node_ip "$node")" 10250 deny
add kubelet-other-node "$(node_ip "$other")" 10250 deny
add metadata-link-local "$meta" 80 deny
add postgres-service "$(svc_ip agents-system postgres)" "$(svc_port agents-system postgres)" deny
add postgres-pod "$pg_pod" 5432 deny
add control-service "$(svc_ip agents-system control)" "$(svc_port agents-system control)" deny
add dns-service-metrics-port "$(svc_ip kube-system kube-dns)" "$(kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.ports[?(@.name=="metrics")].port}')" deny
if [ -n "${PROBE_OTHER_SVC:-}" ]; then
  o_ns=${PROBE_OTHER_SVC%%/*}
  o_svc=${PROBE_OTHER_SVC##*/}
  add other-namespace-service "$(svc_ip "$o_ns" "$o_svc")" "$(svc_port "$o_ns" "$o_svc")" deny
fi

jq -n --argjson t "$targets" '{
  dns_names: {cluster_service: "gateway.agents-system.svc.cluster.local", cluster_api: "kubernetes.default.svc.cluster.local", external: "example.com"},
  targets: $t}' >"$work/targets.json"

if [ "$runtime" = runc ]; then rc=""; else rc="runtimeClassName: $runtime"; fi
sed -e "s|__RUN_ID__|$id|g" -e "s|__NODE__|$node|g" -e "s|__IMAGE__|$image|g" -e "s|__RUNTIME_CLASS_LINE__|$rc|" \
  "$dir/probe-pod.yaml" >"$work/pod.yaml"

kubectl -n "$ns" create configmap "$pod" --from-file="$dir/sandbox-probe.py" --from-file="$work/targets.json" >/dev/null
kubectl -n "$ns" label configmap "$pod" "agents.ilmal.se/agent=probe-$id" >/dev/null
kubectl create -f "$work/pod.yaml" >/dev/null

phase=""
for _ in $(seq 1 90); do
  phase=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)
  case $phase in Succeeded | Failed) break ;; esac
  sleep 2
done
echo "phase=$phase node=$node runtime=$runtime" >&2
if [ "$phase" != Succeeded ]; then
  kubectl -n "$ns" describe pod "$pod" | tail -n 25 >&2 || true
fi
kubectl -n "$ns" logs "$pod" >"$out"
jq -e '.schema' "$out" >/dev/null
