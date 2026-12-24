#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster, then checks that a trapped model is kept out and a
# clean one gets in. Needs docker, kind, kubectl, helm, jq and the images from `make images`.
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=modelguard-e2e
tag=$(sed -n 's/^appVersion: "\(.*\)"/\1/p' helm/modelguard/Chart.yaml)
api=http://localhost:8123
pause=registry.k8s.io/pause:3.10
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

expect() { # expect <text> <output>
  echo "$2"
  [[ $2 == *"$1"* ]] || { echo "FAILED, wanted: $1"; exit 1; }
}

forward() {
  kubectl -n modelguard port-forward svc/modelguard-api 8123:8000 >/dev/null &
  tunnel=$!
  for _ in $(seq 20); do
    curl -sf $api/health >/dev/null && return
    sleep 0.5
  done
  echo "API not reachable"
  exit 1
}

scan() { # upload a file, wait, leave the answer in $id and $verdict
  id=$(curl -sf -F "model=@$1" $api/scan | jq -r .scan_id)
  for _ in $(seq 60); do
    verdict=$(curl -sf "$api/scan/$id" | jq -r '.verdict // empty')
    [ -n "$verdict" ] && return
    sleep 2
  done
  echo "scan $id never finished"
  kubectl -n modelguard get pods,jobs
  exit 1
}

pod() { # pod <name> <scan id>
  kubectl run "$1" --image=$pause --annotations="modelguard.io/scan-id=$2" 2>&1 || true
}

reach() { # reach <pod name> <labels>, what can a pod with these labels connect to?
  kubectl -n modelguard run "$1" --labels="$2" --image="modelguard-scanner:$tag" --restart=Never \
    --command -- python -c 'import os, socket
reached = []
for name, address in {
    "api": (os.environ["MODELGUARD_API_SERVICE_HOST"], 8000),
    "internet": ("1.1.1.1", 443),
}.items():
    try:
        socket.create_connection(address, 5)
        reached.append(name)
    except OSError:
        pass
print("reached:", ", ".join(reached) or "nothing")' >/dev/null
  kubectl -n modelguard wait "pod/$1" --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s >/dev/null
  kubectl -n modelguard logs "$1"
}

say "cluster and chart"
kind create cluster -q --name $cluster --wait 90s
trap 'kill $tunnel 2>/dev/null; kind delete cluster -q --name $cluster' EXIT
tunnel=
kind load docker-image -q --name $cluster "modelguard-api:$tag" "modelguard-scanner:$tag" "modelguard-webhook:$tag"
helm install modelguard helm/modelguard -n modelguard --create-namespace --wait --timeout 3m >/dev/null
forward
python3 tests/samples.py "$work"

say "a trapped model is refused"
scan "$work/trap.pt"
expect FAIL "$id $verdict"
expect "denied the request: scan $id: FAIL, called malicious by picklescan" "$(pod trap "$id")"

say "a clean model gets in"
scan "$work/clean.pt"
expect PASS "$id $verdict"
expect "pod/clean created" "$(pod clean "$id")"

say "a scan nobody ran is refused"
expect "does not exist" "$(pod unknown 123abc)"

say "jobs have no network"
client=modelguard.io/client=true
job=app.kubernetes.io/part-of=modelguard,app.kubernetes.io/component=jobs
expect "reached: api, internet" "$(reach open $client)"
expect "reached: nothing" "$(reach shut $client,$job)"

say "verdicts survive a restart"
kubectl -n modelguard rollout restart deployment/modelguard-api >/dev/null
kubectl -n modelguard rollout status deployment/modelguard-api --timeout=90s >/dev/null
expect "pod/later created" "$(pod later "$id")"

say "with the API down, pods that name a scan wait and others don't"
kubectl -n modelguard scale deployment/modelguard-api --replicas=0 >/dev/null
kubectl -n modelguard wait pod -l app.kubernetes.io/component=api --for=delete --timeout=60s >/dev/null
expect "could not check scan" "$(pod down "$id")"
expect "pod/other created" "$(kubectl run other --image=$pause 2>&1)"

say "all good"
