#!/usr/bin/env bash
# Installs the chart on a throwaway kind cluster and tries to get the wrong model past it.
# Needs docker, kind, kubectl, helm, jq and the images from `make images`.
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=modelguard-e2e
tag=$(sed -n 's/^appVersion: "\(.*\)"/\1/p' helm/modelguard/Chart.yaml)
api=http://localhost:8123
pause=registry.k8s.io/pause:3.10
baked=modelguard-e2e-app:1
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

scan() { # scan <file> [test data], wait, leave the answer in $id and $verdict
  id=$(curl -sf -F "model=@$1" ${2:+-F "data=@$2"} $api/scan | jq -r .scan_id)
  for _ in $(seq 60); do
    verdict=$(curl -sf "$api/scan/$id" | jq -r '.verdict // empty')
    [ -n "$verdict" ] && return
    sleep 2
  done
  echo "scan $id never finished"
  kubectl -n modelguard get pods,jobs
  exit 1
}

pod() { # pod <name> <image> <annotation>..., with the ConfigMap "models" on /models
  local name=$1 image=$2
  shift 2
  kubectl run "$name" --image="$image" --dry-run=client -o json | jq '
    .metadata.annotations = ([$ARGS.positional[] | split("=") | {key: "modelguard.io/\(.[0])", value: .[1]}] | from_entries)
    | .spec.volumes = [{name: "models", configMap: {name: "models"}}]
    | .spec.containers[0].volumeMounts = [{name: "models", mountPath: "/models"}]' --args "$@" |
    kubectl create -f - 2>&1 || true
}

runs() { # runs <pod>, wait for the app and print what the file check said
  kubectl wait "pod/$1" --for=condition=Ready --timeout=60s
  kubectl logs "$1" -c modelguard-verify
}

stuck() { # stuck <pod>, wait for the file check to fail and print why
  kubectl wait "pod/$1" --timeout=60s \
    --for=jsonpath='{.status.initContainerStatuses[1].lastState.terminated.exitCode}'=1 >/dev/null
  kubectl logs "$1" -c modelguard-verify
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
for image in api scanner tester webhook; do
  kind load docker-image -q --name $cluster "modelguard-$image:$tag"
done
helm install modelguard helm/modelguard -n modelguard --create-namespace --wait --timeout 3m >/dev/null
forward
python3 tests/samples.py "$work"
kubectl create configmap models --from-file="$work/clean.pt" --from-file="$work/settings.pt" --from-file="$work/trap.pt"
printf 'FROM %s\nCOPY clean.pt /srv/model.pt\n' $pause | docker build -q -t $baked -f - "$work" >/dev/null
kind load docker-image -q --name $cluster $baked

say "a trapped model is refused"
scan "$work/trap.pt"
expect FAIL "$id $verdict"
expect "denied the request: scan $id: FAIL, called malicious by picklescan" \
  "$(pod trap $pause scan-id="$id" model-path=/models/trap.pt)"

say "a model with more than weights in it needs a yes"
scan "$work/settings.pt"
expect WARN "$id $verdict"
expect "scan $id: WARN, holds more than plain weights" \
  "$(pod settings $pause scan-id="$id" model-path=/models/settings.pt)"
expect "pod/settings created" \
  "$(pod settings $pause scan-id="$id" model-path=/models/settings.pt allow-warnings=true)"

say "an exported model gets attacked as well"
scan examples/example_model.pt2 examples/example_data.npz
expect PASS "$id $verdict"
expect "flipped" "$(curl -sf "$api/scan/$id/report" | grep -E 'evasion|membership')"

say "a clean model starts"
scan "$work/clean.pt"
expect PASS "$id $verdict"
expect "pod/clean created" "$(pod clean $pause scan-id="$id" model-path=/models/clean.pt)"
expect "/models/clean.pt is the file that was scanned" "$(runs clean)"

say "a clean scan doesn't help another file"
expect "pod/swapped created" "$(pod swapped $pause scan-id="$id" model-path=/models/trap.pt)"
expect "/models/trap.pt is not the file that was scanned" "$(stuck swapped)"
expect "app started: false" "$(kubectl get pod swapped -o jsonpath='app started: {.status.containerStatuses[0].started}')"

say "a model inside the image is checked too"
expect "pod/baked created" "$(pod baked $baked scan-id="$id" model-path=/srv/model.pt)"
expect "/srv/model.pt is the file that was scanned" "$(runs baked)"

say "a scan nobody ran, a missing path or a typo is refused"
expect "does not exist" "$(pod unknown $pause scan-id=123abc model-path=/models/clean.pt)"
expect "has to say which file the pod loads" "$(pod nopath $pause scan-id="$id")"
expect "modelguard.io/scan-id is missing" "$(pod typo $pause scanid="$id" model-path=/models/clean.pt)"

say "in a guarded namespace every pod has to name a scan"
kubectl create -f - <<<'{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "guarded", "labels": {"modelguard.io/guard": "true"}}}'
expect "have to name the scan of their model" "$(kubectl -n guarded run bare --image=$pause 2>&1 || true)"

say "jobs have no network"
client=modelguard.io/client=true
job=app.kubernetes.io/part-of=modelguard,app.kubernetes.io/component=jobs
expect "reached: api, internet" "$(reach open $client)"
expect "reached: nothing" "$(reach shut $client,$job)"

say "verdicts survive a restart"
kubectl -n modelguard rollout restart deployment/modelguard-api >/dev/null
kubectl -n modelguard rollout status deployment/modelguard-api --timeout=90s >/dev/null
expect "pod/later created" "$(pod later $pause scan-id="$id" model-path=/models/clean.pt)"

say "with the API down, pods that name a scan wait and others don't"
kubectl -n modelguard scale deployment/modelguard-api --replicas=0 >/dev/null
kubectl -n modelguard wait pod -l app.kubernetes.io/component=api --for=delete --timeout=60s >/dev/null
expect "could not check scan" "$(pod down $pause scan-id="$id" model-path=/models/clean.pt)"
expect "pod/other created" "$(kubectl run other --image=$pause 2>&1)"

say "all good"
