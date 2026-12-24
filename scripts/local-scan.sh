#!/usr/bin/env bash
# Run the checks straight from the source tree, no API, Docker or Kubernetes.
# Usage: local-scan.sh model.pt [data.npz]
set -euo pipefail
model=$(realpath "${1:?usage: local-scan.sh model.pt [data.npz]}")
data=${2:+$(realpath "$2")}
cd "$(dirname "$0")/.."

python3 -m scanner.scan --model "$model" --exit-code
if [ -n "$data" ]; then
  python3 -m tester.test_model --model "$model" --data "$data" --output "$(mktemp -d)/test.json"
fi
