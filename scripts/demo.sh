#!/usr/bin/env bash
# Scan a clean model and a trapped one with a running API and print both reports.
# The trap would only run `true`, and it is never loaded.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
python3 tests/samples.py "$work" >/dev/null
for model in "$work/clean.pt" "$work/trap.pt"; do
  ./scripts/scan.sh "$model"
  echo
done
