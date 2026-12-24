#!/usr/bin/env bash
# Upload a model to the API, wait for the verdict and print the report.
# Usage: scan.sh model.pt [data.npz]
set -euo pipefail
api=${API_URL:-http://localhost:8000}

files=(-F "model=@${1:?usage: scan.sh model.pt [data.npz]}")
[ -n "${2:-}" ] && files+=(-F "data=@$2")

id=$(curl -sSf "${files[@]}" "$api/scan" | sed 's/.*"scan_id":"\([^"]*\)".*/\1/')
until curl -sf "$api/scan/$id/report"; do
  sleep 2
done
