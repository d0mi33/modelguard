#!/usr/bin/env bash
set -euo pipefail

API_URL="${MODELGUARD_API:-http://localhost:8000}"
MODEL_PATH="${1:-examples/example_model.pt}"
DATA_PATH="${2:-examples/example_data.npz}"

echo "=== ModelGuard Demo ==="
echo "API: $API_URL"
echo "Model: $MODEL_PATH"
echo ""

# Wait for API to be ready
echo "Waiting for API..."
for i in $(seq 1 30); do
    if curl -sf "$API_URL/health" > /dev/null 2>&1; then
        echo "API is ready!"
        break
    fi
    sleep 1
done

# Health check
echo ""
echo "--- Health Check ---"
curl -sf "$API_URL/health" | python3 -m json.tool
echo ""

# Start a scan
echo "--- Starting Scan ---"
RESPONSE=$(curl -sf -X POST "$API_URL/scan" \
    -F "model=@$MODEL_PATH" \
    -F "data=@$DATA_PATH" \
    -F "config={\"run_file_scan\": true, \"run_adversarial\": true, \"run_membership\": true}")

SCAN_ID=$(echo "$RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin)['scan_id'])")
echo "Scan ID: $SCAN_ID"
echo "$RESPONSE" | python3 -m json.tool
echo ""

# Poll for results
echo "--- Polling for Results ---"
for i in $(seq 1 60); do
    STATUS=$(curl -sf "$API_URL/scan/$SCAN_ID" | python3 -c "import sys,json; print(json.load(sys.stdin)['status'])")
    echo "  Status: $STATUS"
    if [ "$STATUS" = "passed" ] || [ "$STATUS" = "failed" ]; then
        break
    fi
    sleep 2
done
echo ""

# Get results
echo "--- Scan Results ---"
curl -sf "$API_URL/scan/$SCAN_ID" | python3 -m json.tool
echo ""

# Get report
echo "--- Security Report ---"
curl -sf "$API_URL/scan/$SCAN_ID/report"
echo ""

echo "=== Demo Complete ==="
