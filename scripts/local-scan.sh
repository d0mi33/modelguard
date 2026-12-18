#!/usr/bin/env bash
set -euo pipefail

# Run scanner and tester locally without Docker or Kubernetes
MODEL_PATH="${1:?Usage: $0 <model.pt> [data.npz]}"
DATA_PATH="${2:-}"
OUTPUT_DIR="${3:-/tmp/modelguard-results}"

mkdir -p "$OUTPUT_DIR"

echo "=== ModelGuard Local Scan ==="
echo "Model: $MODEL_PATH"
echo "Output: $OUTPUT_DIR"
echo ""

# File scan
echo "--- File Scan ---"
python3 -m scanner.scan --model "$MODEL_PATH" --output "$OUTPUT_DIR/scan.json"
echo ""
cat "$OUTPUT_DIR/scan.json" | python3 -m json.tool
echo ""

# Adversarial test (if data provided)
if [ -n "$DATA_PATH" ]; then
    echo "--- Adversarial Testing ---"
    python3 -m tester.test_model --model "$MODEL_PATH" --data "$DATA_PATH" --output "$OUTPUT_DIR/test.json"
    echo ""
    cat "$OUTPUT_DIR/test.json" | python3 -m json.tool
fi

echo ""
echo "Results saved to $OUTPUT_DIR/"
