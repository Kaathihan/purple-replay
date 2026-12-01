#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="/tmp/purple-replay-demo"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

.venv/bin/purple-replay init-suite --out-dir "$OUT_DIR/suite"
.venv/bin/purple-replay validate \
  --scenarios "$OUT_DIR/suite/scenarios.json" \
  --rules "$OUT_DIR/suite/rules.json" \
  --md "$OUT_DIR/sample-coverage.md" \
  --html "$OUT_DIR/sample-coverage.html" \
  --json "$OUT_DIR/sample-coverage.json" \
  --min-recall 0.8

echo ""
echo "Demo outputs written to: $OUT_DIR"
