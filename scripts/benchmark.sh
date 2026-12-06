#!/usr/bin/env bash
# Run a SENTINEL benchmark end to end and print the score.
#   scripts/benchmark.sh fixture        # no Docker needed (also what CI runs)
#   scripts/benchmark.sh juice-shop     # needs Docker; pulls bkimminich/juice-shop
# Output: benchmarks/results/<target>.md and .json
set -euo pipefail

TARGET="${1:-fixture}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
RESULTS="$ROOT/benchmarks/results"
SENTINEL="${SENTINEL:-sentinel}"
MIN_RECALL="${MIN_RECALL:-0}"
mkdir -p "$RESULTS"
cleanup() {
  [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null || true
  [[ -n "${CONTAINER:-}" ]] && docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() {  # wait_for URL
  for _ in $(seq 1 90); do
    curl -fsS -o /dev/null "$1" 2>/dev/null && return 0
    sleep 1
  done
  echo "target did not come up: $1" >&2; exit 1
}

case "$TARGET" in
  fixture)
    PORT=8765; URL="http://127.0.0.1:$PORT"
    python3 "$ROOT/benchmarks/fixtures/vulnapp.py" --port "$PORT" >/dev/null &
    SERVER_PID=$!
    wait_for "$URL/"
    ;;
  juice-shop)
    command -v docker >/dev/null || { echo "docker is required for juice-shop" >&2; exit 1; }
    PORT=3000; URL="http://127.0.0.1:$PORT"
    CONTAINER="$(docker run -d --rm -p 127.0.0.1:$PORT:3000 bkimminich/juice-shop)"
    wait_for "$URL/"
    ;;
  *) echo "unknown target: $TARGET (fixture | juice-shop)" >&2; exit 2 ;;
esac

echo ">> scanning $URL (active mode)"
cd "$WORK"
OUT="$("$SENTINEL" scan quickstart "$URL" --mode active --storage-path "$WORK/bench.db" --output-dir "$WORK/reports")"
echo "$OUT" | tail -3
SCAN_ID="$(echo "$OUT" | sed -n 's/^Done\. Scan ID: //p' | tail -1)"
[[ -n "$SCAN_ID" ]] || { echo "could not find scan id in output" >&2; exit 1; }

"$SENTINEL" benchmark score "$SCAN_ID" \
  --truth "$ROOT/benchmarks/truth/$TARGET.yaml" \
  --storage-path "$WORK/bench.db" \
  --markdown "$RESULTS/$TARGET.md" --json "$RESULTS/$TARGET.json" \
  --min-recall "$MIN_RECALL"
echo ">> wrote $RESULTS/$TARGET.md"
