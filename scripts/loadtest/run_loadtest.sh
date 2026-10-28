#!/usr/bin/env bash
# Run a 1000+ concurrent user load test against VulnCult.
# Usage (from vulncult root): ./scripts/loadtest/run_loadtest.sh [users] [duration]
# Defaults: users=1100, duration=5m
#
# This script uses environment variable overrides (real env vars win over .env)
# so your existing .env is never modified.

set -e

USERS="${1:-1100}"
DURATION="${2:-5m}"
HOST="${VV_LOADTEST_HOST:-http://127.0.0.1:8099}"
SPAWN_RATE="${VV_SPAWN_RATE:-20}"
REPORT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$REPORT_DIR/../.." && pwd)"

# Load test overrides (safe for local testing only)
export VV_MAX_CONCURRENT=20
export VV_SCAN_SEMAPHORE_TIMEOUT=30
export VV_RATE_LIMIT=999999
export VV_RATE_WINDOW=60
export VV_AUTH_RATE_LIMIT=999999
export VV_AUTH_RATE_WINDOW=600
export VV_LEAD_RATE_LIMIT=999999
export VV_EVENT_RATE_LIMIT=999999
export VV_API_RATE_LIMIT=999999
export VV_FREE_SCAN_LIMIT=999
export VV_FREE_SCAN_WINDOW=86400
export VV_ASSESSMENT_MAX_ACTIVE=50
export VV_DATABASE_PATH="$PROJECT_ROOT/runs/vulncult-loadtest.sqlite3"

echo "=== VulnCult Load Test ==="
echo "Users: $USERS | Spawn rate: $SPAWN_RATE/s | Duration: $DURATION"
echo "Target: $HOST"
echo "Concurrency limit raised to: VV_MAX_CONCURRENT=$VV_MAX_CONCURRENT"
echo "Rate limits raised dramatically for test only"
echo "DB: $VV_DATABASE_PATH"
echo ""

# Check if locust is installed
if ! command -v locust &> /dev/null; then
    echo "Installing locust..."
    pip install -q locust 2>&1 | tail -3
fi

# Check if target is reachable
echo "Checking target health..."
if curl -s --max-time 5 "$HOST/health" | grep -q "ok\|healthy" 2>/dev/null; then
    echo "✓ Target is up"
else
    echo "⚠ Target may not be up at $HOST"
    echo "  Start the server first: VV_MAX_CONCURRENT=20 ... uvicorn server.asgi:application --host 127.0.0.1 --port 8099"
    echo "  Or start the lab if scanning: python3 lab.py"
fi

echo ""
echo "Starting Locust dashboard on http://localhost:8089"
echo "Press Ctrl+C to stop early"
echo ""

mkdir -p "$REPORT_DIR"
cd "$PROJECT_ROOT"

locust -f scripts/loadtest/locustfile.py \
    --host "$HOST" \
    --users "$USERS" \
    --spawn-rate "$SPAWN_RATE" \
    --run-time "$DURATION" \
    --html "scripts/loadtest/report-$(date +%Y%m%d-%H%M%S).html" \
    --csv "scripts/loadtest/results-$(date +%Y%m%d-%H%M%S)"
