#!/bin/bash
# =============================================================================
# DEPLOY TO FLY.IO - Production Deployment Script
# =============================================================================
# Usage:
#   ./scripts/deploy_fly.sh site      # Deploy main site (vulncult)
#   ./scripts/deploy_fly.sh admin     # Deploy admin (vulncult-admin)
#   ./scripts/deploy_fly.sh all       # Deploy both
#
# Prerequisites:
#   - flyctl installed and authenticated
#   - Secrets already set (run ./scripts/set_fly_secrets.sh first)
#   - Docker available locally or use remote builder

set -euo pipefail

DEPLOY_TARGET="${1:-all}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

# Check prerequisites
if ! command -v flyctl &> /dev/null; then
    log_error "flyctl not found. Install from https://fly.io/docs/hands-on/install-flyctl/"
    exit 1
fi

# Build frontend assets first
log_info "Building frontend assets..."
cd /home/astra/Desktop/vulncult
npm ci && npm run build

if [[ "$DEPLOY_TARGET" == "site" || "$DEPLOY_TARGET" == "all" ]]; then
    log_info "Deploying main site (vulncult)..."
    flyctl deploy -a vulncult --config fly.toml --dockerfile Dockerfile
    log_info "Site deployed. Checking health..."
    sleep 5
    curl -sf https://vulncult.fly.dev/health | jq .
fi

if [[ "$DEPLOY_TARGET" == "admin" || "$DEPLOY_TARGET" == "all" ]]; then
    log_info "Deploying admin (vulncult-admin)..."
    flyctl deploy -a vulncult-admin --config fly.admin.toml --dockerfile Dockerfile
    log_info "Admin deployed. Checking health..."
    sleep 5
    curl -sf https://vulncult-admin.fly.dev/health | jq .
fi

log_info "Deployment complete!"