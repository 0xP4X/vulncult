#!/bin/bash
# =============================================================================
# SET FLY.IO SECRETS FROM .env.production.template
# =============================================================================
# Usage:
#   1. Fill in .env.production.template with your actual values
#   2. Run: ./scripts/set_fly_secrets.sh vulncult
#   3. Run: ./scripts/set_fly_secrets.sh vulncult-admin
#
# This script reads the .env file and sets each variable as a Fly secret

set -euo pipefail

APP_NAME="${1:-vulncult}"
ENV_FILE="${2:-.env.production.template}"

if [[ ! -f "$ENV_FILE" ]]; then
    echo "Error: $ENV_FILE not found"
    echo "Usage: $0 <app-name> [env-file]"
    exit 1
fi

echo "Setting secrets for Fly app: $APP_NAME"
echo "Reading from: $ENV_FILE"
echo ""

# Variables that should NOT be set as secrets (they're in fly.toml)
EXCLUDE_VARS=(
    "VV_ENV"
    "VV_DEBUG"
    "VV_SURFACE"
    "VV_SITE_URL"
    "VV_ALLOWED_HOSTS"
    "VV_CSRF_TRUSTED_ORIGINS"
    "VV_SECURE_COOKIES"
    "VV_SSL_REDIRECT"
    "VV_TRUST_PROXY"
    "VV_HSTS_SECONDS"
    "VV_HSTS_INCLUDE_SUBDOMAINS"
    "VV_HSTS_PRELOAD"
)

# Convert array to regex for grep
EXCLUDE_REGEX=$(IFS="|"; echo "${EXCLUDE_VARS[*]}")

# Read env file and set secrets
while IFS='=' read -r key value; do
    # Skip comments and empty lines
    [[ -z "$key" ]] && continue
    [[ "$key" =~ ^# ]] && continue

    # Skip excluded variables
    if [[ "$key" =~ ^($EXCLUDE_REGEX)$ ]]; then
        echo "Skipping $key (managed in fly.toml)"
        continue
    fi

    # Skip placeholder values
    if [[ "$value" =~ ^REPLACE_WITH_ ]] || [[ -z "$value" ]]; then
        echo "Skipping $key (placeholder or empty)"
        continue
    fi

    echo "Setting $key..."
    fly secrets set "$key=$value" -a "$APP_NAME" --stage
done < <(grep -E '^[A-Z_][A-Z0-9_]*=' "$ENV_FILE" | sed 's/^ *//')

echo ""
echo "Secrets staged. Deploy to apply:"
echo "  fly deploy -a $APP_NAME"