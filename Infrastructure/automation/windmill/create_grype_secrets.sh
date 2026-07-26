#!/usr/bin/env bash
# Last changed: 2026-05-18 16:33
# create_grype_secrets.sh — ensure harbor-robot exists in the anchore namespace.
# create_harbor_secrets.sh already covers anchore, so this is only needed if that
# script was not run. PG credentials are passed directly from the postgresql_results
# Windmill resource by step2b_grype_scan — no separate K8s secret is required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/setup.env"

if [[ ! -f "$ENV_FILE" ]]; then
    echo "ERROR: setup.env not found at $ENV_FILE"
    exit 1
fi

# Safe parser — avoids bash interpreting $ in values
_get_env() {
    grep "^$1=" "$ENV_FILE" | head -1 | cut -d'=' -f2-
}

SERVER="$(_get_env "HARBOR_ANCHORE_URL" | sed 's|https://||')"
USERNAME="$(_get_env "HARBOR_ANCHORE_USER")"
PASSWORD="$(_get_env "HARBOR_ANCHORE_PASSWORD")"

echo "Creating harbor-robot secret in namespace: anchore"
kubectl create secret docker-registry harbor-robot \
    --docker-server="$SERVER" \
    --docker-username="$USERNAME" \
    --docker-password="$PASSWORD" \
    -n anchore \
    --dry-run=client -o yaml | kubectl apply -f -

echo ""
echo "Verifying secrets in anchore namespace:"
kubectl get secret -n anchore

exit 0
