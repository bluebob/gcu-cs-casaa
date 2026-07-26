#!/usr/bin/env bash
# create_harbor_secrets.sh
# Step 4 of the README described process
# Written by Claude Desktop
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

for SCANNER in trivy clair anchore openscap; do
    SCANNER_UPPER="$(echo "$SCANNER" | tr '[:lower:]' '[:upper:]')"
    SERVER="$(_get_env "HARBOR_${SCANNER_UPPER}_URL" | sed 's|https://||')"
    USERNAME="$(_get_env "HARBOR_${SCANNER_UPPER}_USER")"
    PASSWORD="$(_get_env "HARBOR_${SCANNER_UPPER}_PASSWORD")"

    echo "Creating harbor-robot secret in namespace: $SCANNER (server: $SERVER)"
    kubectl create secret docker-registry harbor-robot \
        --docker-server="$SERVER" \
        --docker-username="$USERNAME" \
        --docker-password="$PASSWORD" \
        -n "$SCANNER" \
        --dry-run=client -o yaml | kubectl apply -f -
done

echo ""
echo "Verifying secrets:"
kubectl get secret --all-namespaces | grep harbor-robot

exit 0
