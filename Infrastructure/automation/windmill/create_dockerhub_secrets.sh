#!/usr/bin/env bash
# create_dockerhub_secrets.sh
# Creates Docker Hub pull credentials in all scanner namespaces
# Usage: ./create_dockerhub_secrets.sh <your-dockerhub-username> <your-access-token>

set -euo pipefail

DOCKERHUB_USERNAME="${1:?Usage: $0 <username> <token>}"
DOCKERHUB_TOKEN="${2:?Usage: $0 <username> <token>}"

for NAMESPACE in trivy clair anchore openscap; do
    echo "Creating dockerhub-creds in namespace: $NAMESPACE"
    kubectl create secret docker-registry dockerhub-creds \
        --docker-server=https://index.docker.io/v1/ \
        --docker-username="$DOCKERHUB_USERNAME" \
        --docker-password="$DOCKERHUB_TOKEN" \
        -n "$NAMESPACE" \
        --dry-run=client -o yaml | kubectl apply -f -
done

echo ""
echo "Verifying secrets:"
kubectl get secret dockerhub-creds -n trivy
kubectl get secret dockerhub-creds -n clair
kubectl get secret dockerhub-creds -n anchore
kubectl get secret dockerhub-creds -n openscap

exit 0
