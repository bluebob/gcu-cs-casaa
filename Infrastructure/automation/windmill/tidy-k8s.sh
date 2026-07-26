#!/usr/bin/env bash

# Clean up evicted/failed pods across all namespaces
echo "`date` Tidying failed Kubernetes pods..."
kubectl delete pods --field-selector=status.phase==Failed --all-namespaces

# Clean up succeeded pods (completed kaniko jobs etc)
echo "`date` Tidying succeeded Kubernetes pods..."
kubectl delete pods --field-selector=status.phase==Succeeded --all-namespaces

# Clean up old completed jobs in scanner namespaces
echo "`date` Tidying old completed jobs in scanner namespaces..."
kubectl delete jobs --field-selector=status.successful=1 -n trivy
kubectl delete jobs --field-selector=status.successful=1 -n clair
kubectl delete jobs --field-selector=status.successful=1 -n anchore
kubectl delete jobs --field-selector=status.successful=1 -n openscap

echo "`date` Tidying complete."
exit 0
