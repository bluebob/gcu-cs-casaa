# Last changed: 2026-05-22 15:46 (direct client config, bypass env-var-dependent loader)
"""Step 5 — Collect CPU and memory resource metrics for the scanner pod.

Inputs:
    test_case (dict): enriched test case object from step4_collect_results,
                      must contain 'scanner', 'scan_start_epoch', 'scan_end_epoch'

Outputs:
    dict: test_case enriched with:
        - 'cpu_millicores_peak' (int | None)
        - 'cpu_millicores_avg' (int | None)
        - 'memory_mib_peak' (int | None)
        - 'memory_mib_avg' (int | None)

Side effects:
    Queries the Kubernetes metrics-server for pod metrics.
    Takes multiple samples over ~30 seconds post-scan to approximate
    peak and average; metrics-server provides instantaneous values only
    (no historical data), so values reflect post-scan resource usage.

Note:
    Requires metrics-server to be installed in the cluster.
    Confirm with: kubectl top pods --all-namespaces
"""

import os
import time

from kubernetes import client

# Label selector for the Harbor scanner adapter pod per scanner namespace.
# All four Harbor instances use the built-in Trivy adapter (component=trivy);
# the namespace already scopes each query to the right release.
# Verified 2026-05-13 via: kubectl get pods -n <ns> --show-labels
_SCANNER_LABEL_SELECTORS = {
    "trivy": "component=trivy",
    "clair": "component=trivy",
    "anchore": "component=trivy",
    "openscap": "component=trivy",
}
_FALLBACK_LABEL_SELECTOR = "component=jobservice"

_SAMPLE_COUNT = 5
_SAMPLE_INTERVAL_S = 6


def main(test_case: dict) -> dict:
    """Sample scanner pod CPU and memory metrics; return enriched test case."""
    scanner = test_case["scanner"]
    namespace = scanner

    if test_case.get("cpu_millicores_peak") is not None:
        print(f"Metrics already collected for scanner {scanner}")
        return test_case

    try:
        configuration = client.Configuration()
        configuration.host = "https://10.43.0.1:443"
        with open("/var/run/secrets/kubernetes.io/serviceaccount/token") as f:
            configuration.api_key["BearerToken"] = f"Bearer {f.read().strip()}"
        configuration.ssl_ca_cert = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        client.Configuration.set_default(configuration)
        api_client = client.ApiClient()
        cpu_samples, mem_samples = _collect_samples(namespace, scanner, api_client)
    except Exception as exc:
        print(f"WARNING: metrics collection failed: {exc}")
        return {
            **test_case,
            "cpu_millicores_peak": None,
            "cpu_millicores_avg": None,
            "memory_mib_peak": None,
            "memory_mib_avg": None,
        }

    if not cpu_samples:
        print(
            f"WARNING: no metrics samples collected for {scanner} in namespace {namespace}"
        )
        return {
            **test_case,
            "cpu_millicores_peak": None,
            "cpu_millicores_avg": None,
            "memory_mib_peak": None,
            "memory_mib_avg": None,
        }

    return {
        **test_case,
        "cpu_millicores_peak": max(cpu_samples),
        "cpu_millicores_avg": int(sum(cpu_samples) / len(cpu_samples)),
        "memory_mib_peak": max(mem_samples),
        "memory_mib_avg": int(sum(mem_samples) / len(mem_samples)),
    }


def _collect_samples(namespace: str, scanner: str, api_client) -> tuple:
    custom = client.CustomObjectsApi(api_client)
    label_selector = _SCANNER_LABEL_SELECTORS.get(scanner, _FALLBACK_LABEL_SELECTOR)

    cpu_samples = []
    mem_samples = []

    for _ in range(_SAMPLE_COUNT):
        try:
            metrics_list = custom.list_namespaced_custom_object(
                group="metrics.k8s.io",
                version="v1beta1",
                namespace=namespace,
                plural="pods",
                label_selector=label_selector,
            )
        except Exception as exc:
            print(f"WARNING: metrics query failed: {exc}")
            time.sleep(_SAMPLE_INTERVAL_S)
            continue

        items = metrics_list.get("items", [])
        if not items and label_selector != _FALLBACK_LABEL_SELECTOR:
            # Fall back to jobservice which executes scan tasks
            try:
                metrics_list = custom.list_namespaced_custom_object(
                    group="metrics.k8s.io",
                    version="v1beta1",
                    namespace=namespace,
                    plural="pods",
                    label_selector=_FALLBACK_LABEL_SELECTOR,
                )
                items = metrics_list.get("items", [])
            except Exception:
                pass

        for item in items:
            for container in item.get("containers", []):
                usage = container.get("usage", {})
                cpu_mc = _parse_cpu(usage.get("cpu", "0"))
                mem_mib = _parse_memory(usage.get("memory", "0"))
                if cpu_mc is not None:
                    cpu_samples.append(cpu_mc)
                if mem_mib is not None:
                    mem_samples.append(mem_mib)

        time.sleep(_SAMPLE_INTERVAL_S)

    return cpu_samples, mem_samples


def _parse_cpu(cpu_str: str) -> int | None:
    """Convert a Kubernetes CPU quantity string to millicores."""
    if not cpu_str:
        return None
    try:
        if cpu_str.endswith("n"):
            return int(cpu_str[:-1]) // 1_000_000
        if cpu_str.endswith("u"):
            return int(cpu_str[:-1]) // 1_000
        if cpu_str.endswith("m"):
            return int(cpu_str[:-1])
        return int(float(cpu_str) * 1000)
    except (ValueError, TypeError):
        return None


def _parse_memory(mem_str: str) -> int | None:
    """Convert a Kubernetes memory quantity string to MiB."""
    if not mem_str:
        return None
    try:
        suffixes = {
            "Ki": 1 / 1024,
            "Mi": 1,
            "Gi": 1024,
            "Ti": 1024 * 1024,
            "K": 1000 / (1024 * 1024),
            "M": 1000 * 1000 / (1024 * 1024),
            "G": 1000 * 1000 * 1000 / (1024 * 1024),
        }
        for suffix, factor in suffixes.items():
            if mem_str.endswith(suffix):
                return int(float(mem_str[: -len(suffix)]) * factor)
        return int(mem_str) // (1024 * 1024)
    except (ValueError, TypeError):
        return None
