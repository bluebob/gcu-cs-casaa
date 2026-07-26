# Last changed: 2026-05-22 15:46
# requirements:
# kubernetes>=20.0.0
"""Step 2b — Run Grype scan against an image in anchore-harbor.

Inputs:
    test_case (dict): enriched test case from step2_build_push,
                      must contain run_id, run_seq, run_epoch, llm_source, scanner,
                      language, cve_id, base_image, is_baseline, push_epoch,
                      image_tag, notes
    harbor_anchore_url (str): injected Variable f/scanner_eval/harbor_anchore_url
    harbor_anchore_auth (dict): injected Resource f/scanner_eval/harbor_anchore_auth

Outputs:
    dict: enriched test_case containing scan_start_epoch, scan_end_epoch,
          detected_count, vuln_critical, vuln_high, vuln_medium, vuln_low, vuln_negligible,
          cpu_millicores_peak, cpu_millicores_avg, memory_mib_peak, memory_mib_avg.

Side effects:
    Creates or updates ConfigMap 'grype-scan-script' in the anchore namespace.
    Creates a Kubernetes Job in the anchore namespace to run the Grype scan.
    Gathers pod resource metrics during execution.
    Fetches the Job's pod logs to parse vulnerability counts.
"""

import json
import os
import re
import time
import uuid

from kubernetes import client
from kubernetes.client.exceptions import ApiException

_CONFIGMAP_NAME = "grype-scan-script"
_NAMESPACE = "anchore"
_JOB_TIMEOUT_S = 660
_POLL_INTERVAL_S = 10

# Embedded scan script — written to ConfigMap 'grype-scan-script' key 'scan.py'
# and mounted at /scripts/scan.py in the Grype Job container.
_SCAN_SCRIPT = '''#!/usr/bin/env python3
import json
import os
import subprocess
import sys

def _count_by_severity(matches):
    counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}
    for match in matches:
        sev = (match.get('vulnerability', {}).get('severity') or '').capitalize()
        if sev in ('Critical', 'High', 'Medium', 'Low'):
            counts[sev] += 1
        else:
            counts['Negligible'] += 1
    return counts

__DEF_MAIN__
    image_tag = os.environ['IMAGE_TAG']

    proc = subprocess.run(
        ['grype', f'registry:{image_tag}', '--output', 'json', '--add-cpes-if-none'],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        print(f'grype failed (exit {proc.returncode}):\\n{proc.stderr}', file=sys.stderr)
        sys.exit(1)

    matches = json.loads(proc.stdout).get('matches') or []
    counts = _count_by_severity(matches)
    found_cves = list({m.get('vulnerability', {}).get('id') for m in matches if m.get('vulnerability', {}).get('id')})

    # Print a distinctive prefixed JSON line so the Windmill runner can locate and parse it
    print("SCAN_RESULT:" + json.dumps({
        "detected_count": len(matches),
        "vuln_critical": counts['Critical'],
        "vuln_high": counts['High'],
        "vuln_medium": counts['Medium'],
        "vuln_low": counts['Low'],
        "vuln_negligible": counts['Negligible'],
        "found": found_cves
    }))

if __name__ == '__main__':
    main()
'''.replace('__DEF_MAIN__', 'def main():')


def main(
    test_case: dict,
    harbor_anchore_url: str,
    harbor_anchore_auth: dict,
) -> dict:
    """Sync ConfigMap, submit Grype scan Job, wait, gather metrics, and parse results."""
    configuration = client.Configuration()
    configuration.host = "https://10.43.0.1:443"
    with open("/var/run/secrets/kubernetes.io/serviceaccount/token") as f:
        configuration.api_key["BearerToken"] = f"Bearer {f.read().strip()}"
    configuration.ssl_ca_cert = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    client.Configuration.set_default(configuration)

    core_v1 = client.CoreV1Api()
    batch_v1 = client.BatchV1Api()

    _upsert_configmap(core_v1)

    harbor_host = test_case["image_tag"].split("/")[0]
    job_name = _make_job_name(test_case["cve_id"], test_case["run_seq"])
    job = _build_job(job_name, test_case, harbor_host, harbor_anchore_auth)
    
    scan_start_epoch = int(time.time())
    batch_v1.create_namespaced_job(namespace=_NAMESPACE, body=job)
    print(f"Created grype scan job {job_name}")

    cpu_samples, mem_samples = _wait_for_job(batch_v1, job_name)
    scan_end_epoch = int(time.time())
    print(f"Grype scan job {job_name} completed")

    # Fetch Job pod logs to extract scan results
    pods = core_v1.list_namespaced_pod(
        namespace=_NAMESPACE,
        label_selector=f"job-name={job_name}"
    )
    if not pods.items:
        raise RuntimeError(f"No pods found for job {job_name}")
    
    # The job might have multiple pods if one was evicted or failed.
    # We want the one that actually succeeded.
    successful_pods = [p for p in pods.items if p.status.phase == 'Succeeded']
    if not successful_pods:
        # Fallback to the last created pod if none succeeded (so we get the failure logs)
        pod_name = sorted(pods.items, key=lambda p: p.metadata.creation_timestamp)[-1].metadata.name
    else:
        pod_name = successful_pods[0].metadata.name
    response = core_v1.read_namespaced_pod_log(
        name=pod_name, 
        namespace=_NAMESPACE,
        _preload_content=False
    )
    logs = response.read().decode("utf-8", errors="replace")

    scan_results = None
    prefix = "SCAN_RESULT:"
    for line in logs.splitlines():
        if line.startswith(prefix):
            scan_results = json.loads(line[len(prefix):])
            break

    if not scan_results:
        raise RuntimeError(f"Could not find SCAN_RESULT line in pod logs:\n{logs}")

    # Explicitly clean up the job to release the ReadWriteOnce PVC lock
    # This allows the Kubernetes scheduler to load-balance subsequent pods across all nodes!
    try:
        batch_v1.delete_namespaced_job(
            name=job_name,
            namespace=_NAMESPACE,
            propagation_policy="Background"
        )
    except Exception as e:
        print(f"Warning: Failed to clean up job {job_name}: {e}")

    cpu_peak = max(cpu_samples) if cpu_samples else None
    cpu_avg = int(sum(cpu_samples) / len(cpu_samples)) if cpu_samples else None
    mem_peak = max(mem_samples) if mem_samples else None
    mem_avg = int(sum(mem_samples) / len(mem_samples)) if mem_samples else None

    # Compare expected CVE ID with detected vulnerabilities (fallback if needed)
    # The counts from Grype matches are loaded into the standard format fields
    return {
        **test_case,
        "scan_start_epoch": scan_start_epoch,
        "image_digest": "",
        "scan_end_epoch": scan_end_epoch,
        "detected_count": scan_results["detected_count"],
        "vuln_critical": scan_results["vuln_critical"],
        "vuln_high": scan_results["vuln_high"],
        "vuln_medium": scan_results["vuln_medium"],
        "vuln_low": scan_results["vuln_low"],
        "vuln_negligible": scan_results["vuln_negligible"],
        "found": scan_results.get("found", []),
        "cpu_millicores_peak": cpu_peak,
        "cpu_millicores_avg": cpu_avg,
        "memory_mib_peak": mem_peak,
        "memory_mib_avg": mem_avg,
    }


def _upsert_configmap(core_v1: client.CoreV1Api) -> None:
    cm = client.V1ConfigMap(
        metadata=client.V1ObjectMeta(name=_CONFIGMAP_NAME, namespace=_NAMESPACE),
        data={"scan.py": _SCAN_SCRIPT},
    )
    try:
        core_v1.create_namespaced_config_map(namespace=_NAMESPACE, body=cm)
    except ApiException as e:
        if e.status == 409:
            core_v1.replace_namespaced_config_map(
                name=_CONFIGMAP_NAME, namespace=_NAMESPACE, body=cm
            )
        else:
            raise


def _make_job_name(cve_id: str, run_seq: int) -> str:
    raw = f"grype-{cve_id}-{run_seq}-{uuid.uuid4().hex[:6]}"
    return re.sub(r"[^a-z0-9\-]", "-", raw.lower())[:63].rstrip("-")


def _build_job(
    job_name: str,
    test_case: dict,
    harbor_host: str,
    harbor_anchore_auth: dict,
) -> client.V1Job:
    env = [
        client.V1EnvVar(name="GRYPE_DB_CACHE_DIR", value="/tmp/grype-db"),
        client.V1EnvVar(
            name="GRYPE_DB_UPDATE_URL", value="https://grype.anchore.io/databases"
        ),
        client.V1EnvVar(name="GRYPE_DB_AUTO_UPDATE", value="true"),
        client.V1EnvVar(name="GRYPE_DB_VALIDATE_AGE", value="false"),
        client.V1EnvVar(name="GRYPE_CHECK_FOR_APP_UPDATE", value="false"),
        client.V1EnvVar(name="GRYPE_REGISTRY_AUTH_AUTHORITY", value=harbor_host),
        client.V1EnvVar(
            name="GRYPE_REGISTRY_AUTH_USERNAME", value=harbor_anchore_auth["username"]
        ),
        client.V1EnvVar(
            name="GRYPE_REGISTRY_AUTH_PASSWORD", value=harbor_anchore_auth["password"]
        ),
        client.V1EnvVar(name="GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY", value="true"),
        client.V1EnvVar(name="IMAGE_TAG", value=test_case["image_tag"]),
    ]

    return client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(name=job_name, namespace=_NAMESPACE),
        spec=client.V1JobSpec(
            ttl_seconds_after_finished=300,
            backoff_limit=2,
            active_deadline_seconds=600,
            template=client.V1PodTemplateSpec(
                spec=client.V1PodSpec(
                    restart_policy="Never",
                    security_context=client.V1PodSecurityContext(
                        run_as_user=0
                    ),
                    containers=[
                        client.V1Container(
                            name="grype",
                            image="bluebobx/grype-scanner:0.112.0",
                            command=["python3", "/scripts/scan.py"],
                            resources=client.V1ResourceRequirements(
                                requests={"cpu": "2", "memory": "4Gi"}
                            ),
                            env=env,
                            volume_mounts=[
                                client.V1VolumeMount(
                                    name="scripts",
                                    mount_path="/scripts",
                                ),
                                client.V1VolumeMount(
                                    name="tmp-dir",
                                    mount_path="/tmp",
                                ),
                            ],
                        )
                    ],
                    volumes=[
                        client.V1Volume(
                            name="scripts",
                            config_map=client.V1ConfigMapVolumeSource(
                                name=_CONFIGMAP_NAME,
                                items=[
                                    client.V1KeyToPath(key="scan.py", path="scan.py")
                                ],
                                default_mode=0o755,
                             ),
                        ),
                        client.V1Volume(
                            name="tmp-dir",
                            empty_dir=client.V1EmptyDirVolumeSource(
                                medium="Memory"
                            ),
                        ),
                    ],
                )
            ),
        ),
    )


def _wait_for_job(batch_v1: client.BatchV1Api, job_name: str) -> tuple:
    """Wait for job to complete and sample its pod metrics.

    Returns (cpu_samples, mem_samples).
    """
    custom_api = client.CustomObjectsApi()
    cpu_samples = []
    mem_samples = []

    deadline = time.time() + _JOB_TIMEOUT_S
    while time.time() < deadline:
        try:
            job = batch_v1.read_namespaced_job(name=job_name, namespace=_NAMESPACE)
        except ApiException as e:
            if e.status == 404:
                print(f"Grype job {job_name} not found (deleted); assuming succeeded")
                return cpu_samples, mem_samples
            raise

        # Sample pod metrics
        try:
            res = custom_api.list_namespaced_custom_object(
                group="metrics.k8s.io",
                version="v1beta1",
                namespace=_NAMESPACE,
                plural="pods",
                label_selector=f"job-name={job_name}",
            )
            for pod in res.get("items") or []:
                for container in pod.get("containers") or []:
                    usage = container.get("usage") or {}
                    if usage.get("cpu"):
                        cpu_samples.append(_parse_cpu(usage["cpu"]))
                    if usage.get("memory"):
                        mem_samples.append(_parse_memory(usage["memory"]))
        except Exception:
            pass

        if job.status.succeeded:
            return cpu_samples, mem_samples
        if job.status.failed:
            raise RuntimeError(f"Grype job {job_name} failed")

        time.sleep(_POLL_INTERVAL_S)

    raise TimeoutError(
        f"Grype job {job_name} did not complete within {_JOB_TIMEOUT_S}s"
    )


def _parse_cpu(cpu_str: str) -> int:
    """Return CPU usage in millicores."""
    if cpu_str.endswith("n"):
        return int(cpu_str[:-1]) // 1000000
    if cpu_str.endswith("u"):
        return int(cpu_str[:-1]) // 1000
    if cpu_str.endswith("m"):
        return int(cpu_str[:-1])
    return int(cpu_str) * 1000


def _parse_memory(mem_str: str) -> int:
    """Return memory usage in MiB."""
    if mem_str.endswith("Ki"):
        return int(mem_str[:-2]) // 1024
    if mem_str.endswith("Mi"):
        return int(mem_str[:-2])
    if mem_str.endswith("Gi"):
        return int(mem_str[:-2]) * 1024
    return int(mem_str) // (1024 * 1024)
