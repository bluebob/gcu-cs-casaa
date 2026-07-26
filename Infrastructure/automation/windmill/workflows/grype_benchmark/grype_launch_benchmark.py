# Last changed: 2026-06-19 15:30
# requirements:
# kubernetes>=20.0.0
# wmill
"""Grype launch benchmark — wall-clock time, CPU, and memory to run a Grype scan job.

Standalone script, completely separate from the scanner_runner workflow.
No database writes. Returns (and prints) a markdown report.

This is useful for quantifying the overhead of Grype's container-per-scan model
versus Trivy's persistent adapter embedded in Harbor.

Inputs:
    image_tag (str):            Image to scan. When use_stored_harbor_auth=True (default),
                                supply a full Harbor image tag, e.g.
                                'anchore-harbor.example.com/library/alpine:3.18'.
                                Ignored when launch_only=True.
    use_stored_harbor_auth (bool): Fetch registry credentials from the stored Windmill
                                resources (f/scanner_eval/harbor_anchore_url and
                                f/scanner_eval/harbor_anchore_auth). Default True.
                                Set False to supply credentials manually below.
    harbor_host (str):          Registry hostname — only used when use_stored_harbor_auth=False.
    harbor_username (str):      Registry username — only used when use_stored_harbor_auth=False.
    harbor_password (str):      Registry password — only used when use_stored_harbor_auth=False.
    use_cached_db (bool):       True: mount the grype-db-cache PVC (explicit persistent DB).
                                False (default): match production behaviour — uses emptyDir
                                and relies on the DB bundled in the grype image, with an
                                auto-update check on startup.
    launch_only (bool):         When True, run `grype version` instead of a full scan.
                                Isolates pod scheduling + image pull + binary startup with no
                                scan work. use_cached_db and image_tag are ignored (default False).
    runs (int):                 Number of repeated runs for averaging (default 1).

Outputs:
    str: Markdown-formatted benchmark report (also printed to Windmill job log).
"""

import json
import time
import uuid
from datetime import datetime, timezone

import wmill
from kubernetes import client
from kubernetes.client.exceptions import ApiException

_NAMESPACE = "anchore"
_GRYPE_IMAGE = "bluebobx/grype-scanner:0.112.0"
_CONFIGMAP_NAME = "grype-benchmark-script"
_DB_PVC_NAME = "grype-db-cache"
_JOB_TIMEOUT_S = 660
_POLL_INTERVAL_S = 5

# Script embedded in the ConfigMap and run inside the grype container.
# BENCHMARK_MODE env var selects the mode:
#   launch_only — runs `grype version` to measure startup overhead only
#   scan        — runs a full scan against IMAGE_TAG
# Prints a BENCH_RESULT: JSON line for the runner to parse.
_SCAN_SCRIPT = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, time

def _count_by_severity(matches):
    counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}
    for m in matches:
        sev = (m.get('vulnerability', {}).get('severity') or '').capitalize()
        counts[sev if sev in counts else 'Negligible'] += 1
    return counts

def run():
    mode = os.environ.get('BENCHMARK_MODE', 'scan')
    t0 = time.time()

    if mode == 'launch_only':
        proc = subprocess.run(['grype', 'version'], capture_output=True, text=True)
        elapsed = round(time.time() - t0, 2)
        if proc.returncode != 0:
            print(f'grype version failed:\n{proc.stderr}', file=sys.stderr)
            sys.exit(1)
        # Hold the pod alive so the metrics-server has time to sample CPU/memory.
        # grype version exits in ~1s — well under the 5s polling interval.
        time.sleep(30)
        print("BENCH_RESULT:" + json.dumps({"grype_exec_s": elapsed, "launch_only": True}))
    else:
        image_tag = os.environ['IMAGE_TAG']
        proc = subprocess.run(
            ['grype', f'registry:{image_tag}', '--output', 'json', '--add-cpes-if-none'],
            capture_output=True, text=True,
        )
        elapsed = round(time.time() - t0, 2)
        if proc.returncode != 0:
            print(f'grype failed (exit {proc.returncode}):\n{proc.stderr}', file=sys.stderr)
            sys.exit(1)
        matches = json.loads(proc.stdout).get('matches') or []
        counts = _count_by_severity(matches)
        print("BENCH_RESULT:" + json.dumps({
            "grype_exec_s": elapsed,
            "detected_count": len(matches),
            "vuln_critical": counts['Critical'],
            "vuln_high": counts['High'],
            "vuln_medium": counts['Medium'],
            "vuln_low": counts['Low'],
            "vuln_negligible": counts['Negligible'],
        }))

if __name__ == '__main__':
    run()
'''


def main(
    image_tag: str,
    use_cached_db: bool,
    launch_only: bool,
    runs: int,
) -> str:
    """Run Grype benchmark and return a markdown report."""
    runs = int(runs)
    print(f"DEBUG params: image_tag={image_tag!r} use_cached_db={use_cached_db!r} launch_only={launch_only!r} runs={runs!r}")

    harbor_host = ""
    harbor_username = ""
    harbor_password = ""
    if not launch_only:
        anchore_url = wmill.get_variable("f/scanner_eval/harbor_anchore_url")
        anchore_auth = wmill.get_resource("f/scanner_eval/harbor_anchore_auth")
        harbor_host = anchore_url.rstrip("/").split("//")[-1]
        harbor_username = anchore_auth["username"]
        harbor_password = anchore_auth["password"]
        print(f"Using stored Harbor auth for {harbor_host}")

    _init_k8s()
    core_v1 = client.CoreV1Api()
    batch_v1 = client.BatchV1Api()

    _upsert_configmap(core_v1)

    all_results = []
    for run_num in range(1, runs + 1):
        label = "launch overhead only" if launch_only else f"image: {image_tag}"
        print(f"\n=== Run {run_num}/{runs} — {label} ===")
        result = _run_one(
            core_v1, batch_v1,
            image_tag, harbor_host, harbor_username, harbor_password,
            use_cached_db, launch_only, run_num,
        )
        all_results.append(result)
        print(
            f"  wall_clock={result['wall_clock_s']:.1f}s  "
            f"scheduling={result.get('scheduling_s', '?')}s  "
            f"grype_exec={result.get('grype_exec_internal_s', '?')}s  "
            f"cpu_peak={result.get('cpu_peak_mc')}mc  "
            f"mem_peak={result.get('mem_peak_mib')}MiB"
        )

    report = _format_markdown(image_tag, use_cached_db, launch_only, all_results)
    print("\n\n" + report)
    return report


# ---------------------------------------------------------------------------
# Kubernetes helpers
# ---------------------------------------------------------------------------

def _init_k8s() -> None:
    configuration = client.Configuration()
    configuration.host = "https://10.43.0.1:443"
    with open("/var/run/secrets/kubernetes.io/serviceaccount/token") as f:
        configuration.api_key["BearerToken"] = f"Bearer {f.read().strip()}"
    configuration.ssl_ca_cert = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    client.Configuration.set_default(configuration)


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


def _build_job(
    job_name: str,
    image_tag: str,
    harbor_host: str,
    harbor_username: str,
    harbor_password: str,
    use_cached_db: bool,
    launch_only: bool,
) -> client.V1Job:
    env = [
        client.V1EnvVar(name="IMAGE_TAG", value=image_tag),
        client.V1EnvVar(name="BENCHMARK_MODE", value="launch_only" if launch_only else "scan"),
        client.V1EnvVar(name="GRYPE_DB_UPDATE_URL", value="https://grype.anchore.io/databases"),
        client.V1EnvVar(name="GRYPE_DB_AUTO_UPDATE", value="false" if use_cached_db else "true"),
        client.V1EnvVar(name="GRYPE_DB_VALIDATE_AGE", value="false"),
        client.V1EnvVar(name="GRYPE_CHECK_FOR_APP_UPDATE", value="false"),
        client.V1EnvVar(name="GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY", value="true"),
    ]
    if use_cached_db and not launch_only:
        env.append(client.V1EnvVar(name="GRYPE_DB_CACHE_DIR", value="/grype-db"))
    else:
        env.append(client.V1EnvVar(name="GRYPE_DB_CACHE_DIR", value="/tmp/grype-db"))

    if harbor_host and not launch_only:
        env += [
            client.V1EnvVar(name="GRYPE_REGISTRY_AUTH_AUTHORITY", value=harbor_host),
            client.V1EnvVar(name="GRYPE_REGISTRY_AUTH_USERNAME", value=harbor_username),
            client.V1EnvVar(name="GRYPE_REGISTRY_AUTH_PASSWORD", value=harbor_password),
        ]

    volume_mounts = [
        client.V1VolumeMount(name="scripts", mount_path="/scripts"),
        client.V1VolumeMount(name="tmp-dir", mount_path="/tmp"),
    ]
    volumes = [
        client.V1Volume(
            name="scripts",
            config_map=client.V1ConfigMapVolumeSource(
                name=_CONFIGMAP_NAME,
                items=[client.V1KeyToPath(key="scan.py", path="scan.py")],
                default_mode=0o755,
            ),
        ),
        client.V1Volume(
            name="tmp-dir",
            empty_dir=client.V1EmptyDirVolumeSource(medium="Memory"),
        ),
    ]

    if use_cached_db and not launch_only:
        volume_mounts.append(client.V1VolumeMount(name="grype-db", mount_path="/grype-db"))
        volumes.append(client.V1Volume(
            name="grype-db",
            persistent_volume_claim=client.V1PersistentVolumeClaimVolumeSource(
                claim_name=_DB_PVC_NAME
            ),
        ))

    return client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(name=job_name, namespace=_NAMESPACE),
        spec=client.V1JobSpec(
            ttl_seconds_after_finished=300,
            backoff_limit=0,
            active_deadline_seconds=_JOB_TIMEOUT_S,
            template=client.V1PodTemplateSpec(
                spec=client.V1PodSpec(
                    restart_policy="Never",
                    security_context=client.V1PodSecurityContext(run_as_user=0),
                    containers=[
                        client.V1Container(
                            name="grype",
                            image=_GRYPE_IMAGE,
                            command=["python3", "/scripts/scan.py"],
                            resources=client.V1ResourceRequirements(
                                requests={"cpu": "2", "memory": "4Gi"}
                            ),
                            env=env,
                            volume_mounts=volume_mounts,
                        )
                    ],
                    volumes=volumes,
                )
            ),
        ),
    )


def _run_one(
    core_v1: client.CoreV1Api,
    batch_v1: client.BatchV1Api,
    image_tag: str,
    harbor_host: str,
    harbor_username: str,
    harbor_password: str,
    use_cached_db: bool,
    launch_only: bool,
    run_num: int,
) -> dict:
    job_name = f"grype-bench-{uuid.uuid4().hex[:8]}"
    job = _build_job(job_name, image_tag, harbor_host, harbor_username, harbor_password, use_cached_db, launch_only)

    t_submitted = time.time()
    batch_v1.create_namespaced_job(namespace=_NAMESPACE, body=job)
    print(f"  Job {job_name} submitted")

    cpu_samples, mem_samples, t_running, t_completed = _wait_for_job(
        core_v1, batch_v1, job_name
    )

    scheduling_s = round(t_running - t_submitted, 1) if t_running else None
    wall_clock_s = round(t_completed - t_submitted, 1)

    # Parse scan results from pod logs
    bench_result = _get_bench_result(core_v1, job_name)

    # Clean up the job so it releases the PVC lock before the next run
    try:
        batch_v1.delete_namespaced_job(
            name=job_name, namespace=_NAMESPACE, propagation_policy="Background"
        )
    except Exception as e:
        print(f"  Warning: cleanup failed for {job_name}: {e}")

    return {
        "run": run_num,
        "wall_clock_s": wall_clock_s,
        "scheduling_s": scheduling_s,
        "grype_exec_internal_s": bench_result.get("grype_exec_s") if bench_result else None,
        "cpu_peak_mc": max(cpu_samples) if cpu_samples else None,
        "cpu_avg_mc": int(sum(cpu_samples) / len(cpu_samples)) if cpu_samples else None,
        "mem_peak_mib": max(mem_samples) if mem_samples else None,
        "mem_avg_mib": int(sum(mem_samples) / len(mem_samples)) if mem_samples else None,
        "detected_count": bench_result.get("detected_count") if bench_result else None,
    }


def _wait_for_job(
    core_v1: client.CoreV1Api,
    batch_v1: client.BatchV1Api,
    job_name: str,
) -> tuple:
    """Poll until job completes; return (cpu_samples, mem_samples, t_running, t_completed)."""
    custom_api = client.CustomObjectsApi()
    cpu_samples: list[int] = []
    mem_samples: list[int] = []
    t_running: float | None = None

    deadline = time.time() + _JOB_TIMEOUT_S
    while time.time() < deadline:
        try:
            job = batch_v1.read_namespaced_job(name=job_name, namespace=_NAMESPACE)
        except ApiException as e:
            if e.status == 404:
                print(f"  Job {job_name} not found (cleaned up by TTL); treating as succeeded")
                return cpu_samples, mem_samples, t_running, time.time()
            raise

        # Record when the pod first enters Running state (image pull + scheduling done)
        if t_running is None:
            try:
                pods = core_v1.list_namespaced_pod(
                    namespace=_NAMESPACE, label_selector=f"job-name={job_name}"
                )
                for pod in pods.items:
                    if pod.status.phase == "Running":
                        t_running = time.time()
                        print(f"  Pod Running (scheduling took {t_running - (time.time() - _POLL_INTERVAL_S):.0f}s...)")
                        break
            except Exception:
                pass

        # Sample CPU/memory via metrics-server
        try:
            res = custom_api.list_namespaced_custom_object(
                group="metrics.k8s.io",
                version="v1beta1",
                namespace=_NAMESPACE,
                plural="pods",
                label_selector=f"job-name={job_name}",
            )
            for pod_m in res.get("items") or []:
                for container in pod_m.get("containers") or []:
                    usage = container.get("usage") or {}
                    if usage.get("cpu"):
                        cpu_samples.append(_parse_cpu(usage["cpu"]))
                    if usage.get("memory"):
                        mem_samples.append(_parse_memory(usage["memory"]))
        except Exception:
            pass

        if job.status.succeeded:
            return cpu_samples, mem_samples, t_running, time.time()
        if job.status.failed:
            logs = _fetch_pod_logs(core_v1, job_name)
            print(f"Pod logs for {job_name}:\n{logs}")
            raise RuntimeError(f"Grype benchmark job {job_name} failed — see logs above")

        time.sleep(_POLL_INTERVAL_S)

    raise TimeoutError(f"Grype benchmark job {job_name} did not complete within {_JOB_TIMEOUT_S}s")


def _fetch_pod_logs(core_v1: client.CoreV1Api, job_name: str) -> str:
    try:
        pods = core_v1.list_namespaced_pod(
            namespace=_NAMESPACE, label_selector=f"job-name={job_name}"
        )
        if not pods.items:
            return "(no pods found)"
        pod_name = sorted(pods.items, key=lambda p: p.metadata.creation_timestamp)[-1].metadata.name
        response = core_v1.read_namespaced_pod_log(
            name=pod_name, namespace=_NAMESPACE, _preload_content=False
        )
        return response.read().decode("utf-8", errors="replace") or "(empty log)"
    except Exception as e:
        return f"(could not fetch logs: {e})"


def _get_bench_result(core_v1: client.CoreV1Api, job_name: str) -> dict | None:
    try:
        pods = core_v1.list_namespaced_pod(
            namespace=_NAMESPACE, label_selector=f"job-name={job_name}"
        )
        if not pods.items:
            return None
        succeeded = [p for p in pods.items if p.status.phase == "Succeeded"]
        pod_name = (succeeded or sorted(pods.items, key=lambda p: p.metadata.creation_timestamp))[-1].metadata.name
        response = core_v1.read_namespaced_pod_log(
            name=pod_name, namespace=_NAMESPACE, _preload_content=False
        )
        logs = response.read().decode("utf-8", errors="replace")
        for line in logs.splitlines():
            if line.startswith("BENCH_RESULT:"):
                return json.loads(line[len("BENCH_RESULT:"):])
    except Exception as e:
        print(f"  Warning: could not retrieve pod logs: {e}")
    return None


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def _fmt(value, suffix="", na="N/A") -> str:
    if value is None:
        return na
    return f"{value}{suffix}"


def _avg(values: list) -> float | None:
    clean = [v for v in values if v is not None]
    return round(sum(clean) / len(clean), 1) if clean else None


def _format_markdown(image_tag: str, use_cached_db: bool, launch_only: bool, results: list[dict]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if launch_only:
        mode_line = "**Mode:** Launch overhead only (`grype version` — no scan performed)"
        db_note = "N/A (no DB access in launch_only mode)"
    else:
        mode_line = f"**Image scanned:** `{image_tag}`"
        db_note = "cached PVC (`grype-db-cache`)" if use_cached_db else "emptyDir — bundled DB + auto-update check (production behaviour)"

    rows = []
    for r in results:
        vuln_col = "—" if launch_only else _fmt(r["detected_count"])
        rows.append(
            f"| {r['run']} "
            f"| {_fmt(r['wall_clock_s'], 's')} "
            f"| {_fmt(r['scheduling_s'], 's')} "
            f"| {_fmt(r['grype_exec_internal_s'], 's')} "
            f"| {_fmt(r['cpu_peak_mc'], ' mc')} "
            f"| {_fmt(r['cpu_avg_mc'], ' mc')} "
            f"| {_fmt(r['mem_peak_mib'], ' MiB')} "
            f"| {_fmt(r['mem_avg_mib'], ' MiB')} "
            f"| {vuln_col} |"
        )

    table = "\n".join([
        "| Run | Wall Clock | Scheduling / Pull | Grype Startup (internal) | CPU Peak | CPU Avg | Mem Peak | Mem Avg | Vulns Found |",
        "|-----|-----------|-------------------|--------------------------|----------|---------|----------|---------|-------------|",
    ] + rows)

    avg_wall = _avg([r["wall_clock_s"] for r in results])
    avg_sched = _avg([r["scheduling_s"] for r in results])
    avg_exec = _avg([r["grype_exec_internal_s"] for r in results])
    peak_cpu = max((r["cpu_peak_mc"] for r in results if r["cpu_peak_mc"] is not None), default=None)
    peak_mem = max((r["mem_peak_mib"] for r in results if r["mem_peak_mib"] is not None), default=None)

    summary_lines = []
    if avg_wall is not None:
        summary_lines.append(f"- **Total wall clock (avg):** {avg_wall}s")
    if avg_sched is not None:
        summary_lines.append(f"- **Pod scheduling + image pull (avg):** {avg_sched}s")
    if avg_exec is not None:
        exec_label = "Grype binary startup (avg)" if launch_only else "Grype scan execution (avg)"
        summary_lines.append(f"- **{exec_label}:** {avg_exec}s")
    if peak_cpu is not None:
        summary_lines.append(f"- **Peak CPU:** {peak_cpu} millicores ({peak_cpu / 1000:.2f} cores)")
    if peak_mem is not None:
        summary_lines.append(f"- **Peak memory:** {peak_mem} MiB ({peak_mem / 1024:.1f} GiB)")

    summary = "\n".join(summary_lines) if summary_lines else "*(no completed runs)*"

    internal_note = (
        "- **Grype startup (internal)** = time for `grype version` to complete inside the container "
        "(binary startup only, no scan work)."
        if launch_only else
        "- **Grype exec (internal)** = time grype itself spent scanning inside the container "
        "(from subprocess start to exit), measured by the scan script."
    )

    notes = [
        f"- **Grype image:** `{_GRYPE_IMAGE}`",
        f"- **Vulnerability DB:** {db_note}",
        "- **Scheduling time** = wall clock from job submission until the pod enters Running state "
        "(includes K8s scheduling latency + container image pull if not cached on the node).",
        internal_note,
        "- **CPU / memory** sampled via `kubectl top` (metrics-server, instantaneous values at "
        f"{_POLL_INTERVAL_S}s intervals). Peak and average reflect samples taken while the pod was active.",
        "- This run was **not** recorded in the results database.",
    ]

    return f"""# Grype Launch Benchmark

{mode_line}
**Date:** {now}
**Runs:** {len(results)}

## Results

{table}

## Summary

{summary}

## Notes

""" + "\n".join(notes)


# ---------------------------------------------------------------------------
# Unit parsers (shared with production scripts)
# ---------------------------------------------------------------------------

def _parse_cpu(cpu_str: str) -> int:
    if cpu_str.endswith("n"):
        return int(cpu_str[:-1]) // 1_000_000
    if cpu_str.endswith("u"):
        return int(cpu_str[:-1]) // 1_000
    if cpu_str.endswith("m"):
        return int(cpu_str[:-1])
    return int(float(cpu_str) * 1000)


def _parse_memory(mem_str: str) -> int:
    suffixes = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}
    for suffix, factor in suffixes.items():
        if mem_str.endswith(suffix):
            return int(float(mem_str[: -len(suffix)]) * factor)
    return int(mem_str) // (1024 * 1024)
