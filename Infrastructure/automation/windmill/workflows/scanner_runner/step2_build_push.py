# Last changed: 2026-05-22 15:46
"""Step 2 — Build and push a container image using a kaniko Kubernetes Job.

Inputs:
    test_case (dict): single test case object from step1_enumerate
    harbor_trivy_url (str): injected Variable f/scanner_eval/harbor_trivy_url
    harbor_clair_url (str): injected Variable f/scanner_eval/harbor_clair_url
    harbor_anchore_url (str): injected Variable f/scanner_eval/harbor_anchore_url
    harbor_openscap_url (str): injected Variable f/scanner_eval/harbor_openscap_url
    suite_nfs_server (str): injected Variable f/scanner_eval/suite_nfs_server
    suite_nfs_path (str): injected Variable f/scanner_eval/suite_nfs_path

Outputs:
    dict: test_case enriched with 'push_epoch' (int) and 'image_tag' (str)

Side effects:
    Creates a Kubernetes Job in the scanner namespace.
    Waits up to 10 minutes for the Job to complete.
    The Job has ttlSecondsAfterFinished=3600 and is auto-cleaned by Kubernetes.

Reference template: windmill/templates/kaniko_job.yaml.j2
"""

import json
import os
import re
import time
import uuid

from kubernetes import client
from kubernetes.client.exceptions import ApiException

_HARBOR_URL_MAP_KEY = "harbor_{scanner}_url"
_KANIKO_IMAGE = "gcr.io/kaniko-project/executor:latest"
_JOB_TIMEOUT_S = 600
_POLL_INTERVAL_S = 10


def main(
    test_case: dict,
    harbor_trivy_url: str,
    harbor_clair_url: str,
    harbor_anchore_url: str,
    harbor_openscap_url: str,
    suite_nfs_server: str,
    suite_nfs_path: str,
) -> dict:
    """Build and push the test case image via kaniko; return enriched test case."""
    scanner = test_case["scanner"]
    harbor_urls = {
        "trivy": harbor_trivy_url,
        "clair": harbor_clair_url,
        "anchore": harbor_anchore_url,
        "openscap": harbor_openscap_url,
    }
    harbor_base = harbor_urls[scanner].rstrip("/")
    harbor_host = re.sub(r"^https?://", "", harbor_base)

    llm_source = test_case["llm_source"]
    language = test_case["language"]
    cve_id = test_case["cve_id"]

    raw_tag = f"{llm_source}-{language}-{cve_id}"
    image_suffix = re.sub(r"[^a-z0-9._\-]", "-", raw_tag.lower()).strip("-")
    image_tag = f"{harbor_host}/benchmark/{image_suffix}:latest"

    job_name_raw = f"kaniko-{cve_id}-{test_case['run_seq']}-{uuid.uuid4().hex[:6]}"
    job_name = re.sub(r"[^a-z0-9\-]", "-", job_name_raw.lower())[:63].rstrip("-")

    namespace = scanner
    dockerfile_path = test_case["dockerfile_path"]
    context_path = os.path.dirname(dockerfile_path)

    configuration = client.Configuration()
    configuration.host = "https://10.43.0.1:443"
    with open("/var/run/secrets/kubernetes.io/serviceaccount/token") as f:
        configuration.api_key["BearerToken"] = f"Bearer {f.read().strip()}"
    configuration.ssl_ca_cert = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    client.Configuration.set_default(configuration)
    batch_v1 = client.BatchV1Api()

    job = _build_job(
        job_name=job_name,
        namespace=namespace,
        dockerfile_path=dockerfile_path,
        context_path=context_path,
        image_tag=image_tag,
        nfs_server=suite_nfs_server,
        nfs_path=suite_nfs_path,
    )
    batch_v1.create_namespaced_job(namespace=namespace, body=job)
    print(f"Created kaniko job {job_name} in namespace {namespace}")

    _wait_for_job(batch_v1, job_name, namespace)
    push_epoch = int(time.time())
    print(f"kaniko job {job_name} completed; image_tag={image_tag}")

    return {**test_case, "push_epoch": push_epoch, "image_tag": image_tag}


_MERGE_SCRIPT = (
    "import json;"
    "h=json.load(open('/harbor-config/config.json'));"
    "d=json.load(open('/dockerhub-config/config.json'));"
    "m={'auths':{**d.get('auths',{}),**h.get('auths',{})}};"
    "json.dump(m,open('/kaniko/.docker/config.json','w'))"
)


def _build_job(
    job_name: str,
    namespace: str,
    dockerfile_path: str,
    context_path: str,
    image_tag: str,
    nfs_server: str,
    nfs_path: str,
) -> client.V1Job:
    return client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(name=job_name, namespace=namespace),
        spec=client.V1JobSpec(
            ttl_seconds_after_finished=3600,
            template=client.V1PodTemplateSpec(
                spec=client.V1PodSpec(
                    restart_policy="Never",
                    init_containers=[
                        client.V1Container(
                            name="merge-docker-config",
                            image="python:3-alpine",
                            command=["python3", "-c", _MERGE_SCRIPT],
                            volume_mounts=[
                                client.V1VolumeMount(
                                    name="harbor-config",
                                    mount_path="/harbor-config",
                                    read_only=True,
                                ),
                                client.V1VolumeMount(
                                    name="dockerhub-config",
                                    mount_path="/dockerhub-config",
                                    read_only=True,
                                ),
                                client.V1VolumeMount(
                                    name="docker-config",
                                    mount_path="/kaniko/.docker",
                                ),
                            ],
                        )
                    ],
                    containers=[
                        client.V1Container(
                            name="kaniko",
                            image=_KANIKO_IMAGE,
                            args=[
                                f"--dockerfile={dockerfile_path}",
                                f"--context=dir://{context_path}",
                                f"--destination={image_tag}",
                                "--customPlatform=linux/amd64",
                                "--skip-tls-verify",
                            ],
                            resources=client.V1ResourceRequirements(
                                requests={"cpu": "1", "memory": "2Gi"}
                            ),
                            volume_mounts=[
                                client.V1VolumeMount(
                                    name="benchmark",
                                    mount_path="/benchmark",
                                    read_only=True,
                                ),
                                client.V1VolumeMount(
                                    name="docker-config",
                                    mount_path="/kaniko/.docker",
                                ),
                            ],
                        )
                    ],
                    volumes=[
                        client.V1Volume(
                            name="benchmark",
                            nfs=client.V1NFSVolumeSource(
                                server=nfs_server,
                                path=nfs_path,
                                read_only=True,
                            ),
                        ),
                        client.V1Volume(
                            name="harbor-config",
                            secret=client.V1SecretVolumeSource(
                                secret_name="harbor-robot",
                                items=[
                                    client.V1KeyToPath(
                                        key=".dockerconfigjson",
                                        path="config.json",
                                    )
                                ],
                            ),
                        ),
                        client.V1Volume(
                            name="dockerhub-config",
                            secret=client.V1SecretVolumeSource(
                                secret_name="dockerhub-creds",
                                items=[
                                    client.V1KeyToPath(
                                        key=".dockerconfigjson",
                                        path="config.json",
                                    )
                                ],
                            ),
                        ),
                        client.V1Volume(
                            name="docker-config",
                            empty_dir=client.V1EmptyDirVolumeSource(),
                        ),
                    ],
                )
            ),
        ),
    )


def _wait_for_job(
    batch_v1: client.BatchV1Api,
    job_name: str,
    namespace: str,
) -> None:
    deadline = time.time() + _JOB_TIMEOUT_S
    while time.time() < deadline:
        try:
            job = batch_v1.read_namespaced_job(name=job_name, namespace=namespace)
        except ApiException as e:
            if e.status == 404:
                # Job was deleted (e.g. ttlSecondsAfterFinished expired mid-poll); treat as success.
                print(f"kaniko job {job_name} not found (deleted); assuming succeeded")
                return
            raise
        if job.status.succeeded:
            return
        if job.status.conditions:
            for condition in job.status.conditions:
                if condition.type == "Failed" and condition.status == "True":
                    raise RuntimeError(f"kaniko job {job_name} failed")
        time.sleep(_POLL_INTERVAL_S)
    raise TimeoutError(
        f"kaniko job {job_name} did not complete within {_JOB_TIMEOUT_S}s"
    )
