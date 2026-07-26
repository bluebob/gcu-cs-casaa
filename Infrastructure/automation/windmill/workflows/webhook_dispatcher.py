# Last changed: 2026-05-15 16:00
# DEPRECATED: the webhook dispatch mechanism has been replaced by polling in
# step4_collect_results.py. This script is retained for reference only and is
# no longer called by the workflow.
"""Windmill webhook receiver — dispatches Harbor push notifications to the correct
suspended flow run in the scanner-eval workspace.

## Deployment

Deploy as a standalone Windmill script at path:
    f/scanner_eval/webhook_dispatcher

Once deployed, configure each of the four Harbor instances to POST push events to:
    https://windmill.example.com/api/w/scanner-eval/jobs/run/p/f/scanner_eval/webhook_dispatcher

Harbor sends the Authorization header as configured in its webhook policy. Generate a
dedicated Windmill API token (User Settings → Tokens) to authenticate the inbound
Harbor POST. This token is only needed by Harbor to invoke the dispatcher; the
dispatcher itself uses WM_TOKEN (auto-injected by Windmill) for all internal API calls.

Pass the token as a request header in Harbor's webhook configuration:
    Authorization: Bearer <harbor-invoke-token>

Configure this same endpoint on all four Harbor instances (clair, trivy, anchore,
openscap) — the dispatcher matches on image_tag, which is unique per registry host,
so there is no collision across instances.

## Matching mechanism

The scanner_runner WAC flow (flow.py) calls wmill.set_flow_user_state("image_tag",
image_tag) immediately before calling wmill.suspend(). This writes the value to the
Windmill API at POST /w/{workspace}/jobs/flow/user_states/{flow_id}/image_tag.

The Windmill jobs/list endpoint (ListableQueuedJob) does NOT include user_states or
flow_status inline — those fields are absent from the DB query. Instead, this
dispatcher issues a separate GET /w/{workspace}/jobs/flow/user_states/{job_id}/image_tag
request for each suspended flow job, then matches the returned value against the
Harbor resource_url.

## Environment variables

    WM_TOKEN — injected automatically by Windmill into every job; no setup needed

windmill_base_url is injected as a Windmill Variable f/scanner_eval/windmill_base_url
with default value http://windmill-app.automation.svc.cluster.local:8000
"""

import os

import requests


_WORKSPACE = "scanner-eval"


def main(
    event_data: dict,
    event_type: str = "",
    occur_at: int = 0,
    operator: str = "",
    windmill_base_url: str = "http://windmill-app.automation.svc.cluster.local:8000",
) -> dict:
    """Receive a Harbor push webhook and resume the matching suspended flow run.

    Harbor push webhook body structure:
    {
        "type": "PUSH_ARTIFACT",
        "occur_at": 1234567890,
        "operator": "robot$...",
        "event_data": {
            "resources": [{"resource_url": "harbor.host/project/image:tag", ...}],
            "repository": {...}
        }
    }
    """
    base_url = windmill_base_url.rstrip("/")
    token = os.environ.get("WM_TOKEN", "")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    resources = event_data.get("resources", [])
    if not resources:
        print("WARNING: webhook payload has no resources; ignoring")
        return {"dispatched": 0}

    resource_url = resources[0].get("resource_url", "")
    if not resource_url:
        print("WARNING: resource_url missing from webhook payload; ignoring")
        return {"dispatched": 0}

    print(f"INFO: received push event for resource_url={resource_url!r}")

    # Running flow jobs include suspended flows (suspend > 0 means waiting for resume)
    resp = requests.get(
        f"{base_url}/api/w/{_WORKSPACE}/jobs/list",
        headers=headers,
        params={"running": "true", "job_kinds": "flow"},
        timeout=15,
    )
    resp.raise_for_status()
    jobs = resp.json()

    suspended = [j for j in jobs if (j.get("suspend") or 0) > 0]

    # flow.py calls wmill.set_flow_user_state("image_tag", image_tag) before each
    # wmill.suspend(). jobs/list does not expose user_states inline, so query each
    # suspended job's state individually via the dedicated endpoint.
    matching = []
    for j in suspended:
        job_id = j["id"]
        try:
            r = requests.get(
                f"{base_url}/api/w/{_WORKSPACE}/jobs/flow/user_states/{job_id}/image_tag",
                headers=headers,
                timeout=10,
            )
            if r.status_code == 200 and r.json() == resource_url:
                matching.append(j)
        except Exception as exc:
            print(f"WARNING: failed to query user state for job {job_id}: {exc}")

    if not matching:
        print(f"WARNING: no suspended run found for resource_url={resource_url!r}")
        return {"dispatched": 0, "resource_url": resource_url}

    if len(matching) > 1:
        print(
            f"WARNING: {len(matching)} suspended runs match resource_url={resource_url!r}; "
            "resuming all (should not happen in normal operation)"
        )

    full_payload = {
        "event_data": event_data,
        "event_type": event_type,
        "occur_at": occur_at,
        "operator": operator,
    }

    dispatched = 0
    for job in matching:
        job_id = job["id"]
        # The suspend field holds the nonce Windmill assigns when wmill.suspend() is called.
        nonce = job.get("suspend", 1)
        resume_url = f"{base_url}/api/w/{_WORKSPACE}/jobs/resume/{job_id}/{nonce}"
        r = requests.post(resume_url, headers=headers, json=full_payload, timeout=15)
        r.raise_for_status()
        print(f"INFO: resumed job {job_id} (nonce={nonce}) for resource_url={resource_url!r}")
        dispatched += 1

    return {"dispatched": dispatched, "resource_url": resource_url}
