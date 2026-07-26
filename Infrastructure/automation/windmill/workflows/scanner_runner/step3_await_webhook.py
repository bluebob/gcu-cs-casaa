# Last changed: 2026-05-15 16:00
# DEPRECATED: replaced by polling in step4_collect_results.py. Retained for reference only.
"""Step 3 — Await Harbor webhook notification on image push completion.

This step is a Windmill SUSPEND step. Configure it in the Windmill flow
definition as an approval/suspend step with a timeout of 600 seconds.

How it works:
    1. Before reaching this step, the flow is associated with a Windmill-generated
       resume URL (available via wmill.get_resume_urls() in the preceding step).
    2. The flow pauses here and waits for an external HTTP POST to that URL.
    3. Harbor is configured (at provisioning time via Terraform) to POST its
       push-completion webhook to the Windmill webhook endpoint for this flow.
    4. When Harbor calls the endpoint, Windmill resumes the flow and this
       function receives the Harbor payload as 'payload'.
    5. If no webhook is received within the timeout, Windmill raises an error.
       The flow's error handler should set detected=False with a note and
       route execution to step6_write_db.

Inputs:
    test_case (dict): enriched test case object from step2_build_push
    payload (dict): Harbor webhook POST body injected by Windmill on resume

Outputs:
    dict: test_case enriched with 'scan_start_epoch' (int) and 'image_digest' (str)

Side effects:
    None — pure data extraction from webhook payload.
"""

import time


def main(test_case: dict, payload: dict) -> dict:
    """Extract image digest from Harbor webhook payload and record scan start time."""
    image_digest = _extract_digest(payload)
    scan_start_epoch = int(time.time())

    if not image_digest:
        print(f'WARNING: no image digest found in webhook payload for {test_case.get("cve_id")}')

    return {
        **test_case,
        'scan_start_epoch': scan_start_epoch,
        'image_digest': image_digest,
    }


def _extract_digest(payload: dict) -> str:
    """Extract the image digest from a Harbor push webhook payload.

    Harbor push webhook payload structure:
    {
        "type": "PUSH_ARTIFACT",
        "occur_at": 1234567890,
        "operator": "robot$...",
        "event_data": {
            "resources": [
                {
                    "digest": "sha256:abc123...",
                    "tag": "latest",
                    "resource_url": "harbor.example.com/library/image:latest"
                }
            ],
            "repository": { ... }
        }
    }
    """
    resources = payload.get('event_data', {}).get('resources', [])
    if not resources:
        return ''
    return resources[0].get('digest', '')
