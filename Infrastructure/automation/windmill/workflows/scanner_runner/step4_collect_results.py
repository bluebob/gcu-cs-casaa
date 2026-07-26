# Last changed: 2026-05-22 15:46
"""Step 4 — Collect scanner results from the Harbor API.

Inputs:
    test_case (dict): enriched test case object from step2_build_push,
                      must contain 'image_tag', 'cve_id', 'is_baseline'
    harbor_trivy_url (str): injected Variable f/scanner_eval/harbor_trivy_url
    harbor_clair_url (str): injected Variable f/scanner_eval/harbor_clair_url
    harbor_anchore_url (str): injected Variable f/scanner_eval/harbor_anchore_url
    harbor_openscap_url (str): injected Variable f/scanner_eval/harbor_openscap_url
    harbor_trivy_auth (dict): injected Resource f/scanner_eval/harbor_trivy_auth
    harbor_clair_auth (dict): injected Resource f/scanner_eval/harbor_clair_auth
    harbor_anchore_auth (dict): injected Resource f/scanner_eval/harbor_anchore_auth
    harbor_openscap_auth (dict): injected Resource f/scanner_eval/harbor_openscap_auth

Outputs:
    dict: test_case enriched with:
        - 'scan_start_epoch' (int): Unix timestamp when step4 began
        - 'image_digest' (str): always '' (digest not available without webhook)
        - 'detected_count' (int): total number of CVEs reported by the scanner
        - 'vuln_critical' (int): count of Critical severity vulnerabilities
        - 'vuln_high' (int): count of High severity vulnerabilities
        - 'vuln_medium' (int): count of Medium severity vulnerabilities
        - 'vuln_low' (int): count of Low severity vulnerabilities
        - 'vuln_negligible' (int): count of Negligible/Unknown severity vulnerabilities
        - 'scan_end_epoch' (int): Unix timestamp when results were collected

Side effects:
    Waits 30 s for Harbor to start the scan, then polls the Harbor v2 REST API
    until the vulnerability report is available (up to _POLL_TIMEOUT_S).
"""

import re
import time

import requests


_VULN_REPORT_CONTENT_TYPE = 'application/vnd.security.vulnerability.report; version=1.1'
_POLL_INTERVAL_S = 15
_POLL_TIMEOUT_S = 600


def main(
    test_case: dict,
    harbor_trivy_url: str,
    harbor_clair_url: str,
    harbor_anchore_url: str,
    harbor_openscap_url: str,
    harbor_trivy_auth: dict,
    harbor_clair_auth: dict,
    harbor_anchore_auth: dict,
    harbor_openscap_auth: dict,
) -> dict:
    """Query Harbor for scan results and evaluate detection accuracy."""
    scanner = test_case['scanner']
    harbor_urls = {
        'trivy': harbor_trivy_url,
        'clair': harbor_clair_url,
        'anchore': harbor_anchore_url,
        'openscap': harbor_openscap_url,
    }
    harbor_auths = {
        'trivy': harbor_trivy_auth,
        'clair': harbor_clair_auth,
        'anchore': harbor_anchore_auth,
        'openscap': harbor_openscap_auth,
    }

    base_url = harbor_urls[scanner].rstrip('/')
    auth = harbor_auths[scanner]
    session_auth = (auth['username'], auth['password'])

    scan_start_epoch = int(time.time())
    project, repository, tag = _parse_image_ref(test_case['image_tag'])

    has_planted_cve = not test_case.get('is_baseline')
    vulnerabilities = _fetch_vulnerabilities(base_url, project, repository, tag, session_auth, has_planted_cve)
    scan_end_epoch = int(time.time())

    severity_counts = _count_by_severity(vulnerabilities)
    found_cves = list({v.get('id') for v in vulnerabilities if v.get('id')})

    return {
        **test_case,
        'scan_start_epoch': scan_start_epoch,
        'image_digest': '',
        'detected_count': len(vulnerabilities),
        'vuln_critical': severity_counts['Critical'],
        'vuln_high': severity_counts['High'],
        'vuln_medium': severity_counts['Medium'],
        'vuln_low': severity_counts['Low'],
        'vuln_negligible': severity_counts['Negligible'],
        'found': found_cves,
        'scan_end_epoch': scan_end_epoch,
    }


def _parse_image_ref(image_tag: str) -> tuple:
    """Return (project, repository, tag) from a full Harbor image reference."""
    # image_tag format: harbor-host/project/repository:tag
    path = re.sub(r'^https?://', '', image_tag)
    parts = path.split('/')
    if len(parts) < 3:
        raise ValueError(f'Cannot parse image tag: {image_tag!r}')
    project = parts[1]
    repository, _, tag = parts[2].partition(':')
    return project, repository, tag or 'latest'


def _fetch_vulnerabilities(
    base_url: str,
    project: str,
    repository: str,
    tag: str,
    auth: tuple,
    has_planted_cve: bool,
) -> list:
    """Wait for Harbor to start scanning, then poll until report is ready.

    For CVE test cases (has_planted_cve=True), also waits until the
    vulnerabilities list is non-empty — Harbor returns HTTP 200 with an
    empty list while the scan is still in progress.  Baselines may
    genuinely have zero vulnerabilities, so the non-empty check is skipped
    for them.

    Returns the full list of vulnerability objects from the Harbor API.
    """
    encoded_repo = requests.utils.quote(repository, safe='')
    encoded_tag = requests.utils.quote(tag, safe='')
    url = (
        f'{base_url}/api/v2.0/projects/{project}/repositories/'
        f'{encoded_repo}/artifacts/{encoded_tag}/additions/vulnerabilities'
    )

    print('Waiting 30 s for Harbor to start scan...')
    time.sleep(30)

    deadline = time.time() + _POLL_TIMEOUT_S
    while time.time() < deadline:
        resp = requests.get(url, auth=auth, timeout=30, verify=False)
        if resp.status_code == 404:
            print('Scan report not yet available; waiting...')
            time.sleep(_POLL_INTERVAL_S)
            continue
        resp.raise_for_status()
        report = resp.json()

        vuln_data = report.get(_VULN_REPORT_CONTENT_TYPE)
        if vuln_data is None:
            print('Scan report missing vulnerability data; waiting...')
            time.sleep(_POLL_INTERVAL_S)
            continue

        vulnerabilities = vuln_data.get('vulnerabilities') or []
        if has_planted_cve and not vulnerabilities:
            print('Scan report returned empty vulnerabilities list; waiting...')
            time.sleep(_POLL_INTERVAL_S)
            continue

        return vulnerabilities

    raise TimeoutError(f'Scan report not available within {_POLL_TIMEOUT_S}s for {repository}:{tag}')


def _count_by_severity(vulnerabilities: list) -> dict:
    """Return counts keyed by canonical severity bucket."""
    counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}
    for v in vulnerabilities:
        sev = (v.get('severity') or '').capitalize()
        if sev in ('Critical', 'High', 'Medium', 'Low'):
            counts[sev] += 1
        else:
            counts['Negligible'] += 1
    return counts
