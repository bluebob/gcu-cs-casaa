# Last changed: 2026-05-20 18:35
"""Scanner runner — Windmill Workflow-as-Code flow definition.

Inputs
------
llm_source      : str — one of 'claude', 'gemini', 'copilot'
scanner         : str — one of 'trivy', 'clair', 'anchore', 'openscap'
run_seq         : int — repeat-run sequence number (e.g. 1, 2, 3)
suite_base_path : str — filesystem root of the benchmark suite (default '/benchmark')
notes           : str — freetext note; pass 'DEBUG' for smoke-test runs (default '')

Flow structure (per test case)
------------------------------
1. step1_enumerate        — returns list[dict] of test cases
2. For each test case (sequential):

   anchore scanner:
     step2_build_push       — build + push image via kaniko
     step2b_grype_scan      — submit Grype Job; returns enriched test_case with
                              scan counts + CPU/memory metrics already populated
     step5_collect_metrics  — pass-through (metrics already set by step2b)
     step6_write_db         — INSERT result row into PostgreSQL

   all other scanners:
     step2_build_push       — build + push image via kaniko
     step4_collect_results  — poll Harbor API for scan report (30 s initial delay,
                              then polls until ready or 300 s timeout)
     step5_collect_metrics  — sample scanner pod CPU/memory
     step6_write_db         — INSERT result row into PostgreSQL

On step4/step5 failure (including scan timeout):
  Call step6 with detected_count=0 and notes='scan-timeout'.

Resource/variable injection
---------------------------
Windmill auto-injection only applies when scripts run directly, not as sub-jobs
from a WAC flow. _run_test_case() therefore fetches all required variables and
resources explicitly via wmill.get_variable() / wmill.get_resource() and forwards
them in args to steps 2, 4, and 6.
"""

import wmill

_SCRIPTS = "f/scanner_eval/scanner_runner"


def main(
    llm_source: str,
    scanner: str,
    run_seq: int,
    suite_base_path: str = "/benchmark",
    notes: str = "",
) -> list:
    """Run the full scanner evaluation suite for one (llm_source, scanner, run_seq) triple."""
    test_cases = wmill.run_script_by_path(
        path=f"{_SCRIPTS}/step1_enumerate",
        args={
            "llm_source": llm_source,
            "scanner": scanner,
            "run_seq": run_seq,
            "suite_base_path": suite_base_path,
        },
    )

    print(
        f"Starting: {len(test_cases)} test cases for {scanner}/{llm_source} run_seq={run_seq}"
    )

    results = []
    for i, test_case in enumerate(test_cases):
        wmill.set_progress(int((i / len(test_cases)) * 100))
        print(
            f"[{i + 1}/{len(test_cases)}] Building {test_case['cve_id']} ({test_case['language']})"
        )
        test_case["notes"] = notes
        result = _run_test_case(test_case, i, len(test_cases))
        results.append(result)

    return results


def _run_test_case(test_case: dict, i: int, n: int) -> dict:
    """Execute steps 2–6 for a single test case; always terminates at step6."""

    # Fetch variables and resources once; forwarded explicitly because auto-injection
    # only applies to scripts run directly, not as sub-jobs from a WAC flow.
    harbor_trivy_url = wmill.get_variable("f/scanner_eval/harbor_trivy_url")
    harbor_clair_url = wmill.get_variable("f/scanner_eval/harbor_clair_url")
    harbor_anchore_url = wmill.get_variable("f/scanner_eval/harbor_anchore_url")
    harbor_openscap_url = wmill.get_variable("f/scanner_eval/harbor_openscap_url")
    suite_nfs_server = wmill.get_variable("f/scanner_eval/suite_nfs_server")
    suite_nfs_path = wmill.get_variable("f/scanner_eval/suite_nfs_path")

    harbor_trivy_auth = wmill.get_resource("f/scanner_eval/harbor_trivy_auth")
    harbor_clair_auth = wmill.get_resource("f/scanner_eval/harbor_clair_auth")
    harbor_anchore_auth = wmill.get_resource("f/scanner_eval/harbor_anchore_auth")
    harbor_openscap_auth = wmill.get_resource("f/scanner_eval/harbor_openscap_auth")
    postgresql_results = wmill.get_resource("f/scanner_eval/postgresql_results")

    # Step 2 — build and push image via kaniko
    test_case = wmill.run_script_by_path(
        path=f"{_SCRIPTS}/step2_build_push",
        args={
            "test_case": test_case,
            "harbor_trivy_url": harbor_trivy_url,
            "harbor_clair_url": harbor_clair_url,
            "harbor_anchore_url": harbor_anchore_url,
            "harbor_openscap_url": harbor_openscap_url,
            "suite_nfs_server": suite_nfs_server,
            "suite_nfs_path": suite_nfs_path,
        },
    )
    wmill.set_progress(int((i / n) * 100))
    print(f"[{i + 1}/{n}] Image pushed, waiting for scan...")

    if test_case['scanner'] == 'anchore':
        test_case = wmill.run_script_by_path(
            path=f"{_SCRIPTS}/step2b_grype_scan",
            args={
                "test_case": test_case,
                "harbor_anchore_url": harbor_anchore_url,
                "harbor_anchore_auth": harbor_anchore_auth,
            },
        )
    else:
        try:
            # Step 4 — poll Harbor API for scan report; enriches test_case with detected_count
            test_case = wmill.run_script_by_path(
                path=f"{_SCRIPTS}/step4_collect_results",
                args={
                    "test_case": test_case,
                    "harbor_trivy_url": harbor_trivy_url,
                    "harbor_clair_url": harbor_clair_url,
                    "harbor_anchore_url": harbor_anchore_url,
                    "harbor_openscap_url": harbor_openscap_url,
                    "harbor_trivy_auth": harbor_trivy_auth,
                    "harbor_clair_auth": harbor_clair_auth,
                    "harbor_anchore_auth": harbor_anchore_auth,
                    "harbor_openscap_auth": harbor_openscap_auth,
                },
            )
            wmill.set_progress(int((i / n) * 100))
            print(
                f"[{i + 1}/{n}] Scan complete: detected_count={test_case.get('detected_count')}"
            )

            # Step 5 — sample scanner pod CPU/memory metrics
            test_case = wmill.run_script_by_path(
                path=f"{_SCRIPTS}/step5_collect_metrics",
                args={"test_case": test_case},
            )
        except Exception as exc:
            print(f"WARNING: scan collection failed: {exc}")
            result = wmill.run_script_by_path(
                path=f"{_SCRIPTS}/step6_write_db",
                args={
                    "test_case": {
                        **test_case,
                        "detected_count": 0,
                        "notes": "scan-timeout",
                        "scan_start_epoch": None,
                        "image_digest": "",
                        "scan_end_epoch": None,
                        "cpu_millicores_peak": None,
                        "cpu_millicores_avg": None,
                        "memory_mib_peak": None,
                        "memory_mib_avg": None,
                    },
                    "postgresql_results": postgresql_results,
                },
            )
            wmill.set_progress(int((i / n) * 100))
            print(f"[{i + 1}/{n}] Result written to DB")
            return result

    # Step 5 — pass-through or sample metrics (will be pass-through for anchore)
    test_case = wmill.run_script_by_path(
        path=f"{_SCRIPTS}/step5_collect_metrics",
        args={"test_case": test_case},
    )

    # Step 6 — write final result row to PostgreSQL
    result = wmill.run_script_by_path(
        path=f"{_SCRIPTS}/step6_write_db",
        args={
            "test_case": test_case,
            "postgresql_results": postgresql_results,
        },
    )
    wmill.set_progress(int((i / n) * 100))
    print(f"[{i + 1}/{n}] Result written to DB")
    return result
