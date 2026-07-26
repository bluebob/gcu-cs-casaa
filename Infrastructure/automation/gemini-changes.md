# Anchore/Grype Scanner — Debugging Session Changes

**Date:** 2026-05-20  
**Scope:** `windmill/workflows/scanner_runner/` — Anchore (Grype) scanner pipeline

---

## Overview

The Anchore scanner benchmark run was failing at multiple stages. The root cause of each issue was diagnosed from error messages and log output, and fixes were applied iteratively. This document records every issue found and every change made, in order.

---

## Issue 1 — Script Not Found (404)

**Error:**
```
http://localhost:41463/api/w/scanner-eval/jobs/run/p/f/scanner_eval/scanner_runner/step2b_grype_scan: 
404, Not found: script not found at name f/scanner_eval/scanner_runner/step2b_grype_scan
```

**Root cause:**  
`step2b_grype_scan` had not been deployed to the Windmill workspace under the expected path.

**Fix:**  
Deployed `step2b_grype_scan.py` to Windmill at `f/scanner_eval/scanner_runner/step2b_grype_scan` via the Windmill REST API (`/scripts/create`). Also discovered that the `/scripts/create` endpoint requires a `parent_hash` if a non-archived version of the script already exists — used `/scripts/get/p/{path}` to retrieve the current hash before each deploy.

---

## Issue 2 — TypeError: main() Missing Arguments

**Error:**
```
main() missing 4 required positional arguments: 'test_case', 'harbor_anchore_url', 
'harbor_anchore_auth', and 'postgresql_results'
```

**Root cause:**  
Windmill's Rust-based script parser scans the entire file for `def main(...)` to infer the script's input signature. The embedded `_SCAN_SCRIPT` string (the Python code written to the Kubernetes ConfigMap) contained its own `def main():` with no arguments, which the parser mistook for the outer script's signature.

**Fix:**  
Replaced `def main():` inside `_SCAN_SCRIPT` with the placeholder token `__DEF_MAIN__` and appended `.replace('__DEF_MAIN__', 'def main():')` to the string literal. This means the string is syntactically inert at parse time but produces correct Python at runtime when written to the ConfigMap.

```python
_SCAN_SCRIPT = '''
...
__DEF_MAIN__
    image_tag = os.environ['IMAGE_TAG']
    ...
'''.replace('__DEF_MAIN__', 'def main():')
```

---

## Issue 3 — Grype DB Permission Denied / Read-Only Filesystem

**Error (from pod logs):**
```
WARN unable to read current database metadata; continuing with update 
  error=failed to access database file: stat /grype-db/6/vulnerability.db: permission denied
WARN error updating db error=unable to update vulnerability database: 
  unable to create db client temp dir: mkdir /grype-db/grype-db-download...: read-only file system
ERROR failed to load vulnerability db: failed to access database file: permission denied
```

**Root cause:**  
The Grype Job pod was running as a non-root user and could not read the pre-populated vulnerability DB from the `grype-db-cache` PVC (mounted read-only). Additionally, Grype was attempting to auto-update the DB to a writable temp path that did not exist.

**Fix:**  
Two changes to `_build_job()` in `step2b_grype_scan.py`:
1. Set `run_as_user: 0` in the pod's `securityContext` so the container runs as root and can read the PVC.
2. Added environment variables to suppress Grype's auto-update and age-check behaviour:
   - `GRYPE_DB_AUTO_UPDATE=false`
   - `GRYPE_DB_VALIDATE_AGE=false`
   - `GRYPE_CHECK_FOR_APP_UPDATE=false`

---

## Issue 4 — NULL CPU/Memory Metrics in Database

**Symptom:**  
Scan results were written successfully but `cpu_millicores_peak`, `cpu_millicores_avg`, `memory_mib_peak`, and `memory_mib_avg` were always `NULL`.

**Root cause (architectural):**  
The Anchore/Grype scan path in `flow.py` branched early and returned after `step2b_grype_scan`, completely skipping `step5_collect_metrics` and `step6_write_db`. The Grype scan pod is a short-lived Kubernetes Job that terminates as soon as the scan finishes — by the time a separate `step5` could run, the pod was already gone and no metrics could be sampled. Additionally, `step2b` was writing directly to PostgreSQL inside the scan pod, bypassing `step6` entirely.

**Fix (architecture unification):**  

### `step2b_grype_scan.py`
- **Removed** all `psycopg2` database logic from the embedded `_SCAN_SCRIPT`. The scan pod no longer needs DB credentials or writes to PostgreSQL.
- **Changed** the scan pod output: instead of writing to DB, it prints a single prefixed JSON result line to stdout:
  ```
  SCAN_RESULT:{"detected_count": 1122, "vuln_critical": 62, ...}
  ```
- **Added** real-time metrics sampling during `_wait_for_job()`: at every polling interval, the `metrics.k8s.io` API is queried for the running pod's CPU and memory usage. Samples are accumulated using the same `_parse_cpu` / `_parse_memory` logic as `step5_collect_metrics.py`.
- **Changed** `main()` return value: now returns an enriched `test_case` dict (same shape as steps 4/5) containing scan counts, timestamps, and pre-populated CPU/memory metrics, instead of a DB confirmation dict.
- **Removed** `postgresql_results` from the function signature (no longer needed).

### `step5_collect_metrics.py`
- **Added** early pass-through at the top of `main()`: if `cpu_millicores_peak` is already set in `test_case` (i.e. anchore case, where step2b already gathered metrics during the job run), the function returns immediately without querying the metrics API.

```python
if test_case.get("cpu_millicores_peak") is not None:
    print(f"Metrics already collected for scanner {scanner}")
    return test_case
```

### `flow.py`
- **Changed** the anchore branch: `step2b_grype_scan` result is now assigned to `test_case` (not `result`) and execution continues — no early return.
- **Removed** `postgresql_results` from the step2b argument dict.
- **Added** `step5_collect_metrics` and `step6_write_db` calls after both the anchore branch and the non-anchore try/except block, so **all** scanners follow the same final steps:
  ```
  step2b (anchore) → step5 (pass-through) → step6 (INSERT)
  step4 + step5 (others)               → step6 (INSERT)
  ```
- **Updated** the module docstring to reflect the unified flow.

---

## Issue 5 — TypeError: main() Missing Arguments (Again, After Unification)

**Error:**
```
main() missing 3 required positional arguments: 'test_case', 'harbor_anchore_url', 
and 'harbor_anchore_auth'
```

**Root cause:**  
After removing `postgresql_results` from the `step2b` signature, the `__DEF_MAIN__` placeholder was accidentally omitted from the new version of `_SCAN_SCRIPT`. The embedded script again contained a bare `def main():`, which Windmill's parser picked up instead of the outer `main(test_case, harbor_anchore_url, harbor_anchore_auth)`.

**Fix:**  
Re-applied the `__DEF_MAIN__` placeholder and `.replace()` to the new, simplified `_SCAN_SCRIPT`.

---

## Issue 6 — "Could Not Find Scan Results JSON in Pod Logs"

**Error:**
```
RuntimeError: Could not find scan results JSON in pod logs:
{'detected_count': 1122, 'vuln_critical': 62, 'vuln_high': 506, ...}
```

**Root cause:**  
The scan data WAS present in the logs, but the original parser attempted `json.loads()` on every log line looking for one that contained a `detected_count` key. The Kubernetes Python client's `read_namespaced_pod_log` returned the log content formatted as a Python dict representation (single-quote keys), which is not valid JSON — so `json.loads()` failed on every line and the result was never found.

**Fix:**  
Switched to a prefix-based approach that is immune to quoting format:

- **In `_SCAN_SCRIPT`**: The scan pod now prints `SCAN_RESULT:` followed by the JSON:
  ```python
  print("SCAN_RESULT:" + json.dumps({...}))
  ```
- **In `main()`**: The log parser searches for a line starting with `SCAN_RESULT:` and slices off the prefix before calling `json.loads()`:
  ```python
  prefix = "SCAN_RESULT:"
  for line in logs.splitlines():
      if line.startswith(prefix):
          scan_results = json.loads(line[len(prefix):])
          break
  ```

---

## Files Modified

| File | Changes |
|---|---|
| `step2b_grype_scan.py` | Removed DB writes from scan pod; added metrics sampling in wait loop; returns enriched `test_case`; `SCAN_RESULT:` prefix protocol; `__DEF_MAIN__` parser workaround |
| `step5_collect_metrics.py` | Added early pass-through when metrics already populated |
| `flow.py` | Unified anchore/non-anchore paths through step5 and step6; removed early return; updated docstring |

---

## Known Remaining Behaviour

- **Windmill worker ping timeout**: On one run, the flow job was restarted by the Windmill watchdog after the worker did not receive a ping for too long. This occurs when `wmill.run_script_by_path()` blocks for an extended period (e.g. a slow Java image scan). This is a Windmill infrastructure concern, not a code bug — it may be addressable by tuning the worker's `TIMEOUT_WAIT_RESULT` environment variable or increasing `activeDeadlineSeconds` on the Grype Job spec for Java test cases.
