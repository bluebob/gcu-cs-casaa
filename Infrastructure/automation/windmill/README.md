<!-- Last changed: 2026-07-15 16:20 -->
# Scanner Evaluation Workflow

Windmill workflow that builds container images with kaniko, triggers vulnerability scans across four Harbor instances (Trivy, Clair, Anchore, OpenSCAP), and records detection accuracy and resource metrics to PostgreSQL.

---

## Pre-Flight Checklist

The following steps must be completed manually before deploying the workflow.

### 1. Harbor Robot Accounts

Log into each Harbor instance and create one robot account per instance with:
- Push access (for kaniko image upload)
- Read access on scan reports (for result collection)

Instances: `trivy-harbor.example.com`, `clair-harbor.example.com`, `anchore-harbor.example.com`, `openscap-harbor.example.com`

Save the credentials — you will need them for the setup script (step 3).

### 2. Windmill Folder

In the Windmill UI (`windmill.example.com`), within the `scanner-eval` workspace, create a shared folder named `scanner_eval` via **Folders & Groups**. All resources, variables, and workflows live under `f/scanner_eval/`.

### 3. Windmill Resources and Variables

```bash
cd windmill
cp setup.env.example setup.env
# edit setup.env with actual values
uv sync
uv run python setup_windmill_resources.py
```

The script is idempotent. `f/scanner_eval/postgresql_results` is processed first as a canary to confirm the check-before-create logic before the script continues.

### 4. kaniko Kubernetes Secrets

> **Note:** `templates/kaniko_job.yaml.j2` and `step2_build_push.py` currently pin
> `gcr.io/kaniko-project/executor:latest` — the original GoogleContainerTools image,
> which has been retired/unsupported for over a year. If this workflow is used again
> in the future, switch to the maintained Chainguard fork instead:
> https://images.chainguard.dev/directory/image/kaniko/versions

Create a `harbor-robot` docker-registry secret in each scanner namespace:

```bash
kubectl create secret docker-registry harbor-robot \
  --docker-server=<harbor-url> \
  --docker-username=<robot-account-name> \
  --docker-password=<robot-account-secret> \
  -n <namespace>
```

Repeat for namespaces: `trivy`, `clair`, `anchore`, `openscap`.

### 5. NFS PersistentVolume and PVC

Apply the benchmark suite NFS manifests in the `automation` namespace (where Windmill runs):

```bash
kubectl apply -f windmill/k8s/benchmark-pv.yaml
kubectl apply -f windmill/k8s/benchmark-pvc.yaml
```

The Windmill worker pods must have `benchmark-suite-pvc` mounted at `/benchmark`. Configure this in the Windmill worker deployment or values.yaml.

### 6. metrics-server

Confirm `kubectl top pods --all-namespaces` returns results. If not, install via Helm:

```bash
helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/
helm install metrics-server metrics-server/metrics-server -n kube-system
```

### 7. Deploy the webhook dispatcher and configure Harbor

The workflow's step 3 (suspend step) waits for Harbor to signal that an image push
is complete. Rather than wiring a unique per-flow-run URL into Harbor (which changes
every run), deploy a single static dispatcher script that routes all push events to
the correct suspended run.

**Deploy the dispatcher script to Windmill:**

In the Windmill UI (`windmill.example.com`), within the `scanner-eval` workspace and
the `scanner_eval` folder, create a new script named `webhook_dispatcher` by pasting
the contents of `workflows/webhook_dispatcher.py`. The resulting path will be:

    f/scanner_eval/webhook_dispatcher

**Generate a Windmill API token for Harbor to invoke the dispatcher:**

In Windmill UI → User Settings → Tokens, create a token scoped to `jobs:run` (or use
an admin token for simplicity during initial setup). This token only authenticates the
inbound Harbor POST — the dispatcher uses `WM_TOKEN`, injected automatically by
Windmill, for all internal API calls (listing and resuming jobs).

Note the token value — it will not be shown again.

**Configure each Harbor instance to POST push events to the dispatcher:**

For each of the four Harbor instances, go to:
    Project → library → Webhooks → + New Webhook

| Field | Value |
|-------|-------|
| Notify on | `Push Artifact` |
| Endpoint URL | `https://windmill.example.com/api/w/scanner-eval/jobs/run/p/f/scanner_eval/webhook_dispatcher` |
| Auth Header | `Authorization` |
| Auth Value | `Bearer <token from above>` |

Repeat for all four instances:
- `https://clair-harbor.example.com`
- `https://trivy-harbor.example.com`
- `https://anchore-harbor.example.com`
- `https://openscap-harbor.example.com`

The dispatcher matches on `image_tag` (the full registry-qualified reference), which
is unique per registry host, so a single token and endpoint can safely serve all four.

---

## Resource and Variable Naming

Windmill injects Resources and Variables as Python function parameters. The parameter name is derived from the path by replacing `/` with `_` and dropping the `f_scanner_eval_` prefix.

| Path | Type | Parameter name |
|---|---|---|
| `f/scanner_eval/postgresql_results` | Resource `postgresql` | `postgresql_results` |
| `f/scanner_eval/harbor_trivy_auth` | Resource `basic_http_auth` | `harbor_trivy_auth` |
| `f/scanner_eval/harbor_clair_auth` | Resource `basic_http_auth` | `harbor_clair_auth` |
| `f/scanner_eval/harbor_anchore_auth` | Resource `basic_http_auth` | `harbor_anchore_auth` |
| `f/scanner_eval/harbor_openscap_auth` | Resource `basic_http_auth` | `harbor_openscap_auth` |
| `f/scanner_eval/harbor_trivy_url` | Variable | `harbor_trivy_url` |
| `f/scanner_eval/harbor_clair_url` | Variable | `harbor_clair_url` |
| `f/scanner_eval/harbor_anchore_url` | Variable | `harbor_anchore_url` |
| `f/scanner_eval/harbor_openscap_url` | Variable | `harbor_openscap_url` |
| `f/scanner_eval/ollama_url` | Variable | `ollama_url` |
| `f/scanner_eval/suite_nfs_server` | Variable | `suite_nfs_server` |
| `f/scanner_eval/suite_nfs_path` | Variable | `suite_nfs_path` |

---

## Workflow Steps

| Step | Script | Description |
|---|---|---|
| 1 | `step1_enumerate.py` | Read CSVs; build test case list with shared `run_id` |
| 2 | `step2_build_push.py` | Create kaniko Job; wait for push completion |
| 3 | `step3_await_webhook.py` | **Suspend step** — wait for Harbor push webhook |
| 4 | `step4_collect_results.py` | Query Harbor API for scan report; evaluate CVE detection |
| 5 | `step5_collect_metrics.py` | Sample scanner pod CPU/memory via metrics-server |
| 6 | `step6_write_db.py` | Insert result row into PostgreSQL |

Steps 2–6 repeat for each test case in the list returned by step 1.

### Step 3 — Windmill Suspend Configuration

Step 3 must be configured as a **suspend/approval step** in the Windmill flow definition:
- Timeout: `600` seconds
- Resume payload: Harbor webhook POST body
- On timeout: route to step 6 with `detected=False` and a timeout note

All four Harbor instances are configured to POST push events to the static dispatcher
endpoint (`f/scanner_eval/webhook_dispatcher` — see pre-flight step 7). The dispatcher
queries for suspended flow runs, matches on `image_tag`, and resumes the correct run
with the full Harbor payload.

---

## Triggering the Workflow

In the Windmill UI, navigate to the `scanner_runner` flow and provide:

| Parameter | Type | Valid values | Description |
|---|---|---|---|
| `llm_source` | string | `claude`, `gemini`, `copilot` | Which LLM generated the test cases |
| `scanner` | string | `trivy`, `clair`, `anchore`, `openscap` | Scanner under test |
| `run_seq` | integer | 1, 2, 3, … | Repeat run number for statistical averaging |
| `suite_base_path` | string | `/benchmark` | Root of the benchmark suite (NFS mount point) |

### Repeat Runs

To collect enough data for statistical averaging, run the workflow multiple times with the same `llm_source` and `scanner` but incrementing `run_seq`:

```
run_seq=1  →  first run
run_seq=2  →  second run
run_seq=3  →  third run
```

Each run generates a unique `run_id` (UUID). Results are keyed by `(run_id, cve_id, scanner, run_seq)` — the same `run_seq` can be safely re-submitted if a run fails partway through (duplicate rows are skipped).

---

## Results Schema

```sql
CREATE TABLE results (
    id                  SERIAL PRIMARY KEY,
    run_id              UUID        NOT NULL,
    run_seq             INT         NOT NULL,
    run_epoch           BIGINT      NOT NULL,
    scanner             TEXT        NOT NULL,
    llm_source          TEXT        NOT NULL,
    language            TEXT        NOT NULL,
    cve_id              TEXT        NOT NULL,
    base_image          TEXT        NOT NULL,
    is_baseline         BOOLEAN     NOT NULL DEFAULT FALSE,
    detected            BOOLEAN     NOT NULL,
    fp_count            INT         NOT NULL DEFAULT 0,
    push_epoch          BIGINT,
    scan_start_epoch    BIGINT,
    scan_end_epoch      BIGINT,
    scan_duration_s     NUMERIC(8,2) GENERATED ALWAYS AS (scan_end_epoch - scan_start_epoch) STORED,
    cpu_millicores_peak INT,
    cpu_millicores_avg  INT,
    memory_mib_peak     INT,
    memory_mib_avg      INT,
    notes               TEXT
);
```

---

## Grype (Anchore) Setup

Grype replaces Harbor's built-in scanner for the `anchore` test case. Instead of
polling the Harbor API (steps 4–6), `step2b_grype_scan` submits a Kubernetes Job
that runs Grype directly against the pushed image and writes results to PostgreSQL.

PG credentials are passed from the `postgresql_results` Windmill resource — no
separate K8s secret is needed.

### 1. Apply the Grype DB cache PVC

```bash
kubectl apply -f windmill/k8s/grype-db-pvc.yaml
```

### 2. Create the harbor-robot secret in the anchore namespace

`create_harbor_secrets.sh` already covers the anchore namespace. Only run the
Grype-specific script if that step was skipped:

```bash
bash windmill/create_grype_secrets.sh
```

### 3. Pre-populate the Grype vulnerability DB

```bash
kubectl apply -f windmill/k8s/grype-db-init-job.yaml
kubectl wait --for=condition=complete job/grype-db-init -n anchore --timeout=300s
```

Re-run whenever a fresh DB snapshot is needed.

### 4. Apply the updated RBAC

```bash
kubectl apply -f windmill/k8s/windmill-benchmark-rbac.yaml
```

This adds the `windmill-benchmark-grype` Role and RoleBinding in the anchore
namespace (ConfigMap create/update and secret read).

### 5. Deploy step2b to Windmill

In the Windmill UI, create a new script in the `scanner_eval` folder:

    f/scanner_eval/scanner_runner/step2b_grype_scan

Paste the contents of `workflows/scanner_runner/step2b_grype_scan.py`.

### 6. Update flow.py in Windmill

Replace the existing `scanner_runner` flow script with the updated `flow.py`.
The anchore scanner now branches at step 2b and skips steps 4–6.

---

## File Structure

```
windmill/
├── pyproject.toml
├── README.md
├── setup_windmill_resources.py
├── setup.env.example
├── .gitignore                   # excludes setup.env
├── create_harbor_secrets.sh     # harbor-robot secret for all scanner namespaces
├── create_grype_secrets.sh      # harbor-robot for anchore (if create_harbor_secrets.sh not run)
├── workflows/
│   ├── webhook_dispatcher.py    # standalone script — deploy to f/scanner_eval/webhook_dispatcher
│   └── scanner_runner/
│       ├── flow.py
│       ├── step1_enumerate.py
│       ├── step2_build_push.py
│       ├── step2b_grype_scan.py # anchore only — submits Grype Job, writes DB directly
│       ├── step3_await_webhook.py
│       ├── step4_collect_results.py
│       ├── step5_collect_metrics.py
│       └── step6_write_db.py
├── shared/
│   └── db_helpers.py
├── templates/
│   └── kaniko_job.yaml.j2       # reference template (step2 uses k8s Python client)
└── k8s/
    ├── benchmark-pv.yaml        # NFS PV for benchmark suite (ReadOnlyMany)
    ├── benchmark-pvc.yaml       # PVC in automation namespace
    ├── grype-db-pvc.yaml        # Grype vulnerability DB cache PVC (anchore namespace)
    ├── grype-db-init-job.yaml   # Job to pre-populate the Grype DB cache
    └── windmill-benchmark-rbac.yaml
```
