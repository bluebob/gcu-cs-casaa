# Dissertation Project State Summary
## Containerised Application Security Assessment Automation
## Robert Cross — BSc (Hons) Cyber Security, Glasgow Caledonian University
## Generated: 2026-05-20

---

## Project Overview

**Research question:** Which open-source container vulnerability scanner provides the best balance of detection effectiveness and resource efficiency? Are there best-practice recommendations for deployment in SOHO, homelab, and commercial settings?

**Secondary research question:** Can LLMs generate a validated container vulnerability scanner test suite?

**Supervisor:** Dr. Omair Uthmani

---

## Scanner Scope (Final)

| Scanner | Status | Notes |
|---|---|---|
| Trivy | Active — primary scanner | Built into Harbor natively |
| Grype (Anchore) | Active — in deployment | Anchore Engine deprecated 2023; Grype is open-source successor |
| Clair | Excluded | Declining release cadence (6→3→1 releases 2023→2024→2025); removed as Harbor built-in from v2.1; complex external deployment |
| OpenSCAP | Excluded | No Harbor support; requires significant additional infrastructure |

**Academic justification for Clair exclusion:** Declining maintainer investment evidenced by release cadence, combined with Harbor deprecation and deployment complexity. Trivy and Grype represent current state of open-source container scanning practice.

**Anchore/Grype note:** Referred to as "Anchore (Grype)" throughout for continuity with literature. Anchore Enterprise (commercial) uses a Harbor Scanner Adapter; Grype runs as a standalone scanner via Kubernetes Job.

---

## Infrastructure Stack (All Live)

### Proxmox Cluster
- 3-node AMD 9955HX, enterprise Micron NVMe, ~4TB free Ceph storage
- Dedicated 10GbE Ceph sync network, Ubiquiti networking with DHCP reservations

### Kubernetes (RKE2)
- Multi-node RKE2 cluster across Proxmox
- Namespaces: `trivy`, `clair`, `anchore`, `openscap`, `automation`
- StorageClass: `csi-rbd-sc` (Ceph RBD, default)

### Harbor Registries
- `trivy-harbor.example.com` — trivy namespace, benchmark project
- `clair-harbor.example.com` — clair namespace
- `anchore-harbor.example.com` — anchore namespace
- `openscap-harbor.example.com` — openscap namespace
- Robot account: `robot$benchmark+runner` in each
- Daily GC scheduled on all instances (freed 7.64GiB in one run)
- Harbor core memory limit: 1Gi (patched from 512Mi default)
- Harbor core liveness probe: timeoutSeconds=10, failureThreshold=5, periodSeconds=30 (patched from aggressive 1/2/10 defaults)

### Windmill (v1.704.1)
- Deployed in `automation` namespace via Helm
- Workspace: `scanner-eval`
- URL: `windmill.example.com`
- 3 default workers + 1 native worker
- ServiceAccount: `windmill-benchmark` (ClusterRole + anchore namespace Role)
- NFS benchmark suite mounted at `/benchmark` in worker pods
- **CRITICAL:** `workerGroups` must be nested under `windmill:` in values.yaml — if at top level, serviceAccountName and volumes are lost on upgrade

### PostgreSQL
- Host: `pgdb1.admin.example.com`, database: `results`
- Roles: `results_app` (SELECT/INSERT), `results_reader` (SELECT only)

### NFS (Benchmark Suite)
- Asustor NAS at `10.2.2.22`, `/volume1/project`
- Mounted as `benchmark-suite-pvc` (ReadOnlyMany) in `automation` namespace
- PV/PVC: `benchmark-suite-pv` / `benchmark-suite-pvc`

### Supporting VMs
- Ollama LLM VM: Debian 13, 8 vCPU, 64GB RAM — Qwen3-Coder Q4_K_M
- Qdrant VM: Debian 13, 2 vCPU, 6GB RAM, co-located with Ollama
- Claude Code VM: Debian 12, username rcr08, Syncthing to Mac at `~/Claude/`

---

## Results Database Schema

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
    detected_count      INT         NOT NULL DEFAULT 0,
    push_epoch          BIGINT,
    scan_start_epoch    BIGINT,
    scan_end_epoch      BIGINT,
    scan_duration_s     NUMERIC(8,2) GENERATED ALWAYS AS (scan_end_epoch - scan_start_epoch) STORED,
    cpu_millicores_peak INT,
    cpu_millicores_avg  INT,
    memory_mib_peak     INT,
    memory_mib_avg      INT,
    vuln_critical       INT         NOT NULL DEFAULT 0,
    vuln_high           INT         NOT NULL DEFAULT 0,
    vuln_medium         INT         NOT NULL DEFAULT 0,
    vuln_low            INT         NOT NULL DEFAULT 0,
    vuln_negligible     INT         NOT NULL DEFAULT 0,
    notes               TEXT
);

GRANT SELECT, INSERT ON results TO results_app;
GRANT SELECT ON results TO results_reader;
GRANT USAGE, SELECT ON SEQUENCE results_id_seq TO results_app;
```

**Key design decisions:**
- `detected_count` = total CVEs reported (raw count); baseline subtraction done at analysis time
- `notes='DEBUG'` for test runs; empty string for production runs
- `notes='scan-timeout'` written automatically by flow.py on timeout
- Severity columns added 2026-05-18; all previous runs pre-date these

---

## Benchmark Suite

### Claude Suite (`/volume1/project/claude/`)
- Languages: Python, Go, Java, JavaScript (C++ excluded — build toolchain fragility)
- 55 active test cases + baselines
- Validation script: `benchmark-suite/validate_suite.py`
- Build validation: `benchmark-suite/build-claude-builds.sh`
- Base images: Alpine throughout (Go, JavaScript, Python); eclipse-temurin Alpine for Java

### Gemini Suite (`/volume1/project/gemini/`)
- Languages: Python, Go, Java, JavaScript (C++ excluded)
- 69 active cases
- Significant remediation required before use (see findings below)

### Benchmark Suite Issues — Gemini (Key Finding)
Full details in `gemini_benchmark_issues.md`. Summary:

1. **Systematic full Debian base images** — all Go images used full Debian (6,000+ CVEs per image). Fixed: Alpine variants.
2. **BuildKit syntax incompatible with kaniko** — 7 Java Dockerfiles used `--mount=type=cache`. Fixed: removed.
3. **JRE images where JDK required** — Maven build tools unavailable. Fixed: eclipse-temurin JDK Alpine.
4. **Patched versions used instead of vulnerable versions** — test cases wouldn't trigger CVE detection.
5. **Docker Hub rate limiting** — more distinct base images = more pulls per run. Fixed: authenticated pulls.
6. **Harbor storage exhaustion** — more images consumed more Harbor storage. Fixed: daily GC.
7. **Java scan timeouts** — JDK Alpine images larger; Trivy takes >300s. Fix: increase `_POLL_TIMEOUT_S` to 600.
8. **Poor detection signal** — CVE cases not materially higher than baselines for Go/Python.

**Academic finding:** Under identical specification and validation process, Claude produced a significantly better benchmark suite than Gemini. The only variable was the LLM — attributable to code generation quality differences.

**Gemini evaluation scope:** Single Trivy debug run only. Three-run matrix not pursued due to poor signal quality and time constraints. Data retained as dissertation appendix.

---

## Windmill Workflow

### Scripts (all at `f/scanner_eval/scanner_runner/`)

| Script | Status | Notes |
|---|---|---|
| flow.py | Deployed | WAC Python; anchore branch exits after step2b |
| step1_enumerate.py | Deployed | Reads CSV, returns test case list |
| step2_build_push.py | Deployed | kaniko job; 404 handling; succeeded-before-failed check |
| step2b_grype_scan.py | Deployed | Grype K8s Job; writes directly to PostgreSQL |
| step4_collect_results.py | Deployed | Harbor API polling; 600s timeout; severity counts |
| step5_collect_metrics.py | Deployed | CPU/memory sampling |
| step6_write_db.py | Deployed | INSERT to PostgreSQL |

### Key Architectural Decisions
- WAC (Workflow-as-Code) Python — not native Windmill flow
- Harbor webhook/suspend mechanism abandoned — replaced with Harbor API polling
- `scanner=anchore` uses Grype Kubernetes Job (step2b) writing directly to PostgreSQL; skips steps 4-6
- All Windmill variables/resources fetched explicitly in flow.py (auto-injection doesn't work in WAC sub-jobs)
- Requires 3 default workers — flow occupies one, sub-jobs need the others

### Windmill Resources (`f/scanner_eval/`)
- `postgresql_results` (postgresql resource)
- `harbor_{trivy,clair,anchore,openscap}_auth` (basic_http_auth ×4)
- Variables: `harbor_{trivy,clair,anchore,openscap}_url`, `suite_nfs_server`, `suite_nfs_path`, `ollama_url`, `windmill_base_url`

### Known Issues Fixed
- `_wait_for_job` checks `succeeded` before `failed` — kaniko retries create `failed=1, succeeded=1` state
- 404 handling in `_wait_for_job` — job deleted mid-poll treated as success
- `workerGroups` nesting in values.yaml — must be under `windmill:` key
- 3 worker replicas required — single worker causes job starvation

---

## Grype Infrastructure

### Custom Docker Image
- `bluebobx/grype-scanner:0.112.0` — Alpine 3.21 + Grype v0.112.0 + Python + psycopg2
- Published to Docker Hub
- Dockerfile at `windmill/docker/grype-scanner/Dockerfile`
- Note: DHI hardened image (dhi.io/grype) considered but Alpine-from-scratch chosen for control

### Kubernetes Resources
- PVC: `grype-db-cache` (2Gi, csi-rbd-sc, RWO) in `anchore` namespace ✅ Applied
- Init job: `grype-db-init` — pre-populates DB cache ✅ Completed successfully
- RBAC: `windmill-benchmark-grype` Role/RoleBinding in `anchore` namespace ✅ Applied
- ConfigMap: `grype-scan-script` — embedded Python scan script (created/updated by step2b)

### Grype Scan Architecture
1. step2 builds and pushes image to `anchore-harbor.example.com`
2. step2b submits a Kubernetes Job in `anchore` namespace
3. Job runs `bluebobx/grype-scanner:0.112.0`, executes `scan.py` from ConfigMap
4. scan.py runs Grype against the Harbor registry image, parses JSON output, writes to PostgreSQL
5. Steps 4-6 skipped for anchore scanner

### Grype Environment Variables
- `GRYPE_DB_CACHE_DIR=/grype-db` (mounted from grype-db-cache PVC, ReadOnly)
- `GRYPE_REGISTRY_AUTH_AUTHORITY`, `_USERNAME`, `_PASSWORD` from harbor_anchore_auth
- `GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true`
- `PG_*` credentials from postgresql_results Windmill resource

---

## Experimental Runs Status

### Claude / Trivy

| Run | Status | Notes |
|---|---|---|
| run_seq=1 | ✅ Complete | 55 cases, severity data collected |
| run_seq=2 | ✅ Complete | |
| run_seq=3 | ✅ Complete | Multiple failures before getting through; fixed job status check |

### Claude / Anchore (Grype)
- Infrastructure deployed ✅
- step2b deployed to Windmill ✅
- **PENDING:** First test run (DEBUG)

### Gemini / Trivy
- 1 debug run completed (poor signal quality documented)
- No further runs planned

---

## Operational Scripts

| Script | Purpose |
|---|---|
| `windmill/tidy-k8s.sh` | Clean up failed/succeeded pods and jobs across scanner namespaces |
| `windmill/create_harbor_secrets.sh` | Create harbor-robot docker-registry secrets in all scanner namespaces |
| `windmill/create_dockerhub_secrets.sh` | Create dockerhub-creds secrets (authenticated pulls to avoid rate limits) |
| `windmill/create_grype_secrets.sh` | Create grype-related secrets in anchore namespace |
| `benchmark-suite/sync_benchmark_suite.sh` | rsync both suites to NAS |
| `benchmark-suite/build-claude-builds.sh` | Build validation for Claude suite |
| `benchmark-suite/build-gemini-builds.sh` | Build validation for Gemini suite |
| `benchmark-suite/validate_suite.py` | CSV and Dockerfile validation |

---

## Key Lessons Learned

- Harbor core liveness probe defaults (1s timeout, 2 failures) are too aggressive — patch to 10s/5/30s
- Harbor core memory default (512Mi) insufficient under load — patch to 1Gi
- Windmill `workerGroups` must be under `windmill:` in values.yaml or settings lost on upgrade
- Windmill WAC flows need 3+ workers — 1 worker causes job starvation
- kaniko `failed` count includes retry attempts — check `succeeded` before `failed`
- Docker Hub rate limit hits at ~100 unauthenticated pulls/6h — use authenticated pulls
- Harbor storage needs daily GC — can fill quickly with many distinct image tags
- `tidy-k8s.sh` must not delete recently-completed jobs while a workflow is still polling them
- Grype DB cache must be pre-populated before scan jobs run (grype-db-init job)
- Windmill step2b requires `# requirements:` comment at top — embedded Python in strings confuses import parser

---

## Immediate Next Steps

1. **Run first Grype DEBUG test** — `scanner=anchore`, `llm_source=claude`, `run_seq=1`, `notes=DEBUG`
2. **Verify DB rows populated** — check severity columns from Grype output
3. **Schedule 3 Claude/Anchore production runs** once DEBUG confirms working
4. **Analysis and visualisation** — Grafana or Matplotlib
5. **Deployment guidance documentation** — SOHO, homelab, commercial
6. **Email Dr. Uthmani** — confirm Clair/Anchore scope changes before final submission

---

## File Locations

| Location | Contents |
|---|---|
| `~/Documents/Claude/automation/windmill/` | Main workflow codebase |
| `~/Documents/Claude/automation/windmill/values.yaml` | Helm values (workerGroups under windmill:) |
| `~/Documents/Claude/automation/windmill/k8s/` | Kubernetes manifests |
| `~/Documents/Claude/automation/windmill/workflows/scanner_runner/` | Step scripts |
| `~/Documents/Claude/benchmark-suite/claude/` | Claude benchmark suite |
| `~/Documents/Gemini/Degree/benchmark-suite/gemini/` | Gemini benchmark suite |
| `~/Documents/Claude/automation/windmill/docker/grype-scanner/Dockerfile` | Grype custom image |
| `/volume1/project/claude/` | Claude suite on NAS |
| `/volume1/project/gemini/` | Gemini suite on NAS |
