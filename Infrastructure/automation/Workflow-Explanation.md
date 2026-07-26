# Scanner Evaluation Workflow — Presentation Notes

A Windmill Workflow-as-Code flow that builds container images containing known CVEs, scans them with four different scanners, and records detection accuracy and resource cost to a shared PostgreSQL database — enabling a like-for-like comparison across scanners.

Source: `windmill/workflows/scanner_runner/` (orchestrated by `flow.py`).

---

## 1. The moving parts

| Component | Role |
|---|---|
| **Windmill** | Runs the flow itself (`flow.py`) and each step as a sub-job. Hosts Resources/Variables (credentials, URLs, paths) injected into steps. |
| **NFS share** | Read-only store of the benchmark suite — Dockerfiles + CSV manifests describing every test case. |
| **Kaniko (Kubernetes Job)** | Builds a container image from a test case's Dockerfile and pushes it to Harbor — no Docker daemon needed. |
| **4× Harbor instances** | One per scanner (`trivy`, `clair`, `anchore`, `openscap`), each in its own K8s namespace. Acts as the image registry for all four; for three of them it's *also* the scan engine. |
| **Grype (Kubernetes Job)** | Stands in as the scan engine for the `anchore` case only — Harbor's Anchore integration isn't used here. |
| **PostgreSQL (shared instance)** | One `results` table (+ a `detail` table) collects every test case's outcome, regardless of which scanner produced it. |

```mermaid
flowchart LR
    subgraph Storage
        NFS[("NFS share\nDockerfiles + CSVs")]
    end
    subgraph Windmill
        FLOW[scanner_runner flow]
    end
    subgraph K8s Cluster
        KANIKO[Kaniko build Job]
        H1[Harbor: trivy]
        H2[Harbor: clair]
        H3[Harbor: anchore]
        H4[Harbor: openscap]
        GRYPE[Grype scan Job]
    end
    PG[(PostgreSQL\nresults / detail)]

    FLOW -- "reads CSVs + Dockerfiles" --> NFS
    FLOW -- "creates Job, mounts NFS read-only" --> KANIKO
    KANIKO -- "build context from NFS" --> NFS
    KANIKO -- push image --> H1 & H2 & H3 & H4
    FLOW -- "poll scan report" --> H1 & H2 & H4
    FLOW -- "create Job" --> GRYPE
    GRYPE -- "pull image, scan" --> H3
    FLOW -- "INSERT one row per test case" --> PG
```

---

## 2. Process flow: from user input to database row

This is the narrative version of "what actually happens," tracing the two inputs a user provides all the way through to a written result.

1. **The user triggers the flow** and specifies four things: `llm_source` (`claude` / `gemini` / `copilot`), `scanner` (`trivy` / `clair` / `anchore` / `openscap`), `run_seq` (an integer, for repeat runs), and an optional freetext `notes` field.

2. **`llm_source` selects *where on the NFS share* the test manifests live.** Step 1 opens the folder `{suite_base_path}/{llm_source}/` — one folder per LLM — and walks every language subfolder inside it (e.g. `python/`, `go/`, `java/`; `cpp` is currently excluded).

3. **Each language folder holds one manifest CSV**, and Step 1 reads it line by line. Every line becomes one *test case*: a CVE ID, the base image it's built from, and the path to that test case's Dockerfile. This repeats for every language folder, producing one flat list of test cases covering every language for the chosen LLM. A single run identifier (`run_id`, a UUID) and timestamp are generated once, up front, and stamped onto every test case in that list — this is what ties every row this run will ever produce back together.

4. **`scanner` selects *where things get built and scanned* — it does not affect which test cases are selected.** It's stamped onto every test case alongside the run_id, and from Step 2 onward it drives three decisions: which Harbor instance/credentials to use, which Kubernetes namespace to build and scan in (the namespace is literally named after the scanner), and which code path to follow once the image is pushed (see Section 5).

5. **The flow then works through the test case list one at a time, in sequence** (not in parallel — one test case fully completes before the next starts). For each one:
   - **Build & push** — a Kaniko job builds the image from that test case's Dockerfile (read from the NFS share) and pushes it into the namespace/Harbor instance selected by `scanner`.
   - **Scan** — forks on `scanner`: Harbor's own built-in scanner for trivy/clair/openscap, or a dedicated Grype job for anchore.
   - **Record** — the fully-enriched test case (detection counts, severity breakdown, timing, CPU/memory) becomes one row in the shared `results` table, carrying `run_id`, `run_seq`, `scanner`, and `llm_source` so it can be filtered and grouped later.

6. **Once every test case in the list has been recorded, the flow ends** and returns the full set of per-test-case results for that `(llm_source, scanner, run_seq)` combination.

```mermaid
flowchart TD
    U["User triggers flow with:\nllm_source, scanner, run_seq, notes"] --> S1[Step 1 — Enumerate]

    S1 --> P1["llm_source selects NFS path:\n{suite_base_path}/{llm_source}/"]
    P1 --> P2["Walk every language subfolder\n(skip cpp)"]
    P2 --> P3["Read that language's manifest CSV\nline by line"]
    P3 --> P4["One test_case per line:\ncve_id, base_image, dockerfile_path, is_baseline"]
    P4 --> RUNID["Stamp shared run_id + run_epoch\nonto every test_case in the list"]
    RUNID --> LIST["Flat list of test_cases\n(all languages, this llm_source)"]

    LIST --> LOOP{"Next test_case\nin the list?"}
    LOOP -- yes --> NS["scanner selects:\nnamespace + Harbor instance"]
    NS --> BUILD["Build & push image\n(Kaniko, from NFS Dockerfile)"]
    BUILD --> BR{scanner == anchore?}
    BR -- yes --> GR[Grype Job scans the image]
    BR -- no --> HN[Harbor's built-in scanner,\npolled via API]
    GR --> REC["Write one row to PostgreSQL\n(run_id, run_seq, scanner, llm_source, ...)"]
    HN --> REC
    REC --> LOOP
    LOOP -- "list exhausted" --> DONE["Flow ends;\nreturns full results list"]
```

---

## 3. The NFS share, in detail

**Why it exists:** the benchmark suite (hundreds of test-case Dockerfiles, one per CVE/language/LLM combination) is too large and shared to bake into the workflow — it lives on a NAS, exported over NFS, and is mounted **read-only** everywhere it's needed.

**Layout on the share:**
```
<nfs-root>/
  claude/
    python/python-set.csv
    go/go-set.csv
    ...
  gemini/
    ...
  copilot/
    ...
```
Each CSV lists the test cases for that `(llm_source, language)` pair: CVE ID, base image, and a relative path to that test case's Dockerfile.

**It is mounted in two different ways, for two different reasons:**

1. **Into the Windmill worker itself**, via a `PersistentVolumeClaim` (`benchmark-suite-pvc`) bound to a `PersistentVolume` in the `automation` namespace (where Windmill runs). This is what lets **Step 1** simply open files under `/benchmark/...` to enumerate all test cases from the CSVs.
2. **Directly as a raw NFS volume mount inside each kaniko build Job**, using the NFS server address and export path (`suite_nfs_server` / `suite_nfs_path` — stored as Windmill Variables, not hardcoded). This is necessary because kaniko Jobs run in the *scanner's* namespace (`trivy`, `clair`, `anchore`, `openscap`) — a different namespace per scanner — and a PVC is namespace-scoped, so the `automation` namespace's PVC can't be reused there. Mounting the NFS export directly sidesteps that limitation and lets any namespace reach the same underlying share.

**Access mode:** `ReadOnlyMany` everywhere — the workflow never writes back to the suite; it only reads Dockerfiles and CSVs to build images.

---

## 4. PostgreSQL, in detail

**One shared instance, one connection resource:** every step that talks to the database (only Step 6) uses a single injected Windmill Resource, `f/scanner_eval/postgresql_results` (host/port/dbname/user/password). This is true **regardless of which scanner produced the result** — Trivy, Clair, Anchore, and OpenSCAP all funnel into the same write step and the same tables.

**Two tables:**
- **`results`** — one row per test case per run: `run_id`, `run_seq`, `scanner`, `llm_source`, `language`, `cve_id`, `is_baseline`, `detected_count`, severity breakdown (`vuln_critical/high/medium/low/negligible`), timing (`push_epoch`, `scan_start_epoch`, `scan_end_epoch`), resource cost (`cpu_millicores_peak/avg`, `memory_mib_peak/avg`), and `notes`.
- **`detail`** — one row per test case listing the actual CVE IDs found (`found`), for deeper drill-down than the aggregate counts in `results`.

**Why a shared `run_id`:** Step 1 generates one UUID for the entire run and stamps it onto every test case, so all rows from one invocation of the flow can be grouped together later.

**De-duplication:** before inserting, Step 6 checks for an existing row matching `(run_id, cve_id, scanner, run_seq)`. If found, the insert is skipped with a warning. This makes it safe to **re-run a failed `run_seq` from scratch** — rows already written won't be duplicated.

**Repeat runs for statistics:** the same `(llm_source, scanner)` pair is typically run multiple times with an incrementing `run_seq` (1, 2, 3…) to gather enough samples to average detection/timing/resource metrics reliably.

---

## 5. Overall step flow

```mermaid
flowchart TD
    A["Step 1 — Enumerate\nRead CSVs + Dockerfile paths from NFS,\nbuild test_case list under one run_id"] --> B["Step 2 — Build & Push\nKaniko Job: mounts NFS (build context),\npushes image to that scanner's Harbor"]
    B --> C{Scanner?}
    C -- "trivy / clair / openscap" --> D["Step 4 — Collect Results\nPoll Harbor's own scan report\nuntil ready or timeout"]
    D --> E["Step 5 — Collect Metrics\nSample the Harbor scanner pod's\nCPU/memory after the scan"]
    C -- "anchore" --> F["Step 2b — Grype Scan\nRun a Grype Job directly against\nthe pushed image; parse its own output\nand sample its own pod's metrics"]
    E --> G["Step 6 — Write to PostgreSQL\nINSERT into results (+ detail)"]
    F --> G
    D -. "timeout / error" .-> H["Step 6 (fallback)\ndetected_count = 0\nnotes = 'scan-timeout'"]
    G --> I[Next test case]
    H --> I
```

---

## 6. The key architectural difference: Harbor-native scanning vs. Grype-as-a-Job

Three of the four scanners share one code path; Anchore does not.

| | Trivy / Clair / OpenSCAP | Anchore |
|---|---|---|
| **Scan engine** | Harbor's built-in Trivy adapter, running inside each Harbor instance | Grype, launched by the workflow as its own Kubernetes Job |
| **Trigger** | Automatic — Harbor scans on push, no action needed from the workflow | Explicit — the workflow creates a dedicated Job after the image is pushed |
| **Getting results** | Poll Harbor's REST API for the report it already generated | Run the scan to completion and parse its output directly from the Job's pod logs |
| **Metrics timing** | Sampled *after* the scan, from Harbor's own scanner pod | Sampled *during* the scan, from the Grype Job's own pod |
| **Extra infrastructure** | None — comes for free with Harbor | A dedicated scan Job, a cached vulnerability database (kept warm via its own init job), and extra permissions to create Jobs/ConfigMaps |
| **Registry credentials needed by the workflow** | Read-only, just to poll the API | Full pull credentials — Grype fetches and inspects the image itself |
| **On failure/timeout** | Falls back gracefully — writes a "no result" row and moves on | Currently surfaces as a workflow-level error (no graceful fallback yet) |

**Why the difference exists:** Harbor ships with Trivy built in, so Trivy/Clair/OpenSCAP simply reuse that integration — three different Harbor instances, same underlying scan mechanism. Anchore's engine isn't wired into these Harbor instances, so the workflow substitutes Grype (a comparable open-source scanner) and runs it as a standalone step to keep Anchore's results structurally comparable to the other three.

---

## 7. Talking points for the presentation

1. **One benchmark suite, one source of truth** — a single NFS share holds every Dockerfile and test-case manifest; it's mounted read-only both into Windmill itself (to enumerate cases) and directly into each build Job (to actually build), because Kubernetes namespace boundaries prevent reusing a single PVC everywhere.
2. **One results store, one schema** — no matter which of the four scanners ran, or which LLM generated the Dockerfile, every outcome lands in the same two Postgres tables through the same write step, which is what makes cross-scanner comparison possible at all.
3. **Built-in de-duplication** — the `(run_id, cve_id, scanner, run_seq)` key means partial re-runs are safe, and multiple `run_seq` runs are how statistical averaging is achieved.
4. **One fork in the pipeline** — everything is identical until right after the image is pushed. From there, three scanners lean on Harbor's native scanning; Anchore is scanned by a purpose-built Grype job because Harbor's Anchore integration isn't part of this setup.
5. **A known gap** — the Harbor-native path degrades gracefully on timeout; the Grype path doesn't yet have the same safety net, worth calling out as a potential improvement.
