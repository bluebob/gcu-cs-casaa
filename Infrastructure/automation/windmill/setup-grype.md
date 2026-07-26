Create the Grype scanning workflow for the scanner_runner. This adds 
Grype (Anchore) support to the existing Windmill workflow when 
scanner='anchore'.

## 1. Kubernetes manifests — windmill/k8s/

Create grype-db-pvc.yaml:
  - PVC named 'grype-db-cache' in 'anchore' namespace
  - storageClassName: csi-rbd-sc
  - accessModes: ReadWriteOnce
  - storage: 2Gi

Create grype-db-init-job.yaml:
  - Job named 'grype-db-init' in 'anchore' namespace
  - Uses image: bluebobx/grype-scanner:0.112.0
  - Overrides entrypoint to run: grype db update
  - Sets GRYPE_DB_CACHE_DIR=/grype-db
  - Mounts grype-db-cache PVC at /grype-db (ReadWrite)
  - Sets GRYPE_DB_UPDATE_URL=https://grype.anchore.io/databases
  - runAsUser: 65534 (nobody)
  - ttlSecondsAfterFinished: 300

## 2. windmill/workflows/scanner_runner/step2b_grype_scan.py

New step that submits a Kubernetes Job to run Grype against an image 
already pushed to anchore-harbor. The Job:

- Uses image: bluebobx/grype-scanner:0.112.0
- Overrides entrypoint to run a Python script (passed via ConfigMap)
  that:
  1. Runs grype as a subprocess:
     grype registry:{harbor_host}/benchmark/{image_tag}
     --output json
     --add-cpes-if-none
     with env vars for registry auth and DB cache
  2. Parses the JSON output
  3. Counts matches by severity (Critical/High/Medium/Low/Negligible)
  4. Writes result directly to PostgreSQL results table using psycopg2
  5. Exits 0 on success, 1 on failure

Environment variables for the Job:
  - GRYPE_DB_CACHE_DIR=/grype-db
  - GRYPE_REGISTRY_AUTH_AUTHORITY={harbor_host}
  - GRYPE_REGISTRY_AUTH_USERNAME from harbor-robot secret
  - GRYPE_REGISTRY_AUTH_PASSWORD from harbor-robot secret
  - GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true
  - PG_HOST, PG_PORT, PG_DATABASE, PG_USER, PG_PASSWORD, PG_SSLMODE
    from grype-pg-creds secret in anchore namespace

Volumes:
  - grype-db-cache PVC mounted at /grype-db (ReadOnly)

The Python scan script should be stored in a ConfigMap named 
'grype-scan-script' in the anchore namespace. step2b should create 
or update this ConfigMap before submitting the Job, so the script 
is always in sync with the code.

Job spec:
  - ttlSecondsAfterFinished: 300
  - backoffLimit: 2
  - activeDeadlineSeconds: 600
  - Use the same direct Kubernetes client configuration as 
    step2_build_push.py (no load_incluster_config, explicit 
    token and CA cert from service account files)

Inputs to step2b_grype_scan.py:
  - test_case (dict): enriched test case from step2_build_push,
    must contain run_id, run_seq, run_epoch, llm_source, scanner,
    language, cve_id, base_image, is_baseline, push_epoch, 
    image_tag, notes
  - harbor_anchore_url (str)
  - harbor_anchore_auth (dict)
  - postgresql_results (dict)

Outputs:
  dict: confirmation with run_id, cve_id, scanner, inserted (bool)

## 3. flow.py updates

In _run_test_case(), add a branch:

  if test_case['scanner'] == 'anchore':
      # Step 2: build and push to anchore-harbor (existing step2)
      test_case = wmill.run_script_by_path(step2_build_push, ...)
      # Step 2b: submit grype scan job which writes results to DB
      result = wmill.run_script_by_path(step2b_grype_scan, ...)
      # Skip steps 4, 5, 6 — step2b handles DB write directly
      return result
  else:
      # existing Trivy path unchanged

## 4. create_grype_secrets.sh — windmill/

Create a new shell script that reads PostgreSQL credentials from 
setup.env using the same _get_env() pattern as create_harbor_secrets.sh
and creates two secrets in the anchore namespace:

Secret 1: grype-pg-creds (generic secret)
  - host from PG_HOST
  - port from PG_PORT (default 5432 if not set)
  - database from PG_DATABASE
  - user from PG_USER
  - password from PG_PASSWORD
  - sslmode from PG_SSLMODE

Secret 2: harbor-robot (docker-registry secret, same as other 
  scanner namespaces but for anchore namespace — check if already 
  exists before creating, it may have been created by 
  create_harbor_secrets.sh already)

Use --dry-run=client -o yaml | kubectl apply -f - for idempotency.
Make the script executable.

## 5. windmill/README.md updates

Add a new section "Grype (Anchore) Setup" documenting:
  1. Apply grype-db-pvc.yaml
  2. Run create_grype_secrets.sh
  3. Apply and run grype-db-init-job.yaml to pre-populate DB cache
  4. Deploy step2b_grype_scan.py to Windmill as 
     f/scanner_eval/scanner_runner/step2b_grype_scan
  5. Update flow.py in Windmill

## 6. windmill/k8s/ RBAC update

Update windmill-benchmark-rbac.yaml to add permissions for the 
windmill-benchmark ServiceAccount to:
  - Create and manage ConfigMaps in the anchore namespace
  - Create and manage Jobs in the anchore namespace
  - Read secrets in the anchore namespace (for harbor-robot)

These are needed by step2b running in the Windmill worker pod.

Update "Last changed" at the top of all new and modified files 
with current date and time.
