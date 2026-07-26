# Harbor Project Environments — Implementation Guide

Four Harbor container registry instances are deployed into the Kubernetes cluster, one per test
case (Clair, Trivy, Anchore, OpenSCAP), each in its own namespace. A shared `results` database
is provisioned alongside them for storing scan results.

All passwords are supplied via `secrets.auto.tfvars`. A single `terraform apply` creates
everything; `terraform destroy` removes everything.

---

## Prerequisites

| Tool | Minimum version | Notes |
|------|-----------------|-------|
| Terraform | 1.6.0 | `terraform -version` |
| kubectl | any | Configured with access to the cluster |
| Helm | 3.x | Used internally by Terraform; install for manual inspection |
| redis-cli / valkey-cli | any | Optional — for verifying Redis DB connectivity |

Ensure `~/.kube/config` points to the correct cluster before running Terraform.

> **Valkey prerequisite:** The Valkey server at `192.168.2.224` must be running and configured with
> the following settings before applying:
>
> | Setting | Required value | Notes |
> |---------|---------------|-------|
> | `databases` | `64` | Default is 16 — insufficient (Harbor uses 6 DBs × 4 instances = 24, starting at index 10) |
> | `bind` | `0.0.0.0` or all interfaces | Default — allows connections from cluster pods |
> | `protected-mode` | `no` | Must be disabled; with no auth configured, protected-mode blocks non-loopback connections |
>
> Verify connectivity with:
> ```bash
> redis-cli -h 192.168.2.224 ping
> ```

---

## File layout

```
project/
├── main.tf                          # Providers, all Harbor and results DB resources (flat)
├── variables.tf                     # Variable declarations
├── terraform.tfvars                 # Non-secret values (committed)
├── secrets.auto.tfvars              # All passwords — gitignored, never commit
├── .gitignore
└── IMPLEMENTATION.md                # This file
```

---

## Infrastructure

### PostgreSQL

All four Harbor instances and the results database share the PostgreSQL server at
`192.168.2.223:5432` (hostname `pgdb1.admin.example.com` — IP used directly to avoid DNS
resolution issues in the cluster). Terraform creates a dedicated database and user for each
instance using the `terraform` admin account. The `pg_admin_password` in `secrets.auto.tfvars`
must match this account's password.

All per-service passwords are supplied via `secrets.auto.tfvars` and are stable across applies.

### Valkey (Redis)

All four Harbor instances share a single Valkey server at `192.168.2.224:6379`, running without
authentication. Each instance is allocated 6 consecutive Redis database indices:

| Instance | Redis DBs |
|----------|-----------|
| clair | 10–15 |
| trivy | 16–21 |
| anchore | 22–27 |
| openscap | 28–33 |

The Valkey server must be configured with `databases 64` (the default of 16 is insufficient).
DBs 0–9 are free for other services; DBs 34–63 are available for future use.

### DNS

Before applying, DNS A records must exist for all four Harbor ingress hostnames, pointing to
the cluster load balancer IP `10.30.5.10`. Add these records in the IONOS DNS console:

| Hostname | Type | Value |
|----------|------|-------|
| `clair-harbor.example.com` | A | `10.30.5.10` |
| `trivy-harbor.example.com` | A | `10.30.5.10` |
| `anchore-harbor.example.com` | A | `10.30.5.10` |
| `openscap-harbor.example.com` | A | `10.30.5.10` |

The A records are required for traffic to reach the Traefik ingress controller. The TLS
certificates are issued automatically by cert-manager using the IONOS DNS-01 challenge
(cert-manager manages the required DNS TXT records itself via the IONOS API — no manual TXT
record creation is needed).

> **Lorenzo Doctrine deviation:** Creating DNS records via the IONOS console is manual
> configuration. The IONOS Cloud Terraform provider (`ionos-cloud/ionos-cloud`) supports DNS
> zone and record management and could be used to manage these records as code, keeping DNS
> changes auditable and repeatable alongside the rest of the infrastructure.

Verify each record resolves before applying:

```bash
dig +short clair-harbor.example.com
dig +short trivy-harbor.example.com
dig +short anchore-harbor.example.com
dig +short openscap-harbor.example.com
```

Each should return `10.30.5.10`.

---

## Deployment steps

### 1. Confirm `secrets.auto.tfvars`

Open `secrets.auto.tfvars` and confirm all values are present before applying:

- `pg_admin_password` — must match the `terraform` user password in `credentials.md`
- `*_db_password` — passwords for the Harbor DB users
- `*_admin_password` — Harbor UI admin passwords
- `results_app_db_password` — password for the `results_app` role
- `results_reader_db_password` — password for the `results_reader` role

### 2. Initialise Terraform

```bash
cd project/
terraform init
```

This downloads the Helm (`hashicorp/helm ~> 2.12`), Kubernetes (`hashicorp/kubernetes ~> 2.27`),
and PostgreSQL (`cyrilgdn/postgresql ~> 1.22`) providers.

### 3. Review the plan

```bash
terraform plan
```

Sensitive values (passwords) are redacted in the plan output. Expected resources:

**Per Harbor instance (×4):**
- 1 × `postgresql_role`
- 1 × `postgresql_database`
- 1 × `helm_release` (Harbor chart, ~15–20 Kubernetes resources each)
- 1 × `kubernetes_manifest` (Traefik `Middleware` for unlimited request body size)

**Results database (×1):**
- 1 × `postgresql_database`
- 2 × `postgresql_role` (`results_app`, `results_reader`)
- 2 × `postgresql_grant` (schema USAGE for each role)
- 3 × `postgresql_default_privileges` (table SELECT+INSERT, sequence USAGE, table SELECT)
- 1 × `postgresql_query` (results table DDL + indexes)
- 3 × `postgresql_grant` (SELECT+INSERT on results, SELECT on results, USAGE+SELECT on results_id_seq)

### 4. Apply

```bash
terraform apply
```

Type `yes` when prompted. The apply will take several minutes (Harbor pulls ~10 images per
instance; TLS certificates are provisioned by cert-manager via IONOS DNS challenge).

> **Note:** Terraform applies all four instances in parallel. If you prefer to deploy one at a
> time (e.g. to validate before continuing), use `-target`:
> ```bash
> terraform apply -target=helm_release.trivy_harbor
> ```

### 5. Verify deployment

Check pod status in each namespace:

```bash
kubectl get pods -n clair
kubectl get pods -n trivy
kubectl get pods -n anchore
kubectl get pods -n openscap
```

> **Resource naming:** The Helm release for each instance is named `{testcase}-harbor` (e.g.
> `clair-harbor`, `trivy-harbor`), so all Kubernetes resources are prefixed accordingly — e.g.
> `clair-harbor-core`, `clair-harbor-trivy`, `trivy-harbor-core`, `trivy-harbor-registry`.
> This makes multi-namespace listings unambiguous.

All pods should reach `Running` or `Completed` state. Check TLS certificate issuance:

```bash
kubectl get certificate -A
```

Certificates move through `False → True` as Let's Encrypt issues them (typically 1–3 minutes
via the IONOS DNS challenge).

---

## Accessing Harbor

Credentials are in `credentials-generated.txt`. The Harbor admin username is always `admin`.

| Test case | URL |
|-----------|-----|
| Clair | https://clair-harbor.example.com |
| Trivy | https://trivy-harbor.example.com |
| Anchore | https://anchore-harbor.example.com |
| OpenSCAP | https://openscap-harbor.example.com |

> The admin password is set from the Helm values on **first install only**. If Harbor has already
> been installed and the password needs to be reset, use the Harbor API or UI (System → Users).

---

## Pushing Docker images

Each Harbor instance is a fully functional OCI registry. To push an image:

```bash
# Log in (example for the Trivy instance — password from credentials-generated.txt)
docker login trivy-harbor.example.com -u admin

# Tag and push
docker tag myimage:latest trivy-harbor.example.com/library/myimage:latest
docker push trivy-harbor.example.com/library/myimage:latest
```

Replace `library` with the Harbor project name. A default `library` project is created on
first boot. Create additional projects via the Harbor UI or API.

> **Large images:** The Traefik ingress is configured with a `Middleware` that removes the
> request body size limit (`maxRequestBodyBytes: 0`), so pushing large images will not be
> rejected with `413 Request Entity Too Large`. This middleware lives in the instance namespace
> and is removed automatically on `terraform destroy`.

---

## Results database

The `results` database on `pgdb1` stores scan result rows written by the test harness.
Connection details and credentials are in `credentials-generated.txt`.

### Schema

```sql
CREATE TABLE results (
    id                  SERIAL PRIMARY KEY,
    run_id              UUID         NOT NULL,
    run_seq             INT          NOT NULL,
    run_epoch           BIGINT       NOT NULL,
    scanner             TEXT         NOT NULL,
    llm_source          TEXT         NOT NULL,
    language            TEXT         NOT NULL,
    cve_id              TEXT         NOT NULL,
    base_image          TEXT         NOT NULL,
    is_baseline         BOOLEAN      NOT NULL DEFAULT FALSE,
    detected_count      INT          NOT NULL DEFAULT 0,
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

Indexes: `idx_results_run` (run_id, run_seq), `idx_results_scanner` (scanner),
`idx_results_epoch` (run_epoch), `idx_results_llm` (llm_source).

### Roles

| Role | Privileges | Intended user |
|------|------------|---------------|
| `results_app` | SELECT, INSERT on `results`; USAGE on `results_id_seq` | Test harness writing scan results |
| `results_reader` | SELECT on `results` | Reporting / analysis tools |

### Verifying the database

```bash
# Connect as the admin user and confirm objects exist
psql "host=192.168.2.223 port=5432 dbname=results user=terraform sslmode=disable"

\du results* -- should show results_app and results_reader roles
\dt          -- shows the results table once the test harness has run its first migration
\di          -- shows indexes once the table exists
```

> **Note:** Terraform provisions the database, roles, table, indexes, and privilege grants.
> The `results` table and its indexes are created by the `postgresql_query.results_table`
> resource. Direct `postgresql_grant` resources apply SELECT+INSERT, SELECT, and USAGE+SELECT
> on the table and sequence; `postgresql_default_privileges` resources additionally cover any
> future tables created in the schema by the admin user.

---

## Scanner integration notes

All four Harbor instances have **Trivy** enabled as the active vulnerability scanner. This is
Harbor 2.14's built-in default scanner and requires no additional configuration.

### Trivy (namespace: `trivy`)

Trivy is fully integrated and active. Vulnerability scanning runs automatically on image push
(if configured) or on demand via **Interrogation Services** in the Harbor UI.

To trigger a scan manually:
1. Log into `https://trivy-harbor.example.com`
2. Navigate to a project → Repository → select an artifact
3. Click **Scan**

### Clair (namespace: `clair`)

**Clair was removed as a bundled Harbor scanner in Harbor 2.6** and is no longer available as a
built-in option in Harbor 2.14. The `clair` namespace therefore runs **Trivy** as its active
scanner.

To test Clair scanning specifically, you would need to:

1. Deploy Clair v4 as a separate workload (e.g. using the `quay.io/projectquay/clair` image)
   with its own PostgreSQL database.
2. Register it in Harbor as an additional scanner:
   - Harbor UI → Administration → Interrogation Services → + New Scanner
   - Provide the Clair v4 adapter endpoint URL
3. Set Clair as the default scanner for the project under test.

Clair v4 configuration and deployment are outside the scope of this Terraform configuration.

> **Lorenzo Doctrine deviation:** Steps 2 and 3 above involve manual configuration through
> the Harbor UI. The `goharbor/harbor` Terraform provider supports scanner registration via
> the `harbor_interrogation_services` resource, which would allow these steps to be managed
> as code.

### Anchore (namespace: `anchore`)

Anchore is an external scanner; it requires a running Anchore Enterprise or Anchore Engine
instance and its Harbor adapter
([anchore/harbor-adapter-anchore](https://github.com/anchore/harbor-adapter-anchore)).

The `anchore` namespace currently runs **Trivy** as its active scanner.

To integrate Anchore:

1. Deploy Anchore Engine (available as a Helm chart from `https://charts.anchore.io`).
2. Deploy the Anchore Harbor adapter, pointing it at your Anchore Engine API endpoint.
3. Register the adapter in Harbor:
   - Harbor UI → Administration → Interrogation Services → + New Scanner
   - URL: the Anchore adapter service URL
4. Set Anchore as the default scanner for the project under test.

> **Lorenzo Doctrine deviation:** Steps 3 and 4 above involve manual configuration through
> the Harbor UI. Steps 1 and 2 can be handled with Terraform (Helm provider). Scanner
> registration (steps 3–4) can be managed as code using the `goharbor/harbor` Terraform
> provider's `harbor_interrogation_services` resource.

### OpenSCAP (namespace: `openscap`)

OpenSCAP is an OS/system compliance scanning framework (SCAP content, OVAL, XCCDF). It is
**not compatible with Harbor's scanner adapter API**, which expects a container image
vulnerability scanner (CVE-based). The `openscap` namespace uses **Trivy** for container
vulnerability scanning.

OpenSCAP can be used alongside Harbor for container compliance checking via:

```bash
# Extract a container filesystem and run OpenSCAP against it
docker export $(docker create myimage:latest) | tar -C /tmp/rootfs -xf -
oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_standard \
  --results /tmp/results.xml /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
```

This is a manual post-pull workflow and does not integrate directly with Harbor.

---

## Prometheus metrics

Metrics are enabled on all four Harbor instances. The metrics exporter runs on port `8001`
within each namespace. If you have a Prometheus instance in the `monitoring` namespace with
cluster-wide scraping, it will discover Harbor pods automatically via standard annotations.

To verify metrics are being exposed (example for the Trivy instance):

```bash
kubectl port-forward -n trivy svc/trivy-harbor-exporter 8001:8001
curl http://localhost:8001/metrics
```

---

## Teardown

To remove all four Harbor environments, their databases, and the results database:

```bash
terraform destroy
```

> **Note:** PVCs are created with `resourcePolicy: keep` in the Harbor chart, meaning Helm
> will not delete them on uninstall. After `terraform destroy`, remove any remaining PVCs
> manually if you want to reclaim the storage:
>
> ```bash
> kubectl delete pvc -n clair --all
> kubectl delete pvc -n trivy --all
> kubectl delete pvc -n anchore --all
> kubectl delete pvc -n openscap --all
> ```

> **Note:** `terraform destroy` does not delete the Kubernetes namespaces (Helm does not
> remove namespaces on uninstall). After reclaiming PVCs, delete the namespaces manually:
>
> ```bash
> kubectl delete namespace clair
> kubectl delete namespace trivy
> kubectl delete namespace anchore
> kubectl delete namespace openscap
> ```

> **Lorenzo Doctrine deviation:** PVC deletion and namespace cleanup above are manual
> `kubectl` operations. These arise because the Harbor Helm chart sets `resourcePolicy: keep`
> and Helm does not remove namespaces on uninstall. Both could be automated using a Terraform
> `null_resource` with `local-exec` provisioners triggered on destroy, keeping the full
> lifecycle under IaC control.

After teardown, remove the four DNS A records from the IONOS DNS console.

> **Lorenzo Doctrine deviation:** DNS record removal via the IONOS console is a manual step.
> If the DNS records were originally created with the IONOS Cloud Terraform provider (see the
> DNS section above), `terraform destroy` would remove them automatically with no manual
> intervention required.

---

## Terraform state

The Terraform state file (`terraform.tfstate`) is **not committed** (see `.gitignore`). It
contains sensitive values (passwords passed in from `secrets.auto.tfvars`). Options for
managing state:

- **Local** (current): state is stored in `project/terraform.tfstate` on the machine where
  `terraform apply` is run. Back it up manually.
- **Remote** (recommended for shared environments): configure an S3-compatible backend or
  Terraform Cloud and add a `backend` block to `main.tf`.
