# Windmill

Deploys [Windmill](https://windmill.dev) via the official Helm chart into the `windmill` namespace, using an external PostgreSQL backend.

## Files

| File | Purpose | Commit? |
|------|---------|---------|
| `values.yaml` | Helm chart configuration | Yes |
| `windmill-secret.yaml` | Kubernetes Secret containing the DB URL | **No** |

Add `windmill/windmill-secret.yaml` to `.gitignore`.

## Prerequisites

The `windmill` database, user, and roles must already exist on `pgdb1.admin.example.com`. Run all of the following using the admin credentials in `credentials.md`:

```sql
-- Create roles first (Windmill uses these internally via SET ROLE)
CREATE ROLE windmill_admin;
CREATE ROLE windmill_user;

-- Create the app user and database
CREATE USER windmill_dbuser WITH PASSWORD '...';
CREATE DATABASE windmill OWNER windmill_dbuser;

-- Grant role membership to the app user
GRANT windmill_admin TO windmill_dbuser;
GRANT windmill_user TO windmill_dbuser;

-- Connect to the windmill database before running the remaining grants
\c windmill

-- Schema access for all three principals
GRANT USAGE ON SCHEMA public TO windmill_dbuser;
GRANT USAGE ON SCHEMA public TO windmill_admin;
GRANT USAGE ON SCHEMA public TO windmill_user;

-- Table and sequence access for the roles Windmill switches to at runtime
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO windmill_admin;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO windmill_user;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO windmill_admin;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO windmill_user;

-- Ensure future tables/sequences created by migrations are also covered
ALTER DEFAULT PRIVILEGES FOR ROLE windmill_dbuser IN SCHEMA public
  GRANT ALL ON TABLES TO windmill_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE windmill_dbuser IN SCHEMA public
  GRANT ALL ON TABLES TO windmill_user;
ALTER DEFAULT PRIVILEGES FOR ROLE windmill_dbuser IN SCHEMA public
  GRANT ALL ON SEQUENCES TO windmill_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE windmill_dbuser IN SCHEMA public
  GRANT ALL ON SEQUENCES TO windmill_user;
```

> **Note:** The `windmill_admin` and `windmill_user` grants are required because Windmill switches to these roles internally at runtime. Granting only to `windmill_dbuser` is not sufficient and will result in `permission denied for table workspace` errors when creating workspaces.

## Deploying

### First time

```bash
# 1. Add the Helm repo
helm repo add windmill https://windmill-labs.github.io/windmill-helm-charts/
helm repo update

# 2. Create the namespace and apply the DB secret
kubectl apply -f windmill/windmill-secret.yaml

# 3. Install the chart
helm install windmill windmill/windmill \
  --namespace automation \
  --values windmill/values.yaml
```

### Upgrading

All configuration (including worker group volumes and service accounts) is in `values.yaml` and survives upgrades automatically.

```bash
helm repo update
helm upgrade windmill windmill/windmill \
  --namespace automation \
  --values windmill/values.yaml
```

after upgrading, run this check:
```bash
kubectl get deployment windmill-workers-default -n automation \
  -o jsonpath='{.spec.template.spec.serviceAccountName}'

kubectl get deployment windmill-workers-default -n automation \
  -o jsonpath='{.spec.template.spec.volumes}'
```

### Uninstalling

```bash
helm uninstall windmill --namespace automation
kubectl delete -f windmill/windmill-secret.yaml
```

## Configuration notes

- Worker replicas are set to 1 each (default and native groups) — increase in `values.yaml` if you need more throughput.
- The DB connection uses `sslmode=disable` as the PostgreSQL host is internal. Change the URL in `windmill-secret.yaml` if SSL is required.
- The bundled demo PostgreSQL is disabled; all state lives in the external DB.
