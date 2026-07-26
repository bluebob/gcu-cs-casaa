terraform {
  required_version = ">= 1.6.0"

  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.12"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
    postgresql = {
      source  = "cyrilgdn/postgresql"
      version = "~> 1.22"
    }
  }
}

# ---------------------------------------------------------------------------
# Provider configuration
# ---------------------------------------------------------------------------

provider "helm" {
  kubernetes {
    config_path = "~/.kube/config"
  }
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}

# The postgresql provider connects as the admin user to create DB roles/databases.
# The 'terraform' user must have CREATEDB and CREATEROLE privileges on pgdb1.
provider "postgresql" {
  host            = var.pg_host
  port            = var.pg_port
  username        = var.pg_admin_user
  password        = var.pg_admin_password
  sslmode         = "disable"
  connect_timeout = 15
  superuser       = false
}

# ---------------------------------------------------------------------------
# Local values — shared Helm structure fragments
# ---------------------------------------------------------------------------

locals {
  harbor_persistence = {
    enabled        = true
    resourcePolicy = "keep"
    persistentVolumeClaim = {
      registry = {
        storageClass = "csi-rbd-sc"
        accessMode   = "ReadWriteOnce"
        size         = "50Gi"
      }
      jobservice = {
        jobLog = {
          storageClass = "csi-rbd-sc"
          accessMode   = "ReadWriteOnce"
          size         = "1Gi"
        }
      }
      trivy = {
        storageClass = "csi-rbd-sc"
        accessMode   = "ReadWriteOnce"
        size         = "5Gi"
      }
    }
  }

  harbor_trivy_config = {
    enabled = true
    resources = {
      requests = { cpu = "100m", memory = "128Mi" }
      limits   = { cpu = "500m", memory = "512Mi" }
    }
  }

  harbor_metrics = {
    enabled = true
    core        = { path = "/metrics", port = 8001 }
    registry    = { path = "/metrics", port = 8001 }
    jobservice  = { path = "/metrics", port = 8001 }
    exporter    = { path = "/metrics", port = 8001 }
  }

  harbor_resources = {
    core = {
      resources = {
        requests = { memory = "256Mi", cpu = "100m" }
        limits   = { memory = "512Mi", cpu = "500m" }
      }
    }
    jobservice = {
      resources = {
        requests = { memory = "128Mi", cpu = "100m" }
        limits   = { memory = "256Mi", cpu = "500m" }
      }
    }
    registry = {
      resources = {
        requests = { memory = "128Mi", cpu = "100m" }
        limits   = { memory = "256Mi", cpu = "500m" }
      }
    }
    portal = {
      resources = {
        requests = { memory = "64Mi", cpu = "50m" }
        limits   = { memory = "128Mi", cpu = "200m" }
      }
    }
    exporter = {
      resources = {
        requests = { memory = "64Mi", cpu = "50m" }
        limits   = { memory = "128Mi", cpu = "200m" }
      }
    }
  }
}

# ---------------------------------------------------------------------------
# clair
# ---------------------------------------------------------------------------

resource "postgresql_role" "clair_harbor_user" {
  name     = "clair_harbor_user"
  login    = true
  password = var.clair_db_password
}

resource "postgresql_database" "clair_harbor_db" {
  name  = "clair_harbor"
  owner = postgresql_role.clair_harbor_user.name
}

resource "helm_release" "clair_harbor" {
  name             = "clair-harbor"
  repository       = "https://helm.goharbor.io"
  chart            = "harbor"
  version          = "1.18.2" # Harbor v2.14.2 — latest stable as of 2026-01-27
  namespace        = "clair"
  create_namespace = true
  timeout          = 600
  wait             = true

  values = [
    yamlencode(merge(local.harbor_resources, {
      expose = {
        type = "ingress"
        tls = {
          enabled    = true
          certSource = "secret"
          secret     = { secretName = "clair-harbor-tls" }
        }
        ingress = {
          hosts     = { core = "clair-harbor.example.com" }
          className = "traefik"
          annotations = {
            "cert-manager.io/cluster-issuer"                   = "letsencrypt-ionos"
            "traefik.ingress.kubernetes.io/router.entrypoints" = "websecure"
            "traefik.ingress.kubernetes.io/router.tls"         = "true"
            "traefik.ingress.kubernetes.io/router.middlewares" = "clair-harbor-body-limit@kubernetescrd"
          }
        }
      }
      externalURL         = "https://clair-harbor.example.com"
      harborAdminPassword = var.clair_admin_password
      database = {
        type = "external"
        external = {
          host         = var.pg_host
          port         = var.pg_port
          username     = "clair_harbor_user"
          password     = var.clair_db_password
          coreDatabase = "clair_harbor"
          sslmode      = "disable"
        }
      }
      redis = {
        type = "external"
        external = {
          addr                    = "${var.redis_host}:${var.redis_port}"
          sentinelMasterSet       = ""
          coreDatabaseIndex       = "10"
          jobserviceDatabaseIndex = "11"
          registryDatabaseIndex   = "12"
          trivyAdapterIndex       = "13"
          harborDatabaseIndex     = "14"
          cacheLayerDatabaseIndex = "15"
          username                = ""
          password                = var.redis_password
        }
      }
      persistence = local.harbor_persistence
      trivy       = local.harbor_trivy_config
      metrics     = local.harbor_metrics
    }))
  ]

  depends_on = [postgresql_database.clair_harbor_db]
}

resource "kubernetes_manifest" "clair_harbor_body_limit" {
  manifest = {
    apiVersion = "traefik.io/v1alpha1"
    kind       = "Middleware"
    metadata   = { name = "harbor-body-limit", namespace = "clair" }
    spec       = { buffering = { maxRequestBodyBytes = 0 } }
  }

  depends_on = [helm_release.clair_harbor]
}

# ---------------------------------------------------------------------------
# trivy
# ---------------------------------------------------------------------------

resource "postgresql_role" "trivy_harbor_user" {
  name     = "trivy_harbor_user"
  login    = true
  password = var.trivy_db_password
}

resource "postgresql_database" "trivy_harbor_db" {
  name  = "trivy_harbor"
  owner = postgresql_role.trivy_harbor_user.name
}

resource "helm_release" "trivy_harbor" {
  name             = "trivy-harbor"
  repository       = "https://helm.goharbor.io"
  chart            = "harbor"
  version          = "1.18.2"
  namespace        = "trivy"
  create_namespace = true
  timeout          = 600
  wait             = true

  values = [
    yamlencode(merge(local.harbor_resources, {
      expose = {
        type = "ingress"
        tls = {
          enabled    = true
          certSource = "secret"
          secret     = { secretName = "trivy-harbor-tls" }
        }
        ingress = {
          hosts     = { core = "trivy-harbor.example.com" }
          className = "traefik"
          annotations = {
            "cert-manager.io/cluster-issuer"                   = "letsencrypt-ionos"
            "traefik.ingress.kubernetes.io/router.entrypoints" = "websecure"
            "traefik.ingress.kubernetes.io/router.tls"         = "true"
            "traefik.ingress.kubernetes.io/router.middlewares" = "trivy-harbor-body-limit@kubernetescrd"
          }
        }
      }
      externalURL         = "https://trivy-harbor.example.com"
      harborAdminPassword = var.trivy_admin_password
      database = {
        type = "external"
        external = {
          host         = var.pg_host
          port         = var.pg_port
          username     = "trivy_harbor_user"
          password     = var.trivy_db_password
          coreDatabase = "trivy_harbor"
          sslmode      = "disable"
        }
      }
      redis = {
        type = "external"
        external = {
          addr                    = "${var.redis_host}:${var.redis_port}"
          sentinelMasterSet       = ""
          coreDatabaseIndex       = "16"
          jobserviceDatabaseIndex = "17"
          registryDatabaseIndex   = "18"
          trivyAdapterIndex       = "19"
          harborDatabaseIndex     = "20"
          cacheLayerDatabaseIndex = "21"
          username                = ""
          password                = var.redis_password
        }
      }
      persistence = local.harbor_persistence
      trivy       = local.harbor_trivy_config
      metrics     = local.harbor_metrics
    }))
  ]

  depends_on = [postgresql_database.trivy_harbor_db]
}

resource "kubernetes_manifest" "trivy_harbor_body_limit" {
  manifest = {
    apiVersion = "traefik.io/v1alpha1"
    kind       = "Middleware"
    metadata   = { name = "harbor-body-limit", namespace = "trivy" }
    spec       = { buffering = { maxRequestBodyBytes = 0 } }
  }

  depends_on = [helm_release.trivy_harbor]
}

# ---------------------------------------------------------------------------
# anchore
# ---------------------------------------------------------------------------

resource "postgresql_role" "anchore_harbor_user" {
  name     = "anchore_harbor_user"
  login    = true
  password = var.anchore_db_password
}

resource "postgresql_database" "anchore_harbor_db" {
  name  = "anchore_harbor"
  owner = postgresql_role.anchore_harbor_user.name
}

resource "helm_release" "anchore_harbor" {
  name             = "anchore-harbor"
  repository       = "https://helm.goharbor.io"
  chart            = "harbor"
  version          = "1.18.2"
  namespace        = "anchore"
  create_namespace = true
  timeout          = 600
  wait             = true

  values = [
    yamlencode(merge(local.harbor_resources, {
      expose = {
        type = "ingress"
        tls = {
          enabled    = true
          certSource = "secret"
          secret     = { secretName = "anchore-harbor-tls" }
        }
        ingress = {
          hosts     = { core = "anchore-harbor.example.com" }
          className = "traefik"
          annotations = {
            "cert-manager.io/cluster-issuer"                   = "letsencrypt-ionos"
            "traefik.ingress.kubernetes.io/router.entrypoints" = "websecure"
            "traefik.ingress.kubernetes.io/router.tls"         = "true"
            "traefik.ingress.kubernetes.io/router.middlewares" = "anchore-harbor-body-limit@kubernetescrd"
          }
        }
      }
      externalURL         = "https://anchore-harbor.example.com"
      harborAdminPassword = var.anchore_admin_password
      database = {
        type = "external"
        external = {
          host         = var.pg_host
          port         = var.pg_port
          username     = "anchore_harbor_user"
          password     = var.anchore_db_password
          coreDatabase = "anchore_harbor"
          sslmode      = "disable"
        }
      }
      redis = {
        type = "external"
        external = {
          addr                    = "${var.redis_host}:${var.redis_port}"
          sentinelMasterSet       = ""
          coreDatabaseIndex       = "22"
          jobserviceDatabaseIndex = "23"
          registryDatabaseIndex   = "24"
          trivyAdapterIndex       = "25"
          harborDatabaseIndex     = "26"
          cacheLayerDatabaseIndex = "27"
          username                = ""
          password                = var.redis_password
        }
      }
      persistence = local.harbor_persistence
      trivy       = local.harbor_trivy_config
      metrics     = local.harbor_metrics
    }))
  ]

  depends_on = [postgresql_database.anchore_harbor_db]
}

resource "kubernetes_manifest" "anchore_harbor_body_limit" {
  manifest = {
    apiVersion = "traefik.io/v1alpha1"
    kind       = "Middleware"
    metadata   = { name = "harbor-body-limit", namespace = "anchore" }
    spec       = { buffering = { maxRequestBodyBytes = 0 } }
  }

  depends_on = [helm_release.anchore_harbor]
}

# ---------------------------------------------------------------------------
# openscap
# ---------------------------------------------------------------------------

resource "postgresql_role" "openscap_harbor_user" {
  name     = "openscap_harbor_user"
  login    = true
  password = var.openscap_db_password
}

resource "postgresql_database" "openscap_harbor_db" {
  name  = "openscap_harbor"
  owner = postgresql_role.openscap_harbor_user.name
}

resource "helm_release" "openscap_harbor" {
  name             = "openscap-harbor"
  repository       = "https://helm.goharbor.io"
  chart            = "harbor"
  version          = "1.18.2"
  namespace        = "openscap"
  create_namespace = true
  timeout          = 600
  wait             = true

  values = [
    yamlencode(merge(local.harbor_resources, {
      expose = {
        type = "ingress"
        tls = {
          enabled    = true
          certSource = "secret"
          secret     = { secretName = "openscap-harbor-tls" }
        }
        ingress = {
          hosts     = { core = "openscap-harbor.example.com" }
          className = "traefik"
          annotations = {
            "cert-manager.io/cluster-issuer"                   = "letsencrypt-ionos"
            "traefik.ingress.kubernetes.io/router.entrypoints" = "websecure"
            "traefik.ingress.kubernetes.io/router.tls"         = "true"
            "traefik.ingress.kubernetes.io/router.middlewares" = "openscap-harbor-body-limit@kubernetescrd"
          }
        }
      }
      externalURL         = "https://openscap-harbor.example.com"
      harborAdminPassword = var.openscap_admin_password
      database = {
        type = "external"
        external = {
          host         = var.pg_host
          port         = var.pg_port
          username     = "openscap_harbor_user"
          password     = var.openscap_db_password
          coreDatabase = "openscap_harbor"
          sslmode      = "disable"
        }
      }
      redis = {
        type = "external"
        external = {
          addr                    = "${var.redis_host}:${var.redis_port}"
          sentinelMasterSet       = ""
          coreDatabaseIndex       = "28"
          jobserviceDatabaseIndex = "29"
          registryDatabaseIndex   = "30"
          trivyAdapterIndex       = "31"
          harborDatabaseIndex     = "32"
          cacheLayerDatabaseIndex = "33"
          username                = ""
          password                = var.redis_password
        }
      }
      persistence = local.harbor_persistence
      trivy       = local.harbor_trivy_config
      metrics     = local.harbor_metrics
    }))
  ]

  depends_on = [postgresql_database.openscap_harbor_db]
}

resource "kubernetes_manifest" "openscap_harbor_body_limit" {
  manifest = {
    apiVersion = "traefik.io/v1alpha1"
    kind       = "Middleware"
    metadata   = { name = "harbor-body-limit", namespace = "openscap" }
    spec       = { buffering = { maxRequestBodyBytes = 0 } }
  }

  depends_on = [helm_release.openscap_harbor]
}

# ---------------------------------------------------------------------------
# Results database — shared results storage
# ---------------------------------------------------------------------------

resource "postgresql_database" "results" {
  name = "results"
}

resource "postgresql_role" "results_app" {
  name     = "results_app"
  login    = true
  password = var.results_app_db_password
}

resource "postgresql_role" "results_reader" {
  name     = "results_reader"
  login    = true
  password = var.results_reader_db_password
}

resource "postgresql_grant" "results_app_schema" {
  database    = postgresql_database.results.name
  role        = postgresql_role.results_app.name
  schema      = "public"
  object_type = "schema"
  privileges  = ["USAGE"]
}

resource "postgresql_grant" "results_reader_schema" {
  database    = postgresql_database.results.name
  role        = postgresql_role.results_reader.name
  schema      = "public"
  object_type = "schema"
  privileges  = ["USAGE"]

  # Serialised to avoid "tuple concurrently updated" race in pg system catalogs
  depends_on = [postgresql_grant.results_app_schema]
}

# Default privileges apply to all tables/sequences the admin user creates in
# this schema, so grants are in place when the results table is first created.

resource "postgresql_default_privileges" "results_app_tables" {
  database    = postgresql_database.results.name
  schema      = "public"
  role        = postgresql_role.results_app.name
  owner       = var.pg_admin_user
  object_type = "table"
  privileges  = ["SELECT", "INSERT"]

  depends_on = [postgresql_grant.results_reader_schema]
}

resource "postgresql_default_privileges" "results_app_sequences" {
  database    = postgresql_database.results.name
  schema      = "public"
  role        = postgresql_role.results_app.name
  owner       = var.pg_admin_user
  object_type = "sequence"
  privileges  = ["USAGE"]

  depends_on = [postgresql_default_privileges.results_app_tables]
}

resource "postgresql_default_privileges" "results_reader_tables" {
  database    = postgresql_database.results.name
  schema      = "public"
  role        = postgresql_role.results_reader.name
  owner       = var.pg_admin_user
  object_type = "table"
  privileges  = ["SELECT"]

  depends_on = [postgresql_default_privileges.results_app_sequences]
}

resource "postgresql_query" "results_table" {
  database = postgresql_database.results.name
  query    = <<-SQL
    CREATE TABLE IF NOT EXISTS results (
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
        vuln_critical       INT          NOT NULL DEFAULT 0,
        vuln_high           INT          NOT NULL DEFAULT 0,
        vuln_medium         INT          NOT NULL DEFAULT 0,
        vuln_low            INT          NOT NULL DEFAULT 0,
        vuln_negligible     INT          NOT NULL DEFAULT 0,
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
    CREATE INDEX IF NOT EXISTS idx_results_run     ON results (run_id, run_seq);
    CREATE INDEX IF NOT EXISTS idx_results_scanner ON results (scanner);
    CREATE INDEX IF NOT EXISTS idx_results_epoch   ON results (run_epoch);
    CREATE INDEX IF NOT EXISTS idx_results_llm     ON results (llm_source);
  SQL

  # All default privileges must be in place before the table is created so
  # that they take effect the moment the object exists.
  depends_on = [postgresql_default_privileges.results_reader_tables]
}

resource "postgresql_grant" "results_app_table" {
  database    = postgresql_database.results.name
  role        = postgresql_role.results_app.name
  schema      = "public"
  object_type = "table"
  objects     = ["results"]
  privileges  = ["SELECT", "INSERT"]

  depends_on = [postgresql_query.results_table]
}

resource "postgresql_grant" "results_reader_table" {
  database    = postgresql_database.results.name
  role        = postgresql_role.results_reader.name
  schema      = "public"
  object_type = "table"
  objects     = ["results"]
  privileges  = ["SELECT"]

  # Serialised to avoid "tuple concurrently updated" race in pg system catalogs
  depends_on = [postgresql_grant.results_app_table]
}

resource "postgresql_grant" "results_app_sequence" {
  database    = postgresql_database.results.name
  role        = postgresql_role.results_app.name
  schema      = "public"
  object_type = "sequence"
  objects     = ["results_id_seq"]
  privileges  = ["USAGE", "SELECT"]

  depends_on = [postgresql_grant.results_reader_table]
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

output "harbor_urls" {
  description = "Harbor UI URLs for each test case"
  value = {
    clair    = "https://clair-harbor.example.com"
    trivy    = "https://trivy-harbor.example.com"
    anchore  = "https://anchore-harbor.example.com"
    openscap = "https://openscap-harbor.example.com"
  }
}
