variable "redis_host" {
  description = "External Valkey/Redis host"
  type        = string
}

variable "redis_port" {
  description = "External Valkey/Redis port"
  type        = number
  default     = 6379
}

variable "redis_password" {
  description = "External Valkey/Redis password (leave empty if auth is disabled)"
  type        = string
  sensitive   = true
  default     = ""
}

variable "pg_host" {
  description = "PostgreSQL host"
  type        = string
}

variable "pg_port" {
  description = "PostgreSQL port"
  type        = number
  default     = 5432
}

variable "pg_admin_user" {
  description = "PostgreSQL admin username (must have CREATEDB and CREATEROLE privileges)"
  type        = string
}

variable "pg_admin_password" {
  description = "PostgreSQL admin password"
  type        = string
  sensitive   = true
}

# Per-instance Harbor database passwords

variable "clair_db_password" {
  description = "Database password for the Clair Harbor DB user"
  type        = string
  sensitive   = true
}

variable "trivy_db_password" {
  description = "Database password for the Trivy Harbor DB user"
  type        = string
  sensitive   = true
}

variable "anchore_db_password" {
  description = "Database password for the Anchore Harbor DB user"
  type        = string
  sensitive   = true
}

variable "openscap_db_password" {
  description = "Database password for the OpenSCAP Harbor DB user"
  type        = string
  sensitive   = true
}

# Per-instance Harbor admin passwords

variable "clair_admin_password" {
  description = "Harbor admin password for the Clair instance"
  type        = string
  sensitive   = true
}

variable "trivy_admin_password" {
  description = "Harbor admin password for the Trivy instance"
  type        = string
  sensitive   = true
}

variable "anchore_admin_password" {
  description = "Harbor admin password for the Anchore instance"
  type        = string
  sensitive   = true
}

variable "openscap_admin_password" {
  description = "Harbor admin password for the OpenSCAP instance"
  type        = string
  sensitive   = true
}

# Results database passwords

variable "results_app_db_password" {
  description = "Password for the results_app role (SELECT and INSERT on the results table)"
  type        = string
  sensitive   = true
}

variable "results_reader_db_password" {
  description = "Password for the results_reader role (SELECT only on the results table)"
  type        = string
  sensitive   = true
}
