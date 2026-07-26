# Claude Code Prompt — Add Results Database Terraform Module

## Task

Add a new `database/` Terraform module to the existing project that provisions a `results` database on the existing PostgreSQL instance, creates the results table and indexes, and sets up two database roles following least privilege principles.

## Database and Schema

Create a database named `results` and the following table within it:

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
    notes               TEXT
);

CREATE INDEX idx_results_run      ON results(run_id, run_seq);
CREATE INDEX idx_results_scanner  ON results(scanner);
CREATE INDEX idx_results_epoch    ON results(run_epoch);
CREATE INDEX idx_results_llm      ON results(llm_source);
```

## Roles — Least Privilege

- `results_app` — SELECT and INSERT on the `results` table; USAGE on `results_id_seq`. Password via `var.app_db_password`
- `results_reader` — SELECT only on the `results` table. Password via `var.reader_db_password`

Both password variables must be marked `sensitive = true` with a clear description.

## Module Structure

Add this as a new `database/` subdirectory of the existing Terraform project, consistent with the conventions already used in the `harbor/` module. Use the existing PostgreSQL provider configuration — do not redefine it. Create `main.tf`, `variables.tf` and `outputs.tf` as a minimum.

Outputs should expose:
- The database name
- Both role names (`results_app` and `results_reader`)
- Do **not** expose passwords in outputs

## Constraints

- Do not hardcode any credentials anywhere
- Do not modify any existing modules
- Follow the same style and formatting conventions visible in the existing project files
