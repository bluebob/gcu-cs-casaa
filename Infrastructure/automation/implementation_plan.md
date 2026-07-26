# Collect CVE details from Trivy and Grype Scans

The goal is to create a new `detail` table in the PostgreSQL `results` database to store the list of CVEs found during Trivy and Grype scans. We also need to build/modify Windmill workflows and scripts to extract this information and populate the database.

## User Review Required

Please review the open questions below to clarify the specification before we proceed.

## Open Questions

> [!IMPORTANT]
> 1. **Linking to `results` table**: Should the `detail` table include a `run_id` column to link these CVE records to the specific scan run in the main `results` table? Without `run_id`, multiple runs for the same `cve_id` and `scanner` might cause duplicate or ambiguous entries.
> 2. **Contents of `found` array**: Will the `found text[]` array contain only the CVE identifiers (e.g., `["CVE-2021-44228", "CVE-2022-1234"]`), or do you need additional information like severity or package name stored there as JSON?
> 3. **Baseline Images `cve_id`**: For baseline images, since `is_baseline` is true, what exact string will be in the `cve_id` column? Will it be "none", or the "base-" prefix string (e.g. "base-alpine")?
> 4. **Trivy Script Execution**: For the standalone Trivy script, should this be run as a Windmill workflow or a python script you can run locally? I recommend a Windmill workflow so it can run on a schedule or be triggered automatically.

## Proposed Changes

### Database Changes
#### [MODIFY] [cve-collection.md](file:///Users/robert/Documents/Claude/automation/cve-collection.md)
Update the specification based on the answers to the open questions.

#### [NEW] [create_detail_table.sql](file:///Users/robert/Documents/Claude/automation/create_detail_table.sql)
A SQL script to connect to `pgdb1.admin.example.com` and create the `detail` table in the `results` database, granting permissions to the `results_app` user.

### Windmill Workflows
#### [MODIFY] [step2b_grype_scan.py](file:///Users/robert/Documents/Claude/automation/windmill/workflows/scanner_runner/step2b_grype_scan.py)
Update the embedded python script in the Grype config map to collect all CVE identifiers from the `matches` list and output them as a `found_cves` array in the `SCAN_RESULT` JSON line. Update the parsing logic to pass this array into the `test_case` dictionary.

#### [MODIFY] [step6_write_db.py](file:///Users/robert/Documents/Claude/automation/windmill/workflows/scanner_runner/step6_write_db.py)
Update the database writing step to also insert a corresponding row into the new `detail` table, storing the `found` CVE array.

#### [NEW] [trivy_extract_workflow.py](file:///Users/robert/Documents/Claude/automation/windmill/workflows/trivy_extract_workflow.py)
Create a standalone script/Windmill workflow to connect to the Trivy Harbor API using the provided credentials. It will fetch the scan artifacts from `benchmark/[LLM]-[LANGUAGE]-[CVE]`, parse the vulnerability lists, and insert the results into the `detail` table.

### Documentation
#### [NEW] [readme-cve-collection.md](file:///Users/robert/Documents/Claude/automation/readme-cve-collection.md)
Detailed instructions for the user as requested in Activity 5.

## Verification Plan

### Automated Tests
- N/A

### Manual Verification
- Execute `create_detail_table.sql` and verify the table exists in PostgreSQL with correct permissions.
- Trigger the `scanner_runner` Grype workflow and verify a record is inserted into the `detail` table with the expected array of CVEs.
- Run the new Trivy extraction workflow and verify it successfully populates the `detail` table from Harbor artifacts.
