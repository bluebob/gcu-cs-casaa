# Last changed: 2026-05-22 15:46
"""Step 6 — Write final results to the PostgreSQL results database.

Inputs:
    test_case (dict): fully enriched test case object containing all result fields
    postgresql_results (dict): injected Resource f/scanner_eval/postgresql_results

Outputs:
    dict: confirmation with 'run_id', 'cve_id', 'scanner', 'inserted' (bool)

Side effects:
    Inserts one row into the 'results' table.
    Skips (with a warning) if run_id + cve_id + scanner + run_seq already exists.
"""

import psycopg2


def get_pg_connection(resource: dict):
    return psycopg2.connect(
        host=resource['host'],
        port=resource.get('port', 5432),
        dbname=resource['dbname'],
        user=resource['user'],
        password=resource['password'],
        sslmode='disable',
    )


def insert_result(conn, row: dict) -> bool:
    """Returns True if inserted, False if duplicate (run_id + cve_id + scanner + run_seq)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id FROM results
            WHERE run_id = %s AND cve_id = %s AND scanner = %s AND run_seq = %s
            """,
            (str(row['run_id']), row['cve_id'], row['scanner'], row['run_seq']),
        )
        if cur.fetchone():
            return False

        cur.execute(
            """
            INSERT INTO results (
                run_id, run_seq, run_epoch, scanner, llm_source, language,
                cve_id, base_image, is_baseline, detected_count,
                vuln_critical, vuln_high, vuln_medium, vuln_low, vuln_negligible,
                push_epoch, scan_start_epoch, scan_end_epoch,
                cpu_millicores_peak, cpu_millicores_avg,
                memory_mib_peak, memory_mib_avg, notes
            ) VALUES (
                %(run_id)s, %(run_seq)s, %(run_epoch)s, %(scanner)s, %(llm_source)s,
                %(language)s, %(cve_id)s, %(base_image)s, %(is_baseline)s,
                %(detected_count)s, %(vuln_critical)s, %(vuln_high)s, %(vuln_medium)s,
                %(vuln_low)s, %(vuln_negligible)s, %(push_epoch)s, %(scan_start_epoch)s,
                %(scan_end_epoch)s, %(cpu_millicores_peak)s, %(cpu_millicores_avg)s,
                %(memory_mib_peak)s, %(memory_mib_avg)s, %(notes)s
            )
            """,
            {
                'run_id': str(row['run_id']),
                'run_seq': row.get('run_seq'),
                'run_epoch': row.get('run_epoch'),
                'scanner': row.get('scanner'),
                'llm_source': row.get('llm_source'),
                'language': row.get('language'),
                'cve_id': row.get('cve_id'),
                'base_image': row.get('base_image', ''),
                'is_baseline': row.get('is_baseline', False),
                'detected_count': row.get('detected_count', 0),
                'vuln_critical': row.get('vuln_critical', 0),
                'vuln_high': row.get('vuln_high', 0),
                'vuln_medium': row.get('vuln_medium', 0),
                'vuln_low': row.get('vuln_low', 0),
                'vuln_negligible': row.get('vuln_negligible', 0),
                'push_epoch': row.get('push_epoch'),
                'scan_start_epoch': row.get('scan_start_epoch'),
                'scan_end_epoch': row.get('scan_end_epoch'),
                'cpu_millicores_peak': row.get('cpu_millicores_peak'),
                'cpu_millicores_avg': row.get('cpu_millicores_avg'),
                'memory_mib_peak': row.get('memory_mib_peak'),
                'memory_mib_avg': row.get('memory_mib_avg'),
                'notes': row.get('notes'),
            },
        )

        if 'found' in row:
            cur.execute(
                """
                INSERT INTO detail (
                    run_id, scanner, llm_source, language, cve_id, base_image, is_baseline, notes, found
                ) VALUES (
                    %(run_id)s, %(scanner)s, %(llm_source)s, %(language)s, %(cve_id)s, %(base_image)s, %(is_baseline)s, %(notes)s, %(found)s
                )
                """,
                {
                    'run_id': str(row['run_id']),
                    'scanner': row.get('scanner'),
                    'llm_source': row.get('llm_source'),
                    'language': row.get('language'),
                    'cve_id': row.get('cve_id'),
                    'base_image': row.get('base_image', ''),
                    'is_baseline': row.get('is_baseline', False),
                    'notes': row.get('notes'),
                    'found': row.get('found', []),
                }
            )

        conn.commit()
        return True


def main(
    test_case: dict,
    postgresql_results: dict,
) -> dict:
    """Insert the test case result row; return confirmation dict."""
    conn = get_pg_connection(postgresql_results)
    try:
        inserted = insert_result(conn, test_case)
    finally:
        conn.close()

    if not inserted:
        print(
            f'WARNING: duplicate skipped — '
            f'run_id={test_case["run_id"]} cve_id={test_case["cve_id"]} '
            f'scanner={test_case["scanner"]} run_seq={test_case["run_seq"]}'
        )

    return {
        'run_id': test_case['run_id'],
        'cve_id': test_case['cve_id'],
        'scanner': test_case['scanner'],
        'inserted': inserted,
    }
