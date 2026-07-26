"""Shared database helpers for the scanner evaluation workflow."""

import time

import psycopg2


def get_pg_connection(resource: dict):
    """Returns a psycopg2 connection from a Windmill postgresql resource dict.

    Always connects with sslmode=disable per cluster configuration.
    """
    return psycopg2.connect(
        host=resource['host'],
        port=resource.get('port', 5432),
        dbname=resource['dbname'],
        user=resource['user'],
        password=resource['password'],
        sslmode='disable',
    )


def insert_result(conn, row: dict) -> bool:
    """Inserts a single result row into the results table.

    Returns True if inserted, False if skipped due to duplicate
    (run_id + cve_id + scanner + run_seq).
    """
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
                push_epoch, scan_start_epoch, scan_end_epoch,
                cpu_millicores_peak, cpu_millicores_avg,
                memory_mib_peak, memory_mib_avg, notes
            ) VALUES (
                %(run_id)s, %(run_seq)s, %(run_epoch)s, %(scanner)s, %(llm_source)s,
                %(language)s, %(cve_id)s, %(base_image)s, %(is_baseline)s,
                %(detected_count)s, %(push_epoch)s, %(scan_start_epoch)s,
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
        conn.commit()
        return True


def unix_now() -> int:
    """Returns the current Unix timestamp as an integer."""
    return int(time.time())
