# Last changed: 2026-05-16 17:30 (skip comment lines in CSV files)
"""Step 1 — Enumerate test cases from per-language CSV files.

Inputs:
    llm_source (str): one of 'claude', 'gemini', 'copilot'
    scanner (str): one of 'trivy', 'clair', 'anchore', 'openscap'
    run_seq (int): repeat run number (e.g. 1, 2, 3)
    suite_base_path (str): filesystem path to the root of the benchmark suite

Outputs:
    list[dict]: test case objects, each containing:
        run_id, run_seq, run_epoch, llm_source, scanner, language,
        cve_id, base_image, dockerfile_path, is_baseline

Side effects:
    Reads CSV files and directory listings from suite_base_path.
    Generates a UUID for run_id shared across all returned test cases.
"""

import csv
import os
import time
import uuid

EXCLUDED_LANGUAGES = {'cpp'}


def main(
    llm_source: str,
    scanner: str,
    run_seq: int,
    suite_base_path: str,
) -> list:
    """Enumerate all test cases and baseline containers for one workflow run."""
    _validate_llm_source(llm_source)
    _validate_scanner(scanner)

    run_id = str(uuid.uuid4())
    run_epoch = int(time.time())
    test_cases = []

    llm_dir = os.path.join(suite_base_path, llm_source)
    if not os.path.isdir(llm_dir):
        raise FileNotFoundError(f'LLM source directory not found: {llm_dir}')

    for entry in sorted(os.scandir(llm_dir), key=lambda e: e.name):
        if not entry.is_dir():
            continue
        language = entry.name
        if language in EXCLUDED_LANGUAGES:
            print(f"Skipping excluded language: {language}")
            continue
        lang_dir = entry.path

        csv_path = os.path.join(lang_dir, f'{language}-set.csv')
        if os.path.exists(csv_path):
            test_cases.extend(
                _read_csv_cases(
                    csv_path=csv_path,
                    language=language,
                    run_id=run_id,
                    run_seq=run_seq,
                    run_epoch=run_epoch,
                    llm_source=llm_source,
                    scanner=scanner,
                    suite_base_path=suite_base_path,
                )
            )

    return test_cases


def _read_csv_cases(
    csv_path,
    language,
    run_id,
    run_seq,
    run_epoch,
    llm_source,
    scanner,
    suite_base_path,
):
    cases = []
    with open(csv_path, newline='') as f:
        lines = [l for l in f if not l.startswith('#')]
        for row in csv.DictReader(lines):
            cases.append({
                'run_id': run_id,
                'run_seq': run_seq,
                'run_epoch': run_epoch,
                'llm_source': llm_source,
                'scanner': scanner,
                'language': language,
                'cve_id': row['cve_id'],
                'base_image': row['base_image'],
                'dockerfile_path': os.path.join(suite_base_path, row['test_case_path'], 'Dockerfile'),
                'is_baseline': row['cve_id'].startswith('base-'),
            })
    return cases


def _validate_llm_source(value: str) -> None:
    valid = {'claude', 'gemini', 'copilot'}
    if value not in valid:
        raise ValueError(f'llm_source must be one of {valid}, got {value!r}')


def _validate_scanner(value: str) -> None:
    valid = {'trivy', 'clair', 'anchore', 'openscap'}
    if value not in valid:
        raise ValueError(f'scanner must be one of {valid}, got {value!r}')
