"""Creates all Windmill Resources and Variables for the scanner-eval workspace.

Usage:
    cp setup.env.example setup.env
    # populate setup.env with real values
    python setup_windmill_resources.py

The script is idempotent. It checks before creating each resource/variable;
f/scanner_eval/postgresql_results is processed first as a canary to confirm
that the check-before-create logic works before proceeding.
"""

import os
import sys

import requests
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), 'setup.env'))

WINDMILL_BASE = 'https://windmill.example.com'
WORKSPACE = 'scanner-eval'
TOKEN = os.environ['WINDMILL_TOKEN']

HEADERS = {
    'Authorization': f'Bearer {TOKEN}',
    'Content-Type': 'application/json',
}


def _check_resource(path: str) -> bool:
    """Returns True if the resource already exists."""
    resp = requests.get(
        f'{WINDMILL_BASE}/api/w/{WORKSPACE}/resources/get/{path}',
        headers=HEADERS,
        timeout=10,
    )
    if resp.status_code == 200:
        return True
    if resp.status_code == 404:
        return False
    raise RuntimeError(f'Unexpected status {resp.status_code} checking resource {path}: {resp.text}')


def _create_resource(path: str, resource_type: str, value: dict, description: str = '') -> None:
    resp = requests.post(
        f'{WINDMILL_BASE}/api/w/{WORKSPACE}/resources/create',
        headers=HEADERS,
        json={
            'path': path,
            'resource_type': resource_type,
            'value': value,
            'description': description,
        },
        timeout=10,
    )
    if resp.status_code not in (200, 201):
        raise RuntimeError(f'Failed to create resource {path} ({resp.status_code}): {resp.text}')


def _check_variable(path: str) -> bool:
    """Returns True if the variable already exists."""
    resp = requests.get(
        f'{WINDMILL_BASE}/api/w/{WORKSPACE}/variables/get/{path}',
        headers=HEADERS,
        timeout=10,
    )
    if resp.status_code == 200:
        return True
    if resp.status_code == 404:
        return False
    raise RuntimeError(f'Unexpected status {resp.status_code} checking variable {path}: {resp.text}')


def _create_variable(path: str, value: str, description: str = '', is_secret: bool = False) -> None:
    resp = requests.post(
        f'{WINDMILL_BASE}/api/w/{WORKSPACE}/variables/create',
        headers=HEADERS,
        json={
            'path': path,
            'value': value,
            'is_secret': is_secret,
            'description': description,
        },
        timeout=10,
    )
    if resp.status_code not in (200, 201):
        raise RuntimeError(f'Failed to create variable {path} ({resp.status_code}): {resp.text}')


def upsert_resource(path: str, resource_type: str, value: dict, description: str = '') -> str:
    if _check_resource(path):
        print(f'[SKIP] {path} already exists')
        return 'skip'
    _create_resource(path, resource_type, value, description)
    print(f'[CREATE] {path}')
    return 'create'


def upsert_variable(path: str, value: str, description: str = '', is_secret: bool = False) -> str:
    if _check_variable(path):
        print(f'[SKIP] {path} already exists')
        return 'skip'
    _create_variable(path, value, description, is_secret)
    print(f'[CREATE] {path}')
    return 'create'


def main() -> None:
    created = 0
    skipped = 0
    failures = []

    def run(fn, *args, **kwargs):
        nonlocal created, skipped
        try:
            result = fn(*args, **kwargs)
            if result == 'create':
                created += 1
            else:
                skipped += 1
        except Exception as exc:
            failures.append(str(exc))
            print(f'[FAIL] {exc}')

    # ── 1. Canary: postgresql_results ────────────────────────────────────────
    run(
        upsert_resource,
        'f/scanner_eval/postgresql_results',
        'postgresql',
        {
            'host': os.environ['PG_HOST'],
            'port': 5432,
            'dbname': os.environ['PG_DATABASE'],
            'user': os.environ['PG_USER'],
            'password': os.environ['PG_PASSWORD'],
            'sslmode': 'disable',
        },
        'Results database connection',
    )

    # ── 2–5. Harbor robot account credentials ────────────────────────────────
    for scanner in ('trivy', 'clair', 'anchore', 'openscap'):
        run(
            upsert_resource,
            f'f/scanner_eval/harbor_{scanner}_auth',
            'basic_http_auth',
            {
                'username': os.environ[f'HARBOR_{scanner.upper()}_USER'],
                'password': os.environ[f'HARBOR_{scanner.upper()}_PASSWORD'],
            },
            f'Harbor {scanner} robot account credentials',
        )

    # ── 6–9. Harbor base URLs ─────────────────────────────────────────────────
    for scanner in ('trivy', 'clair', 'anchore', 'openscap'):
        run(
            upsert_variable,
            f'f/scanner_eval/harbor_{scanner}_url',
            os.environ[f'HARBOR_{scanner.upper()}_URL'],
            f'Harbor {scanner} base URL',
        )

    # ── 10. Ollama URL ────────────────────────────────────────────────────────
    run(
        upsert_variable,
        'f/scanner_eval/ollama_url',
        os.environ['OLLAMA_URL'],
        'Ollama LLM base URL',
    )

    # ── 11–12. NFS benchmark suite config ─────────────────────────────────────
    run(
        upsert_variable,
        'f/scanner_eval/suite_nfs_server',
        os.environ['SUITE_NFS_SERVER'],
        'NFS server for the benchmark suite share',
    )
    run(
        upsert_variable,
        'f/scanner_eval/suite_nfs_path',
        os.environ['SUITE_NFS_PATH'],
        'NFS export path for the benchmark suite share',
    )

    # ── Summary ───────────────────────────────────────────────────────────────
    print()
    print(f'Done. created={created}, skipped={skipped}, failures={len(failures)}')
    if failures:
        sys.exit(1)


if __name__ == '__main__':
    main()
