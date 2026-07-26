#!/usr/bin/env python3
"""Deploy updated scanner_runner scripts to Windmill."""

import os
import sys
import requests

WINDMILL_BASE = "https://windmill.example.com"
WORKSPACE = "scanner-eval"
TOKEN = "<INSERT_PASSWORD_HERE>"

HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Content-Type": "application/json",
}

SCRIPTS_DIR = os.path.join(os.path.dirname(__file__), "workflows", "scanner_runner")
BENCHMARK_DIR = os.path.join(os.path.dirname(__file__), "workflows", "grype_benchmark")

SCRIPTS = [
    ("step2_build_push", "f/scanner_eval/scanner_runner/step2_build_push"),
    ("step2b_grype_scan", "f/scanner_eval/scanner_runner/step2b_grype_scan"),
    ("step4_collect_results", "f/scanner_eval/scanner_runner/step4_collect_results"),
    ("step5_collect_metrics", "f/scanner_eval/scanner_runner/step5_collect_metrics"),
    ("step6_write_db", "f/scanner_eval/scanner_runner/step6_write_db"),
    ("flow", "f/scanner_eval/scanner_runner/flow"),
]

_BENCHMARK_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "image_tag": {
            "type": "string",
            "originalType": "string",
            "default": "anchore-harbor.example.com/benchmark/claude-go-base-golang1.21-alpine:latest",
            "description": "Full image tag to scan. Should be a Harbor image to avoid Docker Hub pull latency. Ignored when launch_only=True.",
        },
        "use_cached_db": {
            "type": "boolean",
            "default": None,
            "description": "True: mount grype-db-cache PVC (explicit persistent DB). False: match production behaviour — uses emptyDir and relies on the DB bundled in the grype image, with auto-update check on startup. Ignored when launch_only=True.",
        },
        "launch_only": {
            "type": "boolean",
            "default": None,
            "description": "True: run 'grype version' instead of a scan — measures pod scheduling, image pull, and binary startup overhead only. image_tag and use_cached_db are ignored.",
        },
        "runs": {
            "type": "integer",
            "default": None,
            "description": "Number of repeated runs for averaging.",
        },
    },
    "required": ["use_cached_db", "launch_only", "runs"],
}

_BENCHMARK_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "image_tag": {
            "type": "string",
            "originalType": "string",
            "default": "anchore-harbor.example.com/benchmark/claude-go-base-golang1.21-alpine:latest",
            "description": "Full Harbor image tag to scan (avoids Docker Hub pull latency). Ignored when launch_only=True.",
        },
        "use_cached_db": {
            "type": "boolean",
            "default": True,
            "description": "True: mount grype-db-cache PVC. False: match production behaviour (bundled DB + auto-update check). Ignored when launch_only=True.",
        },
        "launch_only": {
            "type": "boolean",
            "default": False,
            "description": "True: run 'grype version' only — measures pod scheduling + image pull + binary startup with no scan work. Holds pod alive 30s for metrics sampling.",
        },
        "runs": {
            "type": "integer",
            "default": 1,
            "description": "Number of repeated runs to average.",
        },
    },
    "required": ["image_tag", "use_cached_db", "launch_only", "runs"],
}

BENCHMARK_SCRIPTS = [
    ("grype_launch_benchmark", "f/scanner_eval/grype_benchmark/grype_launch_benchmark", _BENCHMARK_SCHEMA),
]


def get_latest_hash(path: str) -> str | None:
    url = f"{WINDMILL_BASE}/api/w/{WORKSPACE}/scripts/get/p/{path}"
    resp = requests.get(url, headers=HEADERS, timeout=15)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def deploy_script(name: str, path: str, scripts_dir: str = None, schema: dict = None) -> None:
    if scripts_dir is None:
        scripts_dir = SCRIPTS_DIR
    file_path = os.path.join(scripts_dir, f"{name}.py")
    with open(file_path) as f:
        content = f.read()

    existing = get_latest_hash(path)
    payload = {
        "path": path,
        "content": content,
        "language": "python3",
        "description": f"Auto-deployed from {name}.py",
        "summary": "",
        "is_template": False,
        "kind": "script",
        "tag": "",
    }
    if existing:
        payload["parent_hash"] = existing.get("hash")
        if "schema" in existing:
            payload["schema"] = existing["schema"]
    if schema is not None:
        payload["schema"] = schema

    url = f"{WINDMILL_BASE}/api/w/{WORKSPACE}/scripts/create"
    resp = requests.post(url, json=payload, headers=HEADERS, timeout=30)
    if resp.status_code in (200, 201):
        print(f"[OK] {path}")
    else:
        print(f"[FAIL] {path}: {resp.status_code} {resp.text}")
        sys.exit(1)


if __name__ == "__main__":
    for name, path in SCRIPTS:
        deploy_script(name, path)
    for name, path, schema in BENCHMARK_SCRIPTS:
        deploy_script(name, path, scripts_dir=BENCHMARK_DIR, schema=schema)
    print("All scripts deployed.")
