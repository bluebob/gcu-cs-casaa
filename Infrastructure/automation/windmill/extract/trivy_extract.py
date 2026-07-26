import os
import requests
import psycopg2
import uuid
from requests.auth import HTTPBasicAuth
from urllib.parse import quote

# Configuration
HARBOR_URL = "https://trivy-harbor.example.com"
HARBOR_USER = "robot$benchmark+runner"
HARBOR_PASS = "GvSZifDDgqpPwTd2y6VGMn7Azn0xaquL"
PROJECT_NAME = "benchmark"

DB_HOST = "192.168.2.223"
DB_USER = "results_app"
DB_PASS = "data.I.got"
DB_NAME = "results"

def get_repos():
    repos = []
    page = 1
    while True:
        url = f"{HARBOR_URL}/api/v2.0/projects/{PROJECT_NAME}/repositories?page={page}&page_size=100"
        resp = requests.get(url, auth=HTTPBasicAuth(HARBOR_USER, HARBOR_PASS), timeout=30)
        resp.raise_for_status()
        data = resp.json()
        if not data:
            break
        repos.extend(data)
        page += 1
    return repos

def get_latest_artifact(repo_name):
    encoded_repo = quote(repo_name, safe='')
    url = f"{HARBOR_URL}/api/v2.0/projects/{PROJECT_NAME}/repositories/{encoded_repo}/artifacts?sort=-push_time&page_size=1"
    resp = requests.get(url, auth=HTTPBasicAuth(HARBOR_USER, HARBOR_PASS), timeout=30)
    resp.raise_for_status()
    data = resp.json()
    if data:
        return data[0]['digest']
    return None

def get_vulnerabilities(repo_name, digest):
    encoded_repo = quote(repo_name, safe='')
    url = f"{HARBOR_URL}/api/v2.0/projects/{PROJECT_NAME}/repositories/{encoded_repo}/artifacts/{digest}/additions/vulnerabilities"
    resp = requests.get(url, auth=HTTPBasicAuth(HARBOR_USER, HARBOR_PASS), timeout=30)
    if resp.status_code == 404:
        return [] # No report available
    resp.raise_for_status()
    data = resp.json()
    
    found = set()
    for mime_type, report in data.items():
        vulns = report.get('vulnerabilities', [])
        for v in vulns:
            if 'id' in v:
                found.add(v['id'])
    return list(found)

def parse_repo_name(repo_name):
    # format: [LLM]-[LANGUAGE]-[CVE] or [LLM]-[LANGUAGE]-base-[IMAGE]
    parts = repo_name.split('-', 2)
    if len(parts) < 3:
        return None
    llm = parts[0]
    lang = parts[1]
    cve_id = parts[2]
    is_baseline = cve_id.startswith('base-')
    return {
        'llm_source': llm,
        'language': lang,
        'cve_id': cve_id,
        'is_baseline': is_baseline
    }

def main():
    print("Connecting to Database...")
    conn = psycopg2.connect(host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASS, sslmode='disable')
    conn.autocommit = True
    
    print("Fetching repositories from Harbor...")
    repos = get_repos()
    print(f"Found {len(repos)} repositories.")
    
    for repo in repos:
        repo_name = repo['name'].replace(f"{PROJECT_NAME}/", "")
        parsed = parse_repo_name(repo_name)
        if not parsed:
            print(f"Skipping repo {repo_name} (unrecognized format)")
            continue
            
        print(f"Processing {repo_name}...")
        digest = get_latest_artifact(repo_name)
        if not digest:
            print(f"  No artifacts found.")
            continue
            
        found_cves = get_vulnerabilities(repo_name, digest)
        print(f"  Found {len(found_cves)} CVEs.")
        
        # Look up run_id in results table (get the latest run for this combination)
        with conn.cursor() as cur:
            cur.execute("""
                SELECT run_id, base_image FROM results 
                WHERE scanner='trivy' AND llm_source=%s AND language=%s AND cve_id=%s 
                ORDER BY run_epoch DESC LIMIT 1
            """, (parsed['llm_source'], parsed['language'], parsed['cve_id']))
            
            row = cur.fetchone()
            if row:
                run_id = row[0]
                base_image = row[1]
            else:
                # If no matching result found, generate a UUID and leave base_image empty
                run_id = str(uuid.uuid4())
                base_image = ''
                
            # Insert into detail table
            try:
                cur.execute("""
                    INSERT INTO detail (run_id, scanner, llm_source, language, cve_id, base_image, is_baseline, found)
                    VALUES (%s, 'trivy', %s, %s, %s, %s, %s, %s)
                """, (
                    run_id, 
                    parsed['llm_source'], 
                    parsed['language'], 
                    parsed['cve_id'], 
                    base_image, 
                    parsed['is_baseline'], 
                    found_cves
                ))
                print(f"  Inserted record into detail table.")
            except Exception as e:
                print(f"  Error inserting: {e}")

    conn.close()
    print("Done.")

if __name__ == "__main__":
    main()
