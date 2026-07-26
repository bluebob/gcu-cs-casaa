"""
GHSA / DLA → CVE resolver using the OSV API.

Maintains a local JSON cache so each ID is fetched at most once.
Non-CVE identifiers (GHSA-*, DLA-*, etc.) are resolved to their CVE aliases.
CVE-* identifiers are returned as-is without a network call.
"""

import json
import logging
import time
from pathlib import Path

import requests

log = logging.getLogger(__name__)

OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
REQUEST_TIMEOUT = 15
RETRY_DELAY = 2.0


class GHSAResolver:
    def __init__(self, cache_path: Path):
        self.cache_path = cache_path
        self._cache: dict[str, list[str]] = {}
        self._load()

    def _load(self):
        if self.cache_path.exists():
            with open(self.cache_path) as f:
                self._cache = json.load(f)
            log.info("Loaded %d cached vuln mappings", len(self._cache))

    def save(self):
        with open(self.cache_path, "w") as f:
            json.dump(self._cache, f, indent=2)
        log.info("Saved %d cached vuln mappings", len(self._cache))

    def resolve(self, vuln_id: str) -> list[str]:
        """Return list of CVE IDs for the given vulnerability identifier.

        For CVE-* IDs, returns [vuln_id] immediately.
        For others, queries the OSV API and returns the CVE aliases found.
        Returns [] when no CVE alias is known.
        """
        if vuln_id.startswith("CVE-"):
            return [vuln_id]

        if vuln_id in self._cache:
            return self._cache[vuln_id]

        cves = self._fetch_from_osv(vuln_id)
        self._cache[vuln_id] = cves
        return cves

    def resolve_set(self, vuln_ids: list[str]) -> set[str]:
        """Resolve a list of IDs and return the union of all mapped CVEs."""
        result: set[str] = set()
        for vid in vuln_ids:
            result.update(self.resolve(vid))
        return result

    def _fetch_from_osv(self, vuln_id: str) -> list[str]:
        url = OSV_URL.format(id=vuln_id)
        for attempt in range(3):
            try:
                resp = requests.get(url, timeout=REQUEST_TIMEOUT)
                if resp.status_code == 200:
                    data = resp.json()
                    aliases = data.get("aliases", [])
                    cves = [a for a in aliases if a.startswith("CVE-")]
                    log.debug("%s → %s", vuln_id, cves)
                    return cves
                if resp.status_code == 404:
                    log.debug("%s not found in OSV", vuln_id)
                    return []
                log.warning("OSV returned %d for %s", resp.status_code, vuln_id)
            except requests.RequestException as exc:
                log.warning("OSV request failed for %s (attempt %d): %s", vuln_id, attempt + 1, exc)
            time.sleep(RETRY_DELAY)
        return []

    def pre_fetch_all(self, vuln_ids: list[str]):
        """Fetch all non-CVE IDs in bulk, saving the cache periodically."""
        to_fetch = [v for v in set(vuln_ids) if not v.startswith("CVE-") and v not in self._cache]
        log.info("Pre-fetching %d uncached non-CVE IDs from OSV…", len(to_fetch))
        for i, vid in enumerate(to_fetch):
            self.resolve(vid)
            if (i + 1) % 100 == 0:
                self.save()
                log.info("  %d / %d fetched", i + 1, len(to_fetch))
        self.save()
        log.info("OSV pre-fetch complete")
