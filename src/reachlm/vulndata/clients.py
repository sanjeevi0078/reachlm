"""Clients for the three public vuln-data sources: OSV, EPSS, CISA KEV.

All clients accept an `httpx.Client` (injectable for tests) and an optional
`HTTPCache`. No API keys are required by any of these services.
"""

from __future__ import annotations

from typing import Optional

import httpx

from reachlm.config import APIConfig
from reachlm.models import Advisory, Dependency, Severity


def _extract_affected_symbols(vuln: dict) -> list[str]:
    """Pull vulnerable symbols/modules from an OSV record when present.

    OSV may carry them under affected[].ecosystem_specific.imports
    (`[{"path": "pkg.mod", "symbols": ["f", "g"]}]`). Most PyPI advisories
    omit this; an empty list signals Phase 2 to use module-level reachability.
    """
    symbols: set[str] = set()
    for affected in vuln.get("affected", []):
        for container_key in ("ecosystem_specific", "database_specific"):
            container = affected.get(container_key) or {}
            for imp in container.get("imports", []) or []:
                path = imp.get("path")
                imp_symbols = imp.get("symbols") or []
                if imp_symbols:
                    for sym in imp_symbols:
                        symbols.add(f"{path}.{sym}" if path else sym)
                elif path:
                    symbols.add(path)
    return sorted(symbols)


def _extract_severity(vuln: dict) -> Severity:
    """Capture a CVSS vector/score if the advisory provides one."""
    for sev in vuln.get("severity", []) or []:
        score = sev.get("score")
        if not score:
            continue
        if isinstance(score, str) and score.startswith("CVSS:"):
            return Severity(cvss_vector=score)
        try:
            return Severity(cvss_score=float(score))
        except (TypeError, ValueError):
            continue
    return Severity()


def _advisory_from_osv(vuln: dict) -> Advisory:
    return Advisory(
        osv_id=vuln["id"],
        aliases=list(vuln.get("aliases", [])),
        summary=vuln.get("summary"),
        details=vuln.get("details"),
        references=[r.get("url", "") for r in vuln.get("references", []) if r.get("url")],
        affected_symbols=_extract_affected_symbols(vuln),
        severity=_extract_severity(vuln),
    )


class OSVClient:
    """Query OSV.dev for advisories affecting a (package, version)."""

    def __init__(
        self,
        client: httpx.Client,
        cache=None,
        api: Optional[APIConfig] = None,
        cache_ttl: Optional[int] = None,
    ):
        self._client = client
        self._cache = cache
        self._api = api or APIConfig()
        self._ttl = cache_ttl

    def query(self, dep: Dependency) -> list[Advisory]:
        if not dep.pinned or not dep.version:
            # Without an exact version we can't query reliably; skip.
            return []
        cache_key = f"{dep.ecosystem.value}:{dep.normalized_name()}:{dep.version}"
        if self._cache is not None:
            cached = self._cache.get("osv", cache_key, self._ttl)
            if cached is not None:
                return [Advisory.model_validate(a) for a in cached]

        body = {
            "version": dep.version,
            "package": {"name": dep.name, "ecosystem": dep.ecosystem.value},
        }
        resp = self._client.post(self._api.osv_url, json=body)
        resp.raise_for_status()
        vulns = resp.json().get("vulns", []) or []
        advisories = [_advisory_from_osv(v) for v in vulns]

        if self._cache is not None:
            self._cache.set("osv", cache_key, [a.model_dump() for a in advisories])
        return advisories


class EPSSClient:
    """Fetch EPSS probability + percentile for a CVE id from FIRST.org."""

    def __init__(
        self,
        client: httpx.Client,
        cache=None,
        api: Optional[APIConfig] = None,
        cache_ttl: Optional[int] = None,
    ):
        self._client = client
        self._cache = cache
        self._api = api or APIConfig()
        self._ttl = cache_ttl

    def score(self, cve: str) -> tuple[Optional[float], Optional[float]]:
        """Return (epss, percentile); (None, None) if EPSS has no entry."""
        if self._cache is not None:
            cached = self._cache.get("epss", cve, self._ttl)
            if cached is not None:
                return cached.get("epss"), cached.get("percentile")

        resp = self._client.get(self._api.epss_url, params={"cve": cve})
        resp.raise_for_status()
        data = resp.json().get("data", []) or []
        epss = percentile = None
        if data:
            row = data[0]
            epss = float(row["epss"]) if row.get("epss") is not None else None
            percentile = (
                float(row["percentile"]) if row.get("percentile") is not None else None
            )
        if self._cache is not None:
            self._cache.set("epss", cve, {"epss": epss, "percentile": percentile})
        return epss, percentile


class KEVClient:
    """CISA Known Exploited Vulnerabilities catalog membership."""

    def __init__(
        self,
        client: httpx.Client,
        cache=None,
        api: Optional[APIConfig] = None,
        cache_ttl: Optional[int] = None,
    ):
        self._client = client
        self._cache = cache
        self._api = api or APIConfig()
        self._ttl = cache_ttl
        self._index: Optional[dict[str, str]] = None  # cveID -> dateAdded

    def _load(self) -> dict[str, str]:
        if self._index is not None:
            return self._index
        if self._cache is not None:
            cached = self._cache.get("kev", "catalog", self._ttl)
            if cached is not None:
                self._index = cached
                return self._index

        resp = self._client.get(self._api.kev_url)
        resp.raise_for_status()
        catalog = resp.json().get("vulnerabilities", []) or []
        index = {v["cveID"]: v.get("dateAdded", "") for v in catalog if v.get("cveID")}
        if self._cache is not None:
            self._cache.set("kev", "catalog", index)
        self._index = index
        return index

    def lookup(self, cve: str) -> tuple[bool, Optional[str]]:
        """Return (in_kev, date_added)."""
        index = self._load()
        if cve in index:
            return True, index[cve] or None
        return False, None
