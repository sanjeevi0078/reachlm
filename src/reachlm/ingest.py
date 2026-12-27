"""Phase-1 ingestion pipeline: dependencies -> enriched `Finding`s.

For each pinned dependency we ask OSV for advisories, then enrich every
advisory with exploit-pressure signals (EPSS per CVE, CISA KEV membership).
The result is a list of `Finding`s with `tier1`/`tier2`/`ers` still unset —
those are filled by later phases.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import httpx

from reachlm.config import Config
from reachlm.deps import parse_manifest
from reachlm.models import Dependency, ExploitSignals, Finding
from reachlm.vulndata.cache import HTTPCache
from reachlm.vulndata.clients import EPSSClient, KEVClient, OSVClient


def _exploit_signals(
    cve_ids: list[str], epss: EPSSClient, kev: KEVClient
) -> ExploitSignals:
    """Aggregate EPSS + KEV across a finding's CVE ids (worst case wins)."""
    best_epss: Optional[float] = None
    best_pct: Optional[float] = None
    in_kev = False
    kev_date: Optional[str] = None

    for cve in cve_ids:
        score, pct = epss.score(cve)
        if score is not None and (best_epss is None or score > best_epss):
            best_epss, best_pct = score, pct
        listed, date_added = kev.lookup(cve)
        if listed:
            in_kev = True
            kev_date = kev_date or date_added

    return ExploitSignals(
        epss=best_epss,
        epss_percentile=best_pct,
        in_kev=in_kev,
        kev_date_added=kev_date,
    )


def ingest_dependencies(
    deps: list[Dependency],
    osv: OSVClient,
    epss: EPSSClient,
    kev: KEVClient,
) -> list[Finding]:
    """Core ingestion: enrich a dependency list into findings (clients injected)."""
    findings: list[Finding] = []
    for dep in deps:
        for advisory in osv.query(dep):
            cve_ids = advisory.cve_ids()
            exploit = (
                _exploit_signals(cve_ids, epss, kev)
                if cve_ids
                else ExploitSignals()
            )
            findings.append(
                Finding(dependency=dep, advisory=advisory, exploit=exploit)
            )
    return findings


def scan_repo(
    repo_path: str | Path,
    config: Optional[Config] = None,
    cache_path: str | Path = ".reachlm_cache.sqlite",
    client: Optional[httpx.Client] = None,
    static: bool = True,
    tier2_client=None,
    extra_entrypoints: Optional[list[str]] = None,
    include_test_docs: bool = False,
) -> list[Finding]:
    """End-to-end scan: discover manifests, parse, ingest, classify reachability.

    Looks for requirements*.txt and poetry.lock at the repo root. A live
    `httpx.Client` and on-disk cache are created unless injected (tests inject).
    When `static` is set (default), Tier-1 two-graph reachability is computed and
    each finding's `tier1` is populated. If `tier2_client` (an LLMClient) is given,
    findings the static layer left `unresolved` are adjudicated by Tier 2.
    """
    config = config or Config()
    repo_path = Path(repo_path)

    manifests: list[Path] = []
    poetry = repo_path / "poetry.lock"
    if poetry.exists():
        manifests.append(poetry)
    manifests.extend(sorted(repo_path.glob("requirements*.txt")))

    deps: dict[str, Dependency] = {}
    for manifest in manifests:
        for dep in parse_manifest(manifest):
            deps.setdefault(dep.normalized_name(), dep)

    owns_client = client is None
    client = client or httpx.Client(timeout=config.api.timeout_seconds)
    cache = HTTPCache(cache_path)
    try:
        osv = OSVClient(client, cache, config.api, config.cache_ttl_seconds)
        epss = EPSSClient(client, cache, config.api, config.cache_ttl_seconds)
        kev = KEVClient(client, cache, config.api, config.cache_ttl_seconds)
        findings = ingest_dependencies(list(deps.values()), osv, epss, kev)
    finally:
        cache.close()
        if owns_client:
            client.close()

    if (static or tier2_client is not None) and findings:
        from reachlm.static import StaticAnalyzer

        analyzer = StaticAnalyzer(
            repo_path,
            extra_entrypoints=extra_entrypoints,
            include_test_docs=include_test_docs,
        )
        analyzer.annotate(findings)
        if tier2_client is not None:
            from reachlm.llm import Tier2Adjudicator

            Tier2Adjudicator(tier2_client).adjudicate_findings(findings, analyzer)

        # Tier 3: ERS + banding + routing (no network; needs no API key).
        from reachlm.scoring import adjudicate

        adjudicate(findings, config)
    return findings
