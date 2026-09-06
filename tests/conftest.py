"""Shared test fixtures: deterministic mock responses for OSV / EPSS / KEV.

Wiring respx here lets every pipeline test run fully offline with a fixed,
known vuln-data universe matching the sample_app dependency set.
"""

import json

import httpx
import pytest
import respx

# --- Mock vuln-data universe (keyed by normalized package name / CVE) -------

OSV_DB = {
    "pyyaml": {
        "vulns": [
            {
                "id": "GHSA-pyyaml-load",
                "aliases": ["CVE-2020-1747"],
                "summary": "Arbitrary code execution via yaml.load with FullLoader bypass.",
                "details": "Use of the unsafe loader allows code execution.",
                "references": [{"url": "https://example.com/pyyaml"}],
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "PyYAML"},
                        "ecosystem_specific": {
                            "imports": [{"path": "yaml", "symbols": ["load"]}]
                        },
                    }
                ],
            }
        ]
    },
    "jinja2": {
        "vulns": [
            {
                "id": "GHSA-jinja-sandbox",
                "aliases": ["CVE-2019-10906"],
                "summary": "Sandbox escape in the Jinja2 templating engine.",
                "references": [{"url": "https://example.com/jinja"}],
                # Range-only advisory: no symbol data -> module-level sink later.
                "affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"}}],
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
            }
        ]
    },
    "requests": {
        "vulns": [
            {
                "id": "GHSA-requests-redirect",
                "aliases": ["CVE-2018-18074"],
                "summary": "Credentials leak on redirect.",
                "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}}],
            }
        ]
    },
    # flask has no advisories in our universe.
    "flask": {"vulns": []},
}

EPSS_DB = {
    "CVE-2020-1747": {"epss": "0.42150", "percentile": "0.97000"},
    "CVE-2019-10906": {"epss": "0.08000", "percentile": "0.61000"},
    "CVE-2018-18074": {"epss": "0.00510", "percentile": "0.21000"},
}

KEV_CVES = {"CVE-2020-1747": "2022-03-25"}  # only PyYAML is actively exploited here


def _normalize(name: str) -> str:
    import re

    return re.sub(r"[-_.]+", "-", name).lower()


def _osv_side_effect(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    name = _normalize(body["package"]["name"])
    return httpx.Response(200, json=OSV_DB.get(name, {"vulns": []}))


def _epss_side_effect(request: httpx.Request) -> httpx.Response:
    cve = request.url.params.get("cve")
    row = EPSS_DB.get(cve)
    data = [{"cve": cve, **row}] if row else []
    return httpx.Response(200, json={"status": "OK", "data": data})


def _kev_side_effect(request: httpx.Request) -> httpx.Response:
    vulns = [
        {"cveID": cve, "dateAdded": date, "vendorProject": "x", "product": "y"}
        for cve, date in KEV_CVES.items()
    ]
    return httpx.Response(200, json={"title": "CISA KEV", "vulnerabilities": vulns})


@pytest.fixture
def mock_vuln_apis():
    """Patch all three vuln-data endpoints with the mock universe above."""
    with respx.mock(assert_all_called=False) as router:
        router.post("https://api.osv.dev/v1/query").mock(side_effect=_osv_side_effect)
        router.get("https://api.first.org/data/v1/epss").mock(
            side_effect=_epss_side_effect
        )
        router.get(
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json"
        ).mock(side_effect=_kev_side_effect)
        yield router


@pytest.fixture
def http_client():
    with httpx.Client() as client:
        yield client
