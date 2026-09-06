from reachlm.models import Dependency
from reachlm.vulndata.cache import HTTPCache
from reachlm.vulndata.clients import EPSSClient, KEVClient, OSVClient


def test_osv_query_extracts_advisory_and_symbols(mock_vuln_apis, http_client):
    osv = OSVClient(http_client)
    advisories = osv.query(Dependency(name="PyYAML", version="5.3.1"))

    assert len(advisories) == 1
    adv = advisories[0]
    assert adv.osv_id == "GHSA-pyyaml-load"
    assert "CVE-2020-1747" in adv.aliases
    # ecosystem_specific.imports -> "yaml.load"
    assert adv.affected_symbols == ["yaml.load"]
    assert adv.cve_ids() == ["CVE-2020-1747"]


def test_osv_range_only_advisory_has_no_symbols_but_keeps_cvss(
    mock_vuln_apis, http_client
):
    osv = OSVClient(http_client)
    adv = osv.query(Dependency(name="Jinja2", version="2.10"))[0]
    assert adv.affected_symbols == []  # module-level sink fallback later
    assert adv.severity.cvss_vector.startswith("CVSS:3.1/")


def test_osv_skips_unpinned_dependency(mock_vuln_apis, http_client):
    osv = OSVClient(http_client)
    assert osv.query(Dependency(name="click", version="8.0", pinned=False)) == []


def test_osv_uses_cache_on_second_call(mock_vuln_apis, http_client, tmp_path):
    cache = HTTPCache(tmp_path / "c.sqlite")
    osv = OSVClient(http_client, cache=cache)
    dep = Dependency(name="PyYAML", version="5.3.1")

    osv.query(dep)
    osv.query(dep)
    # One network round-trip; the second call is served from cache.
    assert mock_vuln_apis.calls.call_count == 1
    cache.close()


def test_epss_score(mock_vuln_apis, http_client):
    epss = EPSSClient(http_client)
    score, pct = epss.score("CVE-2020-1747")
    assert score == 0.4215
    assert pct == 0.97


def test_epss_missing_cve_returns_none(mock_vuln_apis, http_client):
    epss = EPSSClient(http_client)
    assert epss.score("CVE-9999-0000") == (None, None)


def test_kev_lookup(mock_vuln_apis, http_client):
    kev = KEVClient(http_client)
    listed, date = kev.lookup("CVE-2020-1747")
    assert listed is True
    assert date == "2022-03-25"
    assert kev.lookup("CVE-2019-10906") == (False, None)
