from pathlib import Path

from reachlm.config import Config
from reachlm.ingest import scan_repo
from reachlm.models import ExploitSignals

FIXTURE_REPO = Path(__file__).parent / "fixtures" / "sample_app"


def test_exploit_pressure_kev_floors_at_one():
    assert ExploitSignals(epss=0.42, in_kev=True).pressure() == 1.0
    assert ExploitSignals(epss=0.42, in_kev=False).pressure() == 0.42
    assert ExploitSignals().pressure() == 0.0


def test_scan_repo_ingestion_only(mock_vuln_apis, http_client, tmp_path):
    # static=False isolates the Phase-1 ingestion boundary.
    findings = scan_repo(
        FIXTURE_REPO,
        config=Config(),
        cache_path=tmp_path / "c.sqlite",
        client=http_client,
        static=False,
    )
    by_pkg = {f.dependency.normalized_name(): f for f in findings}

    # PyYAML, Jinja2, requests each yield one advisory; flask none; click skipped.
    assert set(by_pkg) == {"pyyaml", "jinja2", "requests"}
    assert len(findings) == 3

    pyyaml = by_pkg["pyyaml"]
    assert pyyaml.advisory.osv_id == "GHSA-pyyaml-load"
    assert pyyaml.exploit.in_kev is True
    assert pyyaml.exploit.kev_date_added == "2022-03-25"
    assert pyyaml.exploit.epss == 0.4215
    assert pyyaml.exploit.pressure() == 1.0  # KEV floor
    assert pyyaml.advisory.affected_symbols == ["yaml.load"]

    jinja = by_pkg["jinja2"]
    assert jinja.exploit.in_kev is False
    assert jinja.exploit.epss == 0.08
    assert jinja.advisory.affected_symbols == []  # range-only sink

    requests = by_pkg["requests"]
    assert requests.exploit.epss == 0.0051
    assert requests.exploit.pressure() == 0.0051

    # With static=False, no reachability is computed yet.
    assert all(f.tier1 is None and f.tier2 is None and f.ers is None for f in findings)

    # Stable identity key for later persistence/dedup.
    assert pyyaml.key == "pyyaml@5.3.1::GHSA-pyyaml-load"


def test_scan_repo_with_tier1(mock_vuln_apis, http_client, tmp_path):
    # Full pipeline: ingestion + Tier-1 reachability on the fixture repo.
    findings = scan_repo(
        FIXTURE_REPO, cache_path=tmp_path / "c.sqlite", client=http_client
    )
    by_pkg = {f.dependency.normalized_name(): f for f in findings}

    assert by_pkg["pyyaml"].tier1.verdict.value == "reachable"
    assert by_pkg["jinja2"].tier1.verdict.value == "unresolved"
    assert by_pkg["requests"].tier1.verdict.value == "unreachable"
    # No tier2_client was passed, so Tier 2 stays unset...
    assert all(f.tier2 is None for f in findings)
    # ...but Tier-3 scoring runs by default: ERS + status + lane are populated.
    assert all(f.ers is not None and f.status is not None for f in findings)


def test_scan_repo_findings_are_json_serializable(
    mock_vuln_apis, http_client, tmp_path
):
    findings = scan_repo(
        FIXTURE_REPO, cache_path=tmp_path / "c.sqlite", client=http_client
    )
    for f in findings:
        dumped = f.model_dump(mode="json")
        assert dumped["dependency"]["ecosystem"] == "PyPI"
        assert "advisory" in dumped and "exploit" in dumped
