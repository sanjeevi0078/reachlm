"""Benchmark case loading. A case is a small repo + a benign trigger + a
declared vulnerable sink, plus fixtured advisory/exploit data so the eval runs
offline and deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from reachlm.models import Advisory, Dependency, ExploitSignals, Finding, Severity


@dataclass
class BenchmarkCase:
    name: str
    dir: Path
    taxonomy: str  # reachable-static | reachable-dynamic | unreachable-dead | ...
    expected_reachable: bool | None
    poc_url: str | None
    # package / advisory / sink
    package: str
    version: str
    cve: str
    osv_id: str
    affected_symbols: list[str]
    sink_symbol: str
    source_module: str
    epss: float | None
    in_kev: bool
    cvss_score: float | None
    epss_date: str | None = None
    # static + execution
    entrypoints: list[str] = field(default_factory=list)
    trigger_module: str = "trigger"
    python: str = "3.13"  # interpreter for the case venv (old deps need old Python)
    # Extra pins for old transitive deps (e.g. "markupsafe<2.0" for jinja2 2.10).
    constraints: list[str] = field(default_factory=list)
    reachability_scenario: str = "real"  # "real" | "synthetic" (constructed scenario)

    @property
    def repo_dir(self) -> Path:
        return self.dir / "repo"


def _load_toml(path: Path) -> dict:
    from reachlm.compat import loads_toml

    return loads_toml(path.read_text(encoding="utf-8"))


def load_case(case_dir: Path) -> BenchmarkCase:
    cfg = _load_toml(case_dir / "case.toml")
    c = cfg["case"]
    pkg = cfg["package"]
    adv = cfg["advisory"]
    sink = cfg["sink"]
    exploit = cfg.get("exploit", {})
    static = cfg.get("static", {})
    trigger = cfg.get("trigger", {})
    return BenchmarkCase(
        name=c["name"],
        dir=case_dir,
        taxonomy=c.get("taxonomy", "unknown"),
        expected_reachable=c.get("expected_reachable"),
        poc_url=c.get("poc_url"),
        package=pkg["name"],
        version=pkg["version"],
        cve=adv["cve"],
        osv_id=adv.get("osv_id", adv["cve"]),
        affected_symbols=adv.get("affected_symbols", []),
        sink_symbol=sink["symbol"],
        source_module=sink.get("source_module", sink["symbol"].rsplit(".", 1)[0]),
        epss=exploit.get("epss"),
        in_kev=exploit.get("in_kev", False),
        cvss_score=exploit.get("cvss_score"),
        epss_date=exploit.get("epss_date"),
        entrypoints=static.get("entrypoints", []),
        trigger_module=trigger.get("module", "trigger"),
        python=c.get("python", "3.13"),
        constraints=pkg.get("constraints", []),
        reachability_scenario=c.get("reachability_scenario", "real"),
    )


def load_cases(benchmarks_dir: str | Path) -> list[BenchmarkCase]:
    base = Path(benchmarks_dir)
    cases = [
        load_case(p.parent)
        for p in sorted(base.glob("*/case.toml"))
    ]
    return cases


def make_finding(case: BenchmarkCase) -> Finding:
    """Build the `Finding` for a case from its fixtured advisory/exploit data."""
    return Finding(
        dependency=Dependency(name=case.package, version=case.version),
        advisory=Advisory(
            osv_id=case.osv_id,
            aliases=[case.cve],
            summary=f"{case.cve} in {case.package}",
            affected_symbols=case.affected_symbols,
            severity=Severity(cvss_score=case.cvss_score),
        ),
        exploit=ExploitSignals(epss=case.epss, in_kev=case.in_kev),
    )
