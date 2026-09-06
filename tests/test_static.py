from pathlib import Path

from reachlm.models import Advisory, Dependency, Finding, StaticVerdict
from reachlm.static import StaticAnalyzer
from reachlm.static.index import build_index

SAMPLE_APP = Path(__file__).parent / "fixtures" / "sample_app"


def _finding(pkg: str, version: str, symbols: list[str] | None = None) -> Finding:
    return Finding(
        dependency=Dependency(name=pkg, version=version),
        advisory=Advisory(osv_id=f"TEST-{pkg}", affected_symbols=symbols or []),
    )


# --- indexing & entry points -------------------------------------------------


def test_index_finds_functions_and_entrypoints():
    index = build_index(SAMPLE_APP)
    assert "app:upload_config" in index.functions
    assert "config_loader:load_config" in index.functions
    assert "helpers:fetch" in index.functions

    entrypoints = {n for n, f in index.functions.items() if f.is_entrypoint}
    # Both Flask routes are detected; plain functions are not entry points.
    assert entrypoints == {"app:upload_config", "app:dispatch"}


def test_dynamic_dispatch_is_tagged():
    index = build_index(SAMPLE_APP)
    analyzer = StaticAnalyzer(SAMPLE_APP)
    dispatch = analyzer.index.functions["app:dispatch"]
    assert dispatch.has_dynamic  # getattr(...) reflection flagged


# --- the three reachability outcomes ----------------------------------------


def test_reachable_sink_pyyaml():
    analyzer = StaticAnalyzer(SAMPLE_APP)
    result = analyzer.classify(_finding("PyYAML", "5.3.1", ["yaml.load"]))
    assert result.verdict is StaticVerdict.REACHABLE
    # /config route -> load_config -> yaml.load is one hop.
    assert result.distance == 1
    # The actual entry->sink call path is recorded for the UI.
    assert result.path == ["app:upload_config", "config_loader:load_config"]


def test_unresolved_sink_jinja2_dynamic_only():
    analyzer = StaticAnalyzer(SAMPLE_APP)
    result = analyzer.classify(_finding("Jinja2", "2.10"))  # module-level sink
    assert result.verdict is StaticVerdict.UNRESOLVED
    # The reason cites the reflection site rather than silently saying "safe".
    assert any("getattr" in r for r in result.unresolved_reasons)


def test_unreachable_sink_requests_dead_code():
    analyzer = StaticAnalyzer(SAMPLE_APP)
    result = analyzer.classify(_finding("requests", "2.19.1"))
    assert result.verdict is StaticVerdict.UNREACHABLE


def test_unused_package_is_unreachable():
    analyzer = StaticAnalyzer(SAMPLE_APP)
    # click is declared as a dep but never imported/called anywhere.
    result = analyzer.classify(_finding("click", "8.0"))
    assert result.verdict is StaticVerdict.UNREACHABLE
    assert any("no call into" in r for r in result.unresolved_reasons)


# --- jedi-backed resolution (the case ast import-maps cannot resolve) --------


def test_jedi_resolves_star_import_call(tmp_path):
    (tmp_path / "mod_a.py").write_text("def worker():\n    return 1\n")
    (tmp_path / "main.py").write_text(
        "from mod_a import *\n\n"
        "def run():\n"
        "    return worker()\n"
    )
    # `from mod_a import *` is opaque to the ast import-map; only jedi can link
    # run() -> mod_a.worker. With jedi off, the edge must NOT appear.
    with_jedi = StaticAnalyzer(tmp_path, extra_entrypoints=["run"], use_jedi=True)
    without_jedi = StaticAnalyzer(tmp_path, extra_entrypoints=["run"], use_jedi=False)
    assert "mod_a:worker" in with_jedi._reachable
    assert "mod_a:worker" not in without_jedi._reachable
