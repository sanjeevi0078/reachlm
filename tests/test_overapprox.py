from pathlib import Path

from reachlm.models import Advisory, Dependency, Finding, StaticVerdict
from reachlm.static import EdgeKind, StaticAnalyzer

SAMPLE_APP = Path(__file__).parent / "fixtures" / "sample_app"
BENCH = Path(__file__).resolve().parents[1] / "benchmarks"


def _finding(pkg: str, version: str, symbols: list[str] | None = None) -> Finding:
    return Finding(
        dependency=Dependency(name=pkg, version=version),
        advisory=Advisory(osv_id=f"TEST-{pkg}", affected_symbols=symbols or []),
    )


def test_overapprox_lists_dict_and_getattr_candidates_on_sample_app():
    analyzer = StaticAnalyzer(SAMPLE_APP)
    graph = analyzer.build_overapprox_graph([_finding("Jinja2", "2.10")])
    cand_pairs = {(e.caller, e.target) for e in graph.candidate_edges}
    # dispatch() must include render_report as a candidate target via HANDLERS / getattr
    assert ("app:dispatch", "app:render_report") in cand_pairs
    assert any(s.caller == "app:dispatch" and s.bounded for s in graph.unresolved_sites)


def test_pruning_candidate_edge_flips_graph_reachability(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def safe_handler(x):\n"
        "    return str(x)\n\n"
        "def risky_handler(x):\n"
        "    return yaml.load(x)\n\n"
        "HANDLERS = {'safe': safe_handler, 'risky': risky_handler}\n\n"
        "def entry(data):\n"
        "    fn = HANDLERS.get('safe')\n"
        "    return fn(data)\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["entry"])
    finding = _finding("PyYAML", "5.3.1", ["yaml.load"])
    graph = analyzer.build_overapprox_graph([finding])

    risky_edges = [
        e for e in graph.candidate_edges
        if e.caller == "app:entry" and e.target == "app:risky_handler"
    ]
    safe_edges = [
        e for e in graph.candidate_edges
        if e.caller == "app:entry" and e.target == "app:safe_handler"
    ]
    assert len(risky_edges) == 1
    assert len(safe_edges) == 1

    # With no pruning, over-approximate graph reaches sink ONLY via guessed candidate edge -> UNRESOLVED.
    before = analyzer.resolve_reachability(finding, graph=graph)
    assert before.verdict is StaticVerdict.UNRESOLVED

    # Pruning ONLY the false candidate edge renders the sink unreachable.
    after = analyzer.resolve_reachability(
        finding, graph=graph, pruned_edge_ids={risky_edges[0].edge_id}
    )
    assert after.verdict is StaticVerdict.UNREACHABLE


def test_polymorphic_method_and_subclass_override_candidates(tmp_path):
    (tmp_path / "workers.py").write_text(
        "import yaml\n\n"
        "class Base:\n"
        "    def execute(self, data):\n"
        "        return self.run(data)\n"
        "    def run(self, data):\n"
        "        return str(data)\n\n"
        "class SafeWorker(Base):\n"
        "    def run(self, data):\n"
        "        return data.strip()\n\n"
        "class UnsafeWorker(Base):\n"
        "    def run(self, data):\n"
        "        return yaml.load(data)\n\n"
        "def dispatch(worker, data):\n"
        "    return worker.run(data)\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["dispatch", "Base.execute"])
    finding = _finding("PyYAML", "5.3.1", ["yaml.load"])
    graph = analyzer.build_overapprox_graph([finding])

    cand_targets = {(e.caller, e.target) for e in graph.candidate_edges}
    assert ("workers:dispatch", "workers:SafeWorker.run") in cand_targets
    assert ("workers:dispatch", "workers:UnsafeWorker.run") in cand_targets
    assert ("workers:Base.execute", "workers:UnsafeWorker.run") in cand_targets


def test_importlib_and_callback_candidates(tmp_path):
    (tmp_path / "plugins_safe.py").write_text("def handle(x):\n    return x\n")
    (tmp_path / "plugins_risky.py").write_text(
        "import yaml\ndef handle(x):\n    return yaml.load(x)\n"
    )
    (tmp_path / "runner.py").write_text(
        "import importlib\n"
        "from plugins_safe import handle as safe_cb\n"
        "from plugins_risky import handle as risky_cb\n\n"
        "def apply_cb(cb, data):\n"
        "    return cb(data)\n\n"
        "def main_cb(data):\n"
        "    return apply_cb(safe_cb, data)\n\n"
        "def main_dyn(mod_name, data):\n"
        "    mod = importlib.import_module(mod_name)\n"
        "    return mod.handle(data)\n\n"
        "DISABLED = [risky_cb]\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["main_cb", "main_dyn"])
    graph = analyzer.build_overapprox_graph()
    pairs = {(e.caller, e.target) for e in graph.candidate_edges}
    assert ("runner:apply_cb", "plugins_safe:handle") in pairs
    assert ("runner:apply_cb", "plugins_risky:handle") in pairs
    assert ("runner:main_dyn", "plugins_safe:handle") in pairs
    assert ("runner:main_dyn", "plugins_risky:handle") in pairs


def test_star_import_becomes_candidate_when_jedi_disabled(tmp_path):
    (tmp_path / "mod_a.py").write_text("def worker():\n    return 1\n")
    (tmp_path / "main.py").write_text(
        "from mod_a import *\n\ndef run():\n    return worker()\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["run"], use_jedi=False)
    graph = analyzer.build_overapprox_graph()
    assert any(
        e.kind is EdgeKind.CANDIDATE
        and e.caller == "main:run"
        and e.target == "mod_a:worker"
        for e in graph.candidate_edges
    )


def test_unbounded_eval_keeps_finding_unresolved_even_after_pruning(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def dead_sink(x):\n"
        "    return yaml.load(x)\n\n"
        "def run(code):\n"
        "    return eval(code)\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["run"])
    finding = _finding("PyYAML", "5.3.1", ["yaml.load"])
    graph = analyzer.build_overapprox_graph([finding])
    outcome = analyzer.resolve_reachability(finding, graph=graph, pruned_edge_ids=set())
    assert outcome.verdict is StaticVerdict.UNRESOLVED
