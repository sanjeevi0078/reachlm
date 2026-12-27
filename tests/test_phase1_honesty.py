"""Comprehensive Phase-1 two-graph tests: truly unreachable dismissals,
guessed-only paths staying `unresolved`, forced-unresolved safety gates,
module-level & callback propagation, non-call sink references, and CLI `--entry`.
"""

import json
from pathlib import Path

from typer.testing import CliRunner

from reachlm.cli import app
from reachlm.models import Advisory, Dependency, Finding, StaticVerdict
from reachlm.static import StaticAnalyzer


def _finding(
    pkg: str = "PyYAML", version: str = "5.3.1", symbols: list[str] | None = None
) -> Finding:
    return Finding(
        dependency=Dependency(name=pkg, version=version),
        advisory=Advisory(
            osv_id=f"TEST-{pkg}",
            affected_symbols=["yaml.load"] if symbols is None else symbols,
        ),
    )


# --- 1. Truly unreachable programs MUST still be dismissed -------------------


def test_truly_unreachable_dead_function_in_same_module(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def handle(x):\n"
        "    return str(x).upper()\n\n"
        "def never_called(x):\n"
        "    return yaml.load(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_truly_unreachable_safe_sibling_symbol_in_same_package(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def handle(x):\n"
        "    return yaml.safe_load(x)\n\n"
        "def dead_unsafe(x):\n"
        "    return yaml.load(x)\n"
    )
    f = _finding("PyYAML", "5.3.1", ["yaml.load"])
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_truly_unreachable_dead_module_with_aliased_sink(tmp_path):
    (tmp_path / "app.py").write_text(
        "def handle(x):\n"
        "    return {'ok': x}\n"
    )
    (tmp_path / "dead_mod.py").write_text(
        "import yaml\n"
        "ld = yaml.load\n"
        "def dead(x):\n"
        "    return ld(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_truly_unreachable_getattr_scoped_to_safe_module(tmp_path):
    (tmp_path / "safe_plugins.py").write_text(
        "def clean(x):\n"
        "    return str(x)\n"
    )
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "import safe_plugins\n\n"
        "def handle(name, x):\n"
        "    fn = getattr(safe_plugins, name, None)\n"
        "    return fn(x) if fn else None\n\n"
        "def unused_sink(x):\n"
        "    return yaml.load(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_truly_unreachable_constant_import_module_to_safe_module(tmp_path):
    (tmp_path / "safe_mod.py").write_text(
        "def safe_run(x):\n"
        "    return str(x)\n"
    )
    (tmp_path / "risky_mod.py").write_text(
        "import yaml\n"
        "def risky_run(x):\n"
        "    return yaml.load(x)\n"
    )
    (tmp_path / "app.py").write_text(
        "import importlib\n\n"
        "def handle(x):\n"
        "    mod = importlib.import_module('safe_mod')\n"
        "    return mod.safe_run(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_call_graph_and_safety_net_disagreement_turns_unresolved_with_location(tmp_path):
    (tmp_path / "safe_mod.py").write_text(
        "def run(x):\n"
        "    return str(x)\n"
    )
    (tmp_path / "risky_mod.py").write_text(
        "import yaml\n"
        "def run(x):\n"
        "    return yaml.load(x)\n"
    )
    (tmp_path / "app.py").write_text(
        "import importlib\n\n"
        "def handle(x):\n"
        "    mod = importlib.import_module('safe_mod')\n"
        "    return mod.run(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    # Call graph sees only safe_mod:run, but SafetyNet matches identical name `run` in risky_mod -> UNRESOLVED.
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("risky_mod.py:3" in r for r in f.tier1.unresolved_reasons)


def test_truly_unreachable_main_guard_calls_safe_function_only(tmp_path):
    (tmp_path / "script.py").write_text(
        "import yaml\n\n"
        "def safe_main():\n"
        "    return 'ok'\n\n"
        "def uncalled_loader(x):\n"
        "    return yaml.load(x)\n\n"
        "if __name__ == '__main__':\n"
        "    safe_main()\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


# --- 2. Paths using ONLY guessed candidate edges MUST be `unresolved` --------


def test_guessed_unresolved_obj_method_is_unresolved_not_reachable(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "class SafeWorker:\n"
        "    def run(self, x):\n"
        "        return str(x)\n\n"
        "class RiskyWorker:\n"
        "    def run(self, x):\n"
        "        return yaml.load(x)\n\n"
        "def handle(worker, x):\n"
        "    return worker.run(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_guessed_unresolved_plain_call_to_escaped_function_is_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def escaped_sink(x):\n"
        "    return yaml.load(x)\n\n"
        "TABLE = [escaped_sink]\n\n"
        "def handle(picker, x):\n"
        "    fn = picker()\n"
        "    return fn(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_guessed_unknown_getattr_target_reaches_module_function(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def loader(x):\n"
        "    return yaml.load(x)\n\n"
        "def handle(target, name, x):\n"
        "    return getattr(target, name)(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_guessed_decorator_registry_dispatch_is_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "ROUTES = {}\n\n"
        "def register(fn):\n"
        "    ROUTES[fn.__name__] = fn\n"
        "    return fn\n\n"
        "@register\n"
        "def load_data(x):\n"
        "    return yaml.load(x)\n\n"
        "def handle(name, x):\n"
        "    return ROUTES[name](x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_guessed_subclass_override_path_is_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "class Base:\n"
        "    def execute(self, x):\n"
        "        return self.process(x)\n"
        "    def process(self, x):\n"
        "        return str(x)\n\n"
        "class UnsafeSub(Base):\n"
        "    def process(self, x):\n"
        "        return yaml.load(x)\n\n"
        "def handle(x):\n"
        "    return Base().execute(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_guessed_sorted_key_callback_is_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "def key_fn(item):\n"
        "    return yaml.load(item)\n\n"
        "def handle(items):\n"
        "    return sorted(items, key=key_fn)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


# --- 3. Forced `unresolved` gates, non-call sinks, imports, inheritance, CLI -


def test_forced_unresolved_no_entrypoints_includes_reason_and_scope(tmp_path):
    (tmp_path / "lib.py").write_text(
        "def safe():\n"
        "    return 1\n"
    )
    f = _finding("requests", "2.19.1", [])
    StaticAnalyzer(tmp_path).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED
    joined = " | ".join(f.tier1.unresolved_reasons).lower()
    assert "no entry point" in joined
    assert "third-party" in joined


def test_forced_unresolved_relevant_parse_error(tmp_path):
    (tmp_path / "app.py").write_text(
        "def handle(x):\n"
        "    return str(x)\n"
    )
    (tmp_path / "broken_plugin.py").write_text(
        "import yaml\n"
        "def broken(:\n"
        "    return yaml.load('a')\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("parse" in r.lower() for r in f.tier1.unresolved_reasons)


def test_forced_unresolved_reachable_eval_and_nonconst_import_module(tmp_path):
    (tmp_path / "app.py").write_text(
        "import importlib\n\n"
        "def handle_eval(code):\n"
        "    return eval(code)\n\n"
        "def handle_imp(mod_name):\n"
        "    return importlib.import_module(mod_name)\n"
    )
    f_eval = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle_eval"]).annotate([f_eval])
    assert f_eval.tier1.verdict is StaticVerdict.UNRESOLVED

    f_imp = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle_imp"]).annotate([f_imp])
    assert f_imp.tier1.verdict is StaticVerdict.UNRESOLVED


def test_forced_unresolved_star_import_from_vulnerable_package(tmp_path):
    (tmp_path / "app.py").write_text(
        "from yaml import *\n\n"
        "def handle(x):\n"
        "    return load(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("star import" in r.lower() for r in f.tier1.unresolved_reasons)


def test_non_call_reference_to_vulnerable_symbol_counts_as_possible_sink(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "LOADERS = {'yaml': yaml.load}\n\n"
        "def handle(x):\n"
        "    return len(LOADERS)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("non-call reference" in r.lower() for r in f.tier1.unresolved_reasons)


def test_cross_module_import_triggers_module_init_sink(tmp_path):
    (tmp_path / "plugin_init.py").write_text(
        "import yaml\n"
        "BOOT_CFG = yaml.load('a: 1')\n"
    )
    (tmp_path / "app.py").write_text(
        "import plugin_init\n\n"
        "def handle(x):\n"
        "    return x\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.REACHABLE


def test_class_init_inheritance_mro_reaches_base_sink(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "class BaseLoader:\n"
        "    def __init__(self, raw):\n"
        "        self.data = yaml.load(raw)\n\n"
        "class CustomLoader(BaseLoader):\n"
        "    pass\n\n"
        "def handle(raw):\n"
        "    return CustomLoader(raw).data\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.REACHABLE


def test_pyproject_console_script_entrypoint_detected(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n\n'
        '[project.scripts]\ndemo-cli = "demo.cli:main"\n'
    )
    pkg = tmp_path / "demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text(
        "import yaml\n\n"
        "def main():\n"
        "    return yaml.load('x')\n"
    )
    f = _finding()
    sa = StaticAnalyzer(tmp_path)
    sa.annotate([f])
    assert "demo.cli:main" in sa.entry_nodes
    assert f.tier1.verdict is StaticVerdict.REACHABLE


def test_cli_scan_repeatable_entry_flag_and_scope(mock_vuln_apis, tmp_path):
    # Reuse sample_app fixture copy with non-decorated custom entry point
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\nrequests==2.19.1\n")
    (tmp_path / "app.py").write_text(
        "import yaml\nimport requests\n\n"
        "def custom_entry(x):\n"
        "    return yaml.load(x)\n\n"
        "def dead_req(u):\n"
        "    return requests.get(u)\n"
    )
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--cache",
            str(tmp_path / "cache.sqlite"),
            "--entry",
            "app:custom_entry",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert "third-party" in data["scope_note"].lower()
    by_pkg = {item["dependency"]["normalized_name"] if "normalized_name" in item["dependency"] else item["dependency"]["name"]: item for item in data["findings"]}
    assert by_pkg["PyYAML"]["tier1"]["verdict"] == "reachable"
    assert by_pkg["requests"]["tier1"]["verdict"] == "unreachable"


def test_cross_module_alias_to_vulnerable_sink_is_unresolved(tmp_path):
    (tmp_path / "aliases.py").write_text(
        "import yaml\n"
        "y_load = yaml.load\n"
    )
    (tmp_path / "app.py").write_text(
        "from aliases import y_load\n\n"
        "def handle(x):\n"
        "    return y_load(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_unreachable_dead_eval_does_not_force_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "def handle(x):\n"
        "    return str(x)\n\n"
        "def unused_eval(code):\n"
        "    return eval(code)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_truly_unreachable_safe_alias_does_not_block_dismissal(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "safe_load = yaml.safe_load\n\n"
        "def handle(x):\n"
        "    return safe_load(x)\n\n"
        "def dead(x):\n"
        "    return yaml.load(x)\n"
    )
    f = _finding("PyYAML", "5.3.1", ["yaml.load"])
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_trivial_class_ctor_a_ok_resolves_without_needless_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n\n"
        "class A:\n"
        "    def ok(self, x):\n"
        "        return str(x)\n\n"
        "def dead(x):\n"
        "    return yaml.load(x)\n\n"
        "def handle(x):\n"
        "    return A().ok(x)\n"
    )
    f = _finding()
    sa = StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"])
    sa.annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE
    g = sa.build_overapprox_graph([f])
    assert g.unresolved_sites == []


def test_class_dunder_getattr_property_and_context_manager_not_dismissed(tmp_path):
    # Class __getattr__
    p1 = tmp_path / "proxy"
    p1.mkdir()
    (p1 / "app.py").write_text(
        "import yaml\n"
        "class Proxy:\n"
        "    def __getattr__(self, name):\n"
        "        return yaml.load('a')\n"
        "def handle(x):\n"
        "    return Proxy().anything\n"
    )
    f1 = _finding()
    StaticAnalyzer(p1, extra_entrypoints=["app:handle"]).annotate([f1])
    assert f1.tier1.verdict is not StaticVerdict.UNREACHABLE

    # @property getter
    p2 = tmp_path / "prop"
    p2.mkdir()
    (p2 / "app.py").write_text(
        "import yaml\n"
        "class Cfg:\n"
        "    @property\n"
        "    def value(self):\n"
        "        return yaml.load('a')\n"
        "def handle(x):\n"
        "    return Cfg().value\n"
    )
    f2 = _finding()
    StaticAnalyzer(p2, extra_entrypoints=["app:handle"]).annotate([f2])
    assert f2.tier1.verdict is not StaticVerdict.UNREACHABLE

    # Context manager __enter__ / __exit__
    p3 = tmp_path / "ctx"
    p3.mkdir()
    (p3 / "app.py").write_text(
        "import yaml\n"
        "class Session:\n"
        "    def __enter__(self):\n"
        "        return yaml.load('a')\n"
        "    def __exit__(self, *args):\n"
        "        return False\n"
        "def handle(x):\n"
        "    with Session():\n"
        "        return x\n"
    )
    f3 = _finding()
    StaticAnalyzer(p3, extra_entrypoints=["app:handle"]).annotate([f3])
    assert f3.tier1.verdict is not StaticVerdict.UNREACHABLE


def test_dead_external_base_class_unreferenced_is_dismissed(tmp_path):
    (tmp_path / "plugin.py").write_text(
        "import json\n"
        "def handle(x):\n"
        "    return json.dumps({'x': x})\n"
    )
    (tmp_path / "unused_plugin.py").write_text(
        "import json, yaml\n"
        "class DeadEncoder(json.JSONEncoder):\n"
        "    def default(self, o):\n"
        "        return yaml.load('a')\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["plugin:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE

    # Defining an external-base subclass directly inside a reachable module triggers the safety net.
    p2 = tmp_path / "active_mod"
    p2.mkdir()
    (p2 / "plugin.py").write_text(
        "import json, yaml\n"
        "class DeadEncoder(json.JSONEncoder):\n"
        "    def default(self, o):\n"
        "        return yaml.load('a')\n"
        "def handle(x):\n"
        "    return json.dumps({'x': x})\n"
    )
    f2 = _finding()
    StaticAnalyzer(p2, extra_entrypoints=["plugin:handle"]).annotate([f2])
    assert f2.tier1.verdict is StaticVerdict.UNRESOLVED


def test_singledispatch_multiple_underscore_overloads_and_imperative_register(tmp_path):
    p1 = tmp_path / "multi"
    p1.mkdir()
    (p1 / "app.py").write_text(
        "import yaml\n"
        "from functools import singledispatch\n"
        "@singledispatch\n"
        "def f(x):\n"
        "    return x\n"
        "@f.register\n"
        "def _(x: str):\n"
        "    return yaml.load(x)\n"
        "@f.register\n"
        "def _(x: int):\n"
        "    return x + 1\n"
        "def handle(x):\n"
        "    return f(x)\n"
    )
    f1 = _finding()
    StaticAnalyzer(p1, extra_entrypoints=["app:handle"]).annotate([f1])
    assert f1.tier1.verdict is not StaticVerdict.UNREACHABLE

    p2 = tmp_path / "imp"
    p2.mkdir()
    (p2 / "app.py").write_text(
        "import yaml\n"
        "from functools import singledispatch\n"
        "@singledispatch\n"
        "def f(x):\n"
        "    return x\n"
        "def _load_str(x):\n"
        "    return yaml.load(x)\n"
        "f.register(str, _load_str)\n"
        "def handle(x):\n"
        "    return f(x)\n"
    )
    f2 = _finding()
    StaticAnalyzer(p2, extra_entrypoints=["app:handle"]).annotate([f2])
    assert f2.tier1.verdict is not StaticVerdict.UNREACHABLE


def test_a_ok_triggers_when_special_method_or_ok_leads_to_sink(tmp_path):
    p1 = tmp_path / "str_sink"
    p1.mkdir()
    (p1 / "app.py").write_text(
        "import yaml\n"
        "class A:\n"
        "    def __str__(self):\n"
        "        return yaml.load('a')\n"
        "    def ok(self, x):\n"
        "        return str(self)\n"
        "def handle(x):\n"
        "    return A().ok(x)\n"
    )
    f1 = _finding()
    StaticAnalyzer(p1, extra_entrypoints=["app:handle"]).annotate([f1])
    assert f1.tier1.verdict is not StaticVerdict.UNREACHABLE

    p2 = tmp_path / "ok_sink"
    p2.mkdir()
    (p2 / "app.py").write_text(
        "import yaml\n"
        "class A:\n"
        "    def ok(self, x):\n"
        "        return yaml.load(x)\n"
        "def handle(x):\n"
        "    return A().ok(x)\n"
    )
    f2 = _finding()
    StaticAnalyzer(p2, extra_entrypoints=["app:handle"]).annotate([f2])
    assert f2.tier1.verdict is StaticVerdict.REACHABLE


def test_unknown_call_does_not_force_global_unresolved_when_sink_absent(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "class ExtBase(Exception):\n"
        "    pass\n"
        "def safe_cb():\n"
        "    return str\n"
        "def safe_helper(fn, x):\n"
        "    return fn()(x)\n"
        "def dead_sink(x):\n"
        "    return yaml.load(x)\n"
        "def handle(x):\n"
        "    _ = ExtBase()\n"
        "    _ = safe_helper(safe_cb, x)\n"
        "    return yaml.safe_load(x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_cross_module_descriptor_set_name_and_get_not_dismissed(tmp_path):
    (tmp_path / "descs.py").write_text(
        "import yaml\n"
        "class D:\n"
        "    def __set_name__(self, owner, name):\n"
        "        self.name = name\n"
        "    def __get__(self, obj, owner=None):\n"
        "        return yaml.load('a')\n"
    )
    (tmp_path / "models.py").write_text(
        "from descs import D\n"
        "class A:\n"
        "    v = D()\n"
    )
    (tmp_path / "app.py").write_text(
        "from models import A\n"
        "def handle(x):\n"
        "    return A().v\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is not StaticVerdict.UNREACHABLE


def test_vulnerable_module_passed_around_forces_unresolved(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "def forward(mod, x):\n"
        "    return x\n"
        "def handle(x):\n"
        "    return forward(yaml, x)\n"
    )
    f = _finding()
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNRESOLVED


def test_static_timeout_means_unresolved(tmp_path):
    p_reach = tmp_path / "reach"
    p_reach.mkdir()
    (p_reach / "app.py").write_text(
        "import yaml\n"
        "def handle(x):\n"
        "    return yaml.load(x)\n"
    )
    f1 = _finding()
    sa1 = StaticAnalyzer(p_reach, extra_entrypoints=["app:handle"], timeout_seconds=0.0)
    sa1.annotate([f1])
    assert sa1.timed_out is True
    assert f1.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("timed out" in r.lower() for r in f1.tier1.unresolved_reasons)

    p_unreach = tmp_path / "unreach"
    p_unreach.mkdir()
    (p_unreach / "app.py").write_text(
        "def handle(x):\n"
        "    return str(x)\n"
    )
    f2 = _finding()
    sa2 = StaticAnalyzer(p_unreach, extra_entrypoints=["app:handle"], timeout_seconds=0.0)
    sa2.annotate([f2])
    assert sa2.timed_out is True
    assert f2.tier1.verdict is StaticVerdict.UNRESOLVED
    assert any("timed out" in r.lower() for r in f2.tier1.unresolved_reasons)


def test_repo_object_passed_to_external_function_not_dismissed(tmp_path):
    from reachlm.static import SafetyNet

    p_live = tmp_path / "live_closing"
    p_live.mkdir()
    (p_live / "app.py").write_text(
        "from contextlib import closing\n"
        "import yaml\n"
        "class C:\n"
        "    def close(self):\n"
        "        return yaml.load('a')\n"
        "def handle():\n"
        "    with closing(C()):\n"
        "        return 'ok'\n"
    )
    f_live = _finding()
    StaticAnalyzer(p_live, extra_entrypoints=["app:handle"]).annotate([f_live])
    assert f_live.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert SafetyNet(p_live, extra_entrypoints=["app:handle"]).check_finding(f_live).verdict is not StaticVerdict.UNREACHABLE

    p_var = tmp_path / "live_var"
    p_var.mkdir()
    (p_var / "app.py").write_text(
        "from contextlib import closing\n"
        "import yaml\n"
        "class C:\n"
        "    def close(self):\n"
        "        return yaml.load('a')\n"
        "def handle():\n"
        "    c = C()\n"
        "    with closing(c):\n"
        "        return 'ok'\n"
    )
    f_var = _finding()
    StaticAnalyzer(p_var, extra_entrypoints=["app:handle"]).annotate([f_var])
    assert f_var.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert SafetyNet(p_var, extra_entrypoints=["app:handle"]).check_finding(f_var).verdict is not StaticVerdict.UNREACHABLE

    p_dead = tmp_path / "dead_safe_obj"
    p_dead.mkdir()
    (p_dead / "app.py").write_text(
        "from contextlib import closing\n"
        "import yaml\n"
        "class Safe:\n"
        "    def close(self):\n"
        "        return None\n"
        "def unused(x):\n"
        "    return yaml.load(x)\n"
        "def handle():\n"
        "    with closing(Safe()):\n"
        "        return 'ok'\n"
    )
    f_dead = _finding()
    StaticAnalyzer(p_dead, extra_entrypoints=["app:handle"]).annotate([f_dead])
    assert f_dead.tier1.verdict is StaticVerdict.UNREACHABLE
    assert SafetyNet(p_dead, extra_entrypoints=["app:handle"]).check_finding(f_dead).verdict is StaticVerdict.UNREACHABLE
