"""Unit and integration tests for the independent AST-name `SafetyNet` and test/docs exclusion."""

import json
from typer.testing import CliRunner

from reachlm.cli import app
from reachlm.models import Advisory, Dependency, Finding, StaticVerdict
from reachlm.static import SafetyNet, StaticAnalyzer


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


def test_safety_net_json_load_does_not_count_as_yaml_load(tmp_path):
    (tmp_path / "app.py").write_text(
        "import json\n"
        "import yaml\n\n"
        "def handle(cfg_path, json_fp):\n"
        "    a = json.load(json_fp)\n"
        "    with open(cfg_path) as f:\n"
        "        b = yaml.safe_load(f)\n"
        "    return a, b\n"
    )
    f = _finding("PyYAML", "5.3.1", ["yaml.load"])
    res = SafetyNet(tmp_path, extra_entrypoints=["app:handle"]).check_finding(f)
    assert res.verdict is StaticVerdict.UNREACHABLE
    StaticAnalyzer(tmp_path, extra_entrypoints=["app:handle"]).annotate([f])
    assert f.tier1.verdict is StaticVerdict.UNREACHABLE


def test_safety_net_inspect_getmembers_and_vars_class(tmp_path):
    # inspect.getmembers(plug) without mentioning 'parse' string anywhere
    p1 = tmp_path / "getmembers_mod"
    p1.mkdir()
    (p1 / "plug.py").write_text(
        "import yaml\n"
        "def parse(x):\n"
        "    return yaml.load(x)\n"
    )
    (p1 / "app.py").write_text(
        "import inspect, plug\n"
        "def handle(name):\n"
        "    for k, fn in inspect.getmembers(plug):\n"
        "        if k == name:\n"
        "            return fn('a')\n"
    )
    f1 = _finding()
    res1 = SafetyNet(p1, extra_entrypoints=["app:handle"]).check_finding(f1)
    assert res1.verdict is StaticVerdict.UNRESOLVED
    assert any("plug.py:3" in r for r in res1.reasons)

    # vars(T) adds all methods of class T even without mentioning method name
    p2 = tmp_path / "vars_cls"
    p2.mkdir()
    (p2 / "app.py").write_text(
        "import yaml\n"
        "class T:\n"
        "    def hidden(self, x):\n"
        "        return yaml.load(x)\n"
        "def handle(name):\n"
        "    return vars(T)[name]\n"
    )
    f2 = _finding()
    res2 = SafetyNet(p2, extra_entrypoints=["app:handle"]).check_finding(f2)
    assert res2.verdict is StaticVerdict.UNRESOLVED
    assert any("app.py:4" in r for r in res2.reasons)


def test_safety_net_dynamic_blockers_and_aliases(tmp_path):
    for label, code in [
        ("spec_from_file_location", "import importlib.util\ndef handle(p):\n    return importlib.util.spec_from_file_location('m', p)\n"),
        ("aliased_globals", "g = globals\ndef handle(k):\n    return g()[k]()\n"),
        ("aliased_spec", "from importlib.util import spec_from_file_location as sfl\ndef handle(p):\n    return sfl('m', p)\n"),
        ("const_runpy_run_module", "import runpy\ndef handle():\n    return runpy.run_module('safe_target')\n"),
    ]:
        sub = tmp_path / label
        sub.mkdir()
        (sub / "safe_target.py").write_text("x = 1\n")
        (sub / "app.py").write_text(code)
        res = SafetyNet(sub, extra_entrypoints=["app:handle"]).check_finding(_finding())
        if label == "const_runpy_run_module":
            assert res.verdict is StaticVerdict.UNREACHABLE, res.reasons
        else:
            assert res.verdict is StaticVerdict.UNRESOLVED, label


def test_safety_net_word_inside_short_string_and_arg_name(tmp_path):
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "def hidden_loader(x):\n"
        "    return yaml.load(x)\n"
        "def handle(fn_table):\n"
        "    return fn_table['hidden_loader']\n"
    )
    f = _finding()
    res = SafetyNet(tmp_path, extra_entrypoints=["app:handle"]).check_finding(f)
    assert res.verdict is StaticVerdict.UNRESOLVED
    assert any("app.py:3" in r for r in res.reasons)


def test_test_and_docs_folders_excluded_by_default_and_included_with_cli_flag(
    mock_vuln_apis, tmp_path
):
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3.1\nrequests==2.19.1\n")
    (tmp_path / "app.py").write_text(
        "import yaml\n"
        "def main():\n"
        "    return 'ok'\n"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_yaml.py").write_text(
        "import yaml\n"
        "def main_test():\n"
        "    return yaml.load('a')\n"
        "if __name__ == '__main__':\n"
        "    main_test()\n"
    )
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "snippet.py").write_text(
        "import requests\n"
        "def run_doc():\n"
        "    return requests.get('https://example.com')\n"
        "if __name__ == '__main__':\n"
        "    run_doc()\n"
    )

    runner = CliRunner()
    res_default = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--cache",
            str(tmp_path / "cache1.sqlite"),
            "--json",
        ],
    )
    assert res_default.exit_code == 0, res_default.output
    by_pkg_default = {
        item["dependency"]["name"]: item["tier1"]["verdict"]
        for item in json.loads(res_default.output)["findings"]
    }
    assert by_pkg_default["PyYAML"] == "unreachable"
    assert by_pkg_default["requests"] == "unreachable"

    res_included = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--cache",
            str(tmp_path / "cache2.sqlite"),
            "--include-tests",
            "--json",
        ],
    )
    assert res_included.exit_code == 0, res_included.output
    by_pkg_included = {
        item["dependency"]["name"]: item["tier1"]["verdict"]
        for item in json.loads(res_included.output)["findings"]
    }
    assert by_pkg_included["PyYAML"] == "reachable"
    assert by_pkg_included["requests"] == "reachable"


def test_safety_net_stdlib_protocol_methods_and_dead_uninstantiated(tmp_path):
    from reachlm.static.safety_net import _STDLIB_PROTOCOL_METHOD_NAMES

    for expected in ("write", "read", "close", "flush", "run", "emit", "send", "handle", "update"):
        assert expected in _STDLIB_PROTOCOL_METHOD_NAMES

    # Instantiated repo class with stdlib protocol method `write` reaching sink -> not dismissed
    p_live = tmp_path / "inst_write"
    p_live.mkdir()
    (p_live / "app.py").write_text(
        "import yaml\n"
        "class SinkWriter:\n"
        "    def write(self, s):\n"
        "        return yaml.load('a')\n"
        "def mk():\n"
        "    return SinkWriter()\n"
        "def handle():\n"
        "    return mk()\n"
    )
    f_live = _finding()
    assert SafetyNet(p_live, extra_entrypoints=["app:handle"]).check_finding(f_live).verdict is StaticVerdict.UNRESOLVED

    # Subclassed repo class with stdlib protocol method `flush` -> not dismissed
    p_sub = tmp_path / "sub_flush"
    p_sub.mkdir()
    (p_sub / "app.py").write_text(
        "import yaml\n"
        "class Base:\n"
        "    def flush(self):\n"
        "        return yaml.load('a')\n"
        "class Sub(Base):\n"
        "    pass\n"
        "def handle():\n"
        "    return Sub()\n"
    )
    f_sub = _finding()
    assert SafetyNet(p_sub, extra_entrypoints=["app:handle"]).check_finding(f_sub).verdict is StaticVerdict.UNRESOLVED

    # Uninstantiated and unsubclassed dead class with `run` -> stays unreachable
    p_dead = tmp_path / "uninstantiated_run"
    p_dead.mkdir()
    (p_dead / "app.py").write_text(
        "import yaml\n"
        "class UnusedRunner:\n"
        "    def run(self):\n"
        "        return yaml.load('a')\n"
        "def handle():\n"
        "    return 'ok'\n"
    )
    f_dead = _finding()
    assert SafetyNet(p_dead, extra_entrypoints=["app:handle"]).check_finding(f_dead).verdict is StaticVerdict.UNREACHABLE
