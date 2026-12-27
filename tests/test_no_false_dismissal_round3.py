"""Third round. LIVE: the vulnerable call really runs, so it must never be
"unreachable". DEAD: it never runs and nothing can name it, so it must be dismissed."""
import subprocess
import sys

import pytest

from reachlm.config import Config
from reachlm.models import (
    Advisory, AdjudicationStatus, Dependency, Finding, StaticVerdict,
)
from reachlm.scoring import adjudicate
from reachlm.static import StaticAnalyzer

STUB = "def load(x):\n    return x if isinstance(x, str) else 'a'\ndef safe_load(x):\n    return x\n"
LIVE = {'dunder_str': {'app': 'import yaml\n'
                       'class A:\n'
                       '    def __str__(self):\n'
                       "        return yaml.load('a')\n"
                       'def handle(x):\n'
                       '    return str(A())\n'},
 'dunder_add': {'app': 'import yaml\n'
                       'class A:\n'
                       '    def __add__(self,o):\n'
                       "        return yaml.load('a')\n"
                       'def handle(x):\n'
                       '    return A()+1\n'},
 'post_init': {'app': 'import yaml\n'
                      'from dataclasses import dataclass\n'
                      '@dataclass\n'
                      'class A:\n'
                      '    n:int=1\n'
                      '    def __post_init__(self):\n'
                      "        yaml.load('a')\n"
                      'def handle(x):\n'
                      '    return A()\n'},
 'descriptor': {'app': 'import yaml\n'
                       'class D:\n'
                       '    def __get__(self,o,t):\n'
                       "        return yaml.load('a')\n"
                       'class A:\n'
                       '    v=D()\n'
                       'def handle(x):\n'
                       '    return A().v\n'},
 'contains': {'app': 'import yaml\n'
                     'class A:\n'
                     '    def __contains__(self,o):\n'
                     "        yaml.load('a'); return True\n"
                     'def handle(x):\n'
                     '    return x in A()\n'},
 'getitem': {'app': 'import yaml\n'
                    'class A:\n'
                    '    def __getitem__(self,k):\n'
                    "        return yaml.load('a')\n"
                    'def handle(x):\n'
                    '    a=A()\n'
                    '    return a[x]\n'},
 'set_name': {'app': 'import yaml\n'
                     'class D:\n'
                     '    def __set_name__(self,o,n):\n'
                     "        yaml.load('a')\n"
                     'class A:\n'
                     '    v=D()\n'
                     'def handle(x):\n'
                     '    return x\n'},
 'for_iter_next': {'app': 'import yaml\n'
                          'class A:\n'
                          '    n=0\n'
                          '    def __iter__(self):\n'
                          '        return self\n'
                          '    def __next__(self):\n'
                          "        yaml.load('a')\n"
                          '        raise StopIteration\n'
                          'def handle(x):\n'
                          '    for i in A():\n'
                          '        pass\n'},
 'singledispatch': {'app': 'import yaml\n'
                           'from functools import singledispatch\n'
                           '@singledispatch\n'
                           'def f(x):\n'
                           '    return x\n'
                           '@f.register\n'
                           'def _(x: str):\n'
                           '    return yaml.load(x)\n'
                           'def handle(x):\n'
                           '    return f(x)\n'},
 'json_encoder': {'app': 'import json,yaml\n'
                         'class E(json.JSONEncoder):\n'
                         '    def default(self,o):\n'
                         "        return yaml.load('a')\n"
                         'def handle(x):\n'
                         '    return json.dumps(object(),cls=E)\n'}}

DEAD = {'package_never_imported': {'app': 'import argparse\n'
                                   'class Act(argparse.Action):\n'
                                   '    def __call__(self, p, n, v, o=None):\n'
                                   '        setattr(n, self.dest, v)\n'
                                   'def handle(x):\n'
                                   '    p = argparse.ArgumentParser()\n'
                                   "    p.add_argument('--a', action=Act)\n"
                                   '    return p.parse_args([])\n'},
 'only_safe_symbol_used_with_external_base': {'app': 'import yaml\n'
                                                     'class Bad(ValueError):\n'
                                                     '    pass\n'
                                                     'def handle(x):\n'
                                                     '    if not x:\n'
                                                     "        raise Bad('empty')\n"
                                                     '    return yaml.safe_load(x)\n'},
 'dead_sink_with_external_base_elsewhere': {'app': 'import yaml\n'
                                                   'class Bad(ValueError):\n'
                                                   '    pass\n'
                                                   'def legacy(x):\n'
                                                   '    return yaml.load(x)\n'
                                                   'def handle(x):\n'
                                                   '    try:\n'
                                                   "        raise Bad('x')\n"
                                                   '    except Bad:\n'
                                                   '        return None\n'}}


def _hits(repo, stubs):
    code = (
        f"import sys; sys.path[:0] = [{str(repo)!r}, {str(stubs)!r}]\n"
        "import yaml; real = yaml.load; hits = []\n"
        "def load(x):\n    hits.append(1)\n    return real(x)\n"
        "yaml.load = load\nimport app\n"
        "try:\n    app.handle('a')\nexcept Exception:\n    pass\n"
        "print(len(hits))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    return int(out.stdout)


def _classify(files, tmp_path):
    repo, stubs = tmp_path / "repo", tmp_path / "stubs"
    repo.mkdir()
    stubs.mkdir()
    (stubs / "yaml.py").write_text(STUB)
    for mod, src in files.items():
        (repo / f"{mod}.py").write_text(src)
    finding = Finding(
        dependency=Dependency(name="PyYAML", version="5.3.1"),
        advisory=Advisory(osv_id="TEST-1", affected_symbols=["yaml.load"]),
    )
    StaticAnalyzer(repo, extra_entrypoints=["handle"]).annotate([finding])
    adjudicate([finding], Config())
    return finding, _hits(repo, stubs)


@pytest.mark.parametrize("name", LIVE)
def test_round3_sink_that_runs_is_never_dismissed(name, tmp_path):
    finding, hits = _classify(LIVE[name], tmp_path)
    assert hits >= 1  # ground truth: it executes
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE


@pytest.mark.parametrize("name", DEAD)
def test_round3_unused_sink_is_dismissed(name, tmp_path):
    finding, hits = _classify(DEAD[name], tmp_path)
    assert hits == 0
    assert finding.tier1.verdict is StaticVerdict.UNREACHABLE
