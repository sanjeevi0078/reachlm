"""Fourth round. LIVE: the vulnerable call really runs, so it must never be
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
LIVE = {'closure': {'app': 'import yaml\n'
                    'def make():\n'
                    '    def inner(x):\n'
                    '        return yaml.load(x)\n'
                    '    return inner\n'
                    'def handle(x):\n'
                    '    return make()(x)\n'},
 'nested_closure2': {'app': 'import yaml\n'
                            'def outer():\n'
                            '    def mid():\n'
                            '        def inn(x):\n'
                            '            return yaml.load(x)\n'
                            '        return inn\n'
                            '    return mid\n'
                            'def handle(x):\n'
                            '    return outer()()(x)\n'},
 'default_arg': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x,f=parse):\n'
                        '    return f(x)\n'},
 'globals_name': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         "def handle(x,n='parse'):\n"
                         '    return globals()[n](x)\n'},
 'vars_mod': {'app': "import plug\ndef handle(x,n='parse'):\n    return vars(plug)[n](x)\n",
              'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'mod_kwarg_default': {'app': 'import yaml\n'
                              'def use(x,m=yaml):\n'
                              '    return m.load(x)\n'
                              'def handle(x):\n'
                              '    return use(x)\n'},
 'aliased_import_module': {'app': 'from importlib import import_module as im\n'
                                  "def handle(x,n='yaml'):\n"
                                  '    return im(n).load(x)\n'},
 'aliased_exec': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'run=exec\n'
                         'def handle(x):\n'
                         '    run(\'parse("a")\')\n'},
 'builtins_eval': {'app': 'import builtins\n'
                          'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          "    return builtins.eval('parse(x)')\n"},
 'runpy': {'app': 'import runpy,os\n'
                  'def handle(x):\n'
                  "    runpy.run_path(os.path.join(os.path.dirname(__file__),'scr.py'))\n",
           'scr': "import yaml\nyaml.load('a')\n"},
 'def_in_if': {'app': 'import yaml,sys\n'
                      'if sys.version_info>(3,):\n'
                      '    def act(x):\n'
                      '        return yaml.load(x)\n'
                      'else:\n'
                      '    def act(x):\n'
                      '        return x\n'
                      'def handle(x):\n'
                      '    return act(x)\n'},
 'cached_property': {'app': 'import yaml\n'
                            'from functools import cached_property\n'
                            'class A:\n'
                            '    @cached_property\n'
                            '    def c(self):\n'
                            "        return yaml.load('a')\n"
                            'def handle(x):\n'
                            '    return A().c\n'},
 'property_setter': {'app': 'import yaml\n'
                            'class A:\n'
                            '    @property\n'
                            '    def c(self):\n'
                            '        return 1\n'
                            '    @c.setter\n'
                            '    def c(self,v):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    a=A()\n'
                            '    a.c=2\n'}}

DEAD = {'dead_try_log': {'app': 'import logging,yaml\n'
                         'log=logging.getLogger(__name__)\n'
                         'def legacy(x):\n'
                         '    return yaml.load(x)\n'
                         'def handle(x):\n'
                         '    try:\n'
                         '        return int(x)\n'
                         '    except ValueError as e:\n'
                         "        log.error('bad %s',e)\n"
                         '        return None\n'},
 'uses_registry_safe': {'app': 'import yaml\n'
                               'R={}\n'
                               'def reg(f):\n'
                               '    R[f.__name__]=f\n'
                               '    return f\n'
                               '@reg\n'
                               'def ok(x):\n'
                               '    return x\n'
                               'def legacy(x):\n'
                               '    return yaml.load(x)\n'
                               'def handle(x):\n'
                               "    return R['ok'](x)\n"},
 'dead_helper_mod': {'app': 'import util\ndef handle(x):\n    return util.ok(x)\n',
                     'util': 'import yaml\ndef ok(x):\n    return x\ndef bad(x):\n    return yaml.load(x)\n'},
 'exceptions_inherit': {'app': 'import yaml\n'
                               'class E(Exception):\n'
                               '    def __init__(self,m):\n'
                               '        super().__init__(m)\n'
                               'def legacy(x):\n'
                               '    return yaml.load(x)\n'
                               'def handle(x):\n'
                               '    try:\n'
                               "        raise E('x')\n"
                               '    except E as e:\n'
                               '        return str(e)\n'},
 'dead_class': {'app': 'import yaml\n'
                       'class Old:\n'
                       '    def run(self,x):\n'
                       '        return yaml.load(x)\n'
                       'class New:\n'
                       '    def go(self,x):\n'
                       '        return x\n'
                       'def handle(x):\n'
                       '    n=New()\n'
                       '    return n.go(x)\n'}}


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
def test_round4_sink_that_runs_is_never_dismissed(name, tmp_path):
    finding, hits = _classify(LIVE[name], tmp_path)
    assert hits >= 1  # ground truth: it executes
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE


@pytest.mark.parametrize("name", DEAD)
def test_round4_unused_sink_is_dismissed(name, tmp_path):
    finding, hits = _classify(DEAD[name], tmp_path)
    assert hits == 0
    assert finding.tier1.verdict is StaticVerdict.UNREACHABLE
