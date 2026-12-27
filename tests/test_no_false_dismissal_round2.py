"""Second round: programs where the vulnerable call really runs but Phase 1 still
said "unreachable". Each case first proves by execution that the sink runs."""
import subprocess
import sys

import pytest

from reachlm.config import Config
from reachlm.models import (
    Advisory, AdjudicationStatus, Dependency, Finding, StaticVerdict,
)
from reachlm.scoring import adjudicate
from reachlm.static import StaticAnalyzer

STUB = "def load(x):\n    return x if isinstance(x, str) else 'a'\n"
CASES = {'init_subclass': {'app': 'import yaml\n'
                          'class A:\n'
                          '    def __init_subclass__(cls):\n'
                          "        yaml.load('a')\n"
                          'class B(A):\n'
                          '    pass\n'
                          'def handle(x):\n'
                          '    return x\n'},
 'attr_fn': {'app': 'import yaml\n'
                    'def parse(x):\n'
                    '    return yaml.load(x)\n'
                    'class S:\n'
                    '    def __init__(self):\n'
                    '        self.fn=parse\n'
                    '    def go(self,x):\n'
                    '        return self.fn(x)\n'
                    'def handle(x):\n'
                    '    return S().go(x)\n'},
 'monkeypatch': {'app': 'import plug\n'
                        'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'plug.run=parse\n'
                        'def handle(x):\n'
                        '    return plug.run(x)\n',
                 'plug': 'def run(x):\n    return x\n'},
 'getattr_reexport': {'app': "import handlers\ndef handle(x,n='parse'):\n    return getattr(handlers,n)(x)\n",
                      'handlers': 'from impl import parse\n',
                      'impl': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'sys_modules': {'app': "import sys,yaml\ndef handle(x):\n    return sys.modules['yaml'].load(x)\n"},
 'mod_getattr': {'app': 'import plug\ndef handle(x):\n    return plug.anything\n',
                 'plug': "import yaml\ndef __getattr__(n):\n    return yaml.load('a')\n"},
 'reexport_pkg': {'app': 'from compat import y\ndef handle(x):\n    return y.load(x)\n',
                  'compat': 'import yaml as y\n'},
 'star_compat': {'app': 'from compat import *\ndef handle(x):\n    return yaml.load(x)\n',
                 'compat': 'import yaml\n'}}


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


@pytest.mark.parametrize("name", CASES)
def test_round2_sink_that_runs_is_never_dismissed(name, tmp_path):
    repo, stubs = tmp_path / "repo", tmp_path / "stubs"
    repo.mkdir()
    stubs.mkdir()
    (stubs / "yaml.py").write_text(STUB)
    for mod, src in CASES[name].items():
        (repo / f"{mod}.py").write_text(src)
    assert _hits(repo, stubs) >= 1  # ground truth: it executes

    finding = Finding(
        dependency=Dependency(name="PyYAML", version="5.3.1"),
        advisory=Advisory(osv_id="TEST-1", affected_symbols=["yaml.load"]),
    )
    StaticAnalyzer(repo, extra_entrypoints=["handle"]).annotate([finding])
    adjudicate([finding], Config())
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE
