"""Fifth round: repo objects handed to library code. LIVE: the vulnerable call really runs, so it must never be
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
LIVE = {'closing_nested': {'app': 'import yaml\n'
                           'from contextlib import closing\n'
                           'class C:\n'
                           '    def close(self):\n'
                           '        self._f()\n'
                           '    def _f(self):\n'
                           "        yaml.load('a')\n"
                           'def mk():\n'
                           '    return C()\n'
                           'def handle(x):\n'
                           '    with closing(mk()):\n'
                           '        pass\n'},
 'csv_writer_file': {'app': 'import csv,yaml\n'
                            'class F:\n'
                            '    def write(self,s):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    csv.writer(F()).writerow([1])\n'},
 'print_file': {'app': 'import yaml\n'
                       'class F:\n'
                       '    def write(self,s):\n'
                       "        yaml.load('a')\n"
                       'def handle(x):\n'
                       "    print('a',file=F())\n"},
 'stdout_swap': {'app': 'import sys,yaml\n'
                        'class F:\n'
                        '    def write(self,s):\n'
                        "        yaml.load('a')\n"
                        '    def flush(self): pass\n'
                        'def handle(x):\n'
                        '    o=sys.stdout; sys.stdout=F()\n'
                        "    try: print('a')\n"
                        '    finally: sys.stdout=o\n'},
 'redirect': {'app': 'import contextlib,yaml\n'
                     'class F:\n'
                     '    def write(self,s):\n'
                     "        yaml.load('a')\n"
                     'def handle(x):\n'
                     '    with contextlib.redirect_stdout(F()):\n'
                     "        print('a')\n"},
 'json_dump_fp': {'app': 'import json,yaml\n'
                         'class F:\n'
                         '    def write(self,s):\n'
                         "        yaml.load('a')\n"
                         'def handle(x):\n'
                         '    f=F()\n'
                         "    json.dump({'a':1},f)\n"},
 'pickle_file': {'app': 'import pickle,yaml\n'
                        'class F:\n'
                        '    def write(self,b):\n'
                        "        yaml.load('a')\n"
                        'def handle(x):\n'
                        '    pickle.dump(1,F())\n'},
 'obj_in_list_ext': {'app': 'import random,yaml\n'
                            'class F:\n'
                            '    def go(self):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    random.choice([F()]).go()\n'},
 'obj_from_attr': {'app': 'import csv,yaml\n'
                          'class F:\n'
                          '    def write(self,s):\n'
                          "        yaml.load('a')\n"
                          'class A:\n'
                          '    def __init__(self):\n'
                          '        self.f=F()\n'
                          '    def run(self):\n'
                          '        csv.writer(self.f).writerow([1])\n'
                          'def handle(x):\n'
                          '    A().run()\n'},
 'param_to_ext': {'app': 'import csv,yaml\n'
                         'class F:\n'
                         '    def write(self,s):\n'
                         "        yaml.load('a')\n"
                         'def out(f):\n'
                         '    csv.writer(f).writerow([1])\n'
                         'def handle(x):\n'
                         '    out(F())\n'}}

DEAD = {'dead_obj_other_method': {'app': 'import json,yaml\n'
                                  'class Old:\n'
                                  '    def w(self):\n'
                                  "        yaml.load('a')\n"
                                  'class F:\n'
                                  '    def write(self,s): pass\n'
                                  'def handle(x):\n'
                                  '    json.dump(1,F())\n'},
 'dead_print': {'app': 'import yaml\n'
                       'class F:\n'
                       '    def write(self,s): pass\n'
                       'def legacy(x):\n'
                       '    return yaml.load(x)\n'
                       'def handle(x):\n'
                       "    print('a',file=F())\n"}}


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
def test_round5_sink_that_runs_is_never_dismissed(name, tmp_path):
    finding, hits = _classify(LIVE[name], tmp_path)
    assert hits >= 1  # ground truth: it executes
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE


@pytest.mark.parametrize("name", DEAD)
def test_round5_unused_sink_is_dismissed(name, tmp_path):
    finding, hits = _classify(DEAD[name], tmp_path)
    assert hits == 0
    assert finding.tier1.verdict is StaticVerdict.UNREACHABLE
