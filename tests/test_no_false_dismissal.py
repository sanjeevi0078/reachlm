"""Programs where the sink really runs. ReachLM must never dismiss any of them."""
import subprocess
import sys

import pytest

from reachlm.config import Config
from reachlm.models import (
    Advisory, AdjudicationStatus, Dependency, Finding, StaticVerdict,
)
from reachlm.scoring import adjudicate
from reachlm.static import StaticAnalyzer

FAKE = "def load(x):\n    return x\n"  # stand-in for the vulnerable package
CASES = {
    "direct_call": {"app": "import yaml\ndef handle(x):\n    return yaml.load(x)\n"},
    "module_level_call": {"app": "import yaml\nCFG = yaml.load('a')\ndef handle(x):\n    return CFG\n"},
    "dict_get": {"app": "import yaml\ndef parse(x):\n    return yaml.load(x)\nH = {'p': parse}\ndef handle(x):\n    fn = H.get('p')\n    return fn(x)\n"},
    "instance_method": {"app": "import yaml\nclass P:\n    def parse(self, x):\n        return yaml.load(x)\ndef handle(x):\n    p = P()\n    return p.parse(x)\n"},
    "self_method": {"app": "import yaml\nclass S:\n    def _p(self, x):\n        return yaml.load(x)\n    def go(self, x):\n        return self._p(x)\ndef handle(x):\n    return S().go(x)\n"},
    "callback": {"app": "import yaml\ndef parse(x):\n    return yaml.load(x)\ndef handle(x):\n    return list(map(parse, [x]))\n"},
    "cross_module_getattr": {
        "app": "import plugins\ndef handle(x, name='parse'):\n    return getattr(plugins, name)(x)\n",
        "plugins": "import yaml\ndef parse(x):\n    return yaml.load(x)\n",
    },
    "aliased_sink": {"app": "import yaml\nload = yaml.load\ndef handle(x):\n    return load(x)\n"},
}


def _run_sink(repo, stubs):
    code = (
        f"import sys; sys.path[:0] = [{str(repo)!r}, {str(stubs)!r}]\n"
        "import yaml; real = yaml.load; hits = []\n"
        "yaml.load = lambda x: (hits.append(1), real(x))[1]\n"
        "import app; app.handle('a'); print(len(hits))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    return int(out.stdout)


@pytest.mark.parametrize("name", CASES)
def test_sink_that_runs_is_never_dismissed(name, tmp_path):
    repo, stubs = tmp_path / "repo", tmp_path / "stubs"
    repo.mkdir(); stubs.mkdir()
    (stubs / "yaml.py").write_text(FAKE)
    for mod, src in CASES[name].items():
        (repo / f"{mod}.py").write_text(src)
    assert _run_sink(repo, stubs) >= 1  # ground truth: it executes

    finding = Finding(
        dependency=Dependency(name="PyYAML", version="5.3.1"),
        advisory=Advisory(osv_id="TEST-1", affected_symbols=["yaml.load"]),
    )
    StaticAnalyzer(repo, extra_entrypoints=["handle"]).annotate([finding])
    adjudicate([finding], Config())
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE


def test_no_entry_points_is_not_a_dismissal(tmp_path):
    """A plain script has no decorated route. 'Found no entry point' is not proof."""
    (tmp_path / "app.py").write_text(
        "import yaml\ndef main():\n    return yaml.load('a')\nif __name__ == '__main__':\n    main()\n"
    )
    finding = Finding(
        dependency=Dependency(name="PyYAML", version="5.3.1"),
        advisory=Advisory(osv_id="TEST-1", affected_symbols=["yaml.load"]),
    )
    StaticAnalyzer(tmp_path).annotate([finding])
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
