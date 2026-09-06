"""Ground-truth confirmation, tested in-process against a local fake 'vulnerable'
module (no network, no real CVE deps needed)."""

import sys
import textwrap

import pytest

from reachlm.eval.groundtruth import confirm


@pytest.fixture
def fake_dep(tmp_path):
    (tmp_path / "vulnlib.py").write_text(
        textwrap.dedent(
            """
            def sink(x):
                return x * 2
            """
        )
    )
    sys.path.insert(0, str(tmp_path))
    # Ensure a clean import even if a prior test imported it.
    sys.modules.pop("vulnlib", None)
    import vulnlib  # noqa: F401

    yield
    sys.path.remove(str(tmp_path))
    sys.modules.pop("vulnlib", None)


def test_reachable_when_trigger_executes_the_sink(fake_dep):
    def trigger():
        import vulnlib

        return vulnlib.sink(21)  # late binding -> wrapper observes it

    gt = confirm("vulnlib.sink", trigger, source_module="vulnlib")
    assert gt.reachable is True
    assert gt.sink_hits == 1
    assert gt.sink_source_covered is True  # coverage cross-check agrees
    assert any("trigger" in frame for frame in gt.stack)


def test_unreachable_when_trigger_never_calls_the_sink(fake_dep):
    def trigger():
        return "did something else entirely"

    gt = confirm("vulnlib.sink", trigger, source_module="vulnlib")
    assert gt.reachable is False
    assert gt.sink_hits == 0


def test_sink_is_restored_after_confirmation(fake_dep):
    import vulnlib

    original = vulnlib.sink
    confirm("vulnlib.sink", lambda: vulnlib.sink(1), source_module="vulnlib")
    assert vulnlib.sink is original  # monkeypatch is always undone
