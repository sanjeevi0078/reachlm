"""End-to-end aggregation, run offline with injected ground truth (no venvs, no
network) — exercises case loading, the tiers, all four baselines, the cassette
record/replay wiring, and report rendering on the real benchmark cases."""

from pathlib import Path

from reachlm.eval import render_report
from reachlm.eval.runner import run_benchmark
from reachlm.models import LLMVerdict, Tier2Result

BENCH = Path(__file__).resolve().parents[1] / "benchmarks"

# Dynamic ground truth (what executing the benign triggers establishes).
GROUND_TRUTH = {
    "pyyaml_reachable": True,
    "requests_unreachable": False,
    "jinja2_dynamic_reachable": True,
    "pyyaml_dynamic_unreachable": False,
}


def test_run_benchmark_offline_no_cassette():
    result = run_benchmark(
        BENCH, cassette_path=None, ground_truth=GROUND_TRUTH, ensure_env=False
    )
    assert len(result.cases) == 4

    # Phase 1 scopes `getattr(handlers, name)` in pyyaml_dynamic_unreachable strictly
    # to `handlers.py` (which has no sink path to `app:render_config`), so static_only
    # dismisses both unreachable cases cleanly: (TP=2, FP=0, FN=0, TN=2).
    static = result.metrics["static_only"]
    assert (static.tp, static.fp, static.fn, static.tn) == (2, 0, 0, 2)
    assert static.precision == 1.0
    assert static.fn_rate_unreachable == 0.0  # 0/2 dismissed
    assert static.alert_reduction == 0.5

    # Raw flags all 4 -> no reduction, recall 1, precision 0.5.
    raw = result.metrics["raw"]
    assert raw.alert_reduction == 0.0
    assert raw.precision == 0.5

    # Without cassettes, LLM-only is unscorable for all 4.
    assert result.metrics["llm_only"].incomplete == 4
    assert result.metrics["llm_only"].alert_reduction is None

    # Without a cassette, full ReachLM matches static on these 4 cases.
    full = result.metrics["full_reachlm"]
    assert (full.tp, full.fp, full.fn, full.tn) == (2, 0, 0, 2)
    assert full.alert_reduction == 0.5


class _FakeLive:
    """Stand-in for the live model: a confident verdict keyed on prompt content.
    (In a real capture this is claude-opus-4-8.)"""

    def complete(self, system: str, user: str) -> Tier2Result:
        if "render_config" in user:  # dead sink in pyyaml_dynamic_unreachable
            return Tier2Result(
                verdict=LLMVerdict.UNREACHABLE, confidence=0.9, taint_plausibility=0.1
            )
        return Tier2Result(
            verdict=LLMVerdict.REACHABLE, confidence=0.9, taint_plausibility=0.7
        )


def test_record_wiring_and_full_beats_static(tmp_path):
    """Verify single-run cassette recording and replay across all 4 benchmark cases."""
    cassette = tmp_path / "cassette.json"
    result = run_benchmark(
        BENCH,
        cassette_path=cassette,
        ground_truth=GROUND_TRUTH,
        ensure_env=False,
        record=True,
        live_client=_FakeLive(),
    )
    assert cassette.exists()  # the single record run captured every prompt

    full = result.metrics["full_reachlm"]
    assert (full.tp, full.fp, full.fn, full.tn) == (2, 0, 0, 2)
    assert full.fn_rate_unreachable == 0.0  # 0/2 dismissed

    # And LLM-only is now fully scored from the recorded cassette.
    assert result.metrics["llm_only"].incomplete == 0

    # Replay mode (no live client) produces identical metrics offline.
    replayed = run_benchmark(
        BENCH,
        cassette_path=cassette,
        ground_truth=GROUND_TRUTH,
        ensure_env=False,
        record=False,
        live_client=None,
    )
    assert replayed.metrics["llm_only"].incomplete == 0
    rep_full = replayed.metrics["full_reachlm"]
    assert (rep_full.tp, rep_full.fp, rep_full.fn, rep_full.tn) == (2, 0, 0, 2)


def test_report_renders_markdown():
    result = run_benchmark(
        BENCH, cassette_path=None, ground_truth=GROUND_TRUTH, ensure_env=False
    )
    md = render_report(result)
    assert "4. Full ReachLM (3-tier)" in md
    assert "| 3. LLM-only (Tier 2) | n/a | n/a | n/a | 0/4 | 4 |" in md
    assert "CRITICAL" in md
    assert "DIRECTIONAL" in md
