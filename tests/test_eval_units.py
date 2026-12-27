"""Unit tests for the cassette, baselines, metrics, and calibration."""

import pytest

from reachlm.eval.baselines import Baseline, Prediction, predict
from reachlm.eval.calibration import (
    CalibrationPoint,
    points_from_decisions,
    reliability,
)
from reachlm.eval.cassette import CassetteLLMClient, CassetteMiss
from reachlm.eval.metrics import evaluate
from reachlm.models import (
    AdjudicationStatus,
    Advisory,
    Dependency,
    Finding,
    LLMVerdict,
    StaticVerdict,
    Tier1Result,
    Tier2Result,
)


def _finding(**kw):
    f = Finding(
        dependency=Dependency(name="x", version="1"),
        advisory=Advisory(osv_id="A"),
    )
    for k, v in kw.items():
        setattr(f, k, v)
    return f


# --- cassette ----------------------------------------------------------------


def test_cassette_replays_recorded_response(tmp_path):
    class FakeLive:
        def complete(self, system, user):
            return Tier2Result(verdict=LLMVerdict.REACHABLE, confidence=0.9)

    path = tmp_path / "cassette.json"
    rec = CassetteLLMClient(path, live=FakeLive(), record=True)
    first = rec.complete("sys", "prompt-A")  # records
    assert path.exists()

    replay = CassetteLLMClient(path)  # no live client
    second = replay.complete("sys", "prompt-A")  # replays
    assert second.verdict is first.verdict
    assert replay.has("prompt-A")


def test_cassette_miss_raises_on_replay(tmp_path):
    client = CassetteLLMClient(tmp_path / "c.json")
    with pytest.raises(CassetteMiss):
        client.complete("sys", "never-recorded")


# --- baselines ---------------------------------------------------------------


def test_baseline_predictions():
    reachable = _finding(tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=1))
    unreach = _finding(tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE))
    unresolved = _finding(tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED))

    # raw flags everything
    assert predict(Baseline.RAW, unreach) is Prediction.KEEP

    # static-only keeps reachable + unresolved, dismisses unreachable
    assert predict(Baseline.STATIC_ONLY, reachable) is Prediction.KEEP
    assert predict(Baseline.STATIC_ONLY, unresolved) is Prediction.KEEP
    assert predict(Baseline.STATIC_ONLY, unreach) is Prediction.DISMISS

    # llm-only needs a tier2 verdict; missing -> None (unscorable)
    assert predict(Baseline.LLM_ONLY, unresolved) is None
    unresolved.tier2 = Tier2Result(verdict=LLMVerdict.UNREACHABLE, confidence=0.9)
    assert predict(Baseline.LLM_ONLY, unresolved) is Prediction.DISMISS

    # full dismisses only confident-unreachable
    nr = _finding(status=AdjudicationStatus.NEEDS_REVIEW)
    cu = _finding(status=AdjudicationStatus.CONFIRMED_UNREACHABLE)
    assert predict(Baseline.FULL_REACHLM, nr) is Prediction.KEEP
    assert predict(Baseline.FULL_REACHLM, cu) is Prediction.DISMISS


# --- metrics -----------------------------------------------------------------


def test_metrics_and_critical_fn_rate():
    # 2 reachable, 2 unreachable. A baseline that dismissed one reachable (FN).
    pairs = [
        (Prediction.KEEP, True),  # TP
        (Prediction.DISMISS, True),  # FN  <- the breach-shipping error
        (Prediction.DISMISS, False),  # TN
        (Prediction.KEEP, False),  # FP
    ]
    m = evaluate("x", pairs, raw_total=4)
    assert (m.tp, m.fn, m.tn, m.fp) == (1, 1, 1, 1)
    assert m.precision == 0.5  # 1 / (1+1)
    assert m.recall == 0.5  # 1 / (1+1)
    # 2 kept of 4 raw -> 50% reduction
    assert m.alert_reduction == 0.5
    # of 2 dismissed, 1 was actually reachable -> 50% FN-rate (unreachable)
    assert m.fn_rate_unreachable == 0.5


def test_metrics_counts_incomplete():
    pairs = [(None, True), (Prediction.KEEP, True)]
    m = evaluate("x", pairs, raw_total=2)
    assert m.incomplete == 1
    assert m.tp == 1

    all_inc = evaluate("x", [(None, True), (None, False)], raw_total=2)
    assert all_inc.incomplete == 2
    assert all_inc.alert_reduction is None


# --- calibration -------------------------------------------------------------


def test_calibration_from_decisions_derives_p_reachable():
    decisions = [
        {"aiStatus": "confirmed_reachable", "aiConfidence": 0.9, "humanReachable": True},
        {"aiStatus": "confirmed_unreachable", "aiConfidence": 0.95, "humanReachable": False},
        {"aiStatus": "needs_review", "aiConfidence": 0.5, "humanReachable": True},  # skipped
    ]
    points = points_from_decisions(decisions)
    assert len(points) == 2  # needs_review skipped
    # confirmed_reachable -> p=0.9; confirmed_unreachable -> p=1-0.95=0.05
    ps = sorted(p.p_reachable for p in points)
    assert ps == pytest.approx([0.05, 0.9])


def test_reliability_curve_and_ece():
    points = [
        CalibrationPoint(0.9, True),
        CalibrationPoint(0.9, True),
        CalibrationPoint(0.2, False),
    ]
    curve = reliability(points)
    assert curve.n_total == 3
    # high bin: predicted 0.9, observed 1.0 (both reachable) -> gap 0.1
    high = [b for b in curve.bins if b.lo == 0.85][0]
    assert high.n == 2
    assert high.observed_reachable == 1.0
    assert curve.ece is not None
