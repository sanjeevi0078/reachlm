import math

from reachlm.config import Config
from reachlm.models import (
    AdjudicationStatus,
    Advisory,
    Dependency,
    ExploitSignals,
    Finding,
    LLMVerdict,
    ReviewLane,
    StaticVerdict,
    Tier1Result,
    Tier2Result,
)
from reachlm.scoring import adjudicate, build_report, compute_ers, reach_value
from reachlm.scoring.routing import lane_for, status_for

CFG = Config()


def _finding(pkg="x", version="1", **kw):
    f = Finding(
        dependency=Dependency(name=pkg, version=version),
        advisory=Advisory(osv_id=f"A-{pkg}"),
        exploit=ExploitSignals(**kw.pop("exploit", {})),
    )
    for k, v in kw.items():
        setattr(f, k, v)
    return f


# --- reach fusion ------------------------------------------------------------


def test_reach_reachable_decays_with_distance():
    f = _finding(tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=1))
    assert math.isclose(reach_value(f, alpha=0.15), 1 / 1.15, rel_tol=1e-6)


def test_reach_unreachable_is_zero_and_unresolved_uses_tier2():
    assert reach_value(
        _finding(tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)), 0.15
    ) == 0.0
    unresolved_reachable = _finding(
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(verdict=LLMVerdict.REACHABLE, confidence=0.9),
    )
    assert reach_value(unresolved_reachable, 0.15) == 0.9
    unresolved_unreach = _finding(
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(verdict=LLMVerdict.UNREACHABLE, confidence=0.9),
    )
    assert math.isclose(reach_value(unresolved_unreach, 0.15), 0.1, rel_tol=1e-6)


# --- ERS, with weight renormalization when taint is absent -------------------


def test_ers_renormalizes_when_taint_absent():
    # PyYAML-like: reachable d=1, KEV (pressure=1), no tier2 -> no taint signal.
    f = _finding(
        exploit={"epss": 0.42, "in_kev": True},
        tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=1),
    )
    ers, breakdown = compute_ers(f, CFG)
    # Only reach + exploit active; weights renormalize over 0.5+0.3=0.8.
    reach = 1 / 1.15
    expected = 100 * (0.5 * reach + 0.3 * 1.0) / 0.8
    assert math.isclose(ers, round(expected, 2), abs_tol=0.05)
    assert "taint" not in breakdown  # not fabricated
    assert breakdown["normalized_weight_sum"] == 0.8


def test_ers_includes_taint_when_tier2_provides_it():
    f = _finding(
        exploit={"epss": 0.08},
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(
            verdict=LLMVerdict.REACHABLE, confidence=0.9, taint_plausibility=0.7
        ),
        taint=0.7,
    )
    ers, breakdown = compute_ers(f, CFG)
    expected = 100 * (0.5 * 0.9 + 0.3 * 0.08 + 0.2 * 0.7)  # weights already sum to 1
    assert math.isclose(ers, round(expected, 2), abs_tol=0.05)
    assert breakdown["taint"]["value"] == 0.7


# --- banding -> status -------------------------------------------------------


def test_status_banding():
    reachable = _finding(tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=0))
    assert status_for(reachable, CFG) is AdjudicationStatus.CONFIRMED_REACHABLE

    unreach = _finding(tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE))
    assert status_for(unreach, CFG) is AdjudicationStatus.CONFIRMED_UNREACHABLE

    # unresolved + high-confidence Tier-2 reachable -> auto-resolve
    hi = _finding(
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(verdict=LLMVerdict.REACHABLE, confidence=0.9),
    )
    assert status_for(hi, CFG) is AdjudicationStatus.CONFIRMED_REACHABLE

    # unresolved + low-confidence -> human
    lo = _finding(
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(verdict=LLMVerdict.REACHABLE, confidence=0.6),
    )
    assert status_for(lo, CFG) is AdjudicationStatus.NEEDS_REVIEW

    # unresolved + uncertain -> human (never auto-suppress on low confidence)
    unc = _finding(
        tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
        tier2=Tier2Result(verdict=LLMVerdict.UNCERTAIN, confidence=0.95),
    )
    assert status_for(unc, CFG) is AdjudicationStatus.NEEDS_REVIEW

    # unresolved + no Tier-2 -> human
    none = _finding(tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED))
    assert status_for(none, CFG) is AdjudicationStatus.NEEDS_REVIEW


# --- routing -> lanes --------------------------------------------------------


def test_lanes():
    reachable = _finding(tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=0))
    assert lane_for(reachable, status_for(reachable, CFG), CFG) is ReviewLane.QUEUE

    # confident-unreachable, quiet -> dismissed
    quiet = _finding(
        exploit={"epss": 0.001}, tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)
    )
    assert lane_for(quiet, status_for(quiet, CFG), CFG) is ReviewLane.DISMISSED

    # confident-unreachable but KEV -> escapes into verify-dismissal
    kev = _finding(
        exploit={"in_kev": True}, tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)
    )
    assert lane_for(kev, status_for(kev, CFG), CFG) is ReviewLane.VERIFY_DISMISSAL

    # confident-unreachable but high EPSS -> verify-dismissal
    hot = _finding(
        exploit={"epss": 0.5}, tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)
    )
    assert lane_for(hot, status_for(hot, CFG), CFG) is ReviewLane.VERIFY_DISMISSAL


# --- end-to-end reduction report ---------------------------------------------


def test_report_reduction_metric():
    findings = [
        _finding("pyyaml", exploit={"in_kev": True}, tier1=Tier1Result(verdict=StaticVerdict.REACHABLE, distance=1)),
        _finding("requests", exploit={"epss": 0.005}, tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)),
        _finding(
            "jinja2",
            tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
            tier2=Tier2Result(verdict=LLMVerdict.UNCERTAIN, confidence=0.4),
        ),
    ]
    adjudicate(findings, CFG)
    report = build_report(findings)

    assert report.raw_count == 3
    assert report.confirmed_reachable == 1  # pyyaml
    assert report.confirmed_unreachable == 1  # requests
    assert report.needs_review == 1  # jinja2 (uncertain)
    # requests dismissed (quiet); pyyaml + jinja2 in active queue.
    assert report.dismissed == 1
    assert report.queue == 2
    # 2 of 3 auto-adjudicated.
    assert math.isclose(report.auto_adjudicated_pct, 66.7, abs_tol=0.1)


def test_report_full_auto_when_llm_confident():
    findings = [
        _finding("requests", exploit={"epss": 0.005}, tier1=Tier1Result(verdict=StaticVerdict.UNREACHABLE)),
        _finding(
            "jinja2",
            tier1=Tier1Result(verdict=StaticVerdict.UNRESOLVED),
            tier2=Tier2Result(verdict=LLMVerdict.REACHABLE, confidence=0.92),
        ),
    ]
    adjudicate(findings, CFG)
    report = build_report(findings)
    assert report.needs_review == 0
    assert report.auto_adjudicated_pct == 100.0
