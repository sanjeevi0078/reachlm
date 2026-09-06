"""LLM calibration: does stated confidence match observed reachability?

Built from the `.reachlm/decisions.json`-shaped labeled dataset (the Phase-5
flywheel). Each usable record yields a model probability-of-reachable and the
actual (dynamically-confirmed) reachability; we bin and compare.

Reported as DIRECTIONAL on N findings — small-N reliability, not a population
estimate. Do not overclaim from these numbers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

DEFAULT_BINS = [(0.0, 0.5), (0.5, 0.7), (0.7, 0.85), (0.85, 1.0001)]


@dataclass
class CalibrationPoint:
    p_reachable: float  # the model's probability that the finding is reachable
    reachable: bool  # ground-truth reachability


@dataclass
class CalibrationBin:
    lo: float
    hi: float
    n: int
    mean_predicted: float
    observed_reachable: float

    @property
    def gap(self) -> float:
        return abs(self.mean_predicted - self.observed_reachable)


@dataclass
class CalibrationCurve:
    bins: list[CalibrationBin]
    n_total: int
    ece: Optional[float]  # expected calibration error (directional)


def p_reachable_from_decision(decision: dict) -> Optional[float]:
    """Derive the model's P(reachable) from a decisions.json record.

    Uses the AI status for direction and the AI confidence for magnitude:
      confirmed_reachable   -> confidence
      confirmed_unreachable -> 1 - confidence
      needs_review          -> skipped (no confident reachability probability)
    """
    conf = decision.get("aiConfidence")
    status = decision.get("aiStatus")
    if conf is None:
        return None
    if status == "confirmed_reachable":
        return float(conf)
    if status == "confirmed_unreachable":
        return 1.0 - float(conf)
    return None


def points_from_decisions(decisions: list[dict]) -> list[CalibrationPoint]:
    points: list[CalibrationPoint] = []
    for d in decisions:
        p = p_reachable_from_decision(d)
        if p is None or "humanReachable" not in d:
            continue
        points.append(CalibrationPoint(p_reachable=p, reachable=bool(d["humanReachable"])))
    return points


def reliability(
    points: list[CalibrationPoint], bins=DEFAULT_BINS
) -> CalibrationCurve:
    out: list[CalibrationBin] = []
    n_total = len(points)
    weighted_gap = 0.0
    for lo, hi in bins:
        members = [p for p in points if lo <= p.p_reachable < hi]
        if not members:
            continue
        n = len(members)
        mean_pred = sum(p.p_reachable for p in members) / n
        observed = sum(1 for p in members if p.reachable) / n
        b = CalibrationBin(lo, hi, n, mean_pred, observed)
        out.append(b)
        weighted_gap += b.gap * n
    ece = (weighted_gap / n_total) if n_total else None
    return CalibrationCurve(bins=out, n_total=n_total, ece=ece)
