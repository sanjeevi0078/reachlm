"""Adjudicate findings end-to-end (ERS + status + lane) and summarize the
raw-alert -> human-workload reduction.
"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel

from reachlm.config import Config
from reachlm.models import AdjudicationStatus, Finding, ReviewLane
from reachlm.scoring.ers import compute_ers
from reachlm.scoring.routing import lane_for, status_for


def adjudicate(findings: list[Finding], config: Optional[Config] = None) -> list[Finding]:
    """Set `ers`, `ers_breakdown`, `status`, and `lane` on each finding in place."""
    config = config or Config()
    for f in findings:
        f.ers, f.ers_breakdown = compute_ers(f, config)
        f.status = status_for(f, config)
        f.lane = lane_for(f, f.status, config)
    return findings


class AdjudicationReport(BaseModel):
    """Summary of an adjudicated scan: the headline reduction plus lane counts."""

    raw_count: int
    confirmed_reachable: int
    confirmed_unreachable: int
    needs_review: int
    queue: int
    dismissed: int
    verify_dismissal: int
    # Fraction of raw alerts the tiers auto-adjudicated (no human reachability
    # decision required). The headline "shrink the human's workload" metric.
    auto_adjudicated_pct: float

    def summary_line(self) -> str:
        return (
            f"{self.raw_count} raw alerts -> {self.needs_review} need human review "
            f"({self.auto_adjudicated_pct:.0f}% auto-adjudicated); "
            f"queue={self.queue}, dismissed={self.dismissed}, "
            f"verify-dismissal={self.verify_dismissal}"
        )


def build_report(findings: list[Finding]) -> AdjudicationReport:
    raw = len(findings)

    def count_status(s: AdjudicationStatus) -> int:
        return sum(1 for f in findings if f.status is s)

    def count_lane(lane: ReviewLane) -> int:
        return sum(1 for f in findings if f.lane is lane)

    needs_review = count_status(AdjudicationStatus.NEEDS_REVIEW)
    auto_pct = 100.0 * (raw - needs_review) / raw if raw else 0.0

    return AdjudicationReport(
        raw_count=raw,
        confirmed_reachable=count_status(AdjudicationStatus.CONFIRMED_REACHABLE),
        confirmed_unreachable=count_status(AdjudicationStatus.CONFIRMED_UNREACHABLE),
        needs_review=needs_review,
        queue=count_lane(ReviewLane.QUEUE),
        dismissed=count_lane(ReviewLane.DISMISSED),
        verify_dismissal=count_lane(ReviewLane.VERIFY_DISMISSAL),
        auto_adjudicated_pct=round(auto_pct, 1),
    )
