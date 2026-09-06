"""Confidence banding (-> AdjudicationStatus) and review routing (-> ReviewLane).

Banding is false-negative-averse: a finding only auto-resolves when Tier 1 was
decisive, or Tier 2 gave a definite verdict at high confidence. Everything else
goes to a human. A confident-unreachable finding is dismissed — unless it is
under real-world exploit pressure (KEV / high EPSS), which lifts it into a
low-priority "verify dismissal" lane instead of being hidden.
"""

from __future__ import annotations

from reachlm.config import Config
from reachlm.models import (
    AdjudicationStatus,
    Finding,
    LLMVerdict,
    ReviewLane,
    StaticVerdict,
)


def status_for(finding: Finding, config: Config) -> AdjudicationStatus:
    t1 = finding.tier1
    if t1 is None:
        return AdjudicationStatus.NEEDS_REVIEW
    if t1.verdict is StaticVerdict.REACHABLE:
        return AdjudicationStatus.CONFIRMED_REACHABLE
    if t1.verdict is StaticVerdict.UNREACHABLE:
        return AdjudicationStatus.CONFIRMED_UNREACHABLE

    # unresolved -> rely on Tier 2
    t2 = finding.tier2
    if t2 is None or t2.verdict is LLMVerdict.UNCERTAIN:
        return AdjudicationStatus.NEEDS_REVIEW
    if t2.confidence >= config.bands.tau_high:
        return (
            AdjudicationStatus.CONFIRMED_REACHABLE
            if t2.verdict is LLMVerdict.REACHABLE
            else AdjudicationStatus.CONFIRMED_UNREACHABLE
        )
    return AdjudicationStatus.NEEDS_REVIEW


def lane_for(finding: Finding, status: AdjudicationStatus, config: Config) -> ReviewLane:
    if status is AdjudicationStatus.CONFIRMED_UNREACHABLE:
        epss = finding.exploit.epss or 0.0
        if finding.exploit.in_kev or epss >= config.bands.verify_dismissal_epss:
            return ReviewLane.VERIFY_DISMISSAL
        return ReviewLane.DISMISSED
    # confirmed-reachable and needs-review both work the active queue
    return ReviewLane.QUEUE
