"""The four baselines, each a predictor that either KEEPs (predicts reachable /
flags an alert) or DISMISSes (predicts unreachable) a finding.

  1. raw          — every package-CVE match is an alert (the SCA flood)
  2. static_only  — Tier 1: reachable/unresolved keep, unreachable dismiss
  3. llm_only     — Tier 2 on every finding (no static pre-pass)
  4. full_reachlm — three-tier disposition; only confident-unreachable dismisses

A predictor returns `None` when it lacks the input it needs (e.g. llm_only with
no recorded Tier-2 verdict) so the runner can mark that cell incomplete rather
than silently scoring a guess.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from reachlm.models import (
    AdjudicationStatus,
    Finding,
    LLMVerdict,
    StaticVerdict,
)


class Prediction(str, Enum):
    KEEP = "keep"  # predict reachable / raise an alert
    DISMISS = "dismiss"  # predict unreachable / suppress


class Baseline(str, Enum):
    RAW = "raw"
    STATIC_ONLY = "static_only"
    LLM_ONLY = "llm_only"
    FULL_REACHLM = "full_reachlm"


def _raw(_: Finding) -> Prediction:
    return Prediction.KEEP


def _static_only(f: Finding) -> Optional[Prediction]:
    if f.tier1 is None:
        return None
    if f.tier1.verdict is StaticVerdict.UNREACHABLE:
        return Prediction.DISMISS
    return Prediction.KEEP  # reachable or unresolved -> conservatively kept


def _llm_only(f: Finding) -> Optional[Prediction]:
    if f.tier2 is None:
        return None  # no recorded verdict for this finding
    if f.tier2.verdict is LLMVerdict.UNREACHABLE:
        return Prediction.DISMISS
    return Prediction.KEEP  # reachable or uncertain -> kept


def _full_reachlm(f: Finding) -> Optional[Prediction]:
    if f.status is None:
        return None
    if f.status is AdjudicationStatus.CONFIRMED_UNREACHABLE:
        return Prediction.DISMISS
    return Prediction.KEEP  # confirmed_reachable or needs_review -> kept


_PREDICTORS = {
    Baseline.RAW: _raw,
    Baseline.STATIC_ONLY: _static_only,
    Baseline.LLM_ONLY: _llm_only,
    Baseline.FULL_REACHLM: _full_reachlm,
}


def predict(baseline: Baseline, finding: Finding) -> Optional[Prediction]:
    return _PREDICTORS[baseline](finding)
