"""Metrics over (prediction, ground-truth) pairs.

Positive class = *reachable*. Headline: precision, recall, alert-reduction %.
Reported SEPARATELY and never blended in: the false-negative rate of the
'unreachable' disposition — how often a baseline confidently dismissed something
that is actually reachable. That is the only error that ships a breach.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from reachlm.eval.baselines import Prediction


@dataclass
class BaselineMetrics:
    name: str
    tp: int
    fp: int
    fn: int
    tn: int
    kept: int
    raw_total: int
    incomplete: int  # findings the predictor couldn't score (missing input)

    @property
    def precision(self) -> Optional[float]:
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> Optional[float]:
        d = self.tp + self.fn
        return self.tp / d if d else None

    @property
    def alert_reduction(self) -> Optional[float]:
        # vs baseline 1 (raw): fraction of the original alert flood removed.
        # Unscorable when no findings were scored (all incomplete).
        scored = self.tp + self.fp + self.fn + self.tn
        if not self.raw_total or scored == 0:
            return None
        return 1.0 - self.kept / self.raw_total

    @property
    def fn_rate_unreachable(self) -> Optional[float]:
        # Of everything this baseline confidently dismissed as unreachable,
        # what fraction was actually reachable? (false omission rate)
        dismissed = self.fn + self.tn
        return self.fn / dismissed if dismissed else None


def evaluate(
    name: str,
    pairs: list[tuple[Optional[Prediction], bool]],
    raw_total: int,
) -> BaselineMetrics:
    """`pairs` = (prediction, ground_truth_reachable) per finding; None = unscorable."""
    tp = fp = fn = tn = incomplete = 0
    for pred, reachable in pairs:
        if pred is None:
            incomplete += 1
            continue
        keep = pred is Prediction.KEEP
        if keep and reachable:
            tp += 1
        elif keep and not reachable:
            fp += 1
        elif not keep and reachable:
            fn += 1
        else:
            tn += 1
    return BaselineMetrics(
        name=name,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        kept=tp + fp,
        raw_total=raw_total,
        incomplete=incomplete,
    )
