"""Phase 6 — evaluation harness.

Ground truth is established by *dynamic execution* (a benign trigger that causes
the vulnerable sink to run), never by ReachLM's own analysis. Four baselines are
measured against that ground truth; the LLM-dependent ones replay recorded
cassettes for reproducibility. See `runner.run_benchmark`.
"""

from reachlm.eval.baselines import Baseline, Prediction, predict
from reachlm.eval.groundtruth import GroundTruth, confirm
from reachlm.eval.metrics import BaselineMetrics, evaluate
from reachlm.eval.report import render_report

__all__ = [
    "GroundTruth",
    "confirm",
    "Baseline",
    "Prediction",
    "predict",
    "BaselineMetrics",
    "evaluate",
    "render_report",
]
