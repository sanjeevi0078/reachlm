"""Orchestrate the benchmark: per case, establish dynamic ground truth, run the
finding through the tiers (static + cassette-replayed Tier 2), score all four
baselines, and aggregate metrics + the calibration curve.

Ground truth can be injected (`ground_truth=`) so the aggregation is testable
offline; otherwise it is established by executing each case in its own venv.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from reachlm.config import Config
from reachlm.eval.baselines import Baseline, predict
from reachlm.eval.benchmark import BenchmarkCase, load_cases, make_finding
from reachlm.eval.calibration import points_from_decisions, reliability
from reachlm.eval.cassette import CassetteLLMClient, CassetteMiss
from reachlm.eval.metrics import BaselineMetrics, evaluate
from reachlm.llm.prompt import SYSTEM_PROMPT, build_user_prompt
from reachlm.models import AdjudicationStatus, Finding
from reachlm.scoring import adjudicate
from reachlm.static import StaticAnalyzer

PROBE = Path(__file__).resolve().parent / "probe.py"


@dataclass
class CaseResult:
    case: BenchmarkCase
    finding: Finding
    ground_truth_reachable: bool
    tier2_available: bool


@dataclass
class BenchmarkResult:
    cases: list[CaseResult]
    metrics: dict[str, BaselineMetrics]
    calibration: object  # CalibrationCurve
    decisions: list[dict] = field(default_factory=list)


# --- ground truth via per-case venv ------------------------------------------


def ensure_case_venv(case: BenchmarkCase) -> Path:
    """Create the case's isolated venv (on its pinned Python) with `coverage`
    and the vulnerable pinned dependency. The probe is standalone, so reachlm is
    NOT installed here — old deps can run on old Python. Returns the venv python."""
    import os

    venv = case.dir / ".venv"
    py = venv / "bin" / "python"
    if not py.exists():
        subprocess.run(["uv", "venv", "--python", case.python, str(venv)], check=True)
    subprocess.run(
        ["uv", "pip", "install", "coverage", f"{case.package}=={case.version}",
         *case.constraints],
        check=True,
        env={**os.environ, "VIRTUAL_ENV": str(venv)},
    )
    return py


def confirm_case(case: BenchmarkCase, ensure_env: bool = True) -> dict:
    py = ensure_case_venv(case) if ensure_env else case.dir / ".venv" / "bin" / "python"
    out = subprocess.run(
        [
            str(py), str(PROBE),
            "--repo", str(case.repo_dir),
            "--trigger", case.trigger_module,
            "--sink", case.sink_symbol,
            "--source", case.source_module,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


# --- decisions.json-shaped record (simulated human label = ground truth) -----


def _decision_record(finding: Finding, reachable: bool) -> dict:
    ai_reachable = {
        AdjudicationStatus.CONFIRMED_REACHABLE: True,
        AdjudicationStatus.CONFIRMED_UNREACHABLE: False,
    }.get(finding.status)
    action = "confirm" if ai_reachable is reachable else "override"
    return {
        "key": finding.key,
        "action": action,
        "humanReachable": reachable,
        "aiStatus": finding.status.value if finding.status else None,
        "aiConfidence": finding.tier2.confidence if finding.tier2 else None,
        "ers": finding.ers,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# --- orchestration -----------------------------------------------------------


def run_benchmark(
    benchmarks_dir: str | Path,
    cassette_path: Optional[str | Path] = None,
    ground_truth: Optional[dict[str, bool]] = None,
    ensure_env: bool = True,
    config: Optional[Config] = None,
    record: bool = False,
    live_client=None,
) -> BenchmarkResult:
    """Run the benchmark.

    Replay mode (default): Tier-2 verdicts come from an existing cassette; a
    finding whose prompt isn't recorded simply has no Tier 2 (its baselines mark
    incomplete). Record mode (`record=True` + a `live_client`, or the
    `REACHLM_LIVE_LLM=1` env via `__main__`): every finding's prompt is sent to
    the live client and the response is recorded, so one run captures all of them.
    """
    config = config or Config()
    cases = load_cases(benchmarks_dir)
    cassette = (
        CassetteLLMClient(cassette_path, live=live_client, record=record)
        if cassette_path
        else None
    )

    case_results: list[CaseResult] = []
    findings: list[Finding] = []
    truths: list[bool] = []
    decisions: list[dict] = []

    for case in cases:
        finding = make_finding(case)
        analyzer = StaticAnalyzer(case.repo_dir, extra_entrypoints=case.entrypoints)
        analyzer.annotate([finding])

        # Tier 2 on every finding (so the llm_only baseline is fully scored);
        # the full baseline only acts on it when Tier 1 was unresolved. In record
        # mode every prompt is sent+recorded; in replay mode only hits are used.
        tier2_available = False
        if cassette is not None:
            user = build_user_prompt(finding, analyzer)
            if record or cassette.has(user):
                try:
                    finding.tier2 = cassette.complete(SYSTEM_PROMPT, user)
                    finding.taint = finding.tier2.taint_plausibility
                    tier2_available = True
                except CassetteMiss:
                    pass  # replay miss -> no Tier 2 for this finding

        adjudicate([finding], config)

        if ground_truth is not None and case.name in ground_truth:
            reachable = ground_truth[case.name]
        else:
            reachable = bool(confirm_case(case, ensure_env)["reachable"])

        findings.append(finding)
        truths.append(reachable)
        decisions.append(_decision_record(finding, reachable))
        case_results.append(CaseResult(case, finding, reachable, tier2_available))

    raw_total = len(findings)
    metrics: dict[str, BaselineMetrics] = {}
    for baseline in Baseline:
        pairs = [(predict(baseline, f), gt) for f, gt in zip(findings, truths)]
        metrics[baseline.value] = evaluate(baseline.value, pairs, raw_total)

    curve = reliability(points_from_decisions(decisions))
    return BenchmarkResult(case_results, metrics, curve, decisions)
