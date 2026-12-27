"""Render a benchmark result as Markdown: the four-baseline table, the critical
false-negative number called out separately, and the directional calibration
curve. Interpretation and limitations are left to the human (per the spec).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from reachlm.eval.runner import BenchmarkResult


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.0f}%"


def _num(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


_BASELINE_ORDER = ["raw", "static_only", "llm_only", "full_reachlm"]
_BASELINE_LABEL = {
    "raw": "1. Raw matching (SCA flood)",
    "static_only": "2. Static-only (Tier 1)",
    "llm_only": "3. LLM-only (Tier 2)",
    "full_reachlm": "4. Full ReachLM (3-tier)",
}


def render_report(result: "BenchmarkResult") -> str:
    n_cases = len(result.cases)
    n_reachable = sum(1 for c in result.cases if c.ground_truth_reachable)
    lines: list[str] = []
    lines.append("# ReachLM evaluation (DIRECTIONAL — methodology demonstration)")
    lines.append("")
    lines.append(
        f"{n_cases} benchmark cases · {n_reachable} dynamically-confirmed reachable · "
        f"{n_cases - n_reachable} unreachable. Ground truth is from dynamic execution "
        f"(benign trigger reaches the sink), not from ReachLM's analysis."
    )
    lines.append("")

    # Headline table
    lines.append("## Baselines")
    lines.append("")
    lines.append(
        "| Baseline | Precision | Recall | Alert-reduction vs raw | Kept/Raw | Incomplete |"
    )
    lines.append("|---|---|---|---|---|---|")
    for key in _BASELINE_ORDER:
        m = result.metrics.get(key)
        if m is None:
            continue
        inc = f"{m.incomplete}" if m.incomplete else "—"
        prec_str = (
            f"{m.precision:.2f} ({m.tp}/{m.tp + m.fp}, N={m.raw_total})"
            if m.precision is not None
            else "n/a"
        )
        rec_str = (
            f"{m.recall:.2f} ({m.tp}/{m.tp + m.fn})"
            if m.recall is not None
            else "n/a"
        )
        lines.append(
            f"| {_BASELINE_LABEL[key]} | {prec_str} | {rec_str} | "
            f"{_pct(m.alert_reduction)} | {m.kept}/{m.raw_total} | {inc} |"
        )
    lines.append("")

    # The critical metric, separate and unblended.
    lines.append("## CRITICAL — false-negative rate of the 'unreachable' disposition")
    lines.append("")
    lines.append(
        "_How often a baseline **confidently dismissed as unreachable** something "
        "that is **actually reachable**. The only error that ships a breach. "
        "Reported separately; never averaged into accuracy._"
    )
    lines.append("")
    lines.append("| Baseline | FN-rate (unreachable) | Dismissed-but-reachable / Dismissed |")
    lines.append("|---|---|---|")
    for key in _BASELINE_ORDER:
        m = result.metrics.get(key)
        if m is None:
            continue
        dismissed = m.fn + m.tn
        fn_str = (
            f"{100 * m.fn_rate_unreachable:.0f}% ({m.fn}/{dismissed}, N={m.raw_total})"
            if m.fn_rate_unreachable is not None
            else "n/a"
        )
        lines.append(
            f"| {_BASELINE_LABEL[key]} | {fn_str} | "
            f"{m.fn}/{dismissed} |"
        )
    lines.append("")

    # Calibration
    cur = result.calibration
    lines.append("## Calibration (DIRECTIONAL — small N, not a population estimate)")
    lines.append("")
    if cur.n_total == 0:
        lines.append(
            "_No usable confidence points (cassettes may be missing — run with "
            "`REACHLM_LIVE_LLM=1` to record real Tier-2 responses)._"
        )
    else:
        ece = "n/a" if cur.ece is None else f"{cur.ece:.2f}"
        lines.append(f"Confidence-vs-observed-reachability on **N={cur.n_total}** findings · ECE={ece}")
        lines.append("")
        lines.append("| Confidence bin | N | Mean predicted P(reachable) | Observed reachable | Gap |")
        lines.append("|---|---|---|---|---|")
        for b in cur.bins:
            lines.append(
                f"| [{b.lo:.2f}, {b.hi:.2f}) | {b.n} | {b.mean_predicted:.2f} | "
                f"{b.observed_reachable:.2f} | {b.gap:.2f} |"
            )
    lines.append("")
    return "\n".join(lines)
