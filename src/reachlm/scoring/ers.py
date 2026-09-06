"""ERS (Exploitability-Reachability Score) computation.

    ERS = 100 * ( w_R*Reach + w_E*P_exploit + w_T*T_taint [+ w_cvss*CVSS] )

Reach fuses Tier 1 and Tier 2. Signals that are unavailable for a given finding
(e.g. taint on a statically-resolved finding, or CVSS when the advisory has no
numeric score) are dropped and the remaining weights are renormalized to sum to
1 — so ERS stays on a 0..100 scale and we never substitute a fabricated value.
"""

from __future__ import annotations

from reachlm.config import Config
from reachlm.models import Finding, LLMVerdict, StaticVerdict


def reach_value(finding: Finding, alpha: float) -> float:
    """Fused reachability signal in [0,1] from the tier verdicts."""
    t1 = finding.tier1
    if t1 is None:
        return 0.5  # no static analysis run; treat as fully ambiguous
    if t1.verdict is StaticVerdict.REACHABLE:
        return 1.0 / (1.0 + alpha * (t1.distance or 0))
    if t1.verdict is StaticVerdict.UNREACHABLE:
        return 0.0
    # unresolved -> defer to Tier 2
    t2 = finding.tier2
    if t2 is None:
        return 0.5
    if t2.verdict is LLMVerdict.REACHABLE:
        return t2.confidence
    if t2.verdict is LLMVerdict.UNREACHABLE:
        return 1.0 - t2.confidence
    return 0.5  # uncertain


def compute_ers(finding: Finding, config: Config) -> tuple[float, dict]:
    """Return (ers in [0,100], breakdown) for a finding."""
    w = config.ers
    reach = reach_value(finding, w.alpha)
    pressure = finding.exploit.pressure()

    signals: list[tuple[str, float, float]] = [
        ("reach", w.w_reach, reach),
        ("exploit", w.w_exploit, pressure),
    ]
    if finding.taint is not None:
        signals.append(("taint", w.w_taint, finding.taint))
    cvss = finding.advisory.severity.cvss_score
    if w.w_cvss > 0 and cvss is not None:
        signals.append(("cvss", w.w_cvss, min(cvss / 10.0, 1.0)))

    weight_sum = sum(weight for _, weight, _ in signals) or 1.0
    score = 100.0 * sum(weight * value for _, weight, value in signals) / weight_sum

    breakdown = {
        name: {"weight": weight, "value": round(value, 4)}
        for name, weight, value in signals
    }
    breakdown["normalized_weight_sum"] = round(weight_sum, 4)
    return round(score, 2), breakdown
