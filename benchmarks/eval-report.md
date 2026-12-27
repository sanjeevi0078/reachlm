# ReachLM evaluation (DIRECTIONAL — methodology demonstration)

4 benchmark cases · 2 dynamically-confirmed reachable · 2 unreachable. Ground truth is from dynamic execution (benign trigger reaches the sink), not from ReachLM's analysis.

## Baselines

| Baseline | Precision | Recall | Alert-reduction vs raw | Kept/Raw | Incomplete |
|---|---|---|---|---|---|
| 1. Raw matching (SCA flood) | 0.50 (2/4, N=4) | 1.00 (2/2) | 0% | 4/4 | — |
| 2. Static-only (Tier 1) | 1.00 (2/2, N=4) | 1.00 (2/2) | 50% | 2/4 | — |
| 3. LLM-only (Tier 2) | n/a | n/a | n/a | 0/4 | 4 |
| 4. Full ReachLM (3-tier) | 1.00 (2/2, N=4) | 1.00 (2/2) | 50% | 2/4 | — |

## CRITICAL — false-negative rate of the 'unreachable' disposition

_How often a baseline **confidently dismissed as unreachable** something that is **actually reachable**. The only error that ships a breach. Reported separately; never averaged into accuracy._

| Baseline | FN-rate (unreachable) | Dismissed-but-reachable / Dismissed |
|---|---|---|
| 1. Raw matching (SCA flood) | n/a | 0/0 |
| 2. Static-only (Tier 1) | 0% (0/2, N=4) | 0/2 |
| 3. LLM-only (Tier 2) | n/a | 0/0 |
| 4. Full ReachLM (3-tier) | 0% (0/2, N=4) | 0/2 |

## Calibration (DIRECTIONAL — small N, not a population estimate)

_No usable confidence points (cassettes may be missing — run with `REACHLM_LIVE_LLM=1` to record real Tier-2 responses)._
