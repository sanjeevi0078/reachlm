# ReachLM evaluation harness

A **methodology demonstration** with directional results — not a benchmark paper.
The interpretation and honest-limitations write-up are authored by the project
owner; this harness produces the numbers.

## Ground truth — dynamic only

A CVE is labeled `reachable` **only** by dynamic confirmation: a *benign* trigger
that actually executes a path to the vulnerable sink (the sink runs; we never fire
the vulnerability). `unreachable` only when the sink runs on no executable path
under the provided drivers. Ground truth is **never** taken from ReachLM's own
analysis — that would be circular.

Each case runs in its **own isolated venv** (pinned Python + pinned vulnerable
version) because old vulnerable packages often don't import on modern Python
(e.g. jinja2 2.10 needs Python ≤3.9 and `markupsafe<2.0`). The probe
(`reachlm/eval/probe.py`) is standalone so those venvs need only `coverage` + the
vulnerable package.

## Baselines (measured in order)

1. **Raw matching** — every package-CVE match is an alert (the SCA flood; the
   alert-reduction denominator).
2. **Static-only** (Tier 1).
3. **LLM-only** (Tier 2, no static pre-pass) — replays recorded cassettes.
4. **Full ReachLM** (three-tier).

## Run

```bash
python -m reachlm.eval benchmarks            # build venvs, confirm ground truth, write eval-report.md
python -m reachlm.eval benchmarks --no-env   # reuse existing per-case venvs
REACHLM_LIVE_LLM=1 ...                        # (re)record real Tier-2 cassettes — needs ANTHROPIC_API_KEY
```

Headline metrics: precision, recall, alert-reduction %. The false-negative rate of
the *unreachable* disposition is reported **separately and never blended** — it is
the only error that ships a breach. Calibration is built from a
`decisions.json`-shaped artifact and labeled **DIRECTIONAL on N findings**.

## Cases

| Case | Taxonomy | CVE | Scenario | Ground truth |
|---|---|---|---|---|
| `pyyaml_reachable` | reachable-static | CVE-2020-1747 | real | reachable |
| `requests_unreachable` | unreachable-dead | CVE-2018-18074 | real | unreachable |
| `jinja2_dynamic_reachable` | unresolved-but-reachable | CVE-2019-10906 | synthetic | reachable |
| `pyyaml_dynamic_unreachable` | unresolved-but-unreachable | CVE-2020-1747 | synthetic | unreachable |

`scenario = synthetic` means the CVE is real but the reachability scenario (the
dynamic-dispatch structure) is constructed to produce that taxonomy shape.

The `pyyaml_dynamic_unreachable` case is the one that separates full ReachLM from
static-only: Tier 1 conservatively returns `unresolved` (a `getattr` dispatch it
cannot resolve sits in the sink's module), but the sink is genuinely on no
executable path — so Tier 2, once recorded, safely clears it as `unreachable`
where static-only must keep it. **This delta only appears once the Tier-2 cassette
is recorded** (`REACHLM_LIVE_LLM=1`); before that, full ReachLM routes the case to
`needs_review` (kept, FN-averse) just like static-only.
