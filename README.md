<div align="center">

# ReachLM

### Vulnerability reachability for Python that says when it does not know.

*Your SCA scanner tells you a CVE exists in a dependency. ReachLM tells you whether your code can actually reach it.*

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-passing-2ea44f)](tests)
[![Status](https://img.shields.io/badge/status-research%20prototype-orange)](#status)

[Why](#the-problem) · [How it works](#how-it-works) · [ERS](#ers--the-exploitability-reachability-score) · [Quickstart](#quickstart) · [Evaluation](#evaluation) · [VS Code extension](#vs-code-extension)

</div>

---

## The problem

Every SCA scanner — Dependabot, `pip-audit`, Safety — does the same thing: match a
package version against a CVE database and fire an alert. It never asks the one
question that actually matters:

> **Does your application ever call the vulnerable code?**

Most of the time the answer is no. A dependency tree of a few hundred packages
routinely produces dozens of "critical" alerts per week, and the overwhelming
majority point at functions your code never imports, never calls, or only
reaches through a branch that can't execute. Security teams can't manually
triage that volume, so real findings get lost in the noise — and if a scanner
over-corrects by declaring things "safe" whenever static analysis can't decide,
it silently produces exactly the false negative that ships a breach.

ReachLM exists because reachability triage is being forced into a false choice:
**all-manual** (alert fatigue) or **all-automatic** (untrustworthy). It's neither.

## How it works

ReachLM is a three-tier pipeline. Each tier only has to be right about what it's
actually confident in — everything else is escalated, never guessed.

```mermaid
flowchart TD
    A["Dependencies + CVEs\n(OSV · EPSS · CISA KEV)"] --> B

    subgraph T1["Tier 1 — Static reachability (cheap, deterministic)"]
        B["Bespoke AST call graph\nentry point → vulnerable sink"]
    end

    B -->|reachable / unreachable\nhigh certainty| E
    B -->|UNRESOLVED\ndynamic dispatch, getattr,\nreflection, DI| C

    subgraph T2["Tier 2 — LLM semantic adjudication (scaffolded; not yet evaluated)"]
        C["Structured verdict\n+ evidence trace\n+ assumptions\n+ confidence estimate"]
    end

    C --> D

    subgraph T3["Tier 3 — ERS + confidence banding"]
        D["Fuse static distance, LLM confidence,\nEPSS/KEV exploit pressure, taint plausibility"]
    end

    E["auto-resolved\nreachable / unreachable"] --> F
    D --> F

    F{"Confidence band"}
    F -->|high, either direction| G["Auto-resolved"]
    F -->|ambiguous middle| H["Routed to human\nreview in VS Code"]
    H --> I[("decisions.json\nlabeled feedback dataset")]
```

- **Tier 1 (static)** — a purpose-built two-graph `ast` + `jedi` call-graph
  analyzer (**Precise** `DEFINITE` edges vs. **Over-Approximate** `CANDIDATE`
  edges; PyCG doesn't run on modern Python, so this was built to replace it)
  paired with an independent AST name-based safety net
  ([safety_net.py](src/reachlm/static/safety_net.py)). Only a path of definite
  edges produces `reachable`, and a finding is dismissed as `unreachable` only
  when both the call graph and the safety net agree (disagreements resolve to
  `unresolved` with the causing symbol and line). When a class is instantiated,
  subclassed, or passed around in reachable code, all its special methods
  (plus all its repo methods when it inherits an external base, or when a repo
  object is passed as an argument into an external function such as
  `closing(C())`) become candidate targets, alongside class-body descriptors
  (`__set_name__`, `__get__`/`__set__`/`__delete__`), `@singledispatch.register`-style
  registrations, callbacks, and module/attribute dispatch. Only constructs that
  can name arbitrary targets (`eval`, `exec`, `globals()`, `runpy` paths,
  `spec_from_file_location`, non-constant imports, dynamic `getattr` on the
  vulnerable module, passing the vulnerable module object somewhere unknown,
  relevant parse errors, missing entry points, or analysis timeouts) force
  `unresolved` globally; `test`/`tests`/`doc`/`docs` folders are excluded from
  entry points by default (`--include-tests` to include). See
  [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/CORRECTIONS.md](docs/CORRECTIONS.md).
- **Tier 2 (LLM)** — scaffolded for findings Tier 1 leaves `unresolved`: an LLM
  reasons over a targeted code slice (entry points, candidate dispatch sites,
  sink functions — not whole files) and returns a structured verdict with an
  evidence trace, explicit assumptions, and an uncalibrated numeric confidence score
  (`uncertain` is a first-class answer). **Tier 2 is not yet evaluated and
  cannot be enabled from the CLI** (`reachlm scan` runs Tier 1 + Tier 3 only).
- **Tier 3 (ERS + routing)** — composes available signals into one score and
  only auto-resolves the confident ends of the distribution. The ambiguous
  middle goes to a human, and that decision is persisted — turning every
  review into labeled ground truth.

## ERS — the Exploitability-Reachability Score

Every finding is scored on a 0–100 scale:

<div align="center">

**ERS = 100 × ( w_R·Reach + w_E·P_exploit + w_T·T_taint )**

*defaults: w_R = 0.50 · w_E = 0.30 · w_T = 0.20 — configurable, renormalized when a signal is missing*

</div>

| Signal | What it captures | Source |
|---|---|---|
| **Reach** | Fused static distance (Tier 1) and semantic confidence (Tier 2) | call graph + LLM |
| **P_exploit** | `max(EPSS, 1.0 if in CISA KEV else 0.0)` — real-world exploitation pressure | FIRST.org EPSS, CISA KEV |
| **T_taint** | Probability attacker-controlled input actually reaches the sink | LLM taint judgment |
| **CVSS** *(optional)* | Raw severity — off by default; on only for ablation studies | OSV advisory |

Findings never get suppressed on low confidence alone — an `unreachable` verdict
under real exploit pressure (KEV-listed, or high EPSS) is escalated into a
**verify-dismissal** lane instead of being hidden. False negatives are the only
error class this system treats as unacceptable.

## Quickstart

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest                       # 374 tests collected (373 offline + 1 live-LLM opt-in)
uv run reachlm scan path/to/repo    # scan a repo's dependencies with Tier 1 + Tier 3 (Tier 2 is not enabled from CLI)
```

<details>
<summary><strong>Example output</strong></summary>

```
$ reachlm scan path/to/repo
24 raw alerts -> 12 need human review (50% auto-adjudicated); queue=14, dismissed=10, verify-dismissal=0

REVIEW QUEUE (ranked by ERS)  (14)
  ERS=56.6   confirmed_reachable    GHSA-8q59-q68h-6hv4  PyYAML==5.3.1 [EPSS=0.060]
  ERS=32.6   needs_review           GHSA-462w-v97r-4m45  Jinja2==2.10 [EPSS=0.036]
  ...

DISMISSED (confident-unreachable)  (10)
  ERS=2.8    confirmed_unreachable  GHSA-x84v-xcm2-53pg  requests==2.19.1 [EPSS=0.074]
  ...
```

</details>

Everything runs locally. No telemetry. The only network calls are to three
public, key-free vuln-data feeds (OSV.dev, FIRST.org EPSS, CISA KEV) and, for
Tier 2, the Anthropic API — `ANTHROPIC_API_KEY` is read from the environment
and never stored or logged.

## Evaluation

<!-- BEGIN:EVAL_FROM_RESULTS -->
### Adversarial corpus (`N=209` synthetic programs)

Primary static-tier test suite: `tests/test_adversarial_corpus.py` (**175 LIVE** programs where `yaml.load` executes at runtime and **34 DEAD** programs where it never runs; labels confirmed by executing each program).

| Version | LIVE wrongly dismissed (`unreachable`) | LIVE (`reachable` / `unresolved` / `unreachable`) | DEAD dismissed (`unreachable`) | Total passing |
|---|---|---|---|---|
| Original commit `964ee5c` (preprint v1) | **144 / 175** (82.3%) | 16 / 15 / 144 | 32 / 34 | 63 / 209 |
| Current Tier 1 (`phase1-honest-static`) | **0 / 175** (0.0%) | 30 / 145 / 0 | **34 / 34** | **209 / 209** |

> **Important caveat:** These programs are **synthetic, written by Claude, and mostly used during development**, so `0/175` after fixes is **not a real-world error rate**. On the last batch of **20 unseen programs** evaluated prior to Part A's external-object rule fix, there was **1 miss** (`finalizer_ctx`, `1/20`). A later set of **10 new programs** that hand objects to library code (`tests/test_no_false_dismissal_round5.py`, `10` LIVE + `2` DEAD) had **4 misses** on first run; these were then fixed (now `0/10` LIVE misses, `2/2` DEAD dismissed). **New patterns may still be missed.** See [docs/CORRECTIONS.md](docs/CORRECTIONS.md) for what failed in preprint v1 (`964ee5c`), [benchmarks/corpus-report.md](benchmarks/corpus-report.md), [docs/PROGRESS.md](docs/PROGRESS.md), and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

### Harness demonstration (`N=4` real-package cases)

Ground truth is established **dynamically**, never by ReachLM's own analysis — that would be circular. Each benchmark case runs a benign trigger against the real vulnerable package in an isolated venv; a monkeypatch wrapper (cross-checked by `coverage.py`) records whether the sink actually executed.

> **Methodology demonstration only (`N=4` cases).** Generated by `python -m reachlm.eval benchmarks` ([benchmarks/eval-report.md](benchmarks/eval-report.md)) — too small to generalize; treat it as proof the harness runs end-to-end.

| Baseline | Precision | Recall | Alert-reduction vs raw | Kept/Raw | Incomplete |
|---|---|---|---|---|---|
| 1. Raw matching (SCA flood) | 0.50 (2/4, N=4) | 1.00 (2/2) | 0% | 4/4 | — |
| 2. Static-only (Tier 1) | 1.00 (2/2, N=4) | 1.00 (2/2) | 50% | 2/4 | — |
| 3. LLM-only (Tier 2) | n/a | n/a | n/a | 0/4 | 4 |
| 4. Full ReachLM (3-tier) | 1.00 (2/2, N=4) | 1.00 (2/2) | 50% | 2/4 | — |

| Baseline | FN-rate (unreachable) | Dismissed-but-reachable / Dismissed |
|---|---|---|
| 1. Raw matching (SCA flood) | n/a | 0/0 |
| 2. Static-only (Tier 1) | 0% (0/2, N=4) | 0/2 |
| 3. LLM-only (Tier 2) | n/a | 0/0 |
| 4. Full ReachLM (3-tier) | 0% (0/2, N=4) | 0/2 |

Observed false dismissals on the `N=4` set are **0% (0/2, N=4)**. Because `static_only` and `full_reachlm` produce identical results on these 4 cases and `llm_only` has `0/4` scored (`incomplete=4`, `alert_reduction=n/a`), **Tier 2 is not yet evaluated**.
<!-- END:EVAL_FROM_RESULTS -->

## VS Code extension

The ambiguous middle band doesn't get auto-decided — it opens in a VS Code
webview showing the candidate call path (or the LLM's reasoning, when there is
no static path), the evidence trace, and a Confirm / Override control. Every
human decision is appended to `.reachlm/decisions.json`: a growing, labeled
dataset that both documents *why* a call was made and feeds future ERS
evaluation.

```bash
cd extension
npm install
npm run build      # esbuild bundle -> dist/extension.js
npm test           # 17 tests, pure-function core (no vscode dependency)
```

## Status

Built phase by phase; every phase shipped with runnable tests before the next began.

| Phase | Scope | |
|---|---|---|
| 0 | Design | done |
| 1 | Dependency + vuln ingestion (OSV / EPSS / KEV → `Finding`) | done |
| 2 | Tier-1 static reachability (two-graph `ast` + cached `jedi` + `SafetyNet`) | done (`0/175` corpus misses post-fix; `34/34` DEAD) |
| 3 | Tier-2 LLM adjudication (Part B; not yet enabled in CLI) | not yet evaluated |
| 4 | ERS + confidence banding + 3-lane routing | scaffolded |
| 5 | VS Code extension (review UI + labeled decision store) | done |
| 6 | Evaluation harness (dynamic ground truth, 4 baselines, calibration) | N=4 demo; Tier 2 unevaluated |

## Project layout

```
src/reachlm/
├── ingest.py        # manifest parsing -> OSV/EPSS/KEV enriched Finding
├── deps/             # requirements.txt / poetry.lock parsers
├── vulndata/         # OSV, EPSS, CISA KEV clients + on-disk cache
├── static/           # Tier 1 — AST call-graph analyzer
├── llm/               # Tier 2 — adjudicator, prompt, client abstraction
├── scoring/          # Tier 3 — ERS, confidence banding, routing
└── eval/              # dynamic ground truth, baselines, calibration, reports

extension/            # VS Code review UI (TypeScript, pure-core + thin vscode shell)
benchmarks/           # CVE reachability cases (N=4) + saved corpus evaluation JSON/reports
scripts/              # offline evaluation/reproduction helpers (`eval_corpus.py`)
docs/                 # CORRECTIONS.md, LIMITATIONS.md, PROGRESS.md
tests/                # offline, deterministic pytest suite (includes 209-case corpus & rounds 1-5)
```

## Scope

ReachLM is a **defensive triage tool**. It analyzes your own repository and its
declared dependencies to adjudicate which known-CVE vulnerabilities are
actually reachable. It does not generate exploits, scan third-party systems, or
produce attack payloads. Known limits of static analysis are documented in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## AI assistance

Antigravity wrote code for the implementation and fixes; Claude performed
adversarial testing against dynamic Python patterns and proposed the independent
AST safety net.

## License

[MIT](LICENSE)
