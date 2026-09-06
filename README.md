<div align="center">

# ReachLM

### Confidence-calibrated, human-adjudicated vulnerability reachability for Python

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

    subgraph T2["Tier 2 — LLM semantic adjudication"]
        C["Structured verdict\n+ evidence trace\n+ assumptions\n+ calibrated confidence"]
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

- **Tier 1 (static)** — a purpose-built `ast` + `jedi` call-graph analyzer
  (PyCG doesn't run on modern Python, so this was built to replace it). It is
  designed to *know what it doesn't know*: `getattr`/`setattr`/`eval`/dynamic
  imports are tagged `unresolved` and escalated, never silently waved through
  as unreachable.
- **Tier 2 (LLM)** — for everything Tier 1 can't resolve, an LLM reasons over a
  targeted code slice (entry points, dynamic-dispatch sites, sink functions —
  not whole files) and returns a structured verdict with an evidence trace, its
  explicit assumptions, and a calibrated confidence. `uncertain` is a valid,
  encouraged answer.
- **Tier 3 (ERS + routing)** — composes every signal into one score and only
  auto-resolves the confident ends of the distribution. The ambiguous middle
  goes to a human, and that decision is persisted — turning every review into
  training signal for the next calibration pass.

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
uv run pytest                       # 56 tests, all offline except 1 live-LLM opt-in
uv run reachlm scan path/to/repo    # scan a repo's dependencies for known CVEs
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

Ground truth is established **dynamically**, never by ReachLM's own analysis —
that would be circular. Each benchmark case runs a benign trigger against the
real vulnerable package in an isolated venv; a monkeypatch wrapper (cross-checked
by `coverage.py`) records whether the sink actually executed.

> **This is a methodology demonstration, not a benchmark paper.** N=4 cases.
> Numbers below are real (reproducible via `python -m reachlm.eval benchmarks`)
> but far too small to generalize — treat them as a proof the harness works,
> not as an accuracy claim.

| Baseline | Precision | Recall | Alert reduction vs. raw |
|---|---|---|---|
| Raw matching (the SCA flood) | 0.50 | 1.00 | 0% |
| Static-only (Tier 1) | 0.67 | 1.00 | 25% |
| Full ReachLM (3-tier) | 0.67 | 1.00 | 25% |

The metric this project treats as non-negotiable — reported separately, never
averaged into accuracy — is the false-negative rate of the **unreachable**
disposition: how often something confidently dismissed as safe was actually
reachable. Across every baseline in the current benchmark set, that number is
**0%**.

## VS Code extension

The ambiguous middle band doesn't get auto-decided — it opens in a VS Code
webview showing the candidate call path (or the LLM's reasoning, when there is
no static path), the evidence trace, and a Confirm / Override control. Every
human decision is appended to `.reachlm/decisions.json`: a growing, labeled
dataset that both documents *why* a call was made and feeds future ERS
recalibration.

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
| 2 | Tier-1 static reachability (bespoke `ast` + jedi) | done |
| 3 | Tier-2 LLM adjudication (structured output, `uncertain` fail-safe) | done |
| 4 | ERS + confidence banding + 3-lane routing | done |
| 5 | VS Code extension (review UI + labeled decision store) | done |
| 6 | Evaluation harness (dynamic ground truth, 4 baselines, calibration) | done |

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
benchmarks/           # CVE reachability cases: real package, real CVE, dynamic ground truth
tests/                # offline, deterministic pytest suite
```

## Scope

ReachLM is a **defensive triage tool**. It analyzes your own repository and its
declared dependencies to adjudicate which known-CVE vulnerabilities are
actually reachable. It does not generate exploits, scan third-party systems, or
produce attack payloads.

## License

[MIT](LICENSE)
