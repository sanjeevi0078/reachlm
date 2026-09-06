# ReachLM

**Confidence-calibrated, human-adjudicated vulnerability reachability for Python.**

## The problem

Software Composition Analysis (SCA) tools match CVEs to dependency versions and
fire an alert per match. But **70–80% of flagged dependencies are never actually
called** by the application — so teams drown in false positives and start ignoring
real vulnerabilities. Static call-graph reachability helps, but it breaks on dynamic
Python (dynamic dispatch, reflection, `getattr`/`import`, framework dependency
injection), producing dangerous **false negatives** — telling you something is safe
when it isn't.

## The design shift

Security triage today is either **all-manual** (alert fatigue) or **all-automatic**
(untrustworthy). ReachLM is neither. It is a three-tier adjudication pipeline whose
explicit goal is to **shrink and explain the human's workload — never replace the
human.**

```
                          ┌──────────────────────────────────────────────┐
   deps + CVEs            │  TIER 1 — Static reachability (cheap)          │
  (OSV/EPSS/KEV)  ───────▶│  call graph: entry-point → vulnerable sink     │
                          │  classify: reachable / unreachable / UNRESOLVED│
                          └───────┬─────────────────────────┬──────────────┘
                       resolved   │                         │ unresolved
                  (high certainty)│                         │ (dynamic dispatch,
                                  ▼                         ▼  reflection, DI…)
                          ┌───────────────┐      ┌──────────────────────────────┐
                          │ auto-resolve  │      │ TIER 2 — LLM adjudication      │
                          │ reachable /   │      │ structured verdict + evidence  │
                          │ unreachable   │      │ trace + assumptions +          │
                          └───────┬───────┘      │ calibrated confidence ∈ [0,1]  │
                                  │              │ ("uncertain" is allowed)       │
                                  │              └───────────────┬────────────────┘
                                  │                              │
                                  ▼                              ▼
                          ┌──────────────────────────────────────────────────────┐
                          │ ERS + confidence banding (Tier 3 routing)              │
                          │  high-confidence  → auto-resolve                       │
                          │  ambiguous middle → HUMAN review in VS Code            │
                          │  decisions persisted as a labeled dataset (flywheel)   │
                          └──────────────────────────────────────────────────────┘
```

- **Tier 1 (static):** cheap call-graph reachability as a first pass. Crucially, it
  is built to *recognize its own blind spots* — dynamic-dispatch sites are tagged
  `unresolved` and escalated rather than silently marked safe.
- **Tier 2 (LLM):** for the cases static analysis cannot resolve, Claude reasons about
  semantic reachability and emits a **strict-JSON** verdict with an evidence trace,
  explicit assumptions, and a calibrated confidence. It may answer `uncertain`.
- **Tier 3 (human-in-the-loop):** confidence-banding auto-resolves the high-confidence
  ends and routes only the ambiguous middle band to a human reviewer in VS Code.

## ERS — Exploitability-Reachability Score

Each finding is scored on `[0, 100]`:

```
ERS = 100 × ( w_R·Reach  +  w_E·P_exploit  +  w_T·T_taint )
        defaults: w_R = 0.50, w_E = 0.30, w_T = 0.20   (configurable)
```

- **Reach** — fuses Tier-1 static distance with Tier-2 LLM confidence.
- **P_exploit** — `max(EPSS, KEV ? 1.0 : 0.0)`; CISA KEV membership floors it at 1.0.
- **T_taint** — can attacker-controlled input plausibly reach the sink.
- CVSS is available as a configurable, **default-OFF** fourth signal for evaluation.

## Status

Built phase by phase; every phase ends with runnable tests.

- **Phase 0** — design ✓
- **Phase 1** — dependency + vuln ingestion (OSV / EPSS / KEV → `Finding`) ✓
- **Phase 2** — Tier-1 static reachability (bespoke `ast` + jedi) ✓
- **Phase 3** — Tier-2 LLM adjudication (structured output, `uncertain` fail-safe) ✓
- **Phase 4** — ERS + confidence banding + 3-lane routing (raw→adjudicated reduction) ✓
- **Phase 5** — VS Code extension (lane review UI + labeled decision store) ✓
- **Phase 6** — evaluation harness (dynamic ground truth, 4 baselines, calibration) ✓

## Quickstart

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest                       # run the test suite
uv run reachlm scan path/to/repo    # scan a repo's dependencies for known CVEs
```

Everything runs locally. No telemetry. The only network calls are to three public,
key-free vuln-data services (OSV.dev, FIRST.org EPSS, CISA KEV) and — in Tier 2 — the
Anthropic API (`ANTHROPIC_API_KEY` read from the environment, never stored).

## Scope

ReachLM is a **defensive triage tool**. It analyzes the user's own repository and its
dependencies to adjudicate which known-CVE vulnerabilities are actually reachable. It
does not generate exploits, scan third-party systems, or produce attack payloads.
