# ReachLM Progress Log

## Environment Baseline
- **Original commit:** `964ee5ca496bda38ca4d27a057bd2bb5f7b317f2` (`Rewrite README with architecture diagram and real eval numbers`)
- **OS:** macOS `26.6.1` (`BuildVersion: 25G76`, `arm64`)
- **Python:** `Python 3.13.12` (`.venv`)

---

## Phase 0 — Baseline Verification (Complete)

1. **Existing tests on original commit (`964ee5ca` in separate git worktree):**
   - `pytest --ignore=tests/test_no_false_dismissal.py`: `54 passed, 1 skipped, 1 warning in 3.87s` (`tests/test_llm.py::test_live_anthropic_call` skipped without `REACHLM_LIVE_LLM=1` / `ANTHROPIC_API_KEY`).
   - `pytest tests/test_no_false_dismissal.py -v`: **`8 failed, 1 passed in 2.55s`**
     - Passed: `direct_call`
     - Failed (falsely returned `StaticVerdict.UNREACHABLE` / `CONFIRMED_UNREACHABLE`): `module_level_call`, `dict_get`, `instance_method`, `self_method`, `callback`, `cross_module_getattr`, `aliased_sink`, `test_no_entry_points_is_not_a_dismissal`.

2. **`tests/test_no_false_dismissal.py` on pre-Phase-1 working tree (with draft Phase-1 helpers not yet wired into `StaticAnalyzer.annotate()`):**
   - `pytest tests/test_no_false_dismissal.py -v`: **`8 failed, 1 passed in 2.47s`** (identical 8 failures because `annotate()` still called `classify()` without the two-graph logic, `<module>` indexing, callbacks, aliases, or no-entrypoint handling).

3. **Existing 4-case benchmark (`python -m reachlm.eval benchmarks`) before Phase 1 changes:**
   - Static Tier-1 counts (`benchmarks/`, N = 4): **`1 reachable, 2 unresolved, 1 unreachable`**
     - `pyyaml_reachable` (expected `True`): `reachable`
     - `jinja2_dynamic_reachable` (expected `True`): `unresolved`
     - `pyyaml_dynamic_unreachable` (expected `False`): `unresolved`
     - `requests_unreachable` (expected `False`): `unreachable`
   - `baselines` written to `benchmarks/eval-report.md`:
     - `raw`: Precision `0.50 (2/4, N=4)`, Recall `1.00 (2/2, N=4)`, Kept/Raw `4/4`
     - `static_only`: Precision `0.67 (2/3, N=4; v0.1.0 baseline)`, Recall `1.00 (2/2, N=4)`, Alert-reduction `25%`, Kept/Raw `3/4`, FN-rate `0% (0/1, N=4)`
     - `llm_only`: Incomplete `4`
     - `full_reachlm`: Precision `0.67 (2/3, N=4; v0.1.0 baseline)`, Recall `1.00 (2/2, N=4)`, Alert-reduction `25%`, Kept/Raw `3/4`, FN-rate `0% (0/1, N=4)`

---

## Phase 1 — Make the Static Tier Honest (Rounds 1–4 + Independent Safety Net Complete — Pending Review)

### Summary of Changes
- `src/reachlm/static/model.py`, `src/reachlm/static/index.py`: indexed module-level code as `<module>` pseudo-functions (`is_module_node=True`), tracked import execution edges (`caller -> target_mod:<module>`), module/class tables, simple aliases, `AttrWrite` (`self.attr`, `plug.attr`, literal `setattr`), `WithSite`, `SysModuleRead`, `ValueRef` (including `Ctor().attr` and literal `getattr(mod, "attr")`), `class_creations`, class-body descriptor refs (`ClassInfo.body_refs`), `@property` & metaclass extraction, collision-safe duplicate function `node_id`s (`qual@lineno`), pre-indexed `function_at` lookup table + `repo_short_names`, `if __name__ == "__main__"` entry blocks, and `[project.scripts]` / `[tool.poetry.scripts]` entries via `reachlm.compat.loads_toml`.
- `src/reachlm/static/overapprox.py`, `src/reachlm/static/analyzer.py`: wired the two-graph verdict into `StaticAnalyzer.classify()` and `StaticAnalyzer.annotate()` (**Precise** `EdgeKind.DEFINITE` graph vs. **Over-Approximate** `EdgeKind.CANDIDATE` + `possible_sinks` graph).
  - **Independent Safety Net (`src/reachlm/static/safety_net.py`):** replaced `prototypes/safety_net.py` (deleted `prototypes/`) with a clean, tested AST name-based second opinion (`SafetyNet`) that does not reuse `RepoIndex` or the call graph. Any `unreachable` call-graph verdict is gated through `SafetyNet`: if they disagree, `StaticAnalyzer.classify()` returns `unresolved` citing the exact symbol/blocker and `file:lineno`. Handles identifiers, attributes, keyword args, short-string words, defined classes/decorated functions, special vs. external-base methods, passed repo modules/classes (`vars(plug)`, `inspect.getmembers(plug)`, `vars(T)`), `eval`/`exec`/`globals()`/`runpy`/`spec_from_file_location`/non-constant `import_module` & `__import__` + aliases, constant module following (`import_module("safe_mod")`, `runpy.run_module("cookiecutter")`), and distinguishing `json.load` from `yaml.load`.
  - **Default exclusion of `test` & `docs` entry points:** directories under `test`, `tests`, `doc`, or `docs` are excluded from entry-point detection by default in `StaticAnalyzer` and `SafetyNet`; `reachlm scan` exposes `--include-tests` / `--include-test-docs` to opt them in.
  - **Unified implicit & decorator rules, scoped unresolved rules, speed & timeout:** see Round 1–3 details in `docs/LIMITATIONS.md` (`mkdocs` hook loading explained).
- `src/reachlm/compat.py`, `pyproject.toml`, `src/reachlm/deps/parsers.py`, `src/reachlm/eval/benchmark.py`: added `tomli>=2.0; python_version < '3.11'` fallback via `loads_toml()` for Python 3.10+ support.
- `src/reachlm/static/slicer.py`, `src/reachlm/ingest.py`, `src/reachlm/cli.py`, `src/reachlm/eval/report.py`, `README.md`: added 2,048-token candidate-edge slicer, repeatable `--entry module:function`, `--include-tests` / `--include-test-docs`, updated `README.md` (current `N=4` counts, `151` test count, Tier 2 status, `AI assistance` section, link to `docs/LIMITATIONS.md`), and explicit `(num/den, N=...)` denominators on metrics tables.
- Tests added/updated: `tests/test_no_false_dismissal.py` (9 cases, untouched), `tests/test_no_false_dismissal_round2.py` (8 cases, untouched), `tests/test_no_false_dismissal_round3.py` (13 cases, untouched), `tests/test_no_false_dismissal_round4.py` (18 cases, untouched), `tests/test_safety_net.py` (5 tests covering `SafetyNet` + `--include-tests`), `tests/test_phase1_honesty.py` (34 tests), `tests/test_overapprox.py` (6 tests), `tests/test_slicer.py` (3 tests), and `tests/test_eval_runner.py` (`(2, 0, 0, 2)` offline counts; cassette test without beats-static claim).

### Before vs. After Finding Counts

| Set | Verdict | Before | After | Notes |
|---|---|---|---|---|
| `tests/test_no_false_dismissal.py` (9 cases, all truly reachable) | `reachable / unresolved / unreachable` | `1 / 0 / 8` (pre-Phase-1) | `5 / 4 / 0` (**9 / 9 passed**) | 0 false dismissals |
| `tests/test_no_false_dismissal_round2.py` (8 cases, all truly reachable) | `reachable / unresolved / unreachable` | `0 / 0 / 8` (pre-Round-2) | `4 / 4 / 0` (**8 / 8 passed**) | 0 false dismissals |
| `tests/test_no_false_dismissal_round3.py` (`LIVE` 10 + `DEAD` 3 = 13 cases) | `LIVE != unreachable / DEAD == unreachable` | `1 / 13 passed` (pre-Round-3) | **13 / 13 passed** | All 10 `LIVE` kept; all 3 `DEAD` dismissed |
| `tests/test_no_false_dismissal_round4.py` (`LIVE` 13 + `DEAD` 5 = 18 cases) | `LIVE != unreachable / DEAD == unreachable` | `5 / 18 passed` (13 `LIVE` failed pre-Round-4) | **18 / 18 passed** | All 13 `LIVE` kept; all 5 `DEAD` dismissed |
| `benchmarks/` (4 cases, `N=4`) | `reachable / unresolved / unreachable` | `1 / 2 / 1` | `1 / 1 / 2` | `pyyaml_reachable` (`reachable`), `jinja2_dynamic_reachable` (`unresolved`), `requests_unreachable` (`unreachable`), `pyyaml_dynamic_unreachable` (`unreachable`) |
| `tests/fixtures/sample_app` (4 packages) | `reachable / unresolved / unreachable` | `1 / 1 / 2` | `1 / 1 / 2` | `PyYAML` / `Jinja2` / `requests`, `click` |
| `cookiecutter` (`yaml.load`, `requests.put`, `yaml.safe_load`, `requests.get`) | `unreachable / unreachable / reachable / reachable` | `unreachable / unreachable / reachable / reachable` (`0.90s / 0.88s`) | `unreachable / unreachable / reachable / reachable` (`1.11s / 1.09s`) | `timed_out=False` |
| `httpie` (`yaml.load`) | `unreachable` | `50.34s` (`unresolved`, pre-Round-3); `4.85s` (`unreachable`, pre-Round-4) | **`unreachable` (`5.24s`)** | `timed_out=False` (`yaml` never imported outside `docs/`) |
| `mkdocs` (`yaml.load`, `yaml.unsafe_load`) | `reachable / unresolved` | `106.86s` (pre-Round-3); `5.00s` / `4.93s` (pre-Round-4 with `tests/` entrypoints) | `unresolved` (`4.68s`) / **`unresolved` (`4.61s`)** | Production `Hooks._load_hook` (`spec_from_file_location` + `sys.modules[name]`, `mkdocs/config/config_options.py:1194-1208`) |

### Benchmark Note for Phase 3
Because Phase 1 now dismisses `pyyaml_dynamic_unreachable` via module-scoped `getattr(handlers, name)` analysis, both `static_only` and `full_reachlm` achieve `(TP=2, FP=0, FN=0, TN=2)` — Precision `1.00 (2/2, N=4)`, Recall `1.00 (2/2, N=4)`, Alert-reduction `50% (2/4)`, Kept/Raw `2/4`, FN-rate `0% (0/2, N=4)` — **the 4 existing benchmark cases no longer show any benefit from the LLM tier. Phase 3 must test that fairly** (with dynamic-dispatch cases that static analysis cleanly marks `unresolved` where only semantic reasoning separates reachable from unreachable).

### Phase 1 Test & Benchmark Outputs (Python 3.13.12 & Python 3.10.17)
- `python -m reachlm.eval benchmarks --no-env`: `static_only` and `full_reachlm` Precision `1.00 (2/2, N=4)`, Recall `1.00 (2/2, N=4)`, Alert-reduction `50%`, Kept/Raw `2/4`, FN-rate `0% (0/2, N=4)`.
- `llm_only` alert reduction fixed to `n/a` when `0` findings are scored (`incomplete=4`, `BaselineMetrics.alert_reduction`).

---

## Part A — Cleanup, Adversarial Corpus & CI (`phase1-honest-static` — Pending Review / STOP A)

1. **`finalizer_ctx` general fix (`src/reachlm/static/overapprox.py`, `src/reachlm/static/safety_net.py`, `tests/test_phase1_honesty.py`):**
   - Added `_passed_repo_object_classes()` and `_emit_external_obj_arg_edges()` in `OverApproxGraphBuilder`, plus external object-argument method propagation in `SafetyNet`: when a repo class or instance (`C()` or `c = C()`) is passed as an argument into an external function (`closing(C())`, etc.), any method on its MRO becomes a candidate target.
   - `tests/test_adversarial_corpus.py` moved from `208 passed, 1 failed (finalizer_ctx)` to **`209 passed` (`0/175` LIVE wrongly dismissed; `30 reachable`, `145 unresolved`; `34/34` DEAD dismissed)** with zero regressions on all 34 DEAD cases, full suite, and real projects (`cookiecutter`, `httpie`, `mkdocs`).
2. **Reproducible corpus + harness reports (`scripts/eval_corpus.py`, `src/reachlm/eval/metrics.py`):**
   - Saved `benchmarks/corpus-baseline-964ee5c.json` (`964ee5c`: `144/175` LIVE dismissed, `16 reachable / 15 unresolved / 144 unreachable`, `32/34` DEAD, `63/209` passing) and `benchmarks/corpus-results.json` (`0/175` LIVE dismissed, `30 reachable / 145 unresolved / 0 unreachable`, `34/34` DEAD, `209/209` passing), rendered into `benchmarks/corpus-report.md` and `README.md`.
   - Fixed `BaselineMetrics.alert_reduction` so all-`incomplete` baselines (`scored == 0`) yield `None` (`n/a`) instead of `100%` (`benchmarks/eval-report.md`).
3. **Corrections, prompt ignore rules, README, CI (`.gitignore`, `docs/CORRECTIONS.md`, `README.md`, `.github/workflows/ci.yml`):**
   - Added `ReachLM_*Prompt.md` and `docs/PLAN.md` to `.gitignore` while keeping them on disk (`docs/PLAN.md` synced from `ReachLM_Final_Prompt.md`).
   - Added `docs/CORRECTIONS.md` documenting Preprint v1 (`10.5281/zenodo.24749720`) root causes and fixes.
   - Updated `README.md` to lead Evaluation with the 209-program synthetic corpus (`964ee5c` `144/175` vs current `0/175` and `34/34` DEAD; `1/20` miss on the last 20 unseen programs prior to Part A fix; explicit caveat that synthetic corpus is not a real-world error rate), followed by the `N=4` demo table with `LLM-only` alert reduction `n/a`.
   - Added `.github/workflows/ci.yml` running offline `pytest -vv --tb=short` across Python `3.10` and `3.13` with no API keys.
4. **Round 5, A1 benchmark fixes, A3 README updates, & Python 3.10/3.13 verification (`6a2b837`, `d2f54b5`):**
   - `A1`: Updated `benchmarks/pyyaml_reachable/case.toml` (`in_kev = false`, `epss = 0.0469`, `epss_date = "2026-12-26"`), rewrote `benchmarks/jinja2_dynamic_reachable` to target `jinja2.sandbox.SandboxedEnvironment` exercising `str.format_map` (confirmed dynamically via `probe.py` in Python 3.9 venv: `reachable=true, sink_hits=1, sink_source_covered=true`), audited all 4 cases against OSV/FIRST/CISA, and updated `docs/CORRECTIONS.md` marking every defect `fixed in <commit>` or `still open`.
   - `A2`: Added stdlib base-class public method candidate rule to `SafetyNet` (`6a2b837`); `tests/test_no_false_dismissal_round5.py` passes **12/12** (`0/10` LIVE misses, `2/2` DEAD dismissed), `tests/test_adversarial_corpus.py` passes **209/209**, and `cookiecutter`/`httpie`/`mkdocs` keep their verdicts.
   - `A3`: Updated README tagline to `"Vulnerability reachability for Python that says when it does not know."` and added the 4/10 round-5 + "New patterns may still be missed" caveat (`d2f54b5`).
   - Verified post-commit across Python **3.13.12** and Python **3.10.17** (`373 passed, 1 skipped`).
