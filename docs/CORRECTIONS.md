# Corrections to Preprint v1 (DOI 10.5281/zenodo.24749720)

Preprint v1 (`10.5281/zenodo.24749720`, corresponding to original commit `964ee5c`) described ReachLM's Tier-1 static analyzer as false-negative-averse and reported a `0%` false-negative rate on `unreachable` dismissals across an `N=4` benchmark (`0/1` dismissal).

Subsequent adversarial testing showed that claim was false on both small real Python patterns and an expanded synthetic test corpus.

## What Was Wrong in Preprint v1 (`964ee5c`)

Measuring original commit `964ee5c` against our diagnostic and adversarial suites (`benchmarks/corpus-baseline-964ee5c.json`):

- **`tests/test_no_false_dismissal.py`:** **8 of 9** truly reachable programs were wrongly dismissed as `unreachable` (`8 failed, 1 passed`).
- **209-program adversarial corpus (`tests/test_adversarial_corpus.py`, 175 LIVE + 34 DEAD):** Commit `964ee5c` wrongly dismissed **144 of 175** LIVE programs (`82.3%`) as `unreachable` (`16` `reachable`, `15` `unresolved`, `144` `unreachable`), while dismissing `32/34` DEAD programs (`63/209` total passing).

Root causes identified in commit `964ee5c`:

1. **Missing sound over-approximation at call classification:** `StaticAnalyzer.annotate()` relied on imprecise single-graph reachability without separate `DEFINITE` vs. `CANDIDATE` call-graph edges or non-call sink reference tracking (`src/reachlm/static/overapprox.py` did not exist).
2. **Module-level, cross-module, and aliasing blind spots:** Module-level calls (`<module>`), transitive module-import execution edges, re-exports, internal `import *`, monkeypatched module/instance attributes (`plug.run = parse`, `self.fn = parse`), aliased sinks (`load = yaml.load`), and constant/variable references passed into builtins (`map`, `sorted`, `threading.Thread`) were missed or treated as unreachable.
3. **Missing entry-point dismissal:** Repositories lacking decorated routes or CLI commands (such as `__main__` scripts or `pyproject.toml` script entry points) produced zero entry points and dismissed all findings as `unreachable` instead of `unresolved`.
4. **Python runtime protocol blind spots:** Implicit calls via `__init_subclass__`, module/class `__getattr__`, class-body descriptors (`__set_name__`, `__get__`, `__set__`), `@property` / `@cached_property` / property setters, context managers, `@singledispatch.register`, special methods (`__*__`) and external-base class methods, `sys.modules[...]`, `globals()`, `vars()`, `runpy`, `importlib.util.spec_from_file_location`, and repo objects passed to external calls (e.g., `contextlib.closing(C())`) were missed or dropped.
5. **Evaluation harness defects:**
   - The `N=4` benchmark (`benchmarks/`) contained leaked answer comments in `pyyaml_dynamic_unreachable`, wrong exploit metadata on `pyyaml_reachable` (`in_kev=true, epss=0.42` instead of `in_kev=false, epss=0.0469` per CISA KEV `2026.12.23`), and a mismatched sink module in `jinja2_dynamic_reachable`.
   - `BaselineMetrics.alert_reduction` returned `100%` for `LLM-only (Tier 2)` even when `4/4` findings were `incomplete` (`0` scored).
   - Cassette keys hashed only the user prompt without model, system prompt, or decoding settings, and Tier 2 had never been evaluated (`incomplete=4`, cannot be enabled from the CLI).

## What Changed

1. **Two-graph Tier-1 analyzer (`src/reachlm/static/overapprox.py`, `src/reachlm/static/analyzer.py`, `src/reachlm/static/index.py`):**
   - Separated `EdgeKind.DEFINITE` from `EdgeKind.CANDIDATE` edges. A finding is `reachable` only over an all-`DEFINITE` path; candidate-only paths, relevant unattributed dynamic constructs (`eval`, `exec`, `globals()`, non-constant `import_module`/`__import__`, `spec_from_file_location`, non-constant `runpy`, dynamic `sys.modules[...]`, dynamic `getattr` on vulnerable modules, passed vulnerable module objects), missing entry points, or timeouts return `unresolved`.
   - Added `<module>` indexing, module import edges, MRO & subclass override propagation, special-method / descriptor / external-base / external-object-argument candidate edges, decorator registration, callback propagation, `--entry module:function`, and default exclusion of `test`/`docs` entry points (`--include-tests` opt-in).
   - Scoped Jedi lookups cleanly via AST-first resolution and per-file `Script` caching under a 30s timeout budget that degrades safely to `unresolved`.
2. **Independent AST safety net (`src/reachlm/static/safety_net.py`):**
   - Added a second, name-based AST checker that never reuses `RepoIndex` or the call graph. An `unreachable` dismissal is permitted only when both checks agree; any disagreement becomes `unresolved` citing the causing symbol/blocker and `file:line`.
3. **Evaluation and compatibility fixes:**
   - Added Python 3.10+ `tomli` compatibility (`src/reachlm/compat.py`).
   - Fixed `BaselineMetrics.alert_reduction` in `src/reachlm/eval/metrics.py` so unscorable (`0` scored / all `incomplete`) baselines report `n/a` rather than `100%`.
   - Re-evaluated against `tests/test_no_false_dismissal*.py` (rounds 1–4) and `tests/test_adversarial_corpus.py` (`benchmarks/corpus-results.json`: **`0/175`** LIVE wrongly dismissed, `30` `reachable`, `145` `unresolved`, **`34/34`** DEAD dismissed, **`209/209`** passing; noting that the synthetic corpus was mostly used during development and had **`1/20`** miss on the last 20 unseen programs prior to Part A's external-object-argument fix).
   - Tier-2 LLM adjudication evaluation remains pending (Part B).
