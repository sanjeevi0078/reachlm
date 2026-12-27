# Corrections to Preprint v1 (DOI 10.5281/zenodo.24749720)

Preprint v1 (`10.5281/zenodo.24749720`, corresponding to original commit `964ee5c`) described ReachLM as false-negative-averse and reported a `0%` false-negative rate on `unreachable` dismissals (`0/1` dismissal across `N=4` harness cases). Subsequent testing showed false dismissals across small Python patterns and an expanded synthetic corpus, plus metadata and evaluation defects in commit `964ee5c`.

Every defect is marked below as **fixed in `<commit>`** or **still open**.

---

## 1. Static-Tier False Dismissals

Measuring commit `964ee5c` against diagnostic and synthetic adversarial tests (`benchmarks/corpus-baseline-964ee5c.json`):
- `tests/test_no_false_dismissal.py`: **8 of 9** truly reachable programs wrongly dismissed as `unreachable`.
- `tests/test_adversarial_corpus.py` (175 LIVE, 34 DEAD): **144 of 175** LIVE programs (`82.3%`) wrongly dismissed as `unreachable` (`16` `reachable`, `15` `unresolved`, `144` `unreachable`), with `32/34` DEAD dismissed (`63/209` passing).

| Defect | What was wrong in `964ee5c` / development | Status |
|---|---|---|
| Single-graph dismissal without candidate tracking | `StaticAnalyzer.annotate()` never used separate `DEFINITE` vs. `CANDIDATE` edges or non-call sink refs | **fixed in `0745b2a`** |
| Module-level & cross-module blind spots | Module top-level (`<module>`), import edges, re-exports, star imports, monkeypatches, aliases, callbacks (`map`, `sorted`, `Thread`), closures, `globals()`/`vars()`, `sys.modules`, `runpy`, `importlib` missed | **fixed in `0745b2a`** |
| Implicit Python dispatch protocols | `__init_subclass__`, module/class `__getattr__`, descriptors (`__set_name__`/`__get__`/`__set__`), properties, context managers, `@singledispatch.register`, special/external-base methods, external-object args missed | **fixed in `0745b2a`** |
| Empty entry points caused global dismissal | Repos without route/CLI decorators (plain `__main__` scripts, `pyproject.toml` scripts) got 0 entry points and marked everything `unreachable` | **fixed in `0745b2a`** |
| Missing independent dismissal guard & Jedi budget | No independent check backed the call graph; Jedi ran unbounded on every call | **fixed in `0745b2a`** (`SafetyNet`, Jedi cache + 30s timeout) |
| Repo objects with library protocol methods | 4 of 10 programs handing objects to stdlib/external code (`closing_nested`, `stdout_swap`, `obj_from_attr`, `param_to_ext` in `tests/test_no_false_dismissal_round5.py`) were dismissed | **fixed in `6a2b837`** (`SafetyNet` stdlib base-class public method candidates) |
| Synthetic corpus coverage caveat | Current `0/175` corpus misses and `0/10` round-5 misses remain on synthetic Claude-written programs (`1/20` miss before Part A fix, `4/10` before `6a2b837`); new patterns may still be missed | **still open** (inherent static limit documented in `docs/LIMITATIONS.md` and `README.md`) |

---

## 2. Benchmark Data Audit (OSV, FIRST EPSS `2026-12-26`, CISA KEV `2026.12.23`)

All 4 `benchmarks/` cases were verified against `api.osv.dev`, `api.first.org/data/v1/epss` (`date = 2026-12-26`), and `known_exploited_vulnerabilities.json` (`catalogVersion = 2026.12.23`):

| Case & Field | Recorded in `964ee5c` | Authoritative Source Check | Status |
|---|---|---|---|
| `pyyaml_reachable` `in_kev` | `true` | CISA KEV `2026.12.23`: `CVE-2020-1747` is **not** in KEV (`false`) | **fixed in `d2f54b5`** (`in_kev = false`) |
| `pyyaml_reachable` `epss` | `0.42` (no date) | FIRST live EPSS (`2026-12-26`): `0.0469` (percentile `0.92266`) | **fixed in `d2f54b5`** (`epss = 0.0469`, `epss_date = "2026-12-26"`) |
| `jinja2_dynamic_reachable` sink | `jinja2.Template` | OSV `GHSA-462w-v97r-4m45` (`CVE-2019-10906`): `str.format_map` escape in `jinja2.sandbox` (`SandboxedEnvironment`), fixed in `2.10.1` (`2.10` affected) | **fixed in `d2f54b5`** (rewrote `app.py`/`trigger.py`/`case.toml` to `jinja2.sandbox.SandboxedEnvironment` + confirmed label by dynamic probe) |
| `pyyaml_reachable` & `pyyaml_dynamic_unreachable` version vs. CVE | `PyYAML==5.3.1` with `CVE-2020-1747` (`GHSA-6757-jp84-gxfx`) | OSV `GHSA-6757-jp84-gxfx`: `introduced: 5.1b7, fixed: 5.3.1` — `5.3.1` is patched for `CVE-2020-1747` (`5.3.1` is instead vulnerable to `CVE-2020-14343` / `GHSA-8q59-q68h-6hv4`, EPSS `0.0624` on `2026-12-26`); advisory text names `full_load`/`FullLoader`, not bare `yaml.load` (OSV `ecosystem_specific: None`) | **still open** |
| `pyyaml_dynamic_unreachable` `epss` & raw comments | `epss = 0.05` (no date); `repo/app.py` comments reveal `"on no executable path"` | FIRST live EPSS (`2026-12-26`): `0.0469`; raw file contains leaked comments (stripped by `slicer.py` at prompt time) | **still open** (`benchmarks/pyyaml_dynamic_unreachable` kept unchanged per rules) |
| `jinja2_dynamic_reachable` `epss` | `epss = 0.08` (no date) | FIRST live EPSS (`2026-12-26`): `0.03633` (percentile `0.90181`) | **still open** |
| `requests_unreachable` `cvss_score` & `epss` | `cvss_score = 9.8`, `epss = 0.005` (no date) | OSV `GHSA-x84v-xcm2-53pg` (`CVE-2018-18074`, `requests==2.19.1` valid `< 2.20.0`): `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **`7.5` (`HIGH`)**, not `9.8`; FIRST live EPSS (`2026-12-26`): **`0.06925`** (percentile `0.94427`); CISA KEV `false`; OSV `ecosystem_specific: None` | **still open** |

---

## 3. Evaluation, CLI, and Tier-2 Infrastructure Defects

| Defect | What was wrong in `964ee5c` | Status |
|---|---|---|
| Headline claims overstated Tier-1 safety | README tagline said `"False-negative-averse"` and reported `0%` FN-rate from `0/1` dismissal without caveat | **fixed in `383ba24` & `d2f54b5`** (tagline updated; README leads with corpus baseline vs. current + caveats) |
| `LLM-only` alert reduction showed `100%` when unscorable | `BaselineMetrics.alert_reduction` returned `1.0 - 0/4 = 100%` even when `incomplete == raw_total` | **fixed in `91f81ca`** (`n/a` when `scored == 0`) |
| Python 3.10 runtime compatibility | `tomllib` import failed on Python 3.10 despite `requires-python = ">=3.10"` | **fixed in `f89edff`** (`src/reachlm/compat.py` + `tomli`) |
| Prompt slices omitted tables/imports & kept comments | Slicer did not strip comments/docstrings or extract module tables | **fixed in `0745b2a`** (`src/reachlm/static/slicer.py`) |
| Weak LLM cassette keys | Cassette key hashes only the user prompt without provider, model, system prompt, temperature, seed, sample index, or schema version | **still open** (Part B) |
| Missing CLI `--llm` option | `reachlm scan` cannot enable Tier 2 (`tier2_client` not wired in `src/reachlm/cli.py`) | **still open** (Part B) |
| Tier 2 LLM adjudication unevaluated | No real-model evaluation exists (`incomplete=4` on N=4); corpus leaves `145/175` LIVE as `unresolved` | **still open** (Part B) |
| Calibration evaluation caveats | No empirical Tier-2 calibration curve recorded yet; `calibration.py` needs Tier-2-only non-filtered eval | **still open** (Part B) |
