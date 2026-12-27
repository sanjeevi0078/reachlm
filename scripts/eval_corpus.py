"""Evaluate the 209-program synthetic adversarial corpus and render reports from saved JSON.

Usage:
    python scripts/eval_corpus.py
    python scripts/eval_corpus.py --with-baseline-commit 964ee5c
    python scripts/eval_corpus.py --render-only
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = REPO_ROOT / "benchmarks"
CURRENT_JSON = BENCH_DIR / "corpus-results.json"
BASELINE_JSON = BENCH_DIR / "corpus-baseline-964ee5c.json"
REPORT_MD = BENCH_DIR / "corpus-report.md"


def _load_corpus_module() -> Any:
    path = REPO_ROOT / "tests" / "test_adversarial_corpus.py"
    spec = importlib.util.spec_from_file_location("test_adversarial_corpus", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load corpus from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _eval_cases_in_tree(analyzer_root: Path, suite_path: Path, label_str: str) -> dict[str, Any]:
    # Run in a child python so `StaticAnalyzer` comes strictly from `analyzer_root`.
    helper = (
        "import importlib.util, json, sys, tempfile\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(analyzer_root / 'src')!r})\n"
        f"spec = importlib.util.spec_from_file_location('tac', {str(suite_path)!r})\n"
        "tac = importlib.util.module_from_spec(spec); spec.loader.exec_module(tac)\n"
        "from reachlm.config import Config\n"
        "from reachlm.models import Advisory, AdjudicationStatus, Dependency, Finding, StaticVerdict\n"
        "from reachlm.scoring import adjudicate\n"
        "from reachlm.static import StaticAnalyzer\n"
        "def run_split(cases, expected_live):\n"
        "    counts = {'reachable': 0, 'unresolved': 0, 'unreachable': 0}\n"
        "    status_counts = {}\n"
        "    per_case = {}\n"
        "    misses = []\n"
        "    for name, files in cases.items():\n"
        "        with tempfile.TemporaryDirectory() as td:\n"
        "            repo = Path(td)\n"
        "            for m, src in files.items():\n"
        "                (repo / f'{m}.py').write_text(src, encoding='utf-8')\n"
        "            f = Finding(\n"
        "                dependency=Dependency(name='PyYAML', version='5.3.1'),\n"
        "                advisory=Advisory(osv_id='TEST-1', affected_symbols=['yaml.load']),\n"
        "            )\n"
        "            StaticAnalyzer(repo, extra_entrypoints=['handle']).annotate([f])\n"
        "            adjudicate([f], Config())\n"
        "            v = f.tier1.verdict.value\n"
        "            st = f.status.value if f.status else 'none'\n"
        "            counts[v] += 1\n"
        "            status_counts[st] = status_counts.get(st, 0) + 1\n"
        "            per_case[name] = v\n"
        "            if expected_live and v == 'unreachable':\n"
        "                misses.append(name)\n"
        "            if not expected_live and v != 'unreachable':\n"
        "                misses.append(name)\n"
        "    return {\n"
        "        'total': len(cases),\n"
        "        'verdicts': counts,\n"
        "        'statuses': status_counts,\n"
        "        'misses': misses,\n"
        "        'per_case': per_case,\n"
        "    }\n"
        "live = run_split(tac.LIVE, True)\n"
        "dead = run_split(tac.DEAD, False)\n"
        "passed = (live['total'] - len(live['misses'])) + (dead['total'] - len(dead['misses']))\n"
        "print(json.dumps({\n"
        f"    'label': {label_str!r},\n"
        "    'python': sys.version.split()[0],\n"
        "    'total_programs': live['total'] + dead['total'],\n"
        "    'passed': passed,\n"
        "    'live': live,\n"
        "    'dead': dead,\n"
        "}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", helper],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def run_baseline_commit(commit: str, corpus_mod: Any) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as wt_dir:
        subprocess.run(
            ["git", "worktree", "add", "--detach", wt_dir, commit],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
        )
        try:
            data = _eval_cases_in_tree(
                Path(wt_dir),
                REPO_ROOT / "tests" / "test_adversarial_corpus.py",
                f"commit {commit}",
            )
            data["commit"] = commit
            return data
        finally:
            subprocess.run(
                ["git", "worktree", "remove", "--force", wt_dir],
                cwd=REPO_ROOT,
                capture_output=True,
            )


def render_corpus_report(current: dict[str, Any], baseline: dict[str, Any] | None) -> str:
    cur_live = current["live"]
    cur_dead = current["dead"]
    cur_fn = len(cur_live["misses"])
    cur_tn = cur_dead["verdicts"]["unreachable"]

    lines: list[str] = [
        "# Adversarial Corpus Evaluation (Tier-1 Static Analysis)",
        "",
        (
            f"Corpus: `tests/test_adversarial_corpus.py` — **{current['total_programs']} synthetic programs** "
            f"({cur_live['total']} LIVE where `yaml.load` executes at runtime, {cur_dead['total']} DEAD "
            f"where it never runs), written by Claude and largely used during iterative Tier-1 development."
        ),
        "",
        "> **Caveat:** Because most cases were built iteratively during development, post-fix scores are **not** "
        "a real-world error rate. On the final batch of 20 unseen programs tested prior to the Part A external-object "
        "argument fix, static analysis had **1 miss** (`finalizer_ctx`). A later set of 10 new LIVE programs "
        "(plus 2 DEAD) that hand objects to library code (`tests/test_no_false_dismissal_round5.py`) had **4 misses** "
        "on first run (`closing_nested`, `stdout_swap`, `obj_from_attr`, `param_to_ext`); these were then fixed "
        f"(now **{len(current.get('round5', {}).get('live', {}).get('misses', []))}/{current.get('round5', {}).get('live', {}).get('total', 10)}** "
        f"LIVE misses and **{current.get('round5', {}).get('dead', {}).get('verdicts', {}).get('unreachable', 2)}/{current.get('round5', {}).get('dead', {}).get('total', 2)}** "
        "DEAD dismissed). New patterns may still be missed.",
        "",
        "## Summary Results",
        "",
        "| Version | LIVE wrongly dismissed (`unreachable`) | LIVE breakdown (`reachable` / `unresolved` / `unreachable`) | DEAD dismissed (`unreachable`) | Total passing |",
        "|---|---|---|---|---|",
    ]
    if baseline is not None:
        bl = baseline["live"]
        bd = baseline["dead"]
        bv = bl["verdicts"]
        lines.append(
            f"| Original commit `{baseline.get('commit', '964ee5c')}` | "
            f"**{len(bl['misses'])}/{bl['total']}** ({100 * len(bl['misses']) / bl['total']:.1f}%) | "
            f"{bv['reachable']} / {bv['unresolved']} / {bv['unreachable']} | "
            f"{bd['verdicts']['unreachable']}/{bd['total']} | "
            f"{baseline['passed']}/{baseline['total_programs']} |"
        )
    cv = cur_live["verdicts"]
    lines.append(
        f"| Current Tier 1 (`phase1-honest-static`, Python {current['python']}) | "
        f"**{cur_fn}/{cur_live['total']}** ({100 * cur_fn / cur_live['total']:.1f}%) | "
        f"{cv['reachable']} / {cv['unresolved']} / {cv['unreachable']} | "
        f"**{cur_tn}/{cur_dead['total']}** | "
        f"**{current['passed']}/{current['total_programs']}** |"
    )
    lines.extend([
        "",
        "Notice the workload shape on LIVE programs for Tier 2 (Part B): "
        f"{cv['reachable']} are proven `reachable` statically, **{cv['unresolved']}** remain `unresolved` "
        f"(requiring human or Tier-2 review), and {cur_fn} are wrongly dismissed.",
        "",
    ])
    return "\n".join(lines)


def render_readme_eval_block(
    current: dict[str, Any],
    baseline: dict[str, Any] | None,
    eval_report_md: str,
) -> str:
    """Build the README Evaluation block purely from saved JSON + eval-report.md."""
    cur_live = current["live"]
    cur_dead = current["dead"]
    cv = cur_live["verdicts"]
    cur_fn = len(cur_live["misses"])
    cur_tn = cur_dead["verdicts"]["unreachable"]

    bl_line = ""
    if baseline is not None:
        bl = baseline["live"]
        bd = baseline["dead"]
        bv = bl["verdicts"]
        bl_pct = 100 * len(bl["misses"]) / bl["total"]
        bl_line = (
            f"| Original commit `{baseline.get('commit', '964ee5c')}` (preprint v1) | "
            f"**{len(bl['misses'])} / {bl['total']}** ({bl_pct:.1f}%) | "
            f"{bv['reachable']} / {bv['unresolved']} / {bv['unreachable']} | "
            f"{bd['verdicts']['unreachable']} / {bd['total']} | "
            f"{baseline['passed']} / {baseline['total_programs']} |\n"
        )

    cur_pct = 100 * cur_fn / cur_live["total"]
    cur_line = (
        f"| Current Tier 1 (`phase1-honest-static`) | "
        f"**{cur_fn} / {cur_live['total']}** ({cur_pct:.1f}%) | "
        f"{cv['reachable']} / {cv['unresolved']} / {cv['unreachable']} | "
        f"**{cur_tn} / {cur_dead['total']}** | "
        f"**{current['passed']} / {current['total_programs']}** |\n"
    )

    # Extract baseline and FN tables from saved benchmarks/eval-report.md
    baseline_rows: list[str] = []
    fn_rows: list[str] = []
    in_base = False
    in_fn = False
    for line in eval_report_md.splitlines():
        if line.startswith("## Baselines"):
            in_base, in_fn = True, False
            continue
        if line.startswith("## CRITICAL"):
            in_base, in_fn = False, True
            continue
        if line.startswith("## Calibration"):
            break
        if in_base and line.startswith("|") and not line.startswith("| Baseline") and not line.startswith("|---"):
            baseline_rows.append(line)
        if in_fn and line.startswith("|") and not line.startswith("| Baseline") and not line.startswith("|---"):
            fn_rows.append(line)

    n4_table = "\n".join(baseline_rows)
    n4_fn_table = "\n".join(fn_rows)
    n4_static_fn = next((r.split("|")[2].strip() for r in fn_rows if "Static-only" in r), "0% (0/2, N=4)")

    r5 = current.get("round5", {})
    r5_live = r5.get("live", {})
    r5_dead = r5.get("dead", {})
    r5_live_tot = r5_live.get("total", 10)
    r5_live_misses = len(r5_live.get("misses", []))
    r5_dead_tot = r5_dead.get("total", 2)
    r5_dead_ok = r5_dead.get("verdicts", {}).get("unreachable", 2)

    return (
        f"### Adversarial corpus (`N={current['total_programs']}` synthetic programs)\n\n"
        f"Primary static-tier test suite: `tests/test_adversarial_corpus.py` "
        f"(**{cur_live['total']} LIVE** programs where `yaml.load` executes at runtime and "
        f"**{cur_dead['total']} DEAD** programs where it never runs; labels confirmed by executing each program).\n\n"
        "| Version | LIVE wrongly dismissed (`unreachable`) | LIVE (`reachable` / `unresolved` / `unreachable`) | DEAD dismissed (`unreachable`) | Total passing |\n"
        "|---|---|---|---|---|\n"
        + bl_line
        + cur_line
        + "\n"
        + "> **Important caveat:** These programs are **synthetic, written by Claude, and mostly used during development**, "
        + f"so `{cur_fn}/{cur_live['total']}` after fixes is **not a real-world error rate**. "
        + "On the last batch of **20 unseen programs** evaluated prior to Part A's external-object rule fix, there was **1 miss** (`finalizer_ctx`, `1/20`). "
        + f"A later set of **{r5_live_tot} new programs** that hand objects to library code (`tests/test_no_false_dismissal_round5.py`, `{r5_live_tot}` LIVE + `{r5_dead_tot}` DEAD) had **4 misses** on first run; "
        + f"these were then fixed (now `{r5_live_misses}/{r5_live_tot}` LIVE misses, `{r5_dead_ok}/{r5_dead_tot}` DEAD dismissed). **New patterns may still be missed.** "
        + "See [docs/CORRECTIONS.md](docs/CORRECTIONS.md) for what failed in preprint v1 (`964ee5c`), "
        + "[benchmarks/corpus-report.md](benchmarks/corpus-report.md), [docs/PROGRESS.md](docs/PROGRESS.md), "
        + "and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).\n\n"
        + "### Harness demonstration (`N=4` real-package cases)\n\n"
        + "Ground truth is established **dynamically**, never by ReachLM's own analysis — "
        + "that would be circular. Each benchmark case runs a benign trigger against the "
        + "real vulnerable package in an isolated venv; a monkeypatch wrapper (cross-checked "
        + "by `coverage.py`) records whether the sink actually executed.\n\n"
        + "> **Methodology demonstration only (`N=4` cases).** Generated by `python -m reachlm.eval benchmarks` "
        + "([benchmarks/eval-report.md](benchmarks/eval-report.md)) — too small to generalize; treat it as proof the harness runs end-to-end.\n\n"
        + "| Baseline | Precision | Recall | Alert-reduction vs raw | Kept/Raw | Incomplete |\n"
        + "|---|---|---|---|---|---|\n"
        + n4_table
        + "\n\n"
        + "| Baseline | FN-rate (unreachable) | Dismissed-but-reachable / Dismissed |\n"
        + "|---|---|---|\n"
        + n4_fn_table
        + "\n\n"
        + f"Observed false dismissals on the `N=4` set are **{n4_static_fn}**. "
        + "Because `static_only` and `full_reachlm` produce identical results on these 4 cases and "
        + "`llm_only` has `0/4` scored (`incomplete=4`, `alert_reduction=n/a`), **Tier 2 is not yet evaluated**."
    )


def update_readme_eval(readme_path: Path, block: str) -> None:
    start_marker = "<!-- BEGIN:EVAL_FROM_RESULTS -->"
    end_marker = "<!-- END:EVAL_FROM_RESULTS -->"
    text = readme_path.read_text(encoding="utf-8")
    if start_marker not in text or end_marker not in text:
        raise RuntimeError("Missing EVAL_FROM_RESULTS markers in README.md")
    before, _, rest = text.partition(start_marker)
    _, _, after = rest.partition(end_marker)
    updated = f"{before}{start_marker}\n{block}\n{end_marker}{after}"
    readme_path.write_text(updated, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-baseline-commit", help="Also evaluate a git commit in a detached worktree.")
    parser.add_argument("--render-only", action="store_true", help="Render Markdown only from existing JSON files.")
    parser.add_argument("--update-readme", action="store_true", help="Inject rendered evaluation numbers into README.md.")
    args = parser.parse_args(argv)

    corpus_mod = _load_corpus_module()

    if not args.render_only:
        current = _eval_cases_in_tree(
            REPO_ROOT, REPO_ROOT / "tests" / "test_adversarial_corpus.py", "current working tree"
        )
        round5_path = REPO_ROOT / "tests" / "test_no_false_dismissal_round5.py"
        if round5_path.exists():
            current["round5"] = _eval_cases_in_tree(REPO_ROOT, round5_path, "round5")
        current["platform"] = platform.platform()
        CURRENT_JSON.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {CURRENT_JSON}")
    else:
        current = json.loads(CURRENT_JSON.read_text(encoding="utf-8"))

    baseline: dict[str, Any] | None = None
    if args.with_baseline_commit and not args.render_only:
        baseline = run_baseline_commit(args.with_baseline_commit, corpus_mod)
        BASELINE_JSON.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {BASELINE_JSON}")
    elif BASELINE_JSON.exists():
        baseline = json.loads(BASELINE_JSON.read_text(encoding="utf-8"))

    md = render_corpus_report(current, baseline)
    REPORT_MD.write_text(md, encoding="utf-8")
    print(f"Wrote {REPORT_MD}")

    if args.update_readme:
        eval_report_path = BENCH_DIR / "eval-report.md"
        eval_md = eval_report_path.read_text(encoding="utf-8")
        block = render_readme_eval_block(current, baseline, eval_md)
        update_readme_eval(REPO_ROOT / "README.md", block)
        print(f"Updated {REPO_ROOT / 'README.md'} from saved results")

    print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
