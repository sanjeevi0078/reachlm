"""Run the benchmark and write the evaluation report.

    python -m reachlm.eval [benchmarks_dir] [--no-env]

`--no-env` reuses already-created per-case venvs (skips install). Cassettes, if
present at <benchmarks_dir>/cassette.json, supply the Tier-2 baselines.
"""

from __future__ import annotations

import sys
from pathlib import Path

from reachlm.eval import render_report
from reachlm.eval.runner import run_benchmark


def main(argv: list[str]) -> int:
    import os

    args = [a for a in argv[1:] if not a.startswith("--")]
    bench = Path(args[0]) if args else Path("benchmarks")
    ensure_env = "--no-env" not in argv

    # REACHLM_LIVE_LLM=1 records real claude-opus-4-8 responses into the cassette
    # (needs ANTHROPIC_API_KEY). Otherwise replay whatever is already recorded.
    record = os.environ.get("REACHLM_LIVE_LLM") == "1"
    live_client = None
    if record:
        from reachlm.llm import AnthropicClient

        live_client = AnthropicClient()
        print("REACHLM_LIVE_LLM=1 — recording real Tier-2 responses into the cassette…")

    cassette = bench / "cassette.json"
    result = run_benchmark(
        bench,
        cassette_path=cassette if (cassette.exists() or record) else None,
        ensure_env=ensure_env,
        record=record,
        live_client=live_client,
    )
    md = render_report(result)
    out = bench / "eval-report.md"
    out.write_text(md, encoding="utf-8")
    print(md)
    print(f"\n(written to {out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
