"""ReachLM command-line interface.

Phase 1 exposes `scan`, which prints the raw findings discovered for a repo.
Later phases add reachability adjudication and ERS ranking to this output.
"""

from __future__ import annotations

import json

import typer

from reachlm.config import Config
from reachlm.ingest import scan_repo

app = typer.Typer(help="ReachLM: vulnerability reachability adjudication.")


@app.callback()
def _main() -> None:
    """ReachLM: vulnerability reachability adjudication."""


@app.command()
def scan(
    repo: str = typer.Argument(..., help="Path to the repository to scan."),
    cache: str = typer.Option(".reachlm_cache.sqlite", help="Cache file path."),
    json_out: bool = typer.Option(False, "--json", help="Emit findings as JSON."),
) -> None:
    """Phase-1 scan: parse dependencies and ingest known-CVE findings."""
    findings = scan_repo(repo, config=Config(), cache_path=cache)
    if json_out:
        # Stable contract consumed by the VS Code extension.
        from reachlm.scoring import build_report

        payload = {
            "version": 1,
            "findings": [
                {**f.model_dump(mode="json"), "key": f.key} for f in findings
            ],
            "report": build_report(findings).model_dump(),
        }
        typer.echo(json.dumps(payload, indent=2))
        return
    from reachlm.models import ReviewLane
    from reachlm.scoring import build_report

    report = build_report(findings)
    typer.echo(report.summary_line())

    def _line(f) -> str:
        ers = f"ERS={f.ers:.1f}" if f.ers is not None else "ERS=?"
        status = f.status.value if f.status else "?"
        flags = []
        if f.exploit.in_kev:
            flags.append("KEV")
        if f.exploit.epss is not None:
            flags.append(f"EPSS={f.exploit.epss:.3f}")
        extra = f" [{', '.join(flags)}]" if flags else ""
        return (
            f"  {ers:<10} {status:<22} {f.advisory.osv_id}  "
            f"{f.dependency.name}=={f.dependency.version}{extra}"
        )

    lanes = [
        (ReviewLane.QUEUE, "REVIEW QUEUE (ranked by ERS)"),
        (ReviewLane.VERIFY_DISMISSAL, "VERIFY DISMISSAL (unreachable but exploited)"),
        (ReviewLane.DISMISSED, "DISMISSED (confident-unreachable)"),
    ]
    for lane, label in lanes:
        in_lane = sorted(
            (f for f in findings if f.lane is lane),
            key=lambda f: f.ers or 0.0,
            reverse=True,
        )
        if not in_lane:
            continue
        typer.echo(f"\n{label}  ({len(in_lane)})")
        for f in in_lane:
            typer.echo(_line(f))


if __name__ == "__main__":
    app()
