"""Build the Tier-2 prompt: a calibration-aware system prompt plus targeted
code slices for one unresolved finding.

Only the entry-point, dynamic-dispatch, and sink functions are sent (not whole
files) — the static analyzer already located them.
"""

from __future__ import annotations

from pathlib import Path

from reachlm.models import Finding

SYSTEM_PROMPT = """\
You are a defensive security analyst adjudicating whether a known-vulnerable \
dependency API is *semantically reachable* from untrusted input in a Python \
application. Static call-graph analysis could not resolve this case (it involves \
dynamic dispatch, reflection, or framework magic), so you must reason about it.

Rules:
- Decide reachable / unreachable / uncertain. Choose "uncertain" honestly when \
the provided code does not let you decide — do NOT guess. A wrong "unreachable" \
is the most dangerous outcome (a false sense of safety).
- confidence is your calibrated probability that your verdict is correct, in \
[0,1]. It must reflect genuine certainty: high only when the evidence is clear.
- evidence_trace must cite ONLY code shown to you (file:function:line). Never \
invent functions, files, or call paths that are not in the provided slices.
- assumptions: list anything you had to assume (e.g. "the dispatch name can be \
attacker-controlled via the URL").
- taint_plausibility is a separate [0,1] estimate: the probability that \
attacker-controlled input can actually flow into the vulnerable sink (distinct \
from your verdict confidence). Leave it null only if you truly cannot judge.
- This is defensive triage only. Do not produce exploits or payloads.
"""


def _slice(file: str, start: int, end: int) -> str:
    try:
        lines = Path(file).read_text(encoding="utf-8").splitlines()
    except OSError:
        return "<source unavailable>"
    return "\n".join(lines[start - 1 : end])


def build_user_prompt(finding: Finding, analyzer) -> str:
    rel = analyzer.relevant_functions(finding)
    adv = finding.advisory
    dep = finding.dependency

    parts: list[str] = []
    cves = ", ".join(adv.cve_ids()) or "n/a"
    parts.append(
        f"VULNERABILITY {adv.osv_id} ({cves}) in {dep.name}=={dep.version}\n"
        f"{adv.summary or '(no summary)'}"
    )
    if adv.affected_symbols:
        parts.append("Vulnerable sink symbol(s): " + ", ".join(adv.affected_symbols))
    else:
        parts.append(
            f"No function-level data in the advisory; treat any call into the "
            f"'{dep.name}' package as the sink."
        )

    labels = [
        ("UNTRUSTED ENTRY POINTS", rel["entrypoints"]),
        ("DYNAMIC-DISPATCH SITES (why static analysis gave up)", rel["dynamic_sites"]),
        ("SINK-CONTAINING FUNCTIONS", rel["sinks"]),
    ]
    for label, nodes in labels:
        for nid in nodes:
            fn = analyzer.index.functions[nid]
            code = _slice(fn.file, fn.lineno, fn.end_lineno)
            parts.append(
                f"### {label}: {nid}  ({Path(fn.file).name}:{fn.lineno})\n```python\n{code}\n```"
            )

    parts.append(
        "QUESTION: Can attacker-controlled input that arrives at one of the entry "
        "points above plausibly cause the vulnerable sink to execute, given the "
        "dynamic dispatch shown? Provide your verdict, calibrated confidence, an "
        "evidence trace over the code above, and your assumptions."
    )
    return "\n\n".join(parts)
