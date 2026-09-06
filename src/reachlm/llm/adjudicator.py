"""Tier-2 adjudicator: routes `unresolved` findings to the LLM and records a
structured, calibration-aware verdict — with a fail-safe.

Any failure (API error, refusal, malformed/invalid output) degrades to an
`uncertain` verdict with confidence 0, which the Tier-3 banding (Phase 4) sends
to a human. The pipeline never crashes and never silently drops a finding.
"""

from __future__ import annotations

from reachlm.llm.client import LLMClient
from reachlm.llm.prompt import SYSTEM_PROMPT, build_user_prompt
from reachlm.models import Finding, LLMVerdict, StaticVerdict, Tier2Result


def _failsafe(reason: str) -> Tier2Result:
    return Tier2Result(
        verdict=LLMVerdict.UNCERTAIN,
        confidence=0.0,
        reasoning_summary=f"Tier-2 adjudication unavailable ({reason}); routed to human.",
    )


class Tier2Adjudicator:
    def __init__(self, client: LLMClient):
        self._client = client

    def adjudicate(self, finding: Finding, analyzer) -> Tier2Result:
        """Adjudicate a single finding. Always returns a Tier2Result (never raises)."""
        try:
            user = build_user_prompt(finding, analyzer)
            return self._client.complete(SYSTEM_PROMPT, user)
        except Exception as exc:  # noqa: BLE001 - fail safe is the whole point
            return _failsafe(type(exc).__name__)

    def adjudicate_findings(self, findings: list[Finding], analyzer) -> list[Finding]:
        """Set `tier2` on every finding the static layer left `unresolved`."""
        for f in findings:
            if f.tier1 is not None and f.tier1.verdict is StaticVerdict.UNRESOLVED:
                f.tier2 = self.adjudicate(f, analyzer)
                # Surface the LLM's taint estimate onto the finding for ERS.
                f.taint = f.tier2.taint_plausibility
        return findings
