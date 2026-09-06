import os
from pathlib import Path

import pytest

from reachlm.llm import LLMError, MockLLMClient, Tier2Adjudicator
from reachlm.llm.prompt import build_user_prompt
from reachlm.models import (
    Advisory,
    Dependency,
    EvidenceStep,
    Finding,
    LLMVerdict,
    StaticVerdict,
    Tier2Result,
)
from reachlm.static import StaticAnalyzer

SAMPLE_APP = Path(__file__).parent / "fixtures" / "sample_app"


@pytest.fixture
def analyzer():
    return StaticAnalyzer(SAMPLE_APP)


def _jinja_finding():
    # Matches the fixture's UNRESOLVED case (jinja2, module-level sink).
    return Finding(
        dependency=Dependency(name="Jinja2", version="2.10"),
        advisory=Advisory(osv_id="TEST-jinja", summary="Sandbox escape."),
    )


def _good_verdict():
    return Tier2Result(
        verdict=LLMVerdict.REACHABLE,
        confidence=0.82,
        evidence_trace=[
            EvidenceStep(step=1, location="app.py:dispatch:38", observation="getattr dispatch"),
        ],
        assumptions=["the dispatch name is attacker-controlled via the URL"],
        reasoning_summary="Reachable via the dynamic dispatcher.",
    )


# --- prompt construction -----------------------------------------------------


def test_prompt_includes_targeted_slices(analyzer):
    prompt = build_user_prompt(_jinja_finding(), analyzer)
    # Advisory, the dynamic site, and the sink all appear; whole files do not.
    assert "TEST-jinja" in prompt
    assert "getattr" in prompt  # the dynamic-dispatch site
    assert "Template(" in prompt  # the jinja2 sink call
    assert "render_report" in prompt
    assert "UNTRUSTED ENTRY POINTS" in prompt


# --- adjudication happy path -------------------------------------------------


def test_adjudicate_returns_structured_verdict(analyzer):
    client = MockLLMClient(result=_good_verdict())
    adj = Tier2Adjudicator(client)
    result = adj.adjudicate(_jinja_finding(), analyzer)

    assert result.verdict is LLMVerdict.REACHABLE
    assert result.confidence == 0.82
    assert result.evidence_trace[0].location == "app.py:dispatch:38"
    assert len(client.calls) == 1  # the LLM was actually consulted


def test_uncertain_is_a_first_class_verdict(analyzer):
    uncertain = Tier2Result(verdict=LLMVerdict.UNCERTAIN, confidence=0.3)
    result = Tier2Adjudicator(MockLLMClient(result=uncertain)).adjudicate(
        _jinja_finding(), analyzer
    )
    assert result.verdict is LLMVerdict.UNCERTAIN


# --- fail-safe: every failure mode degrades to uncertain + human -------------


@pytest.mark.parametrize(
    "error",
    [
        LLMError("model refused the request"),  # refusal
        ValueError("invalid confidence 1.5"),  # schema/validation failure
        RuntimeError("connection reset"),  # transport/API exception
    ],
)
def test_failures_degrade_to_uncertain(analyzer, error):
    adj = Tier2Adjudicator(MockLLMClient(error=error))
    result = adj.adjudicate(_jinja_finding(), analyzer)
    assert result.verdict is LLMVerdict.UNCERTAIN
    assert result.confidence == 0.0
    assert "human" in (result.reasoning_summary or "")


# --- only unresolved findings are routed to Tier 2 ---------------------------


def test_only_unresolved_findings_are_adjudicated(analyzer):
    findings = [
        Finding(
            dependency=Dependency(name="PyYAML", version="5.3.1"),
            advisory=Advisory(osv_id="A", affected_symbols=["yaml.load"]),
        ),  # reachable
        Finding(
            dependency=Dependency(name="requests", version="2.19.1"),
            advisory=Advisory(osv_id="B"),
        ),  # unreachable
        _jinja_finding(),  # unresolved
    ]
    analyzer.annotate(findings)
    assert [f.tier1.verdict for f in findings] == [
        StaticVerdict.REACHABLE,
        StaticVerdict.UNREACHABLE,
        StaticVerdict.UNRESOLVED,
    ]

    client = MockLLMClient(result=_good_verdict())
    Tier2Adjudicator(client).adjudicate_findings(findings, analyzer)

    # Only the unresolved finding consulted the LLM and got a tier2 verdict.
    assert len(client.calls) == 1
    assert findings[0].tier2 is None
    assert findings[1].tier2 is None
    assert findings[2].tier2 is not None


# --- optional real call, opt-in only -----------------------------------------


@pytest.mark.skipif(
    os.environ.get("REACHLM_LIVE_LLM") != "1" or not os.environ.get("ANTHROPIC_API_KEY"),
    reason="set REACHLM_LIVE_LLM=1 and ANTHROPIC_API_KEY to run a real Tier-2 call",
)
def test_live_anthropic_call(analyzer):
    from reachlm.llm import AnthropicClient

    result = Tier2Adjudicator(AnthropicClient()).adjudicate(_jinja_finding(), analyzer)
    assert result.verdict in set(LLMVerdict)
    assert 0.0 <= result.confidence <= 1.0
