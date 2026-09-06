"""LLM client abstraction for Tier-2 adjudication.

`LLMClient` is the seam the adjudicator depends on. `MockLLMClient` makes the
suite deterministic and offline; `AnthropicClient` is the real path, exercised
only when explicitly opted into (it imports the `anthropic` SDK lazily so the
package and tests don't require it).

The real client uses structured outputs (`messages.parse`) with adaptive
thinking — the model reasons carefully, then emits a schema-validated verdict.
"""

from __future__ import annotations

from typing import Optional, Protocol

from reachlm.models import Tier2Result


class LLMError(Exception):
    """Raised when the LLM call fails or its output cannot be trusted.

    The adjudicator converts any of these into a fail-safe `uncertain` verdict.
    """


class LLMClient(Protocol):
    """Anything that turns a (system, user) prompt into a `Tier2Result`."""

    def complete(self, system: str, user: str) -> Tier2Result: ...


class MockLLMClient:
    """Deterministic client for tests. Returns a canned result or raises."""

    def __init__(
        self, result: Optional[Tier2Result] = None, error: Optional[Exception] = None
    ):
        self._result = result
        self._error = error
        self.calls: list[tuple[str, str]] = []  # (system, user) per call, for asserts

    def complete(self, system: str, user: str) -> Tier2Result:
        self.calls.append((system, user))
        if self._error is not None:
            raise self._error
        assert self._result is not None, "MockLLMClient needs a result or an error"
        return self._result


class AnthropicClient:
    """Real Tier-2 client backed by the Anthropic API (model configurable)."""

    def __init__(self, model: str = "claude-opus-4-8", max_tokens: int = 8192):
        import anthropic  # lazy: optional dependency, not needed for the test suite

        self._anthropic = anthropic
        self._client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from env
        self._model = model
        self._max_tokens = max_tokens

    def complete(self, system: str, user: str) -> Tier2Result:
        try:
            resp = self._client.messages.parse(
                model=self._model,
                max_tokens=self._max_tokens,
                thinking={"type": "adaptive"},
                output_config={"effort": "high"},
                system=system,
                messages=[{"role": "user", "content": user}],
                output_format=Tier2Result,
            )
        except self._anthropic.APIError as exc:  # network / API failures
            raise LLMError(f"Anthropic API error: {exc}") from exc

        if resp.stop_reason == "refusal":
            raise LLMError("model refused the request")
        if resp.parsed_output is None:
            raise LLMError("model returned no parseable structured output")
        return resp.parsed_output
