"""Record/replay LLM client for reproducible eval runs.

Cassettes are keyed by a stable hash of the user prompt, so replay is
deterministic and the same recorded response is reused whether a finding is
adjudicated in the LLM-only or the full-ReachLM baseline. Default mode replays;
`record=True` with a live client captures real `claude-opus-4-8` responses.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional

from reachlm.llm.client import LLMClient
from reachlm.models import Tier2Result


def prompt_key(user: str) -> str:
    return hashlib.sha256(user.encode("utf-8")).hexdigest()


class CassetteMiss(Exception):
    """Raised on replay when no recorded response exists for a prompt."""


class CassetteLLMClient:
    """An LLMClient backed by an on-disk cassette of recorded responses."""

    def __init__(
        self,
        path: str | Path,
        live: Optional[LLMClient] = None,
        record: bool = False,
    ):
        self.path = Path(path)
        self._live = live
        self._record = record
        self._data: dict[str, dict] = {}
        if self.path.exists():
            self._data = json.loads(self.path.read_text(encoding="utf-8"))

    def has(self, user: str) -> bool:
        return prompt_key(user) in self._data

    def complete(self, system: str, user: str) -> Tier2Result:
        key = prompt_key(user)
        if key in self._data:
            return Tier2Result.model_validate(self._data[key])
        if self._record and self._live is not None:
            result = self._live.complete(system, user)
            self._data[key] = result.model_dump(mode="json")
            self._save()
            return result
        raise CassetteMiss(key)

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
