"""Core data models for ReachLM.

These pydantic models are the contract between every tier of the pipeline.
Phase 1 populates `Dependency`, `Advisory`, `ExploitSignals` and assembles
them into a `Finding`. Later phases fill the optional `tier1`, `tier2`, and
`ers` slots in place, so the schema is stable from the start.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Ecosystem(str, Enum):
    """Package ecosystems. Python (PyPI) is the only v1 target."""

    PYPI = "PyPI"


class Dependency(BaseModel):
    """A single resolved third-party dependency of the analyzed repo."""

    name: str
    version: str
    ecosystem: Ecosystem = Ecosystem.PYPI
    # Which manifest the dependency was discovered in (provenance for debugging).
    source: str = "unknown"
    # True when the manifest pinned an exact version we can query reliably.
    pinned: bool = True

    def normalized_name(self) -> str:
        """PEP 503 normalized name (lowercase, runs of -_. collapsed to -)."""
        import re

        return re.sub(r"[-_.]+", "-", self.name).lower()


class Severity(BaseModel):
    """CVSS severity, when an advisory carries it.

    CVSS is a configurable, default-OFF signal in the ERS formula (Phase 4);
    we still capture it here so it is available for eval experiments.
    """

    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None


class Advisory(BaseModel):
    """A known-vulnerability advisory (one OSV record) affecting a dependency."""

    osv_id: str
    aliases: list[str] = Field(default_factory=list)
    summary: Optional[str] = None
    details: Optional[str] = None
    references: list[str] = Field(default_factory=list)
    # Sink candidates: vulnerable symbols/modules the advisory names, when it
    # provides them. Empty for the common range-only advisory; Phase 2 then
    # falls back to module-level reachability (the approved sink strategy).
    affected_symbols: list[str] = Field(default_factory=list)
    severity: Severity = Field(default_factory=Severity)

    def cve_ids(self) -> list[str]:
        """CVE identifiers among the OSV id + aliases (used to query EPSS/KEV)."""
        ids = [self.osv_id, *self.aliases]
        return [i for i in ids if i.upper().startswith("CVE-")]


class ExploitSignals(BaseModel):
    """Real-world exploit pressure for a finding (feeds ERS `P_exploit`)."""

    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    in_kev: bool = False
    kev_date_added: Optional[str] = None

    def pressure(self) -> float:
        """P_exploit = max(EPSS, KEV ? 1.0 : 0.0). KEV floors pressure at 1.0."""
        epss = self.epss or 0.0
        kev = 1.0 if self.in_kev else 0.0
        return max(epss, kev)


# --- Downstream tier results (placeholders in Phase 1, filled later) ---


class StaticVerdict(str, Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNRESOLVED = "unresolved"


class Tier1Result(BaseModel):
    verdict: StaticVerdict
    # Normalized call-graph distance entry-point -> sink, when reachable.
    distance: Optional[int] = None
    # The shortest entry-point -> sink call path (node ids), when reachable.
    path: list[str] = Field(default_factory=list)
    # Why we landed in `unresolved` (e.g. "getattr dispatch at api.py:42").
    unresolved_reasons: list[str] = Field(default_factory=list)


class LLMVerdict(str, Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNCERTAIN = "uncertain"


class EvidenceStep(BaseModel):
    step: int
    location: str
    observation: str


class Tier2Result(BaseModel):
    verdict: LLMVerdict
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_trace: list[EvidenceStep] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    reasoning_summary: Optional[str] = None
    # Probability attacker-controlled input can actually reach the sink (feeds
    # ERS T_taint). Distinct from `confidence` (certainty in the verdict).
    taint_plausibility: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class AdjudicationStatus(str, Enum):
    """The reachability resolution after banding the tier verdicts."""

    CONFIRMED_REACHABLE = "confirmed_reachable"
    CONFIRMED_UNREACHABLE = "confirmed_unreachable"
    NEEDS_REVIEW = "needs_review"


class ReviewLane(str, Enum):
    """Where a finding lands for the human."""

    QUEUE = "queue"  # active review: reachable + ambiguous, ranked by ERS
    DISMISSED = "dismissed"  # confident-unreachable; collapsed but inspectable
    VERIFY_DISMISSAL = "verify_dismissal"  # unreachable but high exploit pressure


class Finding(BaseModel):
    """A vulnerable dependency match, enriched through the pipeline.

    Phase 1 produces findings with `dependency`, `advisory`, and `exploit`
    set. `tier1`, `tier2`, `ers`, and `taint` are filled by later phases.
    """

    dependency: Dependency
    advisory: Advisory
    exploit: ExploitSignals = Field(default_factory=ExploitSignals)

    tier1: Optional[Tier1Result] = None
    tier2: Optional[Tier2Result] = None
    taint: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    ers: Optional[float] = None
    ers_breakdown: Optional[dict] = None
    status: Optional[AdjudicationStatus] = None
    lane: Optional[ReviewLane] = None

    @property
    def key(self) -> str:
        """Stable identity for dedup/persistence: pkg@version::advisory."""
        d = self.dependency
        return f"{d.normalized_name()}@{d.version}::{self.advisory.osv_id}"
