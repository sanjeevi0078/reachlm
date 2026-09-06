"""Configuration for ReachLM: ERS weights, band thresholds, model id, endpoints.

All knobs the design calls out as configurable live here so phases 2-4 read
from one place. Defaults match the approved Phase-0 proposal.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ERSWeights(BaseModel):
    """Weights for ERS = 100 * (w_R*Reach + w_E*P_exploit + w_T*T_taint).

    CVSS is a default-OFF 4th signal; set `w_cvss > 0` to enable it during
    eval (the active weights are renormalized to sum to 1).
    """

    w_reach: float = 0.50
    w_exploit: float = 0.30
    w_taint: float = 0.20
    w_cvss: float = 0.0  # default OFF, per approved design

    # Distance decay alpha in R_static = 1 / (1 + alpha * distance).
    alpha: float = 0.15


class BandThresholds(BaseModel):
    """Tier-3 routing. Never auto-suppress on low confidence (FN-averse)."""

    tau_high: float = 0.85  # confidence >= this with a definite verdict auto-resolves
    # An unreachable finding escapes suppression into VERIFY_DISMISSAL when it is
    # KEV-listed or its EPSS is at least this (real-world exploit pressure check).
    verify_dismissal_epss: float = 0.10


class APIConfig(BaseModel):
    osv_url: str = "https://api.osv.dev/v1/query"
    epss_url: str = "https://api.first.org/data/v1/epss"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    timeout_seconds: float = 30.0


class Config(BaseModel):
    ers: ERSWeights = Field(default_factory=ERSWeights)
    bands: BandThresholds = Field(default_factory=BandThresholds)
    api: APIConfig = Field(default_factory=APIConfig)
    # Tier-2 model (configurable; read API key from env, never stored here).
    llm_model: str = "claude-opus-4-8"
    cache_ttl_seconds: int = 7 * 24 * 3600  # vuln data refresh window


DEFAULT_CONFIG = Config()
