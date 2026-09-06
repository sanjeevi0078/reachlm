"""Internal data structures for the static layer.

These are plain dataclasses (not pydantic) — they are the analyzer's working
representation, distinct from the public `Finding`/`Tier1Result` models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class RefKind(str, Enum):
    INTERNAL = "internal"  # resolves to a function defined in the analyzed repo
    EXTERNAL = "external"  # resolves into a third-party package (a sink candidate)
    DYNAMIC = "dynamic"  # a reflection / dispatch site we cannot resolve statically
    UNKNOWN = "unknown"  # a call we couldn't attribute either way (treated as a leaf)


@dataclass
class CallSite:
    """A single call expression inside a function body."""

    kind: RefKind
    lineno: int
    # For INTERNAL: target node id. For EXTERNAL: "module" (dotted import path)
    # plus optional "symbol". For DYNAMIC: a human-readable reason.
    target: str | None = None
    module: str | None = None
    symbol: str | None = None
    reason: str | None = None


@dataclass
class FunctionInfo:
    """A function/method defined in the analyzed repo (a call-graph node)."""

    node_id: str  # "<module>:<qualname>"
    module: str
    qualname: str
    lineno: int
    end_lineno: int
    file: str
    calls: list[CallSite] = field(default_factory=list)
    is_entrypoint: bool = False
    entrypoint_reason: str | None = None

    @property
    def has_dynamic(self) -> bool:
        return any(c.kind is RefKind.DYNAMIC for c in self.calls)


@dataclass
class ModuleInfo:
    """One parsed source module."""

    name: str  # dotted module path relative to repo root
    file: str
    # import alias -> (kind, target) where kind is "module" or "symbol"
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    # names referenced as first-class values inside callable containers
    # (dict/list/set/tuple literals) — used to detect dynamic-dispatch targets.
    container_refs: set[str] = field(default_factory=set)
    parse_error: str | None = None
