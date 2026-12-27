"""Tier-1 static reachability (bespoke ast + jedi) and over-approximate edge graph."""

from reachlm.static.analyzer import StaticAnalyzer
from reachlm.static.model import (
    CallGraphEdge,
    EdgeKind,
    FunctionSignature,
    UnresolvedCallSite,
)
from reachlm.static.overapprox import (
    OverApproxGraph,
    ReachabilityOutcome,
    build_overapprox_graph,
    resolve_graph_reachability,
)
from reachlm.static.safety_net import SafetyNet, SafetyNetResult
from reachlm.static.slicer import (
    EDGE_QUESTION_PROMPT,
    MAX_CONTEXT_TOKENS,
    EdgeContextSlice,
    slice_candidate_edge,
    strip_comments_and_docstrings,
)

__all__ = [
    "CallGraphEdge",
    "EDGE_QUESTION_PROMPT",
    "EdgeContextSlice",
    "EdgeKind",
    "FunctionSignature",
    "MAX_CONTEXT_TOKENS",
    "OverApproxGraph",
    "ReachabilityOutcome",
    "SafetyNet",
    "SafetyNetResult",
    "StaticAnalyzer",
    "UnresolvedCallSite",
    "build_overapprox_graph",
    "resolve_graph_reachability",
    "slice_candidate_edge",
    "strip_comments_and_docstrings",
]
