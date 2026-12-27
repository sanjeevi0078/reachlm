"""Internal data structures for the static layer.

These are plain dataclasses (not pydantic) — they are the analyzer's working
representation, distinct from the public `Finding`/`Tier1Result` models.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RefKind(str, Enum):
    INTERNAL = "internal"  # resolves to a function defined in the analyzed repo
    EXTERNAL = "external"  # resolves into a third-party package (a sink candidate)
    DYNAMIC = "dynamic"  # a reflection / dispatch site we cannot resolve statically
    UNKNOWN = "unknown"  # a call we couldn't attribute either way (treated as a leaf)


class EdgeKind(str, Enum):
    """Edge type in the Phase-1 over-approximate call graph."""

    DEFINITE = "definite"  # statically resolved call edge
    CANDIDATE = "candidate"  # over-approximate candidate edge at an unresolved site


@dataclass
class FunctionSignature:
    """Calling-convention summary extracted from Python AST arguments."""

    param_names: list[str] = field(default_factory=list)
    keyword_accepting: set[str] = field(default_factory=set)
    kwonly_required: set[str] = field(default_factory=set)
    min_positional: int = 0
    max_positional: Optional[int] = 0  # None when *args is present
    has_vararg: bool = False
    has_kwarg: bool = False


@dataclass
class TableDef:
    """A module- or class-level dispatch table / assignment."""

    name: str
    module: str
    lineno: int
    end_lineno: int
    symbols: list[str] = field(default_factory=list)
    literal_keys: list[str] = field(default_factory=list)
    source: str = ""
    class_name: Optional[str] = None


@dataclass
class ClassInfo:
    """A class definition inside a parsed module."""

    name: str
    module: str
    lineno: int
    end_lineno: int
    header_source: str = ""
    bases: list[str] = field(default_factory=list)
    methods: dict[str, str] = field(default_factory=dict)  # method_name -> node_id
    metaclass: str | None = None
    properties: dict[str, str] = field(default_factory=dict)  # prop_name -> node_id
    body_refs: list[str] = field(default_factory=list)


@dataclass
class AttrWrite:
    """An attribute assignment `base.attr = rhs` (or `setattr(base, 'attr', rhs)`)."""

    scope_node_id: str
    module: str
    class_name: Optional[str]
    base_dotted: Optional[str]
    attr_name: str
    rhs_dotted: Optional[str]
    rhs_symbols: list[str] = field(default_factory=list)
    rhs_is_param: bool = False
    rhs_sys_modules_key: Optional[str] = None
    rhs_sys_modules_dynamic: bool = False
    lineno: int = 1


@dataclass
class WithSite:
    """A `with` / `async with` context-manager usage."""

    node_id: str
    lineno: int
    expr_dotted: Optional[str]
    is_ctor_call: bool = False
    is_async: bool = False


@dataclass
class SysModuleRead:
    """An access into `sys.modules[...]` or `sys.modules.get(...)`."""

    node_id: str
    lineno: int
    const_key: Optional[str] = None
    is_self_name: bool = False
    is_dynamic: bool = False


@dataclass
class CallGraphEdge:
    """A directed edge (definite or candidate) in the over-approximate graph."""

    edge_id: str
    caller: str
    target: str
    kind: EdgeKind
    lineno: int
    col_offset: int
    call_expr: str
    reason: str
    call_site_id: str


@dataclass
class UnresolvedCallSite:
    """An unresolved call site with its candidate targets (or unbounded flag)."""

    call_site_id: str
    caller: str
    lineno: int
    col_offset: int
    call_expr: str
    pattern: str
    reason: str
    bounded: bool = True
    candidate_targets: list[str] = field(default_factory=list)


@dataclass
class ValueRef:
    """An expression reference to a name or dotted attribute inside a node."""

    node_id: str
    lineno: int
    expr_name: str
    is_call_func: bool = False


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
    decorators_start_lineno: int | None = None
    class_name: str | None = None
    is_method: bool = False
    is_staticmethod: bool = False
    is_classmethod: bool = False
    signature: FunctionSignature | None = None
    decorators: list[str] = field(default_factory=list)
    is_module_node: bool = False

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
    is_package: bool = False
    import_records: list[tuple[int, int, set[str], str]] = field(default_factory=list)
    tables: dict[str, TableDef] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    star_imports: list[str] = field(default_factory=list)
    func_refs: set[str] = field(default_factory=set)
    decorated_registries: dict[str, list[str]] = field(default_factory=dict)
    source_lines: list[str] = field(default_factory=list)
    has_main_block: bool = False
    import_edges: list[tuple[str, str]] = field(default_factory=list)
    aliases: dict[str, list[str]] = field(default_factory=dict)
    value_refs: list[ValueRef] = field(default_factory=list)
    raw_text: str = ""
    attr_writes: list[AttrWrite] = field(default_factory=list)
    with_sites: list[WithSite] = field(default_factory=list)
    class_creations: list[tuple[str, str]] = field(default_factory=list)
    sys_module_reads: list[SysModuleRead] = field(default_factory=list)
    import_from_sites: list[tuple[str, str, str, int]] = field(default_factory=list)
    # (enclosing_node_id, target_mod, imported_symbol, lineno)
