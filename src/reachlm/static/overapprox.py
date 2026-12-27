"""Phase-1 two-graph call-graph construction and reachability resolution.

Builds BOTH:
  - Precise edges (`EdgeKind.DEFINITE`): statically certain internal call edges,
    module-import initialization edges (`caller -> mod:<module>`), and known
    class lifecycle edges (`__init__`, `__new__`, `__init_subclass__`, `A()`).
  - Over-approximate edges (`EdgeKind.CANDIDATE`): all edges that might execute
    (dynamic dispatch dicts, getattr over module namespaces including
    re-exports, unresolved `obj.name(...)`, unresolved plain calls `fn(...)` to
    escaped functions, callbacks passed to internal callers or builtins such as
    `map()`, attribute-stored callables `self.fn = ...` and `plug.run = ...`,
    decorators, subclass overrides, `@property`/`with` dunders, module
    `__getattr__`, simple aliases, and internal star imports).

Also resolves third-party sink candidates (`definite_sinks` vs `possible_sinks`,
including re-exported third-party modules, `sys.modules[...]` lookups, aliased
sinks, and non-call references to vulnerable symbols).
"""

from __future__ import annotations

import ast
import builtins
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from reachlm.models import Finding, StaticVerdict
from reachlm.static.index import RepoIndex, _dotted_name, _expr_symbols
from reachlm.static.model import (
    AttrWrite,
    CallGraphEdge,
    EdgeKind,
    FunctionInfo,
    ModuleInfo,
    TableDef,
    UnresolvedCallSite,
)

_UNBOUNDED_BUILTINS = {"eval", "exec"}
_GETATTR_NAMES = {"getattr"}
_DYNAMIC_IMPORT_NAMES = {"__import__", "import_module"}
_SAFE_OBJECT_BASES = {"object"}


def _is_special_method(name: str) -> bool:
    """True for Python special/dunder methods (`__str__`, `__post_init__`, etc.)."""
    return len(name) > 4 and name.startswith("__") and name.endswith("__")

# Standard safe builtins whose plain call cannot execute arbitrary repo callbacks
# unless a callback argument itself is passed (handled separately by arg scan).
_SAFE_CALL_BUILTINS = {
    name
    for name in dir(builtins)
    if name not in _UNBOUNDED_BUILTINS | _GETATTR_NAMES | {"__import__"}
}

_INTROSPECTION_BUILTINS = {"isinstance", "issubclass", "hasattr", "callable", "type", "id", "dir"}

_PRIMITIVE_BUILTIN_CALLS = {
    "str",
    "bytes",
    "bytearray",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "frozenset",
    "tuple",
    "repr",
    "len",
    "sorted",
    "reversed",
    "enumerate",
    "zip",
    "range",
}

_STDLIB_VALUE_METHODS = {
    "decode",
    "encode",
    "upper",
    "lower",
    "strip",
    "lstrip",
    "rstrip",
    "split",
    "rsplit",
    "splitlines",
    "join",
    "replace",
    "format",
    "items",
    "keys",
    "values",
}

_IMPORT_OVERRIDES = {
    "pyyaml": "yaml",
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "scikit-learn": "sklearn",
    "msgpack-python": "msgpack",
    "attrs": "attr",
}


def import_name_for_package(dist_name: str) -> str:
    """Map PyPI distribution name to its Python top-level import name."""
    norm = dist_name.replace("-", "_").lower()
    return _IMPORT_OVERRIDES.get(dist_name.lower(), norm)


def finding_sink_specs(finding: Finding) -> list[tuple[str, Optional[str]]]:
    """Return `(import_module_top, symbol_short_or_None)` pairs for a Finding."""
    symbols = finding.advisory.affected_symbols
    if symbols:
        specs: list[tuple[str, Optional[str]]] = []
        for s in symbols:
            mod, _, name = s.rpartition(".")
            specs.append((mod.split(".")[0] if mod else name, name or None))
        return specs
    return [(import_name_for_package(finding.dependency.normalized_name()), None)]


@dataclass
class OverApproxGraph:
    """Two-graph representation containing precise (`definite`) and guessed (`candidate`) edges."""

    entry_nodes: set[str]
    definite_edges: list[CallGraphEdge] = field(default_factory=list)
    candidate_edges: list[CallGraphEdge] = field(default_factory=list)
    unresolved_sites: list[UnresolvedCallSite] = field(default_factory=list)
    sink_map: dict[str, list[str]] = field(default_factory=dict)  # finding.key -> definite sinks
    external_dynamic_nodes: dict[str, set[tuple[str, Optional[str]]]] = field(
        default_factory=dict
    )  # node_id -> {(ext_mod, literal_attr_or_None)}
    constant_ext_imports: dict[str, set[str]] = field(default_factory=dict)  # node_id -> ext mods
    timed_out: bool = False
    timeout_reason: str = ""

    @property
    def all_edges(self) -> list[CallGraphEdge]:
        return [*self.definite_edges, *self.candidate_edges]

    def edges_by_id(self) -> dict[str, CallGraphEdge]:
        return {e.edge_id: e for e in self.all_edges}


@dataclass
class ReachabilityOutcome:
    """Result of two-graph reachability analysis for one finding."""

    verdict: StaticVerdict
    distance: Optional[int] = None
    path: list[str] = field(default_factory=list)
    edge_path: list[str] = field(default_factory=list)
    reason: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass
class FindingSinks:
    """Definite external calls and candidate/alias/non-call sink sites for a Finding."""

    definite_sinks: set[str] = field(default_factory=set)
    possible_sinks: dict[str, list[str]] = field(default_factory=dict)


class _LocalProvenanceVisitor(ast.NodeVisitor):
    """Collect flow-insensitive local assignments and return values inside one function."""

    def __init__(self) -> None:
        self.assigns: dict[str, list[ast.AST]] = {}
        self.returns: list[ast.AST] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return  # do not descend into nested functions as outer assignments

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                self.assigns.setdefault(tgt.id, []).append(node.value)
            elif isinstance(tgt, (ast.Tuple, ast.List)):
                for elt in tgt.elts:
                    if isinstance(elt, ast.Name):
                        self.assigns.setdefault(elt.id, []).append(node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and isinstance(node.target, ast.Name):
            self.assigns.setdefault(node.target.id, []).append(node.value)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if isinstance(node.target, ast.Name):
            self.assigns.setdefault(node.target.id, []).append(node.iter)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            self.returns.append(node.value)
        self.generic_visit(node)


def _node_expr_text(index: RepoIndex, mod: ModuleInfo, node: ast.AST) -> str:
    lines = mod.source_lines
    lineno = getattr(node, "lineno", None)
    end_lineno = getattr(node, "end_lineno", lineno)
    col = getattr(node, "col_offset", None)
    end_col = getattr(node, "end_col_offset", None)
    if lines and lineno and 1 <= lineno <= len(lines):
        if end_lineno == lineno and col is not None and end_col is not None:
            raw = lines[lineno - 1].encode("utf-8", errors="replace")
            seg = raw[col:end_col].decode("utf-8", errors="replace")
            if seg:
                return " ".join(seg.split())
        elif end_lineno and lineno <= end_lineno <= len(lines) and (end_lineno - lineno) <= 5:
            seg = " ".join(line.strip() for line in lines[lineno - 1 : end_lineno])
            if seg:
                return seg
    try:
        return ast.unparse(node)
    except Exception:
        return "<expr>"


def _module_ancestors(mod_name: str) -> list[str]:
    """Return dotted ancestor packages + self module name (`pkg`, `pkg.sub`, `pkg.sub.mod`)."""
    if not mod_name:
        return []
    parts = mod_name.split(".")
    return [".".join(parts[:i]) for i in range(1, len(parts) + 1)]


def runtime_roots_for_entries(index: RepoIndex, entry_nodes: set[str]) -> list[str]:
    """Ordered BFS roots: explicit entry nodes first, then their owning `<module>` init nodes."""
    roots: list[str] = []
    seen: set[str] = set()
    for e in sorted(entry_nodes):
        if e in index.functions and e not in seen:
            roots.append(e)
            seen.add(e)
    for e in sorted(entry_nodes):
        fn = index.functions.get(e)
        if not fn:
            continue
        for ancestor_mod in _module_ancestors(fn.module):
            mod_nid = f"{ancestor_mod}:<module>"
            if mod_nid in index.functions and mod_nid not in seen:
                roots.append(mod_nid)
                seen.add(mod_nid)
    return roots


def _resolve_internal_module_alias(
    index: RepoIndex, mod_name: str, sym: str, depth: int = 0, visited: Optional[set[tuple[str, str]]] = None
) -> Optional[str]:
    """Resolve `sym` inside `mod_name` to an internal module name if `sym` refers to a module."""
    if depth > 6:
        return None
    visited = visited or set()
    if (mod_name, sym) in visited:
        return None
    visited.add((mod_name, sym))
    mod = index.modules.get(mod_name)
    if not mod:
        return None
    if sym in mod.imports:
        kind, target = mod.imports[sym]
        if kind == "module" and target in index.modules:
            return target
        if kind == "symbol":
            tmod, _, tsym = target.rpartition(".")
            if tmod in index.modules:
                return _resolve_internal_module_alias(index, tmod, tsym, depth + 1, set(visited))
    if sym in mod.aliases:
        for rhs in mod.aliases[sym]:
            res = _resolve_internal_module_alias(index, mod_name, rhs, depth + 1, set(visited))
            if res:
                return res
    for smod in mod.star_imports:
        if smod in index.modules:
            res = _resolve_internal_module_alias(index, smod, sym, depth + 1, set(visited))
            if res:
                return res
    return None


def _resolve_class_ref(
    index: RepoIndex,
    mod_name: str,
    ref: str,
    depth: int = 0,
    visited: Optional[set[tuple[str, str]]] = None,
) -> Optional[tuple[str, str]]:
    """Resolve local, imported, re-exported, aliased, or star-imported class references."""
    if depth > 6:
        return None
    visited = visited or set()
    if (mod_name, ref) in visited:
        return None
    visited.add((mod_name, ref))
    mod = index.modules.get(mod_name)
    if not mod:
        return None
    if "." in ref:
        head, _, tail = ref.partition(".")
        tmod = _resolve_internal_module_alias(index, mod_name, head)
        if tmod:
            return _resolve_class_ref(index, tmod, tail, depth + 1, set(visited))
        if head in mod.imports and mod.imports[head][0] == "symbol":
            imod, _, isym = mod.imports[head][1].rpartition(".")
            if imod in index.modules:
                return _resolve_class_ref(index, imod, f"{isym}.{tail}", depth + 1, set(visited))
        return None
    if ref in mod.classes:
        return (mod_name, ref)
    if ref in mod.imports and mod.imports[ref][0] == "symbol":
        tmod, _, tsym = mod.imports[ref][1].rpartition(".")
        if tmod in index.modules:
            return _resolve_class_ref(index, tmod, tsym, depth + 1, set(visited))
    if ref in mod.aliases:
        for rhs in mod.aliases[ref]:
            res = _resolve_class_ref(index, mod_name, rhs, depth + 1, set(visited))
            if res:
                return res
    for smod in mod.star_imports:
        if smod in index.modules:
            res = _resolve_class_ref(index, smod, ref, depth + 1, set(visited))
            if res:
                return res
    return None


def _collect_inheritance(
    index: RepoIndex,
) -> tuple[dict[tuple[str, str], list[tuple[str, str]]], dict[tuple[str, str], set[tuple[str, str]]]]:
    """Build class parent chains and transitive descendant class sets."""
    parents: dict[tuple[str, str], list[tuple[str, str]]] = {}
    subclasses: dict[tuple[str, str], set[tuple[str, str]]] = {}

    for mod_name, mod in index.modules.items():
        for cls_name, cls in mod.classes.items():
            ckey = (mod_name, cls_name)
            p_list: list[tuple[str, str]] = []
            for base in cls.bases:
                resolved = _resolve_class_ref(index, mod_name, base)
                if resolved and resolved != ckey and resolved not in p_list:
                    p_list.append(resolved)
                    subclasses.setdefault(resolved, set()).add(ckey)
            parents[ckey] = p_list

    changed = True
    while changed:
        changed = False
        for parent, kids in list(subclasses.items()):
            extra: set[tuple[str, str]] = set()
            for kid in kids:
                extra.update(subclasses.get(kid, ()))
            if not extra.issubset(kids):
                kids.update(extra)
                changed = True
    return parents, subclasses


def _sys_modules_call_or_attr_key(
    expr: ast.AST, minfo: ModuleInfo
) -> tuple[bool, Optional[str], bool, bool]:
    """Check if `expr` is `sys.modules[key]` or `sys.modules.get(key)`."""
    def _is_sys_modules_obj(obj: ast.AST) -> bool:
        if isinstance(obj, ast.Attribute) and isinstance(obj.value, ast.Name):
            imp = minfo.imports.get(obj.value.id)
            if imp == ("module", "sys") and obj.attr == "modules":
                return True
        if isinstance(obj, ast.Name):
            imp = minfo.imports.get(obj.id)
            if imp == ("symbol", "sys.modules"):
                return True
        return False

    if isinstance(expr, ast.Subscript) and _is_sys_modules_obj(expr.value):
        sl = expr.slice
        if isinstance(sl, ast.Name) and sl.id == "__name__":
            return True, None, True, False
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return True, sl.value, False, False
        return True, None, False, True

    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and _is_sys_modules_obj(expr.func.value)
        and expr.args
    ):
        arg0 = expr.args[0]
        if isinstance(arg0, ast.Name) and arg0.id == "__name__":
            return True, None, True, False
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            return True, arg0.value, False, False
        return True, None, False, True

    return False, None, False, False


def _resolve_sys_modules_name(mod_key: Optional[str], is_self: bool, current_mod: str, index: RepoIndex) -> Optional[str]:
    if is_self:
        return current_mod
    if mod_key and mod_key in index.modules:
        return mod_key
    return None


class _OverApproxBuilder:
    """Resolve static definite edges and enumerate over-approximate candidate edges."""

    def __init__(self, index: RepoIndex, jedi_resolver=None, deadline: Optional[float] = None):
        self.index = index
        self._jedi = jedi_resolver
        self._deadline = deadline
        self._timed_out = False
        self._timeout_reason = ""
        self._parents, self._subclasses = _collect_inheritance(index)
        self._fn_provenance: dict[str, _LocalProvenanceVisitor] = {}
        for nid, fn_ast in index.function_asts.items():
            vis = _LocalProvenanceVisitor()
            for stmt in fn_ast.body:
                vis.visit(stmt)
            self._fn_provenance[nid] = vis

        self._methods_by_name: dict[str, list[str]] = {}
        self._funcs_by_name: dict[str, list[str]] = {}
        self._module_top_funcs: dict[str, list[str]] = {}
        self._properties_by_name: dict[str, list[str]] = {}
        self._ctx_enter_methods: list[str] = []
        self._ctx_exit_methods: list[str] = []
        self._ctx_aenter_methods: list[str] = []
        self._ctx_aexit_methods: list[str] = []
        self._class_dunder_getattr_methods: list[str] = []
        self._ext_base_cache: dict[tuple[str, str], bool] = {}

        for nid, fn in index.functions.items():
            if fn.is_module_node:
                continue
            short = fn.qualname.split(".")[-1]
            if fn.is_method:
                self._methods_by_name.setdefault(short, []).append(nid)
                if short == "__enter__":
                    self._ctx_enter_methods.append(nid)
                elif short == "__exit__":
                    self._ctx_exit_methods.append(nid)
                elif short == "__aenter__":
                    self._ctx_aenter_methods.append(nid)
                elif short == "__aexit__":
                    self._ctx_aexit_methods.append(nid)
                elif short in {"__getattr__", "__getattribute__"}:
                    self._class_dunder_getattr_methods.append(nid)
            else:
                self._funcs_by_name.setdefault(short, []).append(nid)
                if "." not in fn.qualname:
                    self._module_top_funcs.setdefault(fn.module, []).append(nid)

        for mod_name, mod in index.modules.items():
            for cls in mod.classes.values():
                for pname, pnid in cls.properties.items():
                    self._properties_by_name.setdefault(pname, []).append(pnid)

        # Index attribute writes before resolving refs/calls
        self._attr_writes_by_name: dict[str, list[AttrWrite]] = {}
        self._self_attr_writes: dict[tuple[str, str, str], list[AttrWrite]] = {}
        self._cls_attr_writes: dict[tuple[str, str, str], list[AttrWrite]] = {}
        self._mod_attr_writes: dict[tuple[str, str], list[AttrWrite]] = {}
        self._index_attr_writes()

        self._internal_func_refs = self._collect_internal_func_refs()
        self._param_arg_flow = self._collect_param_arg_flow()

    def _check_timeout(self) -> bool:
        if self._timed_out:
            return True
        if self._jedi is not None and getattr(self._jedi, "timed_out", False):
            self._timed_out = True
            self._timeout_reason = getattr(self._jedi, "timeout_reason", "") or "static analysis timed out"
            return True
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self._timed_out = True
            self._timeout_reason = "static analysis timed out before graph completion"
            return True
        return False

    def _index_attr_writes(self) -> None:
        for mod_name, mod in self.index.modules.items():
            for aw in mod.attr_writes:
                self._attr_writes_by_name.setdefault(aw.attr_name, []).append(aw)
                if aw.base_dotted in {"self", "cls"} and aw.class_name:
                    self._self_attr_writes.setdefault(
                        (aw.module, aw.class_name, aw.attr_name), []
                    ).append(aw)
                elif aw.base_dotted:
                    target_mod = _resolve_internal_module_alias(
                        self.index, mod_name, aw.base_dotted
                    )
                    if target_mod:
                        self._mod_attr_writes.setdefault(
                            (target_mod, aw.attr_name), []
                        ).append(aw)
                    cls_ref = _resolve_class_ref(self.index, mod_name, aw.base_dotted)
                    if cls_ref:
                        self._cls_attr_writes.setdefault(
                            (cls_ref[0], cls_ref[1], aw.attr_name), []
                        ).append(aw)

    def _has_external_base_or_meta(self, mod_name: str, cls_name: str) -> bool:
        key = (mod_name, cls_name)
        cached = self._ext_base_cache.get(key)
        if cached is not None:
            return cached
        res = False
        for mmod, mcls in self._mro(mod_name, cls_name):
            mod = self.index.modules.get(mmod)
            cls_obj = mod.classes.get(mcls) if mod else None
            if not cls_obj:
                continue
            if cls_obj.metaclass:
                res = True
                break
            for base in cls_obj.bases:
                if base in _SAFE_OBJECT_BASES:
                    continue
                if _resolve_class_ref(self.index, mmod, base) is None:
                    res = True
                    break
            if res:
                break
        self._ext_base_cache[key] = res
        return res

    def _class_body_descriptors(self, mod_name: str, cls_name: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for mmod, mcls in self._mro(mod_name, cls_name):
            mod = self.index.modules.get(mmod)
            cls_obj = mod.classes.get(mcls) if mod else None
            if not cls_obj:
                continue
            for ref in cls_obj.body_refs:
                d_cls = _resolve_class_ref(self.index, mmod, ref)
                if d_cls and d_cls != (mod_name, cls_name) and d_cls not in out:
                    out.append(d_cls)
        return out

    def _mro(self, mod_name: str, cls_name: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        queue = deque([(mod_name, cls_name)])
        seen: set[tuple[str, str]] = set()
        while queue:
            cur = queue.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            for p in self._parents.get(cur, ()):
                queue.append(p)
        return out

    def _find_method_in_mro(
        self, mod_name: str, cls_name: str, method_name: str
    ) -> Optional[str]:
        for mmod, mcls in self._mro(mod_name, cls_name):
            mod = self.index.modules.get(mmod)
            if mod and mcls in mod.classes:
                nid = mod.classes[mcls].methods.get(method_name)
                if nid:
                    return nid
        return None

    def _subclass_overrides(
        self, mod_name: str, cls_name: str, method_name: str, exclude: Optional[str] = None
    ) -> list[str]:
        overrides: list[str] = []
        for smod, scls in sorted(self._subclasses.get((mod_name, cls_name), ())):
            sc = self.index.modules[smod].classes.get(scls)
            if sc and method_name in sc.methods:
                ov = sc.methods[method_name]
                if ov != exclude and ov not in overrides:
                    overrides.append(ov)
        return overrides

    def _attr_write_targets(self, writes: list[AttrWrite]) -> tuple[list[str], bool]:
        """Resolve candidate internal targets from a list of AttrWrite objects.
        Returns `(target_node_ids, has_param_or_dynamic)`.
        """
        targets: list[str] = []
        has_dynamic = False
        for aw in writes:
            if aw.rhs_sys_modules_dynamic:
                has_dynamic = True
            if aw.rhs_sys_modules_key and aw.rhs_sys_modules_key in self.index.modules:
                targets.append(f"{aw.rhs_sys_modules_key}:<module>")
            if aw.rhs_is_param:
                has_dynamic = True
            if aw.rhs_dotted:
                nid = self._resolve_symbol_to_node(aw.module, aw.rhs_dotted)
                if nid and nid not in targets:
                    targets.append(nid)
            for sym in aw.rhs_symbols:
                nid = self._resolve_symbol_to_node(aw.module, sym)
                if nid and nid not in targets:
                    targets.append(nid)
        return targets, has_dynamic

    def _resolve_symbol_to_node(self, mod_name: str, symbol: str) -> Optional[str]:
        """Resolve a local, imported, re-exported, monkeypatched, or aliased symbol to an internal node_id."""
        visited: set[tuple[str, str]] = set()

        def _rec(cur_mod: str, cur_sym: str) -> Optional[str]:
            if (cur_mod, cur_sym) in visited or len(visited) > 16:
                return None
            visited.add((cur_mod, cur_sym))
            mod = self.index.modules.get(cur_mod)
            if "." in cur_sym:
                head, _, tail = cur_sym.partition(".")
                tmod = _resolve_internal_module_alias(self.index, cur_mod, head)
                if tmod:
                    rnid = _rec(tmod, tail)
                    if rnid:
                        return rnid
                if mod and head in mod.imports and mod.imports[head][0] == "symbol":
                    imod, _, isym = mod.imports[head][1].rpartition(".")
                    if imod in self.index.modules:
                        rnid = _rec(imod, f"{isym}.{tail}")
                        if rnid:
                            return rnid
                nid = self.index.defs_by_local.get((cur_mod, cur_sym))
                if nid:
                    return nid
                if mod and head in mod.aliases:
                    for rhs in mod.aliases[head]:
                        rnid = _rec(cur_mod, f"{rhs}.{tail}")
                        if rnid:
                            return rnid
                for smod in (mod.star_imports if mod else ()):
                    if smod in self.index.modules:
                        rnid = _rec(smod, cur_sym)
                        if rnid:
                            return rnid
                return None

            nid = self.index.defs_by_local.get((cur_mod, cur_sym))
            if nid:
                return nid
            if not mod:
                return None
            if cur_sym in mod.imports:
                kind, target = mod.imports[cur_sym]
                if kind == "symbol":
                    tmod, _, tsym = target.rpartition(".")
                    inid = self.index.defs_by_local.get((tmod, tsym))
                    if inid:
                        return inid
                    if f"{tmod}:{tsym}" in self.index.functions:
                        return f"{tmod}:{tsym}"
                    if tmod in self.index.modules:
                        rnid = _rec(tmod, tsym)
                        if rnid:
                            return rnid
            if cur_sym in mod.aliases:
                for rhs in mod.aliases[cur_sym]:
                    rnid = _rec(cur_mod, rhs)
                    if rnid:
                        return rnid
            for smod in mod.star_imports:
                if smod in self.index.modules:
                    rnid = _rec(smod, cur_sym)
                    if rnid:
                        return rnid
            return None

        return _rec(mod_name, symbol)

    def _module_namespace_inventory(
        self, root_mod: str
    ) -> tuple[list[str], set[str]]:
        """Collect all internal callables AND external re-exported packages in `root_mod`'s namespace."""
        internal_nodes: list[str] = []
        ext_mods: set[str] = set()
        seen_mods: set[str] = set()
        queue = deque([root_mod])

        def _add_int(nid: str) -> None:
            if nid and nid not in internal_nodes:
                internal_nodes.append(nid)

        while queue:
            mname = queue.popleft()
            if mname in seen_mods or mname not in self.index.modules:
                continue
            seen_mods.add(mname)
            mod = self.index.modules[mname]

            for nid in self._module_top_funcs.get(mname, []):
                _add_int(nid)

            getattr_nid = f"{mname}:__getattr__"
            if getattr_nid in self.index.functions:
                _add_int(getattr_nid)

            for imp_name, (kind, target) in mod.imports.items():
                top = target.split(".")[0]
                tmod = target if target in self.index.modules else target.rpartition(".")[0]
                if tmod in self.index.modules:
                    nid = self._resolve_symbol_to_node(mname, imp_name)
                    if nid:
                        _add_int(nid)
                    if kind == "module" and target in self.index.modules:
                        queue.append(target)
                    elif tmod in self.index.modules and kind == "symbol":
                        # If target symbol re-exports an internal module, queue it too
                        sub_mod = _resolve_internal_module_alias(self.index, mname, imp_name)
                        if sub_mod:
                            queue.append(sub_mod)
                else:
                    ext_mods.add(top)

            for sym, rhss in mod.aliases.items():
                for rhs in rhss:
                    nid = self._resolve_symbol_to_node(mname, rhs)
                    if nid:
                        _add_int(nid)
                    ext = _resolve_external_target(
                        self.index, mname, rhs, mod_attr_writes=self._mod_attr_writes
                    )
                    if ext:
                        ext_mods.add(ext[0])

            for smod in mod.star_imports:
                if smod in self.index.modules:
                    queue.append(smod)
                else:
                    ext_mods.add(smod.split(".")[0])

            # Cross-module writes to attributes of `mname` (`plug.run = parse`)
            for (wm, _), writes in self._mod_attr_writes.items():
                if wm == mname:
                    targets, _ = self._attr_write_targets(writes)
                    for tgt in targets:
                        _add_int(tgt)
                    for aw in writes:
                        if aw.rhs_dotted:
                            ext = _resolve_external_target(
                                self.index, aw.module, aw.rhs_dotted, mod_attr_writes=self._mod_attr_writes
                            )
                            if ext:
                                ext_mods.add(ext[0])

        return internal_nodes, ext_mods

    def _module_defines_static_attr(self, mod_name: str, attr: str, seen: Optional[set[str]] = None) -> bool:
        """True if `attr` is statically bound in `mod_name`'s namespace (without calling __getattr__)."""
        seen = seen or set()
        if mod_name in seen or mod_name not in self.index.modules:
            return False
        seen.add(mod_name)
        mod = self.index.modules[mod_name]
        if (
            (mod_name, attr) in self.index.defs_by_local
            or attr in mod.imports
            or attr in mod.tables
            or attr in mod.classes
            or attr in mod.aliases
            or (mod_name, attr) in self._mod_attr_writes
        ):
            return True
        for smod in mod.star_imports:
            if smod in self.index.modules and self._module_defines_static_attr(smod, attr, seen):
                return True
        return False

    def _resolve_class_init_and_hooks(
        self, mod_name: str, symbol: str
    ) -> tuple[Optional[tuple[str, str]], list[str], list[str], bool]:
        """Resolve `Cls(...)` -> `(cls_key, init_new_nids, del_nids, has_external_base_or_meta)`."""
        resolved = _resolve_class_ref(self.index, mod_name, symbol)
        if not resolved:
            return None, [], [], False
        cmod, ccls = resolved
        init_targets: list[str] = []
        for attr in ("__new__", "__init__"):
            nid = self._find_method_in_mro(cmod, ccls, attr)
            if nid and nid not in init_targets:
                init_targets.append(nid)
        del_targets: list[str] = []
        del_nid = self._find_method_in_mro(cmod, ccls, "__del__")
        if del_nid:
            del_targets.append(del_nid)

        has_ext_base = self._has_external_base_or_meta(cmod, ccls)
        return resolved, init_targets, del_targets, has_ext_base

    def _emit_class_implicit_edges(
        self,
        caller_nid: str,
        cmod: str,
        ccls: str,
        site_id: str,
        lineno: int,
        col: int,
        call_expr: str,
        reason_prefix: str,
        add_edge,
        include_init_as_cand: bool = False,
        include_all_methods: bool = False,
    ) -> list[str]:
        """Add candidate edges for a class's special methods (and all methods if it has an external base or escapes to external code)."""
        has_ext_base = include_all_methods or self._has_external_base_or_meta(cmod, ccls)
        added_targets: list[str] = []
        for mmod, mcls in self._mro(cmod, ccls):
            cls_obj = self.index.modules[mmod].classes.get(mcls)
            if not cls_obj:
                continue
            for mname, mnid in cls_obj.methods.items():
                is_special = _is_special_method(mname)
                if not is_special and not has_ext_base:
                    continue
                if not include_init_as_cand and mname in {"__init__", "__new__"}:
                    continue
                kind_tag = "special" if is_special else ("extarg" if include_all_methods else "extbase")
                why = (
                    f"{reason_prefix}: special method {mname}"
                    if is_special
                    else f"{reason_prefix}: method {mname}"
                )
                add_edge(
                    CallGraphEdge(
                        edge_id=f"{site_id}:{kind_tag}->{mnid}",
                        caller=caller_nid,
                        target=mnid,
                        kind=EdgeKind.CANDIDATE,
                        lineno=lineno,
                        col_offset=col,
                        call_expr=call_expr,
                        reason=why,
                        call_site_id=site_id,
                    )
                )
                if mnid not in added_targets:
                    added_targets.append(mnid)

        for dmod, dcls in self._class_body_descriptors(cmod, ccls):
            for dattr in ("__set_name__", "__get__", "__set__", "__delete__"):
                dnid = self._find_method_in_mro(dmod, dcls, dattr)
                if dnid:
                    add_edge(
                        CallGraphEdge(
                            edge_id=f"{site_id}:desc->{dnid}",
                            caller=caller_nid,
                            target=dnid,
                            kind=EdgeKind.CANDIDATE,
                            lineno=lineno,
                            col_offset=col,
                            call_expr=call_expr,
                            reason=f"{reason_prefix}: descriptor {dattr}",
                            call_site_id=site_id,
                        )
                    )
                    if dnid not in added_targets:
                        added_targets.append(dnid)
        return added_targets

    def _local_instance_class(
        self, caller: FunctionInfo, var_name: str
    ) -> Optional[tuple[str, str]]:
        """Return unambiguous `(mod, class_name)` if `var_name` is only assigned `Cls()`."""
        prov = self._fn_provenance.get(caller.node_id)
        if not prov or var_name not in prov.assigns:
            return None
        classes: set[tuple[str, str]] = set()
        for rhs in prov.assigns[var_name]:
            if not isinstance(rhs, ast.Call):
                return None
            cname = _dotted_name(rhs.func)
            if not cname:
                return None
            resolved = _resolve_class_ref(self.index, caller.module, cname)
            if not resolved:
                return None
            classes.add(resolved)
        return next(iter(classes)) if len(classes) == 1 else None

    def _collect_internal_func_refs(self) -> list[str]:
        refs: set[str] = set()
        for mod_name, mod in self.index.modules.items():
            for sym in mod.func_refs | mod.container_refs:
                nid = self._resolve_symbol_to_node(mod_name, sym)
                if nid:
                    refs.add(nid)
                # If an instance of a callable class escapes, include its __call__
                cls_ref = _resolve_class_ref(self.index, mod_name, sym)
                if cls_ref:
                    call_nid = self._find_method_in_mro(cls_ref[0], cls_ref[1], "__call__")
                    if call_nid:
                        refs.add(call_nid)
            for aw in mod.attr_writes:
                targets, _ = self._attr_write_targets([aw])
                refs.update(targets)
        return sorted(refs)

    def _resolve_static_target(
        self, call: ast.Call, caller: FunctionInfo
    ) -> tuple[Optional[str], Optional[str]]:
        """Return `(definite_internal_node_id, external_module)` when statically certain."""
        func = call.func
        minfo = self.index.modules[caller.module]

        # Direct constructor chain: S().go(...)
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Call)
            and isinstance(func.value.func, (ast.Name, ast.Attribute))
        ):
            cname = _dotted_name(func.value.func)
            if cname:
                resolved = _resolve_class_ref(self.index, caller.module, cname)
                if resolved:
                    nid = self._find_method_in_mro(resolved[0], resolved[1], func.attr)
                    has_attr_write = bool(
                        self._self_attr_writes.get((resolved[0], resolved[1], func.attr))
                        or self._cls_attr_writes.get((resolved[0], resolved[1], func.attr))
                    )
                    if nid and not has_attr_write:
                        return nid, None

        if isinstance(func, ast.Name):
            if func.id in _UNBOUNDED_BUILTINS | _GETATTR_NAMES | {"__import__"}:
                return None, None
            nid = self.index.defs_by_local.get((caller.module, func.id))
            if nid:
                return nid, None
            if func.id in minfo.imports:
                kind, target = minfo.imports[func.id]
                if kind == "symbol":
                    resolved_int = self._resolve_symbol_to_node(caller.module, func.id)
                    if resolved_int:
                        return resolved_int, None
                    ext = _resolve_external_target(
                        self.index, caller.module, func.id, mod_attr_writes=self._mod_attr_writes
                    )
                    if ext:
                        return None, ext[0]
            # External star-import re-exports (`from compat import *; yaml.load(x)`)
            # Internal `from mod import *` calls stay CANDIDATE edges unless Jedi resolves them.
            if func.id not in minfo.aliases:
                ext_star = _resolve_external_target(
                    self.index, caller.module, func.id, mod_attr_writes=self._mod_attr_writes
                )
                if ext_star:
                    return None, ext_star[0]

            # Unambiguous local constructor instance called (`c = MyCallable(); c()`).
            inst_cls = self._local_instance_class(caller, func.id)
            if inst_cls:
                call_nid = self._find_method_in_mro(inst_cls[0], inst_cls[1], "__call__")
                if call_nid:
                    return call_nid, None
            if (
                self._jedi
                and not self._check_timeout()
                and not minfo.aliases.get(func.id)
                and func.id not in _SAFE_CALL_BUILTINS
                and (func.id in self.index.repo_short_names or minfo.star_imports)
            ):
                jnid = self._jedi.resolve(
                    caller.file, func.lineno, func.col_offset, expected_name=func.id
                )
                if jnid:
                    return jnid, None
            return None, None

        if isinstance(func, ast.Attribute):
            attr = func.attr
            # Direct external target via re-export / star-import / sys.modules['yaml'].load()
            is_sm, sm_key, sm_self, sm_dyn = _sys_modules_call_or_attr_key(func.value, minfo)
            if is_sm:
                if sm_dyn:
                    return None, None
                sm_int = _resolve_sys_modules_name(sm_key, sm_self, caller.module, self.index)
                if sm_int:
                    inid = self._resolve_symbol_to_node(sm_int, attr)
                    if inid and (sm_int, attr) not in self._mod_attr_writes:
                        return inid, None
                elif sm_key:
                    return None, sm_key.split(".")[0]

            if isinstance(func.value, ast.Name):
                base_name = func.value.id
                target_mod = _resolve_internal_module_alias(self.index, caller.module, base_name)
                if target_mod:
                    inid = self._resolve_symbol_to_node(target_mod, attr)
                    if inid and (target_mod, attr) not in self._mod_attr_writes:
                        return inid, None
                    return None, None

                dotted = f"{base_name}.{attr}"
                ext = _resolve_external_target(
                    self.index, caller.module, dotted, mod_attr_writes=self._mod_attr_writes
                )
                if ext:
                    return None, ext[0]

                # self.method() / cls.method() via inheritance MRO
                if base_name in {"self", "cls"} and caller.class_name:
                    has_attr_write = bool(
                        self._self_attr_writes.get((caller.module, caller.class_name, attr))
                        or self._attr_writes_by_name.get(attr)
                    )
                    target_nid = self._find_method_in_mro(caller.module, caller.class_name, attr)
                    if target_nid and not has_attr_write:
                        return target_nid, None

                # Unambiguous local constructor instance (`p = P(); p.parse(x)`)
                inst_cls = self._local_instance_class(caller, base_name)
                if inst_cls:
                    has_attr_write = bool(
                        self._self_attr_writes.get((inst_cls[0], inst_cls[1], attr))
                        or self._attr_writes_by_name.get(attr)
                    )
                    mnid = self._find_method_in_mro(inst_cls[0], inst_cls[1], attr)
                    if mnid and not has_attr_write:
                        return mnid, None

                if (
                    base_name not in minfo.imports
                    and base_name not in {"self", "cls"}
                    and not self._attr_writes_by_name.get(attr)
                    and attr in self.index.repo_short_names
                    and attr not in _STDLIB_VALUE_METHODS
                    and not self._is_primitive_or_external_var(caller, base_name)
                    and self._jedi
                    and not self._check_timeout()
                    and func.end_lineno is not None
                    and func.end_col_offset is not None
                ):
                    attr_col = max(0, func.end_col_offset - len(attr))
                    jnid = self._jedi.resolve(
                        caller.file, func.end_lineno, attr_col, expected_name=attr
                    )
                    if jnid:
                        return jnid, None

        return None, None

    def _is_primitive_or_external_var(self, caller: FunctionInfo, var_name: str) -> bool:
        prov = self._fn_provenance.get(caller.node_id)
        if not prov or var_name not in prov.assigns:
            return False
        minfo = self.index.modules[caller.module]
        rhss = prov.assigns[var_name]
        for rhs in rhss:
            if isinstance(rhs, (ast.Constant, ast.List, ast.Dict, ast.Set, ast.Tuple, ast.ListComp, ast.DictComp, ast.SetComp)):
                continue
            if isinstance(rhs, ast.Call):
                if self._is_import_module_call(rhs):
                    return False
                if isinstance(rhs.func, ast.Name) and rhs.func.id in _GETATTR_NAMES:
                    return False
                cname = _dotted_name(rhs.func)
                if cname and cname in _PRIMITIVE_BUILTIN_CALLS:
                    continue
                if cname and _resolve_external_target(self.index, caller.module, cname, mod_attr_writes=self._mod_attr_writes) is not None:
                    continue
            return False
        return True

    def _collect_param_arg_flow(self) -> dict[tuple[str, str], set[str]]:
        """Map `(callee_nid, param_name)` -> candidate target node_ids passed at calls."""
        flow: dict[tuple[str, str], set[str]] = {}
        for caller_nid, calls in self.index.raw_calls.items():
            caller_fn = self.index.functions[caller_nid]
            for call in calls:
                target_nid, _ = self._resolve_static_target(call, caller_fn)
                if not target_nid or target_nid not in self.index.functions:
                    continue
                target_fn = self.index.functions[target_nid]
                if not target_fn.signature:
                    continue
                params = list(target_fn.signature.param_names)
                if target_fn.is_method and not target_fn.is_staticmethod and params:
                    params = params[1:]  # skip self/cls
                for idx, arg in enumerate(call.args):
                    if idx < len(params):
                        self._record_arg_targets(
                            caller_fn.module, arg, flow.setdefault((target_nid, params[idx]), set())
                        )
                for kw in call.keywords:
                    if kw.arg and kw.arg in params:
                        self._record_arg_targets(
                            caller_fn.module,
                            kw.value,
                            flow.setdefault((target_nid, kw.arg), set()),
                        )
        return flow

    def _record_arg_targets(self, mod_name: str, expr: ast.AST, dest: set[str]) -> None:
        for sym in _expr_symbols(expr):
            nid = self._resolve_symbol_to_node(mod_name, sym)
            if nid:
                dest.add(nid)

    def _table_targets(self, mod_name: str, table_ref: str) -> list[str]:
        """Resolve callable symbols contained in a module- or class-level table."""
        mod = self.index.modules.get(mod_name)
        if not mod:
            return []
        tdef: Optional[TableDef] = mod.tables.get(table_ref)
        target_mod = mod_name
        if tdef is None and table_ref in mod.imports:
            kind, imp = mod.imports[table_ref]
            if kind == "symbol":
                tmod, _, tname = imp.rpartition(".")
                other = self.index.modules.get(tmod)
                if other and tname in other.tables:
                    tdef = other.tables[tname]
                    target_mod = tmod
        elif tdef is None and "." in table_ref:
            head, _, tail = table_ref.partition(".")
            tmod = _resolve_internal_module_alias(self.index, mod_name, head)
            if tmod and tail in self.index.modules[tmod].tables:
                tdef = self.index.modules[tmod].tables[tail]
                target_mod = tmod
        if tdef is None:
            return []
        out: list[str] = []
        for sym in tdef.symbols:
            nid = self._resolve_symbol_to_node(target_mod, sym)
            if nid and nid not in out:
                out.append(nid)
        return out

    def _all_tables_in_scope(self, mod_name: str) -> list[str]:
        mod = self.index.modules.get(mod_name)
        if not mod:
            return []
        out: list[str] = []
        for tname in mod.tables:
            for nid in self._table_targets(mod_name, tname):
                if nid not in out:
                    out.append(nid)
        for _, target in mod.imports.values():
            tmod = target if target in self.index.modules else target.rpartition(".")[0]
            if tmod in self.index.modules:
                for tname in self.index.modules[tmod].tables:
                    for nid in self._table_targets(tmod, tname):
                        if nid not in out:
                            out.append(nid)
        return out

    def _all_module_or_escaped_functions(self) -> list[str]:
        all_top = {n for ns in self._module_top_funcs.values() for n in ns}
        all_meths = {n for ns in self._methods_by_name.values() for n in ns}
        return sorted(all_top | set(self._internal_func_refs) | all_meths)

    def _getattr_candidates(
        self, caller: FunctionInfo, obj_expr: ast.AST, attr_expr: ast.AST | None
    ) -> tuple[list[str], str, bool, set[tuple[str, Optional[str]]]]:
        """Return `(candidate_targets, pattern, bounded, external_dynamic_refs)`."""
        minfo = self.index.modules[caller.module]
        lit_attr = (
            attr_expr.value
            if isinstance(attr_expr, ast.Constant) and isinstance(attr_expr.value, str)
            else None
        )

        # getattr(sys.modules[...], ...) or sys.modules.get(...)
        is_sm, sm_key, sm_self, sm_dyn = _sys_modules_call_or_attr_key(obj_expr, minfo)
        if is_sm:
            if sm_dyn:
                return self._all_module_or_escaped_functions(), "getattr_sys_modules_dynamic", False, set()
            sm_int = _resolve_sys_modules_name(sm_key, sm_self, caller.module, self.index)
            if sm_int:
                cands, ext_mods = self._module_namespace_inventory(sm_int)
                if lit_attr:
                    exact = [n for n in cands if self.index.functions[n].qualname == lit_attr]
                    if exact:
                        cands = exact
                ext_refs = {(m, lit_attr) for m in ext_mods}
                return cands, "getattr_module_namespace", True, ext_refs
            if sm_key:
                return [], "getattr_external_module", True, {(sm_key.split(".")[0], lit_attr)}

        # getattr(imported_or_reexported_internal_mod, ...)
        obj_name = _dotted_name(obj_expr)
        if obj_name:
            target_mod = _resolve_internal_module_alias(self.index, caller.module, obj_name)
            if target_mod:
                cands, ext_mods = self._module_namespace_inventory(target_mod)
                if lit_attr:
                    exact_sym = self._resolve_symbol_to_node(target_mod, lit_attr)
                    if exact_sym and (target_mod, lit_attr) not in self._mod_attr_writes:
                        cands = [exact_sym]
                    elif f"{target_mod}:__getattr__" in self.index.functions and not self._module_defines_static_attr(target_mod, lit_attr):
                        cands = sorted(set([f"{target_mod}:__getattr__", *[n for n in cands if self.index.functions[n].qualname.split(".")[-1] == lit_attr]]))
                ext_refs = {(m, lit_attr) for m in ext_mods}
                return cands, "getattr_module", True, ext_refs

            # Check if obj_expr points to an external module (direct or re-exported)
            ext = _resolve_external_target(
                self.index, caller.module, obj_name, mod_attr_writes=self._mod_attr_writes
            )
            if ext:
                return [], "getattr_external_module", True, {(ext[0], lit_attr)}

        # getattr(importlib.import_module(...), ...)
        if isinstance(obj_expr, ast.Call) and self._is_import_module_call(obj_expr):
            const_mod = self._const_str_arg(obj_expr)
            if const_mod and const_mod in self.index.modules:
                cands, ext_mods = self._module_namespace_inventory(const_mod)
                if lit_attr:
                    exact = self._resolve_symbol_to_node(const_mod, lit_attr)
                    if exact:
                        cands = [exact]
                ext_refs = {(m, lit_attr) for m in ext_mods}
                return cands, "getattr_const_import_module", True, ext_refs
            if const_mod:
                return [], "getattr_external_import_module", True, {(const_mod.split(".")[0], lit_attr)}
            if lit_attr:
                cands = sorted(set(self._funcs_by_name.get(lit_attr, [])))
                return cands, "getattr_import_module_literal", False, set()
            all_top = sorted(n for ns in self._module_top_funcs.values() for n in ns)
            return all_top, "getattr_import_module", False, set()

        # getattr(self, ...)
        if isinstance(obj_expr, ast.Name) and obj_expr.id == "self" and caller.class_name:
            cls = minfo.classes.get(caller.class_name)
            if cls:
                cands = set(cls.methods.values())
                for mmod, mcls in self._mro(caller.module, caller.class_name):
                    mc = self.index.modules[mmod].classes.get(mcls)
                    if mc:
                        cands.update(mc.methods.values())
                for smod, scls in self._subclasses.get((caller.module, caller.class_name), ()):
                    sc = self.index.modules[smod].classes.get(scls)
                    if sc:
                        cands.update(sc.methods.values())
                for (wmod, wcls, _), writes in self._self_attr_writes.items():
                    if (wmod, wcls) == (caller.module, caller.class_name):
                        wtargets, _ = self._attr_write_targets(writes)
                        cands.update(wtargets)
                if lit_attr:
                    narrowed = {
                        n for n in cands if self.index.functions[n].qualname.split(".")[-1] == lit_attr
                    }
                    if narrowed:
                        cands = narrowed
                return sorted(cands), "getattr_self", True, set()

        # Unknown target object -> edges to every escaped or module-level function (+ methods)
        if lit_attr:
            cands = set(self._methods_by_name.get(lit_attr, []) + self._funcs_by_name.get(lit_attr, []))
            wtargets, _ = self._attr_write_targets(self._attr_writes_by_name.get(lit_attr, []))
            cands.update(wtargets)
            return sorted(cands), "getattr_unknown_literal", True, set()
        all_cands = self._all_module_or_escaped_functions()
        return all_cands, "getattr_unknown_target", True, set()

    @staticmethod
    def _is_import_module_call(node: ast.Call) -> bool:
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr == "import_module":
            return True
        if isinstance(f, ast.Name) and f.id in _DYNAMIC_IMPORT_NAMES:
            return True
        return False

    @staticmethod
    def _const_str_arg(node: ast.Call) -> Optional[str]:
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value
        for kw in node.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return kw.value.value
        return None

    def _resolve_container_lookup(
        self, container_expr: ast.AST, caller: FunctionInfo, depth: int, visited_vars: set[str]
    ) -> list[str]:
        minfo = self.index.modules[caller.module]
        cands: list[str] = []
        if isinstance(container_expr, ast.Name):
            cands = self._table_targets(caller.module, container_expr.id)
            if not cands:
                prov = self._fn_provenance.get(caller.node_id)
                if prov and container_expr.id in prov.assigns and container_expr.id not in visited_vars:
                    visited_vars.add(container_expr.id)
                    for rhs in prov.assigns[container_expr.id]:
                        rc, _, _, _ = self._trace_callee_expr(rhs, caller, depth + 1, set(visited_vars))
                        for c in rc:
                            if c not in cands:
                                cands.append(c)
            if not cands and container_expr.id in minfo.tables:
                return list(self._internal_func_refs)
            if not cands and caller.signature and container_expr.id in caller.signature.param_names:
                cands = self._all_tables_in_scope(caller.module) or list(self._internal_func_refs)
        elif isinstance(container_expr, ast.Attribute) and isinstance(container_expr.value, ast.Name):
            mod_or_cls = container_expr.value.id
            cands = self._table_targets(caller.module, f"{mod_or_cls}.{container_expr.attr}")
            if not cands and mod_or_cls in {"self", "cls"} and caller.class_name:
                cands = self._table_targets(caller.module, f"{caller.class_name}.{container_expr.attr}")
        elif isinstance(container_expr, ast.Dict):
            cands, _, _, _ = self._trace_callee_expr(container_expr, caller, depth + 1, visited_vars)
        if not cands:
            cands = self._all_tables_in_scope(caller.module) or list(self._internal_func_refs)
        return cands

    def _trace_callee_expr(
        self,
        expr: ast.AST,
        caller: FunctionInfo,
        depth: int = 0,
        visited_vars: Optional[set[str]] = None,
    ) -> tuple[list[str], str, bool, list[str]]:
        """Return `(candidate_targets, pattern, bounded, reasons)`."""
        if self._check_timeout():
            return [], "timeout", True, ["static analysis timed out"]
        if depth > 6:
            return list(self._internal_func_refs), "depth_limit", True, ["provenance recursion depth exceeded"]
        visited_vars = visited_vars or set()
        minfo = self.index.modules[caller.module]
        prov = self._fn_provenance.get(caller.node_id)

        # eval / exec -> unbounded
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in _UNBOUNDED_BUILTINS
        ):
            return [], "unbounded_eval", False, [f"{expr.func.id}() cannot be resolved statically"]

        # getattr(...)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in _GETATTR_NAMES
            and expr.args
        ):
            attr_arg = expr.args[1] if len(expr.args) >= 2 else None
            cands, pat, bounded, _ = self._getattr_candidates(caller, expr.args[0], attr_arg)
            return cands, pat, bounded, [f"getattr dispatch ({pat})"]

        # importlib.import_module(...) / __import__(...)
        if isinstance(expr, ast.Call) and self._is_import_module_call(expr):
            const_mod = self._const_str_arg(expr)
            if const_mod:
                if const_mod in self.index.modules:
                    return [f"{const_mod}:<module>"], "const_import_module", True, [f"import_module({const_mod!r})"]
                return [], "const_external_import_module", True, [f"external import_module({const_mod!r})"]
            all_top = sorted(n for ns in self._module_top_funcs.values() for n in ns)
            return all_top, "nonconst_import_module", False, ["import_module/__import__ with non-constant argument"]

        # Direct subscript lookup: HANDLERS[k] or sys.modules[...]
        if isinstance(expr, ast.Subscript):
            is_sm, sm_key, sm_self, sm_dyn = _sys_modules_call_or_attr_key(expr, minfo)
            if is_sm:
                if sm_dyn:
                    return self._all_module_or_escaped_functions(), "sys_modules_dynamic", False, ["sys.modules[dynamic] access"]
                sm_int = _resolve_sys_modules_name(sm_key, sm_self, caller.module, self.index)
                if sm_int:
                    cands, _ = self._module_namespace_inventory(sm_int)
                    return cands, "sys_modules_internal", True, [f"sys.modules[{sm_int!r}]"]
                return [], "external_or_builtin_method", True, []
            cands = self._resolve_container_lookup(expr.value, caller, depth, visited_vars)
            return cands, "table_subscript", True, ["subscript dispatch"]

        # TABLE.get(k) or TABLE.get(k, fallback)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "get"
        ):
            is_sm, sm_key, sm_self, sm_dyn = _sys_modules_call_or_attr_key(expr, minfo)
            if is_sm:
                if sm_dyn:
                    return self._all_module_or_escaped_functions(), "sys_modules_dynamic", False, ["sys.modules.get(dynamic)"]
                sm_int = _resolve_sys_modules_name(sm_key, sm_self, caller.module, self.index)
                if sm_int:
                    cands, _ = self._module_namespace_inventory(sm_int)
                    return cands, "sys_modules_internal", True, [f"sys.modules.get({sm_int!r})"]
                return [], "external_or_builtin_method", True, []
            cands = self._resolve_container_lookup(expr.func.value, caller, depth, visited_vars)
            if len(expr.args) >= 2:
                fb_cands, _, _, _ = self._trace_callee_expr(expr.args[1], caller, depth + 1, set(visited_vars))
                for c in fb_cands:
                    if c not in cands:
                        cands.append(c)
            return cands, "table_get", True, ["dict .get() dispatch"]

        # BoolOp (a or b) / IfExp (a if c else b)
        if isinstance(expr, ast.BoolOp):
            cands: list[str] = []
            pats: list[str] = []
            reasons: list[str] = []
            bounded = True
            for val in expr.values:
                vc, vp, vb, vr = self._trace_callee_expr(val, caller, depth + 1, set(visited_vars))
                for c in vc:
                    if c not in cands:
                        cands.append(c)
                pats.append(vp)
                reasons.extend(vr)
                bounded = bounded and vb
            return cands, "+".join(dict.fromkeys(pats)) or "boolop", bounded, reasons

        if isinstance(expr, ast.IfExp):
            bc, bp, bb, br = self._trace_callee_expr(expr.body, caller, depth + 1, set(visited_vars))
            oc, op, ob, orr = self._trace_callee_expr(expr.orelse, caller, depth + 1, set(visited_vars))
            cands = list(dict.fromkeys([*bc, *oc]))
            return cands, f"{bp}+{op}", bb and ob, [*br, *orr]

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            cands = []
            for elt in expr.elts:
                nid = self._resolve_symbol_to_node(caller.module, _node_expr_text(self.index, minfo, elt))
                if nid and nid not in cands:
                    cands.append(nid)
            return cands, "container_literal", True, ["container literal"]

        if isinstance(expr, ast.Dict):
            cands = []
            for v in expr.values:
                if v is None:
                    continue
                for sym in _expr_symbols(v):
                    nid = self._resolve_symbol_to_node(caller.module, sym)
                    if nid and nid not in cands:
                        cands.append(nid)
            return cands, "dict_literal", True, ["dict literal"]

        # Factory call: h = make_handler(...)
        if isinstance(expr, ast.Call):
            factory_nid, _ = self._resolve_static_target(expr, caller)
            if factory_nid and factory_nid in self._fn_provenance:
                factory_fn = self.index.functions[factory_nid]
                cands = []
                bounded = True
                reasons = [f"factory call {factory_nid}"]
                for ret in self._fn_provenance[factory_nid].returns:
                    rc, _, rb, rr = self._trace_callee_expr(ret, factory_fn, depth + 1, set())
                    for c in rc:
                        if c not in cands:
                            cands.append(c)
                    bounded = bounded and rb
                    reasons.extend(rr)
                if cands or not bounded:
                    return cands, "factory_return", bounded, reasons

        # Unresolved obj.name(...)
        if isinstance(expr, ast.Attribute):
            attr = expr.attr
            if attr == "get" and isinstance(expr.value, ast.Name) and expr.value.id in minfo.tables:
                return [], "external_or_builtin_method", True, []
            if isinstance(expr.value, ast.Constant):
                return [], "external_or_builtin_method", True, []
            if isinstance(expr.value, ast.Call):
                cf = expr.value.func
                if isinstance(cf, ast.Name) and cf.id in _PRIMITIVE_BUILTIN_CALLS:
                    return [], "external_or_builtin_method", True, []
                if (
                    isinstance(cf, ast.Attribute)
                    and cf.attr in _STDLIB_VALUE_METHODS
                    and attr in _STDLIB_VALUE_METHODS
                ):
                    return [], "external_or_builtin_method", True, []
            if isinstance(expr.value, ast.Name) and self._is_primitive_or_external_var(caller, expr.value.id):
                return [], "external_or_builtin_method", True, []

            # sys.modules[key].attr()
            is_sm, sm_key, sm_self, sm_dyn = _sys_modules_call_or_attr_key(expr.value, minfo)
            if is_sm:
                if sm_dyn:
                    cands = sorted(set(self._funcs_by_name.get(attr, []) + self._methods_by_name.get(attr, [])))
                    return cands, "sys_modules_dynamic_attr", False, [f"sys.modules[dynamic].{attr}()"]
                sm_int = _resolve_sys_modules_name(sm_key, sm_self, caller.module, self.index)
                if sm_int:
                    cands = []
                    nid = self._resolve_symbol_to_node(sm_int, attr)
                    if nid:
                        cands.append(nid)
                    wtargets, wd = self._attr_write_targets(self._mod_attr_writes.get((sm_int, attr), []))
                    cands.extend(t for t in wtargets if t not in cands)
                    if not self._module_defines_static_attr(sm_int, attr) and f"{sm_int}:__getattr__" in self.index.functions:
                        cands.append(f"{sm_int}:__getattr__")
                    return cands, "sys_modules_internal_attr", not wd, [f"sys.modules[{sm_int!r}].{attr}()"]
                return [], "external_or_builtin_method", True, []

            # import_module(...).attr()
            if isinstance(expr.value, ast.Call) and self._is_import_module_call(expr.value):
                const_mod = self._const_str_arg(expr.value)
                if const_mod and const_mod in self.index.modules:
                    exact = self._resolve_symbol_to_node(const_mod, attr)
                    return ([exact] if exact else []), "const_import_module_attr", True, [f"import_module({const_mod!r}).{attr}()"]
                cands = sorted(set(self._funcs_by_name.get(attr, []) + self._methods_by_name.get(attr, [])))
                return cands, "nonconst_import_module_attr", bool(const_mod), [f"import_module().{attr}()"]

            if isinstance(expr.value, ast.Name) and prov and expr.value.id in prov.assigns:
                for rhs in prov.assigns[expr.value.id]:
                    if isinstance(rhs, ast.Call) and self._is_import_module_call(rhs):
                        const_mod = self._const_str_arg(rhs)
                        if const_mod and const_mod in self.index.modules:
                            exact = self._resolve_symbol_to_node(const_mod, attr)
                            return ([exact] if exact else []), "const_import_module_attr", True, [f"import_module({const_mod!r}).{attr}()"]
                        cands = sorted(set(self._funcs_by_name.get(attr, []) + self._methods_by_name.get(attr, [])))
                        return cands, "nonconst_import_module_attr", bool(const_mod), [f"import_module.{attr}()"]
                    rhs_sm, sm_k, sm_s, sm_d = _sys_modules_call_or_attr_key(rhs, minfo)
                    if rhs_sm:
                        if sm_d:
                            cands = sorted(set(self._funcs_by_name.get(attr, []) + self._methods_by_name.get(attr, [])))
                            return cands, "sys_modules_dynamic_attr", False, [f"sys.modules[dynamic].{attr}()"]
                        sm_int = _resolve_sys_modules_name(sm_k, sm_s, caller.module, self.index)
                        if sm_int:
                            cands = []
                            nid = self._resolve_symbol_to_node(sm_int, attr)
                            if nid:
                                cands.append(nid)
                            return cands, "sys_modules_internal_attr", True, [f"sys.modules[{sm_k!r}].{attr}()"]
                        return [], "external_or_builtin_method", True, []

            # Module attribute monkeypatching / module namespace resolution (`plug.run(x)`)
            base_name = _dotted_name(expr.value)
            if base_name:
                target_mod = _resolve_internal_module_alias(self.index, caller.module, base_name)
                if target_mod:
                    cands: list[str] = []
                    reasons: list[str] = []
                    sym_nid = self._resolve_symbol_to_node(target_mod, attr)
                    if sym_nid:
                        cands.append(sym_nid)
                    writes = self._mod_attr_writes.get((target_mod, attr), [])
                    wtargets, wd = self._attr_write_targets(writes)
                    for wt in wtargets:
                        if wt not in cands:
                            cands.append(wt)
                    if writes:
                        reasons.append(f"module attribute write '{target_mod}.{attr}'")
                    if not self._module_defines_static_attr(target_mod, attr) and f"{target_mod}:__getattr__" in self.index.functions:
                        cands.append(f"{target_mod}:__getattr__")
                        reasons.append(f"module {target_mod}.__getattr__")
                    if cands or wd:
                        return (
                            cands if not wd else sorted(set(cands) | set(self._internal_func_refs)),
                            "module_attr_write" if writes else "module_attr",
                            not wd,
                            reasons or [f"{target_mod}.{attr}"],
                        )

            # A().attr() where A is a closed internal class with no attr writes, no ext base, no subclasses,
            # no __getattr__/__getattribute__, and no such method in MRO: do not jump to unrelated classes.
            if (
                isinstance(expr.value, ast.Call)
                and isinstance(expr.value.func, (ast.Name, ast.Attribute))
                and not self._attr_writes_by_name.get(attr)
            ):
                cname = _dotted_name(expr.value.func)
                if cname:
                    resolved = _resolve_class_ref(self.index, caller.module, cname)
                    if (
                        resolved
                        and not self._has_external_base_or_meta(resolved[0], resolved[1])
                        and not self._subclasses.get(resolved)
                        and not self._find_method_in_mro(resolved[0], resolved[1], attr)
                        and not self._find_method_in_mro(resolved[0], resolved[1], "__getattr__")
                        and not self._find_method_in_mro(resolved[0], resolved[1], "__getattribute__")
                        and not self._class_body_descriptors(resolved[0], resolved[1])
                    ):
                        return [], "closed_class_missing_attr", True, []

            # self.<attr>(...) or obj.<attr>(...): check methods + functions + attr_writes (`self.fn = parse`)
            cands_set: set[str] = set(
                self._methods_by_name.get(attr, []) + self._funcs_by_name.get(attr, [])
            )
            reasons = []
            has_param_attr = False

            if isinstance(expr.value, ast.Name) and expr.value.id in {"self", "cls"} and caller.class_name:
                for mmod, mcls in self._mro(caller.module, caller.class_name):
                    stargets, dyn = self._attr_write_targets(
                        self._self_attr_writes.get((mmod, mcls, attr), [])
                    )
                    cands_set.update(stargets)
                    has_param_attr = has_param_attr or dyn
                for smod, scls in self._subclasses.get((caller.module, caller.class_name), ()):
                    stargets, dyn = self._attr_write_targets(
                        self._self_attr_writes.get((smod, scls, attr), [])
                    )
                    cands_set.update(stargets)
                    has_param_attr = has_param_attr or dyn

            # Repo-wide attribute writes matching `.attr` (`s.fn = parse`, `plug.run = parse`)
            global_writes = self._attr_writes_by_name.get(attr, [])
            wtargets, dyn = self._attr_write_targets(global_writes)
            cands_set.update(wtargets)
            has_param_attr = has_param_attr or dyn

            if has_param_attr:
                cands_set.update(self._internal_func_refs)
            if global_writes or (isinstance(expr.value, ast.Name) and expr.value.id in {"self", "cls"} and cands_set):
                reasons.append(f"attribute callable '.{attr}()'")
            if cands_set:
                if not reasons:
                    reasons.append(f"unresolved obj.{attr}() -> all '{attr}' in repo")
                return sorted(cands_set), "attr_callable" if global_writes else "method_dispatch", True, reasons
            return [], "external_or_builtin_method", True, []

        # Plain identifier fn(...)
        if isinstance(expr, ast.Name):
            v = expr.id
            if v in {"None", "True", "False"}:
                return [], "constant", True, []

            # Star imports (internal candidate targets)
            star_cands = []
            for smod in minfo.star_imports:
                if smod in self.index.modules:
                    snid = self._resolve_symbol_to_node(smod, v)
                    if snid and snid not in star_cands:
                        star_cands.append(snid)
            if star_cands:
                return star_cands, "star_import", True, [f"star import {v}()"]

            # Simple module-level alias: fn = other_fn (internal or external)
            if v in minfo.aliases:
                alias_cands = []
                for rhs in minfo.aliases[v]:
                    nid = self._resolve_symbol_to_node(caller.module, rhs)
                    if nid and nid not in alias_cands:
                        alias_cands.append(nid)
                if alias_cands:
                    return alias_cands, "simple_alias", True, [f"simple alias '{v}'"]
                if _resolve_external_target(
                    self.index, caller.module, v, mod_attr_writes=self._mod_attr_writes
                ) is not None:
                    return [], "external_unknown_import", True, []

            direct_nid = self._resolve_symbol_to_node(caller.module, v)
            if direct_nid:
                return [direct_nid], "direct_symbol", True, [f"symbol {v}"]

            # Local assignment provenance inside caller
            if prov and v in prov.assigns and v not in visited_vars:
                visited_vars.add(v)
                cands: list[str] = []
                pats: list[str] = []
                reasons: list[str] = []
                bounded = True
                for rhs in prov.assigns[v]:
                    rc, rp, rb, rr = self._trace_callee_expr(rhs, caller, depth + 1, set(visited_vars))
                    for c in rc:
                        if c not in cands:
                            cands.append(c)
                    pats.append(rp)
                    reasons.extend(rr)
                    bounded = bounded and rb
                if cands or not bounded:
                    return cands, "+".join(dict.fromkeys(pats)) or "var_dispatch", bounded, reasons

            if v in _SAFE_CALL_BUILTINS:
                return [], "safe_builtin", True, []

            # Parameter callback OR any other unresolved plain call `fn(...)`
            escaped: set[str] = set(self._internal_func_refs)
            if caller.signature and v in caller.signature.param_names:
                escaped.update(self._param_arg_flow.get((caller.node_id, v), set()))
            if escaped:
                return sorted(escaped), "escaped_callable", True, [f"unresolved plain call '{v}()' -> escaped functions"]
            if v in minfo.imports:
                return [], "external_unknown_import", True, []
            return [], "unresolved_plain_call", True, [f"unresolved callable '{v}()'"]

        # Complex unknown call expressions (e.g., subscript(), call()(), lambda):
        # never force global unresolved; link only to candidate targets they could reach.
        if isinstance(expr, ast.Lambda):
            cands: list[str] = []
            for sym in _expr_symbols(expr.body):
                nid = self._resolve_symbol_to_node(caller.module, sym)
                if nid and nid not in cands:
                    cands.append(nid)
            if not cands:
                cands = self._all_module_or_escaped_functions()
            return cands, "lambda_expr", True, ["inline lambda call"]

        if isinstance(expr, ast.Call):
            fcands, fpat, fbounded, freasons = self._trace_callee_expr(
                expr.func, caller, depth + 1, set(visited_vars)
            )
            if (
                fpat not in {"escaped_callable", "dynamic_expr", "dynamic_call_expr"}
                and 0 < len(fcands) <= 5
            ):
                ret_cands: list[str] = []
                ret_reasons = list(freasons)
                ret_bounded = fbounded
                for fnid in fcands:
                    if fnid == caller.node_id:
                        continue
                    ret_fn = self.index.functions.get(fnid)
                    prov_fn = self._fn_provenance.get(fnid)
                    if ret_fn and prov_fn:
                        for ret in prov_fn.returns:
                            rc, _, rb, rr = self._trace_callee_expr(
                                ret, ret_fn, depth + 1, set()
                            )
                            for c in rc:
                                if c not in ret_cands:
                                    ret_cands.append(c)
                            ret_bounded = ret_bounded and rb
                            ret_reasons.extend(rr)
                if ret_cands or not ret_bounded:
                    return ret_cands, f"call_return+{fpat}", ret_bounded, ret_reasons
            return sorted(self._internal_func_refs), "dynamic_call_expr", True, ["indirect call expression"]

        return sorted(self._internal_func_refs), "dynamic_expr", True, ["indirect dynamic call expression"]

    def _emit_callback_arg_edges(
        self,
        call: ast.Call,
        caller: FunctionInfo,
        site_id: str,
        lineno: int,
        col: int,
        call_expr: str,
        static_internal_nid: Optional[str],
        add_edge,
        unresolved_sites: list[UnresolvedCallSite],
    ) -> None:
        """Emit candidate edges when internal functions are passed as arguments (e.g. map(fn, xs))."""
        callee_name = _dotted_name(call.func) or "<expr>"
        if isinstance(call.func, ast.Name) and call.func.id in _INTROSPECTION_BUILTINS:
            return
        if callee_name.endswith(".route") or callee_name.endswith(".command"):
            return

        def _direct_arg_syms(expr: ast.AST) -> list[str]:
            if isinstance(expr, (ast.Name, ast.Attribute)):
                d = _dotted_name(expr)
                return [d] if d else []
            if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                out: list[str] = []
                for elt in expr.elts:
                    out.extend(_direct_arg_syms(elt))
                return out
            if isinstance(expr, ast.Dict):
                out = []
                for val in expr.values:
                    if val is not None:
                        out.extend(_direct_arg_syms(val))
                return out
            if isinstance(expr, ast.IfExp):
                return _direct_arg_syms(expr.body) + _direct_arg_syms(expr.orelse)
            return []

        passed_targets: list[str] = []
        for arg in call.args:
            for sym in _direct_arg_syms(arg):
                nid = self._resolve_symbol_to_node(caller.module, sym)
                if nid and nid not in passed_targets:
                    passed_targets.append(nid)
        for kw in call.keywords:
            for sym in _direct_arg_syms(kw.value):
                nid = self._resolve_symbol_to_node(caller.module, sym)
                if nid and nid not in passed_targets:
                    passed_targets.append(nid)

        if not passed_targets:
            return

        # If `base.reg(handler)` is called on an internal function (e.g. `f.register(impl)`),
        # treat `base -> handler` as a candidate call edge.
        if isinstance(call.func, ast.Attribute) and static_internal_nid is None:
            base_sym = _dotted_name(call.func.value)
            if base_sym:
                reg_owner = self._resolve_symbol_to_node(caller.module, base_sym)
                if not reg_owner and caller.class_name:
                    reg_owner = self._resolve_symbol_to_node(
                        caller.module, f"{caller.class_name}.{base_sym}"
                    )
                if reg_owner and reg_owner in self.index.functions:
                    for tgt in passed_targets:
                        add_edge(
                            CallGraphEdge(
                                edge_id=f"{site_id}:reg:{reg_owner}->{tgt}",
                                caller=reg_owner,
                                target=tgt,
                                kind=EdgeKind.CANDIDATE,
                                lineno=lineno,
                                col_offset=col,
                                call_expr=call_expr,
                                reason=f"registered callback passed to {callee_name}()",
                                call_site_id=site_id,
                            )
                        )

        if static_internal_nid is not None:
            return

        for tgt in passed_targets:
            add_edge(
                CallGraphEdge(
                    edge_id=f"{site_id}:arg->{tgt}",
                    caller=caller.node_id,
                    target=tgt,
                    kind=EdgeKind.CANDIDATE,
                    lineno=lineno,
                    col_offset=col,
                    call_expr=call_expr,
                    reason=f"callback argument passed to {callee_name}()",
                    call_site_id=site_id,
                )
            )
        unresolved_sites.append(
            UnresolvedCallSite(
                call_site_id=f"{site_id}:arg",
                caller=caller.node_id,
                lineno=lineno,
                col_offset=col,
                call_expr=call_expr,
                pattern="callback_arg",
                reason=f"callback argument passed to {callee_name}()",
                bounded=True,
                candidate_targets=passed_targets,
            )
        )

    def _passed_repo_object_classes(
        self, call: ast.Call, caller: FunctionInfo
    ) -> list[tuple[str, str]]:
        """Resolve repo classes whose instances/objects are passed as arguments to `call`."""
        classes: list[tuple[str, str]] = []
        prov = self._fn_provenance.get(caller.node_id)

        def _add_cls(cls_ref: Optional[tuple[str, str]]) -> None:
            if cls_ref and cls_ref not in classes:
                classes.append(cls_ref)

        def _scan_expr(expr: ast.AST, depth: int = 0) -> None:
            if depth > 4:
                return
            if isinstance(expr, ast.Call):
                if isinstance(expr.func, (ast.Name, ast.Attribute)):
                    cname = _dotted_name(expr.func)
                    if cname:
                        _add_cls(_resolve_class_ref(self.index, caller.module, cname))
                return
            if isinstance(expr, ast.Name):
                _add_cls(_resolve_class_ref(self.index, caller.module, expr.id))
                inst = self._local_instance_class(caller, expr.id)
                if inst:
                    _add_cls(inst)
                if prov and expr.id in prov.assigns:
                    for rhs in prov.assigns[expr.id]:
                        if isinstance(rhs, ast.Call) and isinstance(rhs.func, (ast.Name, ast.Attribute)):
                            cname = _dotted_name(rhs.func)
                            if cname:
                                _add_cls(_resolve_class_ref(self.index, caller.module, cname))
                cmod = self.index.modules.get(caller.module)
                tbl = cmod.tables.get(expr.id) if cmod else None
                if tbl and "(" in tbl.source:
                    for sym in tbl.symbols:
                        _add_cls(_resolve_class_ref(self.index, caller.module, sym))
                return
            if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                for elt in expr.elts:
                    _scan_expr(elt, depth + 1)
            elif isinstance(expr, ast.Dict):
                for val in expr.values:
                    if val is not None:
                        _scan_expr(val, depth + 1)
            elif isinstance(expr, ast.IfExp):
                _scan_expr(expr.body, depth + 1)
                _scan_expr(expr.orelse, depth + 1)

        for arg in call.args:
            _scan_expr(arg)
        for kw in call.keywords:
            _scan_expr(kw.value)
        return classes

    def _emit_external_obj_arg_edges(
        self,
        call: ast.Call,
        caller: FunctionInfo,
        site_id: str,
        lineno: int,
        col: int,
        call_expr: str,
        add_edge,
        unresolved_sites: list[UnresolvedCallSite],
    ) -> None:
        """When a repo object is passed to an external function, any of its methods may be called."""
        if isinstance(call.func, ast.Name) and (
            call.func.id in _INTROSPECTION_BUILTINS | _PRIMITIVE_BUILTIN_CALLS
        ):
            return
        passed_classes = self._passed_repo_object_classes(call, caller)
        if not passed_classes:
            return
        callee_name = _dotted_name(call.func) or "<expr>"
        all_targets: list[str] = []
        for cmod, ccls in passed_classes:
            added = self._emit_class_implicit_edges(
                caller.node_id,
                cmod,
                ccls,
                site_id=f"{site_id}:extobj:{ccls}",
                lineno=lineno,
                col=col,
                call_expr=call_expr,
                reason_prefix=f"repo object {ccls} passed to external {callee_name}()",
                add_edge=add_edge,
                include_init_as_cand=False,
                include_all_methods=True,
            )
            for t in added:
                if t not in all_targets:
                    all_targets.append(t)
        if all_targets:
            unresolved_sites.append(
                UnresolvedCallSite(
                    call_site_id=f"{site_id}:extobj",
                    caller=caller.node_id,
                    lineno=lineno,
                    col_offset=col,
                    call_expr=call_expr,
                    pattern="external_obj_arg",
                    reason=f"repo object passed to external {callee_name}()",
                    bounded=True,
                    candidate_targets=all_targets,
                )
            )

    def build(
        self, entry_nodes: set[str], findings: Optional[Iterable[Finding]] = None
    ) -> OverApproxGraph:
        definite_edges: list[CallGraphEdge] = []
        candidate_edges: list[CallGraphEdge] = []
        unresolved_sites: list[UnresolvedCallSite] = []
        external_dynamic_nodes: dict[str, set[tuple[str, Optional[str]]]] = {}
        constant_ext_imports: dict[str, set[str]] = {}
        seen_edge_ids: set[str] = set()

        def _add_edge(edge: CallGraphEdge) -> None:
            if edge.edge_id not in seen_edge_ids:
                seen_edge_ids.add(edge.edge_id)
                if edge.kind is EdgeKind.DEFINITE:
                    definite_edges.append(edge)
                else:
                    candidate_edges.append(edge)

        # 1. Definite module import edges (`caller_nid -> target_mod:<module>`)
        for mod_name, mod in self.index.modules.items():
            for caller_nid, target_mod in mod.import_edges:
                for anc in _module_ancestors(target_mod):
                    target_mod_nid = f"{anc}:<module>"
                    if target_mod_nid in self.index.functions and target_mod_nid != caller_nid:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{caller_nid}@import->{target_mod_nid}",
                                caller=caller_nid,
                                target=target_mod_nid,
                                kind=EdgeKind.DEFINITE,
                                lineno=1,
                                col_offset=0,
                                call_expr=f"import {target_mod}",
                                reason="module import initialization",
                                call_site_id=f"{caller_nid}@import",
                            )
                        )
            # `from plug import missing_sym` when plug defines module-level `__getattr__`
            for caller_nid, target_mod, imp_sym, lineno in mod.import_from_sites:
                if (
                    target_mod in self.index.modules
                    and f"{target_mod}:__getattr__" in self.index.functions
                    and not self._module_defines_static_attr(target_mod, imp_sym)
                ):
                    _add_edge(
                        CallGraphEdge(
                            edge_id=f"{caller_nid}@from:{lineno}->{target_mod}:__getattr__",
                            caller=caller_nid,
                            target=f"{target_mod}:__getattr__",
                            kind=EdgeKind.CANDIDATE,
                            lineno=lineno,
                            col_offset=0,
                            call_expr=f"from {target_mod} import {imp_sym}",
                            reason=f"from-import '{imp_sym}' triggers {target_mod}.__getattr__",
                            call_site_id=f"{caller_nid}@from:{lineno}",
                        )
                    )

        # 2. Class creation hooks (`__init_subclass__`, metaclasses, base subclassing, class-body descriptors `__set_name__`)
        for mod_name, mod in self.index.modules.items():
            for scope_nid, cls_qual in mod.class_creations:
                cls_info = mod.classes.get(cls_qual)
                if not cls_info:
                    continue
                for dmod, dcls in self._class_body_descriptors(mod_name, cls_qual):
                    snid = self._find_method_in_mro(dmod, dcls, "__set_name__")
                    if snid:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{scope_nid}@set_name:{cls_qual}->{snid}",
                                caller=scope_nid,
                                target=snid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=cls_info.lineno,
                                col_offset=0,
                                call_expr=f"class {cls_qual}",
                                reason=f"class body descriptor __set_name__ on {cls_qual}",
                                call_site_id=f"{scope_nid}@set_name:{cls_info.lineno}",
                            )
                        )
                for base in cls_info.bases:
                    if base in _SAFE_OBJECT_BASES:
                        continue
                    resolved_base = _resolve_class_ref(self.index, mod_name, base)
                    if not resolved_base:
                        continue
                    hook_nid = self._find_method_in_mro(
                        resolved_base[0], resolved_base[1], "__init_subclass__"
                    )
                    if hook_nid:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{scope_nid}@subclass:{cls_qual}->{hook_nid}",
                                caller=scope_nid,
                                target=hook_nid,
                                kind=EdgeKind.DEFINITE,
                                lineno=cls_info.lineno,
                                col_offset=0,
                                call_expr=f"class {cls_qual}({base})",
                                reason="__init_subclass__ invoked at subclass definition",
                                call_site_id=f"{scope_nid}@subclass:{cls_info.lineno}",
                            )
                        )
                    self._emit_class_implicit_edges(
                        scope_nid,
                        resolved_base[0],
                        resolved_base[1],
                        site_id=f"{scope_nid}@sub_base:{cls_qual}:{resolved_base[1]}",
                        lineno=cls_info.lineno,
                        col=0,
                        call_expr=f"class {cls_qual}({base})",
                        reason_prefix=f"subclassed {resolved_base[1]}",
                        add_edge=_add_edge,
                        include_init_as_cand=False,
                    )
                if cls_info.metaclass:
                    meta_ref = _resolve_class_ref(self.index, mod_name, cls_info.metaclass)
                    if meta_ref:
                        for mattr in ("__new__", "__init__", "__call__"):
                            mnid = self._find_method_in_mro(meta_ref[0], meta_ref[1], mattr)
                            if mnid:
                                _add_edge(
                                    CallGraphEdge(
                                        edge_id=f"{scope_nid}@meta:{cls_qual}->{mnid}",
                                        caller=scope_nid,
                                        target=mnid,
                                        kind=EdgeKind.CANDIDATE,
                                        lineno=cls_info.lineno,
                                        col_offset=0,
                                        call_expr=f"class {cls_qual}(metaclass={cls_info.metaclass})",
                                        reason=f"metaclass {mattr} invoked at class definition",
                                        call_site_id=f"{scope_nid}@meta:{cls_info.lineno}",
                                    )
                                )

        # 3. Decorator execution & registration edges (`@dec`, `@f.register`, `@registry.add`, etc.)
        for mod_name, dec_list in self.index.decorator_calls.items():
            mod_nid = f"{mod_name}:<module>"
            for decorated_nid, dec_expr in dec_list:
                dec_target_expr = dec_expr.func if isinstance(dec_expr, ast.Call) else dec_expr
                dec_sym = _dotted_name(dec_target_expr)
                if not dec_sym:
                    continue
                lineno = getattr(dec_expr, "lineno", 1)

                # Registered-via-decorator pattern: `@f.register` / `@f.register(...)` / `@obj.hook(...)`
                if isinstance(dec_target_expr, ast.Attribute):
                    base_sym = _dotted_name(dec_target_expr.value)
                    if base_sym:
                        decorated_fn = self.index.functions.get(decorated_nid)
                        reg_owner = None
                        if decorated_fn and decorated_fn.class_name:
                            reg_owner = self._resolve_symbol_to_node(
                                mod_name, f"{decorated_fn.class_name}.{base_sym}"
                            )
                        if not reg_owner:
                            reg_owner = self._resolve_symbol_to_node(mod_name, base_sym)
                        if reg_owner and reg_owner in self.index.functions and reg_owner != decorated_nid:
                            _add_edge(
                                CallGraphEdge(
                                    edge_id=f"{reg_owner}@reg:{lineno}->{decorated_nid}",
                                    caller=reg_owner,
                                    target=decorated_nid,
                                    kind=EdgeKind.CANDIDATE,
                                    lineno=lineno,
                                    col_offset=0,
                                    call_expr=f"@{dec_sym}",
                                    reason=f"decorator @{dec_sym} registers {decorated_nid}",
                                    call_site_id=f"{reg_owner}@reg:{lineno}",
                                )
                            )
                        cls_owner = _resolve_class_ref(self.index, mod_name, base_sym)
                        if cls_owner:
                            call_nid = self._find_method_in_mro(cls_owner[0], cls_owner[1], "__call__")
                            if call_nid:
                                _add_edge(
                                    CallGraphEdge(
                                        edge_id=f"{call_nid}@reg:{lineno}->{decorated_nid}",
                                        caller=call_nid,
                                        target=decorated_nid,
                                        kind=EdgeKind.CANDIDATE,
                                        lineno=lineno,
                                        col_offset=0,
                                        call_expr=f"@{dec_sym}",
                                        reason=f"decorator @{dec_sym} registers {decorated_nid}",
                                        call_site_id=f"{call_nid}@reg:{lineno}",
                                    )
                                )

                dec_nid = self._resolve_symbol_to_node(mod_name, dec_sym)
                if not dec_nid:
                    continue
                _add_edge(
                    CallGraphEdge(
                        edge_id=f"{mod_nid}@dec:{lineno}->{dec_nid}",
                        caller=mod_nid,
                        target=dec_nid,
                        kind=EdgeKind.DEFINITE,
                        lineno=lineno,
                        col_offset=0,
                        call_expr=f"@{dec_sym}",
                        reason="decorator applied at module definition",
                        call_site_id=f"{mod_nid}@dec:{lineno}",
                    )
                )
                _add_edge(
                    CallGraphEdge(
                        edge_id=f"{dec_nid}@wraps->{decorated_nid}",
                        caller=dec_nid,
                        target=decorated_nid,
                        kind=EdgeKind.CANDIDATE,
                        lineno=lineno,
                        col_offset=0,
                        call_expr=f"@{dec_sym}",
                        reason=f"decorator {dec_sym} wraps {decorated_nid}",
                        call_site_id=f"{dec_nid}@wraps",
                    )
                )
                dec_prefix = f"{dec_nid}."
                for nested_nid in self.index.functions:
                    if nested_nid.startswith(dec_prefix):
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{dec_nid}@nested->{nested_nid}",
                                caller=dec_nid,
                                target=nested_nid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=lineno,
                                col_offset=0,
                                call_expr=f"@{dec_sym}",
                                reason="decorator nested wrapper",
                                call_site_id=f"{dec_nid}@nested",
                            )
                        )
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{nested_nid}@wraps->{decorated_nid}",
                                caller=nested_nid,
                                target=decorated_nid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=lineno,
                                col_offset=0,
                                call_expr=f"@{dec_sym}",
                                reason=f"decorator wrapper calls {decorated_nid}",
                                call_site_id=f"{nested_nid}@wraps",
                            )
                        )

        # 4. Implicit context managers (`with` / `async with`), module `__getattr__` reads,
        #    `@property` attribute reads, and `sys.modules` accesses.
        for mod_name, mod in self.index.modules.items():
            for ws in mod.with_sites:
                enter_attr = "__aenter__" if ws.is_async else "__enter__"
                exit_attr = "__aexit__" if ws.is_async else "__exit__"
                resolved_cls = None
                if ws.expr_dotted:
                    resolved_cls = _resolve_class_ref(self.index, mod_name, ws.expr_dotted)
                    if resolved_cls is None and ws.node_id in self.index.functions:
                        resolved_cls = self._local_instance_class(
                            self.index.functions[ws.node_id], ws.expr_dotted
                        )
                if resolved_cls:
                    for hattr in (enter_attr, exit_attr):
                        hnid = self._find_method_in_mro(resolved_cls[0], resolved_cls[1], hattr)
                        if hnid:
                            _add_edge(
                                CallGraphEdge(
                                    edge_id=f"{ws.node_id}@with:{ws.lineno}->{hnid}",
                                    caller=ws.node_id,
                                    target=hnid,
                                    kind=EdgeKind.DEFINITE,
                                    lineno=ws.lineno,
                                    col_offset=0,
                                    call_expr=f"with {ws.expr_dotted or '...'}",
                                    reason=f"context manager {hattr}",
                                    call_site_id=f"{ws.node_id}@with:{ws.lineno}",
                                )
                            )
                else:
                    pool = (
                        [*self._ctx_aenter_methods, *self._ctx_aexit_methods]
                        if ws.is_async
                        else [*self._ctx_enter_methods, *self._ctx_exit_methods]
                    )
                    for hnid in pool:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{ws.node_id}@with:{ws.lineno}->{hnid}",
                                caller=ws.node_id,
                                target=hnid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=ws.lineno,
                                col_offset=0,
                                call_expr=f"with {ws.expr_dotted or '...'}",
                                reason=f"unresolved context manager {enter_attr}/{exit_attr}",
                                call_site_id=f"{ws.node_id}@with:{ws.lineno}",
                            )
                        )

            for vref in mod.value_refs:
                if not vref.is_call_func:
                    passed_cls = _resolve_class_ref(self.index, mod_name, vref.expr_name)
                    if passed_cls:
                        self._emit_class_implicit_edges(
                            vref.node_id,
                            passed_cls[0],
                            passed_cls[1],
                            site_id=f"{vref.node_id}@clsref:{vref.lineno}:{passed_cls[1]}",
                            lineno=vref.lineno,
                            col=0,
                            call_expr=vref.expr_name,
                            reason_prefix=f"class {passed_cls[1]} referenced/passed",
                            add_edge=_add_edge,
                            include_init_as_cand=True,
                        )
                if "." not in vref.expr_name:
                    continue
                base_part, _, attr_part = vref.expr_name.rpartition(".")
                is_ctor_base = base_part.endswith("()")
                raw_base = base_part[:-2] if is_ctor_base else base_part

                target_mod = (
                    None
                    if is_ctor_base
                    else _resolve_internal_module_alias(self.index, mod_name, raw_base)
                )
                if (
                    target_mod
                    and f"{target_mod}:__getattr__" in self.index.functions
                    and not self._module_defines_static_attr(target_mod, attr_part)
                ):
                    _add_edge(
                        CallGraphEdge(
                            edge_id=f"{vref.node_id}@mod_getattr:{vref.lineno}:{attr_part}->{target_mod}:__getattr__",
                            caller=vref.node_id,
                            target=f"{target_mod}:__getattr__",
                            kind=EdgeKind.CANDIDATE,
                            lineno=vref.lineno,
                            col_offset=0,
                            call_expr=vref.expr_name,
                            reason=f"module attribute '{target_mod}.{attr_part}' triggers __getattr__",
                            call_site_id=f"{vref.node_id}@mod_getattr:{vref.lineno}",
                        )
                    )
                if not vref.is_call_func and attr_part in self._properties_by_name:
                    for pnid in self._properties_by_name[attr_part]:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{vref.node_id}@prop:{vref.lineno}:{attr_part}->{pnid}",
                                caller=vref.node_id,
                                target=pnid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=vref.lineno,
                                col_offset=0,
                                call_expr=vref.expr_name,
                                reason=f"@property getter '{attr_part}' accessed",
                                call_site_id=f"{vref.node_id}@prop:{vref.lineno}",
                            )
                        )
                # Class __getattr__ / __getattribute__ on instance attribute access
                if not target_mod and self._class_dunder_getattr_methods:
                    resolved_cls = _resolve_class_ref(self.index, mod_name, raw_base)
                    if resolved_cls is None and not is_ctor_base and vref.node_id in self.index.functions:
                        resolved_cls = self._local_instance_class(
                            self.index.functions[vref.node_id], raw_base
                        )
                    if resolved_cls:
                        for dunder in ("__getattribute__", "__getattr__"):
                            if dunder == "__getattr__" and self._find_method_in_mro(resolved_cls[0], resolved_cls[1], attr_part):
                                continue
                            dnid = self._find_method_in_mro(resolved_cls[0], resolved_cls[1], dunder)
                            if dnid:
                                _add_edge(
                                    CallGraphEdge(
                                        edge_id=f"{vref.node_id}@cls_dunder:{vref.lineno}:{attr_part}->{dnid}",
                                        caller=vref.node_id,
                                        target=dnid,
                                        kind=EdgeKind.CANDIDATE,
                                        lineno=vref.lineno,
                                        col_offset=0,
                                        call_expr=vref.expr_name,
                                        reason=f"class {dunder} on attribute access '{attr_part}'",
                                        call_site_id=f"{vref.node_id}@cls_dunder:{vref.lineno}",
                                    )
                                )
                    elif not _resolve_external_target(
                        self.index, mod_name, raw_base, mod_attr_writes=self._mod_attr_writes
                    ):
                        # Unknown instance attribute read when repo defines __getattr__/__getattribute__
                        if not vref.is_call_func or attr_part not in self._methods_by_name:
                            for dnid in self._class_dunder_getattr_methods:
                                _add_edge(
                                    CallGraphEdge(
                                        edge_id=f"{vref.node_id}@cls_dunder:{vref.lineno}:{attr_part}->{dnid}",
                                        caller=vref.node_id,
                                        target=dnid,
                                        kind=EdgeKind.CANDIDATE,
                                        lineno=vref.lineno,
                                        col_offset=0,
                                        call_expr=vref.expr_name,
                                        reason=f"possible class __getattr__/__getattribute__ on '{attr_part}'",
                                        call_site_id=f"{vref.node_id}@cls_dunder:{vref.lineno}",
                                    )
                                )

            for smr in mod.sys_module_reads:
                if smr.is_dynamic:
                    site_id = f"{smr.node_id}@sys_modules:{smr.lineno}"
                    all_cands = self._all_module_or_escaped_functions()
                    for cnid in all_cands:
                        _add_edge(
                            CallGraphEdge(
                                edge_id=f"{site_id}->{cnid}",
                                caller=smr.node_id,
                                target=cnid,
                                kind=EdgeKind.CANDIDATE,
                                lineno=smr.lineno,
                                col_offset=0,
                                call_expr="sys.modules[...]",
                                reason="sys.modules[dynamic] access",
                                call_site_id=site_id,
                            )
                        )
                    unresolved_sites.append(
                        UnresolvedCallSite(
                            call_site_id=site_id,
                            caller=smr.node_id,
                            lineno=smr.lineno,
                            col_offset=0,
                            call_expr="sys.modules[...]",
                            pattern="sys_modules_dynamic",
                            reason="sys.modules[dynamic] can access arbitrary loaded modules",
                            bounded=False,
                            candidate_targets=all_cands,
                        )
                    )

        # 5. Call expressions in every node (including `<module>` top-level nodes!)
        for caller_nid, caller_fn in self.index.functions.items():
            if self._check_timeout():
                break
            minfo = self.index.modules[caller_fn.module]
            for call in self.index.raw_calls.get(caller_nid, []):
                if self._check_timeout():
                    break
                lineno = getattr(call.func, "lineno", call.lineno)
                col = getattr(call.func, "col_offset", call.col_offset)
                site_id = f"{caller_nid}@{lineno}:{col}"
                call_expr = _node_expr_text(self.index, minfo, call)

                if isinstance(call.func, ast.Name) and call.func.id in _UNBOUNDED_BUILTINS:
                    unresolved_sites.append(
                        UnresolvedCallSite(
                            call_site_id=site_id,
                            caller=caller_nid,
                            lineno=lineno,
                            col_offset=col,
                            call_expr=call_expr,
                            pattern="unbounded_eval",
                            reason=f"{call.func.id}() reflection",
                            bounded=False,
                        )
                    )
                    continue

                if self._is_import_module_call(call):
                    const_mod = self._const_str_arg(call)
                    if const_mod:
                        if const_mod in self.index.modules:
                            for anc in _module_ancestors(const_mod):
                                anc_nid = f"{anc}:<module>"
                                if anc_nid in self.index.functions:
                                    _add_edge(
                                        CallGraphEdge(
                                            edge_id=f"{site_id}->{anc_nid}",
                                            caller=caller_nid,
                                            target=anc_nid,
                                            kind=EdgeKind.DEFINITE,
                                            lineno=lineno,
                                            col_offset=col,
                                            call_expr=call_expr,
                                            reason=f"importlib.import_module({const_mod!r})",
                                            call_site_id=site_id,
                                        )
                                    )
                        else:
                            constant_ext_imports.setdefault(caller_nid, set()).add(const_mod.split(".")[0])
                    else:
                        unresolved_sites.append(
                            UnresolvedCallSite(
                                call_site_id=site_id,
                                caller=caller_nid,
                                lineno=lineno,
                                col_offset=col,
                                call_expr=call_expr,
                                pattern="nonconst_import_module",
                                reason=f"{call_expr} with non-constant argument",
                                bounded=False,
                            )
                        )
                    continue

                static_nid, ext_mod = self._resolve_static_target(call, caller_fn)

                self._emit_callback_arg_edges(
                    call,
                    caller_fn,
                    site_id,
                    lineno,
                    col,
                    call_expr,
                    static_nid,
                    _add_edge,
                    unresolved_sites,
                )

                if static_nid:
                    target_fn = self.index.functions.get(static_nid)
                    overrides: list[str] = []
                    if (
                        isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name)
                        and call.func.value.id in {"self", "cls"}
                        and target_fn
                        and target_fn.class_name
                    ):
                        overrides = self._subclass_overrides(
                            target_fn.module,
                            target_fn.class_name,
                            target_fn.qualname.split(".")[-1],
                            exclude=static_nid,
                        )

                    _add_edge(
                        CallGraphEdge(
                            edge_id=f"{site_id}->{static_nid}",
                            caller=caller_nid,
                            target=static_nid,
                            kind=EdgeKind.DEFINITE,
                            lineno=lineno,
                            col_offset=col,
                            call_expr=call_expr,
                            reason="static call",
                            call_site_id=site_id,
                        )
                    )
                    if overrides:
                        for ov in overrides:
                            _add_edge(
                                CallGraphEdge(
                                    edge_id=f"{site_id}->{ov}",
                                    caller=caller_nid,
                                    target=ov,
                                    kind=EdgeKind.CANDIDATE,
                                    lineno=lineno,
                                    col_offset=col,
                                    call_expr=call_expr,
                                    reason="subclass override candidate",
                                    call_site_id=site_id,
                                )
                            )
                        unresolved_sites.append(
                            UnresolvedCallSite(
                                call_site_id=site_id,
                                caller=caller_nid,
                                lineno=lineno,
                                col_offset=col,
                                call_expr=call_expr,
                                pattern="subclass_override",
                                reason=f"self.{target_fn.qualname.split('.')[-1]}() has subclass overrides",
                                bounded=True,
                                candidate_targets=[static_nid, *overrides],
                            )
                        )
                    continue

                if ext_mod:
                    self._emit_external_obj_arg_edges(
                        call,
                        caller_fn,
                        site_id,
                        lineno,
                        col,
                        call_expr,
                        _add_edge,
                        unresolved_sites,
                    )
                    continue

                # Class instantiation `Cls(...)` -> MRO `__new__`/`__init__` (definite), plus candidate edges
                # to special methods (and all repo methods when `Cls` has an external base).
                if isinstance(call.func, (ast.Name, ast.Attribute)):
                    cname = _dotted_name(call.func)
                    if cname:
                        prov = self._fn_provenance.get(caller_nid)
                        is_var = isinstance(call.func, ast.Name) and prov and call.func.id in prov.assigns
                        if not is_var:
                            cls_ref, init_nids, del_nids, _ = self._resolve_class_init_and_hooks(
                                caller_fn.module, cname
                            )
                            if cls_ref is not None:
                                for cnid in init_nids:
                                    _add_edge(
                                        CallGraphEdge(
                                            edge_id=f"{site_id}->{cnid}",
                                            caller=caller_nid,
                                            target=cnid,
                                            kind=EdgeKind.DEFINITE,
                                            lineno=lineno,
                                            col_offset=col,
                                            call_expr=call_expr,
                                            reason="class instantiation (__init__/__new__)",
                                            call_site_id=site_id,
                                        )
                                    )
                                for dnid in del_nids:
                                    _add_edge(
                                        CallGraphEdge(
                                            edge_id=f"{site_id}:del->{dnid}",
                                            caller=caller_nid,
                                            target=dnid,
                                            kind=EdgeKind.CANDIDATE,
                                            lineno=lineno,
                                            col_offset=col,
                                            call_expr=call_expr,
                                            reason="class destructor (__del__)",
                                            call_site_id=site_id,
                                        )
                                    )
                                added = self._emit_class_implicit_edges(
                                    caller_nid,
                                    cls_ref[0],
                                    cls_ref[1],
                                    site_id=site_id,
                                    lineno=lineno,
                                    col=col,
                                    call_expr=call_expr,
                                    reason_prefix=f"class {cname} instantiated",
                                    add_edge=_add_edge,
                                    include_init_as_cand=False,
                                )
                                all_cands = list(dict.fromkeys([*del_nids, *added]))
                                if all_cands:
                                    unresolved_sites.append(
                                        UnresolvedCallSite(
                                            call_site_id=site_id,
                                            caller=caller_nid,
                                            lineno=lineno,
                                            col_offset=col,
                                            call_expr=call_expr,
                                            pattern="class_implicit_hooks",
                                            reason=f"implicit/special methods on {cname}",
                                            bounded=True,
                                            candidate_targets=all_cands,
                                        )
                                    )
                                continue

                # Standalone `getattr(...)` expression (`fn = getattr(...)`)
                if isinstance(call.func, ast.Name) and call.func.id in _GETATTR_NAMES and call.args:
                    cands, pat, bounded, ext_dyns = self._getattr_candidates(
                        caller_fn, call.args[0], call.args[1] if len(call.args) >= 2 else None
                    )
                    if ext_dyns:
                        external_dynamic_nodes.setdefault(caller_nid, set()).update(ext_dyns)
                    if not bounded:
                        unresolved_sites.append(
                            UnresolvedCallSite(
                                call_site_id=site_id,
                                caller=caller_nid,
                                lineno=lineno,
                                col_offset=col,
                                call_expr=call_expr,
                                pattern=pat,
                                reason=f"getattr reflection ({pat})",
                                bounded=False,
                                candidate_targets=cands,
                            )
                        )
                    continue

                cands, pat, bounded, reasons = self._trace_callee_expr(call.func, caller_fn)
                if pat in {"external_or_builtin_method", "external_unknown_import"}:
                    self._emit_external_obj_arg_edges(
                        call,
                        caller_fn,
                        site_id,
                        lineno,
                        col,
                        call_expr,
                        _add_edge,
                        unresolved_sites,
                    )
                if not cands and bounded and pat in {
                    "external_or_builtin_method",
                    "safe_builtin",
                    "constant",
                    "external_unknown_import",
                }:
                    continue

                if (
                    isinstance(call.func, ast.Call)
                    and isinstance(call.func.func, ast.Name)
                    and call.func.func.id in _GETATTR_NAMES
                    and call.func.args
                ):
                    _, _, _, ext_dyns = self._getattr_candidates(
                        caller_fn,
                        call.func.args[0],
                        call.func.args[1] if len(call.func.args) >= 2 else None,
                    )
                    if ext_dyns:
                        external_dynamic_nodes.setdefault(caller_nid, set()).update(ext_dyns)

                edge_kind = (
                    EdgeKind.DEFINITE
                    if pat in {"const_import_module", "const_import_module_attr"}
                    else EdgeKind.CANDIDATE
                )
                for cnid in cands:
                    _add_edge(
                        CallGraphEdge(
                            edge_id=f"{site_id}->{cnid}",
                            caller=caller_nid,
                            target=cnid,
                            kind=edge_kind,
                            lineno=lineno,
                            col_offset=col,
                            call_expr=call_expr,
                            reason="; ".join(dict.fromkeys(reasons)) or pat,
                            call_site_id=site_id,
                        )
                    )
                if edge_kind is EdgeKind.CANDIDATE or not bounded:
                    unresolved_sites.append(
                        UnresolvedCallSite(
                            call_site_id=site_id,
                            caller=caller_nid,
                            lineno=lineno,
                            col_offset=col,
                            call_expr=call_expr,
                            pattern=pat,
                            reason="; ".join(dict.fromkeys(reasons)) or pat,
                            bounded=bounded,
                            candidate_targets=cands,
                        )
                    )

        return OverApproxGraph(
            entry_nodes=set(entry_nodes),
            definite_edges=definite_edges,
            candidate_edges=candidate_edges,
            unresolved_sites=unresolved_sites,
            external_dynamic_nodes=external_dynamic_nodes,
            constant_ext_imports=constant_ext_imports,
            timed_out=self._check_timeout(),
            timeout_reason=self._timeout_reason,
        )


def _resolve_external_target_with_origin(
    index: RepoIndex,
    mod_name: str,
    expr_name: str,
    depth: int = 0,
    visited: Optional[set[tuple[str, str]]] = None,
    mod_attr_writes: Optional[dict[tuple[str, str], list[AttrWrite]]] = None,
) -> Optional[tuple[str, Optional[str], bool]]:
    """Resolve `expr_name` via imports, re-exports, star-imports, monkeypatches,
    and simple aliases to `(ext_top_mod, ext_symbol_or_None, via_alias)`.
    """
    if depth > 12:
        return None
    visited = visited or set()
    if (mod_name, expr_name) in visited:
        return None
    visited.add((mod_name, expr_name))

    mod = index.modules.get(mod_name)
    if not mod:
        return None

    def _check_attr_writes(tmod: str, attr: str, tail_rest: str) -> Optional[tuple[str, Optional[str], bool]]:
        if not mod_attr_writes:
            return None
        for aw in mod_attr_writes.get((tmod, attr), []):
            if aw.rhs_sys_modules_key and aw.rhs_sys_modules_key not in index.modules:
                return (
                    aw.rhs_sys_modules_key.split(".")[0],
                    tail_rest.split(".")[-1] if tail_rest else None,
                    True,
                )
            if aw.rhs_dotted:
                target_expr = f"{aw.rhs_dotted}.{tail_rest}" if tail_rest else aw.rhs_dotted
                res = _resolve_external_target_with_origin(
                    index, aw.module, target_expr, depth + 1, set(visited), mod_attr_writes
                )
                if res is not None:
                    return (res[0], res[1], True)
        return None

    if "." not in expr_name:
        if (mod_name, expr_name) in index.defs_by_local or expr_name in mod.classes:
            return None
        if expr_name in mod.imports:
            kind, target = mod.imports[expr_name]
            if kind == "module":
                if target not in index.modules:
                    return (target.split(".")[0], None, False)
                return None
            modpath, _, sym = target.rpartition(".")
            if modpath not in index.modules:
                return (modpath.split(".")[0], sym, False)
            wres = _check_attr_writes(modpath, sym, "")
            if wres:
                return wres
            return _resolve_external_target_with_origin(
                index, modpath, sym, depth + 1, set(visited), mod_attr_writes
            )
        if expr_name in mod.aliases:
            for rhs in mod.aliases[expr_name]:
                res = _resolve_external_target_with_origin(
                    index, mod_name, rhs, depth + 1, set(visited), mod_attr_writes
                )
                if res is not None:
                    return (res[0], res[1], True)
        for smod in mod.star_imports:
            if smod in index.modules:
                res = _resolve_external_target_with_origin(
                    index, smod, expr_name, depth + 1, set(visited), mod_attr_writes
                )
                if res is not None:
                    return res
        return None

    head, _, tail = expr_name.partition(".")
    if head in mod.imports:
        kind, target = mod.imports[head]
        if kind == "module":
            if target not in index.modules:
                return (target.split(".")[0], tail.split(".")[-1], False)
            first_attr, _, rest = tail.partition(".")
            wres = _check_attr_writes(target, first_attr, rest)
            if wres:
                return wres
            return _resolve_external_target_with_origin(
                index, target, tail, depth + 1, set(visited), mod_attr_writes
            )
        tmod, _, tsym = target.rpartition(".")
        if tmod not in index.modules:
            return (tmod.split(".")[0], tail.split(".")[-1], False)
        return _resolve_external_target_with_origin(
            index, tmod, f"{tsym}.{tail}", depth + 1, set(visited), mod_attr_writes
        )
    if head in mod.aliases:
        for rhs in mod.aliases[head]:
            res = _resolve_external_target_with_origin(
                index, mod_name, f"{rhs}.{tail}", depth + 1, set(visited), mod_attr_writes
            )
            if res is not None:
                return (res[0], res[1], True)
    for smod in mod.star_imports:
        if smod in index.modules:
            res = _resolve_external_target_with_origin(
                index, smod, expr_name, depth + 1, set(visited), mod_attr_writes
            )
            if res is not None:
                return res
    return None


def _resolve_external_target(
    index: RepoIndex,
    mod_name: str,
    expr_name: str,
    depth: int = 0,
    visited: Optional[set[tuple[str, str]]] = None,
    mod_attr_writes: Optional[dict[tuple[str, str], list[AttrWrite]]] = None,
) -> Optional[tuple[str, Optional[str]]]:
    res = _resolve_external_target_with_origin(
        index, mod_name, expr_name, depth=depth, visited=visited, mod_attr_writes=mod_attr_writes
    )
    return (res[0], res[1]) if res is not None else None


def _matches_specs(
    ext_mod: str, ext_sym: Optional[str], specs: list[tuple[str, Optional[str]]], allow_bare_module: bool = False
) -> bool:
    for spec_mod, spec_sym in specs:
        if ext_mod != spec_mod:
            continue
        if spec_sym is None:
            return True if (allow_bare_module or ext_sym is not None) else False
        if ext_sym == spec_sym:
            return True
        if allow_bare_module and ext_sym is None:
            return True
    return False


def _build_lightweight_sink_context(
    index: RepoIndex,
) -> tuple[dict[tuple[str, str], list[AttrWrite]], dict[str, _LocalProvenanceVisitor]]:
    """Collect module attr writes and per-function local assignments without full graph build."""
    cached = getattr(index, "_sink_context_cache", None)
    if cached is not None:
        return cached
    mod_attr_writes: dict[tuple[str, str], list[AttrWrite]] = {}
    for mod_name, mod in index.modules.items():
        for aw in mod.attr_writes:
            if aw.base_dotted and aw.base_dotted not in {"self", "cls"}:
                tmod = _resolve_internal_module_alias(index, mod_name, aw.base_dotted)
                if tmod:
                    mod_attr_writes.setdefault((tmod, aw.attr_name), []).append(aw)
    fn_prov: dict[str, _LocalProvenanceVisitor] = {}
    for nid, fn_ast in index.function_asts.items():
        vis = _LocalProvenanceVisitor()
        for stmt in fn_ast.body:
            vis.visit(stmt)
        fn_prov[nid] = vis
    setattr(index, "_sink_context_cache", (mod_attr_writes, fn_prov))
    return mod_attr_writes, fn_prov


def collect_finding_sinks(
    index: RepoIndex,
    graph: OverApproxGraph,
    finding: Finding,
    definite_sink_nodes: Optional[list[str]] = None,
) -> FindingSinks:
    """Identify definite static sink nodes plus re-exported, sys.modules, aliased, and non-call sinks."""
    specs = finding_sink_specs(finding)
    def_set: set[str] = set(definite_sink_nodes or [])
    poss: dict[str, list[str]] = {}

    def _add_possible(nid: str, reason: str) -> None:
        reasons = poss.setdefault(nid, [])
        if reason not in reasons:
            reasons.append(reason)

    mod_attr_writes, fn_prov = _build_lightweight_sink_context(index)
    for mod_name, mod in index.modules.items():
        if mod.parse_error:
            continue

        # 1. Non-call ValueRefs (`load = yaml.load`, `[yaml.load]`, `map(yaml.load, ...)`, `getattr(yaml, ...)`)
        for vref in mod.value_refs:
            if vref.is_call_func:
                continue
            ext = _resolve_external_target(
                index, mod_name, vref.expr_name, mod_attr_writes=mod_attr_writes
            )
            if ext and _matches_specs(ext[0], ext[1], specs, allow_bare_module=True):
                _add_possible(
                    vref.node_id,
                    f"non-call reference to '{vref.expr_name}' at {Path(mod.file).name}:{vref.lineno}",
                )

        # 2. Attribute writes holding external sinks (`self.fn = yaml.load`, `plug.run = yaml.load`)
        for aw in mod.attr_writes:
            if aw.rhs_sys_modules_key and aw.rhs_sys_modules_key not in index.modules:
                if _matches_specs(aw.rhs_sys_modules_key.split(".")[0], None, specs, allow_bare_module=True):
                    _add_possible(
                        aw.scope_node_id,
                        f"attribute write stores sys.modules[{aw.rhs_sys_modules_key!r}] at {Path(mod.file).name}:{aw.lineno}",
                    )
            if aw.rhs_dotted:
                ext = _resolve_external_target(
                    index, mod_name, aw.rhs_dotted, mod_attr_writes=mod_attr_writes
                )
                if ext and _matches_specs(ext[0], ext[1], specs, allow_bare_module=True):
                    _add_possible(
                        aw.scope_node_id,
                        f"attribute write '{aw.attr_name} = {aw.rhs_dotted}' references sink at {Path(mod.file).name}:{aw.lineno}",
                    )

        # 3. Direct & aliased calls per node (including `<module>` and `sys.modules['pkg'].attr`)
        for nid, calls in index.raw_calls.items():
            if not nid.startswith(f"{mod_name}:"):
                continue
            prov = fn_prov.get(nid)
            for call in calls:
                f = call.func

                # Direct sys.modules['yaml'].load(...)
                if isinstance(f, ast.Attribute):
                    is_sm, sm_key, sm_self, _ = _sys_modules_call_or_attr_key(f.value, mod)
                    if is_sm and not sm_self and sm_key and sm_key not in index.modules:
                        if _matches_specs(sm_key.split(".")[0], f.attr, specs, allow_bare_module=False):
                            def_set.add(nid)
                            continue
                    # Local var assigned sys.modules['yaml']: m = sys.modules['yaml']; m.load(x)
                    if isinstance(f.value, ast.Name) and prov and f.value.id in prov.assigns:
                        for rhs in prov.assigns[f.value.id]:
                            rhs_sm, rkey, rself, _ = _sys_modules_call_or_attr_key(rhs, mod)
                            if rhs_sm and not rself and rkey and rkey not in index.modules:
                                if _matches_specs(rkey.split(".")[0], f.attr, specs, allow_bare_module=False):
                                    _add_possible(
                                        nid,
                                        f"sys.modules[{rkey!r}].{f.attr}() call at {Path(mod.file).name}:{call.lineno}",
                                    )

                fn_name = _dotted_name(f)
                if fn_name:
                    ext = _resolve_external_target_with_origin(
                        index, mod_name, fn_name, mod_attr_writes=mod_attr_writes
                    )
                    if ext and _matches_specs(ext[0], ext[1], specs, allow_bare_module=False):
                        if not ext[2]:
                            def_set.add(nid)
                        else:
                            _add_possible(
                                nid,
                                f"aliased sink call '{fn_name}(...)' -> {ext[0]}.{ext[1]} at {Path(mod.file).name}:{call.lineno}",
                            )

                    # Local variable alias inside function: `f = yaml.load; f(x)`
                    if prov and isinstance(f, ast.Name) and f.id in prov.assigns:
                        for rhs in prov.assigns[f.id]:
                            rhs_dotted = _dotted_name(rhs)
                            if rhs_dotted:
                                rext = _resolve_external_target(
                                    index, mod_name, rhs_dotted, mod_attr_writes=mod_attr_writes
                                )
                                if rext and _matches_specs(rext[0], rext[1], specs, allow_bare_module=False):
                                    _add_possible(
                                        nid,
                                        f"local alias sink call '{f.id}(...)' -> {rhs_dotted} at {Path(mod.file).name}:{call.lineno}",
                                    )

                # Chained external call: `Template(...).render(...)`
                if (
                    isinstance(f, ast.Attribute)
                    and isinstance(f.value, ast.Call)
                    and isinstance(f.value.func, (ast.Name, ast.Attribute))
                ):
                    c_dotted = _dotted_name(f.value.func)
                    if c_dotted:
                        cext = _resolve_external_target(
                            index, mod_name, c_dotted, mod_attr_writes=mod_attr_writes
                        )
                        if cext and _matches_specs(cext[0], f.attr, specs, allow_bare_module=False):
                            def_set.add(nid)

    # 4. External dynamic reflection (`getattr(yaml, fn)`, `getattr(compat, fn)` where compat exports yaml)
    #    and constant dynamic imports (`import_module("yaml")`)
    spec_mods = {m for m, _ in specs}
    for nid, ext_refs in graph.external_dynamic_nodes.items():
        matched_mods = sorted(
            {
                ext_mod
                for ext_mod, lit_attr in ext_refs
                if _matches_specs(ext_mod, lit_attr, specs, allow_bare_module=True)
            }
        )
        if matched_mods:
            _add_possible(nid, f"getattr reflection into vulnerable package {matched_mods}")
    for nid, mods in graph.constant_ext_imports.items():
        overlap = mods & spec_mods
        if overlap:
            _add_possible(nid, f"dynamic import_module() of vulnerable package {sorted(overlap)}")

    # Check direct `sys.modules['yaml']` reads matching spec_mods (even non-call lookups like `getattr` or passing module)
    for mod_name, mod in index.modules.items():
        for smr in mod.sys_module_reads:
            if smr.const_key and smr.const_key.split(".")[0] in spec_mods:
                # If not already covered by definite call or harmless, note sys.modules access
                if smr.node_id not in def_set:
                    _add_possible(
                        smr.node_id,
                        f"sys.modules[{smr.const_key!r}] access at {Path(mod.file).name}:{smr.lineno}",
                    )

    return FindingSinks(definite_sinks=def_set, possible_sinks=poss)


def build_overapprox_graph(
    index: RepoIndex,
    entry_nodes: set[str],
    jedi_resolver=None,
    sink_map: Optional[dict[str, list[str]]] = None,
    deadline: Optional[float] = None,
) -> OverApproxGraph:
    """Build the Phase-1 two-graph structure for an indexed repository."""
    graph = _OverApproxBuilder(index, jedi_resolver=jedi_resolver, deadline=deadline).build(entry_nodes)
    if sink_map:
        graph.sink_map = dict(sink_map)
    return graph


def _run_bfs(
    index: RepoIndex,
    roots: list[str],
    edges: list[CallGraphEdge],
) -> tuple[set[str], dict[str, int], dict[str, Optional[str]], dict[str, Optional[str]]]:
    adj: dict[str, list[CallGraphEdge]] = {}
    for edge in edges:
        adj.setdefault(edge.caller, []).append(edge)

    reachable: set[str] = set()
    distance: dict[str, int] = {}
    parent_node: dict[str, Optional[str]] = {}
    parent_edge: dict[str, Optional[str]] = {}
    queue: deque[tuple[str, int]] = deque()

    for root in roots:
        if root in index.functions and root not in reachable:
            reachable.add(root)
            distance[root] = 0
            parent_node[root] = None
            parent_edge[root] = None
            queue.append((root, 0))

    while queue:
        node, dist = queue.popleft()
        for edge in adj.get(node, ()):
            if edge.target not in reachable:
                reachable.add(edge.target)
                distance[edge.target] = dist + 1
                parent_node[edge.target] = node
                parent_edge[edge.target] = edge.edge_id
                queue.append((edge.target, dist + 1))

    return reachable, distance, parent_node, parent_edge


def _trace_chain(
    target: str,
    parent_node: dict[str, Optional[str]],
    parent_edge: dict[str, Optional[str]],
) -> tuple[list[str], list[str]]:
    nodes: list[str] = []
    edges: list[str] = []
    cur: Optional[str] = target
    while cur is not None:
        nodes.append(cur)
        pe = parent_edge.get(cur)
        if pe is not None:
            edges.append(pe)
        cur = parent_node.get(cur)
    nodes.reverse()
    edges.reverse()
    return nodes, edges


def resolve_graph_reachability(
    graph: OverApproxGraph,
    sink_functions: list[str],
    pruned_edge_ids: Optional[set[str]] = None,
    index: Optional[RepoIndex] = None,
    possible_sinks: Optional[dict[str, list[str]]] = None,
    forced_reasons: Optional[list[str]] = None,
) -> ReachabilityOutcome:
    """Two-graph reachability decision over definite + kept candidate edges.

    - Path of purely `DEFINITE` edges to a definite sink -> `REACHABLE`
    - Forced blockers (no entrypoints, parse errors, unbounded dynamic calls,
      supplying star imports) OR sink reached via `CANDIDATE` / alias / non-call
      reference -> `UNRESOLVED`
    - Absent from active over-approximate graph and no blockers -> `UNREACHABLE`
    """
    scope_note = "calls happening inside third-party packages are outside the analysis"
    if graph.timed_out:
        msg = graph.timeout_reason or "static analysis timed out"
        return ReachabilityOutcome(
            verdict=StaticVerdict.UNRESOLVED,
            reason=f"{msg}; {scope_note}",
            reasons=[msg, scope_note],
        )

    pruned = pruned_edge_ids or set()
    kept_candidates = [e for e in graph.candidate_edges if e.edge_id not in pruned]

    if index is not None:
        roots = runtime_roots_for_entries(index, graph.entry_nodes)
        def_reach, def_dist, def_pnode, def_pedge = _run_bfs(
            index, roots, graph.definite_edges
        )
        all_reach, all_dist, all_pnode, all_pedge = _run_bfs(
            index, roots, [*graph.definite_edges, *kept_candidates]
        )
    else:
        def _lite_bfs(edges: list[CallGraphEdge]):
            adj: dict[str, list[CallGraphEdge]] = {}
            for e in edges:
                adj.setdefault(e.caller, []).append(e)
            reach: set[str] = set()
            dist: dict[str, int] = {}
            pn: dict[str, Optional[str]] = {}
            pe: dict[str, Optional[str]] = {}
            q: deque[tuple[str, int]] = deque()
            for r in sorted(graph.entry_nodes):
                reach.add(r)
                dist[r] = 0
                pn[r] = None
                pe[r] = None
                q.append((r, 0))
            while q:
                n, d = q.popleft()
                for e in adj.get(n, ()):
                    if e.target not in reach:
                        reach.add(e.target)
                        dist[e.target] = d + 1
                        pn[e.target] = n
                        pe[e.target] = e.edge_id
                        q.append((e.target, d + 1))
            return reach, dist, pn, pe

        def_reach, def_dist, def_pnode, def_pedge = _lite_bfs(graph.definite_edges)
        all_reach, all_dist, all_pnode, all_pedge = _lite_bfs(
            [*graph.definite_edges, *kept_candidates]
        )

    def_sinks = list(dict.fromkeys(sink_functions))
    poss_map = dict(possible_sinks or {})

    # 1. Precise graph check: path of purely DEFINITE edges to a definite sink -> REACHABLE
    if graph.entry_nodes:
        hit_def = [s for s in def_sinks if s in def_reach]
        if hit_def:
            best = min(hit_def, key=lambda s: def_dist[s])
            nchain, echain = _trace_chain(best, def_pnode, def_pedge)
            return ReachabilityOutcome(
                verdict=StaticVerdict.REACHABLE,
                distance=def_dist[best],
                path=nchain,
                edge_path=echain,
                reason="reachable along definite edges",
                reasons=[],
            )

    # 2. Forced UNRESOLVED blockers & Over-Approximate reachability
    reasons: list[str] = list(forced_reasons or [])
    if not graph.entry_nodes:
        reasons.append("no entry point found in repository")

    for site in graph.unresolved_sites:
        if not site.bounded and site.caller in all_reach:
            reasons.append(f"{site.reason} at {site.caller}:{site.lineno}")

    overapprox_targets = list(dict.fromkeys([*def_sinks, *poss_map.keys()]))
    hit_over = [s for s in overapprox_targets if s in all_reach]
    if hit_over:
        best = min(hit_over, key=lambda s: all_dist[s])
        nchain, echain = _trace_chain(best, all_pnode, all_pedge)
        edge_lookup = graph.edges_by_id()
        cand_reasons = [
            edge_lookup[eid].reason
            for eid in echain
            if eid in edge_lookup and edge_lookup[eid].kind is EdgeKind.CANDIDATE
        ]
        if best in poss_map:
            reasons.extend(poss_map[best])
        if cand_reasons:
            reasons.extend(cand_reasons)
        if not reasons:
            reasons.append(f"reachable via over-approximate graph path ({' -> '.join(nchain)})")
        reasons.append(scope_note)
        return ReachabilityOutcome(
            verdict=StaticVerdict.UNRESOLVED,
            distance=all_dist[best],
            path=nchain,
            edge_path=echain,
            reason="; ".join(dict.fromkeys(reasons)),
            reasons=list(dict.fromkeys(reasons)),
        )

    if reasons:
        reasons.append(scope_note)
        return ReachabilityOutcome(
            verdict=StaticVerdict.UNRESOLVED,
            reason="; ".join(dict.fromkeys(reasons)),
            reasons=list(dict.fromkeys(reasons)),
        )

    # 3. Absent from over-approximate graph and zero unresolved blockers -> UNREACHABLE
    all_sinks = bool(def_sinks or poss_map)
    unreach_reasons = (
        ["no definite or over-approximate path from an entry point", scope_note]
        if all_sinks
        else ["no call into dependency or non-call reference found in repo", scope_note]
    )
    return ReachabilityOutcome(
        verdict=StaticVerdict.UNREACHABLE,
        reason="; ".join(unreach_reasons),
        reasons=unreach_reasons,
    )
