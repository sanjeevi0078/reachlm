"""Independent name-based AST safety net against false-negative dismissals.

This module intentionally does NOT reuse `RepoIndex`, `OverApproxGraph`, or the
call graph in `overapprox.py`/`analyzer.py`, so both checks cannot fail for the
same structural reason. A finding may only be dismissed as `unreachable` when
BOTH the call graph and this safety net agree.
"""

from __future__ import annotations

import ast
import codecs
import collections.abc
import cmd
import contextlib
import html.parser
import http.server
import importlib.abc
import io
import json
import logging
import re
import selectors
import socketserver
import threading
import urllib.request
import xml.sax.handler
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from reachlm.compat import loads_toml
from reachlm.models import Finding, StaticVerdict

_STDLIB_BASE_CLASSES = (
    io.IOBase,
    io.RawIOBase,
    io.BufferedIOBase,
    io.TextIOBase,
    collections.abc.Mapping,
    collections.abc.MutableMapping,
    collections.abc.Sequence,
    collections.abc.MutableSequence,
    collections.abc.Set,
    collections.abc.MutableSet,
    collections.abc.Awaitable,
    collections.abc.Coroutine,
    collections.abc.AsyncIterator,
    collections.abc.AsyncGenerator,
    collections.abc.Generator,
    contextlib.AbstractContextManager,
    contextlib.AbstractAsyncContextManager,
    threading.Thread,
    logging.Handler,
    logging.Formatter,
    logging.Filter,
    http.server.BaseHTTPRequestHandler,
    socketserver.BaseServer,
    socketserver.BaseRequestHandler,
    ast.NodeVisitor,
    ast.NodeTransformer,
    html.parser.HTMLParser,
    xml.sax.handler.ContentHandler,
    xml.sax.handler.ErrorHandler,
    importlib.abc.Loader,
    importlib.abc.MetaPathFinder,
    importlib.abc.PathEntryFinder,
    urllib.request.BaseHandler,
    urllib.request.OpenerDirector,
    cmd.Cmd,
    codecs.Codec,
    codecs.IncrementalEncoder,
    codecs.IncrementalDecoder,
    selectors.BaseSelector,
    json.JSONEncoder,
    json.JSONDecoder,
)


def _build_stdlib_protocol_method_names() -> frozenset[str]:
    """Build common library-called method names from public methods of stdlib base classes."""
    names: set[str] = set()
    for base_cls in _STDLIB_BASE_CLASSES:
        for attr_name in dir(base_cls):
            if attr_name.startswith("_"):
                continue
            if callable(getattr(base_cls, attr_name, None)):
                names.add(attr_name)
    return frozenset(names)


_STDLIB_PROTOCOL_METHOD_NAMES: frozenset[str] = _build_stdlib_protocol_method_names()

_SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules", "build", "dist"}
_TEST_DOCS_DIRS = {"test", "tests", "doc", "docs"}
_ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "websocket"}
_CLI_ATTRS = {"command", "group"}
_IDENT_WORD_RE = re.compile(r"[A-Za-z_]\w*")
_SHORT_STRING_MAX_LEN = 200

_IMPORT_OVERRIDES = {
    "pyyaml": "yaml",
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "scikit-learn": "sklearn",
    "msgpack-python": "msgpack",
    "attrs": "attr",
}

_BARE_DYNAMIC_KINDS = {
    "eval": "eval",
    "exec": "exec",
    "globals": "globals",
    "__import__": "__import__",
}

_BUILTIN_MODULE_DYNAMIC_ATTRS = {
    "eval": "eval",
    "exec": "exec",
    "globals": "globals",
    "__import__": "__import__",
}

_IMPORTLIB_MODS = {"importlib", "importlib._bootstrap"}


def _import_name_for_package(dist_name: str) -> str:
    norm = dist_name.replace("-", "_").lower()
    return _IMPORT_OVERRIDES.get(dist_name.lower(), norm)


def _sink_specs(finding: Finding) -> list[tuple[str, Optional[str]]]:
    symbols = finding.advisory.affected_symbols
    if symbols:
        out: list[tuple[str, Optional[str]]] = []
        for s in symbols:
            mod, _, sym = s.rpartition(".")
            out.append((mod.split(".")[0] if mod else sym, sym or None))
        return out
    return [(_import_name_for_package(finding.dependency.normalized_name()), None)]


def is_test_or_docs_relpath(rel_path: Path) -> bool:
    """True when `rel_path` sits under a `test`, `tests`, `doc`, or `docs` directory."""
    dir_parts = {p.lower() for p in rel_path.parts[:-1]}
    return bool(dir_parts & _TEST_DOCS_DIRS)


def _dotted_name(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        parts: list[str] = []
        cur: ast.AST = expr
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
    return None


def _resolve_relative_module(
    current_mod: str, is_package: bool, level: int, mod: Optional[str]
) -> str:
    if level == 0:
        return mod or ""
    parts = current_mod.split(".") if current_mod else []
    if not is_package and parts:
        parts = parts[:-1]
    pops = max(0, level - 1)
    base_parts = [] if pops >= len(parts) else parts[: len(parts) - pops]
    if mod:
        base_parts.extend(mod.split("."))
    return ".".join(base_parts)


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    return (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    ) or (
        isinstance(right, ast.Name)
        and right.id == "__name__"
        and isinstance(left, ast.Constant)
        and left.value == "__main__"
    )


def _has_entrypoint_decorator(decorators: list[ast.expr]) -> bool:
    for dec in decorators:
        target = dec.func if isinstance(dec, ast.Call) else dec
        attr = target.attr if isinstance(target, ast.Attribute) else None
        name = target.id if isinstance(target, ast.Name) else None
        if attr in _ROUTE_ATTRS or name in _ROUTE_ATTRS:
            return True
        if attr in _CLI_ATTRS or name in _CLI_ATTRS:
            return True
    return False


def _const_str_arg(call: ast.Call, kw_names: tuple[str, ...] = ("name",)) -> Optional[str]:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    for kw in call.keywords:
        if kw.arg in kw_names and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


@dataclass
class _ModuleMeta:
    name: str
    rel_file: str
    is_package: bool
    is_test_or_docs: bool
    # local_name -> ("module"|"symbol", full_dotted)
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    star_imports: list[str] = field(default_factory=list)
    # local_name -> raw rhs dotted targets (for alias tracking across files)
    aliases: dict[str, list[str]] = field(default_factory=dict)
    # local_name -> dynamic kind ("eval", "exec", "globals", "runpy", ...)
    mod_dyn_aliases: dict[str, str] = field(default_factory=dict)
    scope_keys: list[str] = field(default_factory=list)


@dataclass
class _ScopeInfo:
    key: str
    module: str
    name: str
    qualname: str
    rel_file: str
    lineno: int
    is_module: bool = False
    is_class: bool = False
    is_entrypoint: bool = False
    is_test_or_docs: bool = False
    class_has_ext_base: bool = False
    class_bases: list[str] = field(default_factory=list)
    class_methods: list[tuple[str, str]] = field(default_factory=list)
    mentions: dict[str, int] = field(default_factory=dict)
    bare_ident_mentions: dict[str, int] = field(default_factory=dict)
    bare_values: dict[str, int] = field(default_factory=dict)
    # attr_name -> earliest lineno when NOT clearly bound to an unrelated external module (e.g. json.load)
    attr_mentions: dict[str, int] = field(default_factory=dict)
    # explicit external module attr accesses: ext_pkg -> {attr_name -> lineno}
    ext_attr_mentions: dict[str, dict[str, int]] = field(default_factory=dict)
    string_words: dict[str, int] = field(default_factory=dict)
    imported_modules: list[tuple[str, int]] = field(default_factory=list)
    const_module_calls: list[tuple[str, int]] = field(default_factory=list)
    blockers: list[tuple[str, int]] = field(default_factory=list)
    pkg_pass_targets: set[str] = field(default_factory=set)
    # For pkg propagation: local names carrying external packages referenced in calls/returns
    call_arg_names: dict[str, list[tuple[str, int]]] = field(default_factory=dict)
    # Repo class/instance args passed to non-builtin calls: (callee_head_or_full, is_external_hint, arg_cls_or_var_names)
    obj_arg_calls: list[tuple[str, bool, list[str]]] = field(default_factory=list)
    ctor_vars: dict[str, set[str]] = field(default_factory=dict)
    # Dotted names instantiated (`C(...)`) or subclassed (`class Sub(C):`) inside this scope
    instantiated_or_subclassed: list[str] = field(default_factory=list)


@dataclass
class SafetyNetResult:
    """Result from running the independent name-based AST safety net."""

    verdict: StaticVerdict
    reasons: list[str] = field(default_factory=list)


class _OwnScanner(ast.NodeVisitor):
    """Collect mentions, bare values, dynamic blockers, and const imports from `own` AST nodes."""

    def __init__(
        self,
        mod_meta: _ModuleMeta,
        scope: _ScopeInfo,
        local_dyn_aliases: dict[str, str],
        internal_modules: set[str],
    ) -> None:
        self.mod_meta = mod_meta
        self.scope = scope
        self.local_dyn = dict(local_dyn_aliases)
        self.internal_modules = internal_modules
        self._attr_base_ids: set[int] = set()
        self._call_func_ids: set[int] = set()
        self._assign_lhs_ids: set[int] = set()
        self._assign_rhs_ids: set[int] = set()

    def _add_mention(self, name: Optional[str], lineno: int) -> None:
        if name and name not in self.scope.mentions:
            self.scope.mentions[name] = lineno

    def _add_bare_ident(self, name: Optional[str], lineno: int) -> None:
        if name and name not in self.scope.bare_ident_mentions:
            self.scope.bare_ident_mentions[name] = lineno

    def _add_bare(self, name: Optional[str], lineno: int) -> None:
        if name and name not in self.scope.bare_values:
            self.scope.bare_values[name] = lineno

    def _dynamic_kind(self, expr: ast.AST) -> Optional[str]:
        if isinstance(expr, ast.Name):
            if expr.id in self.local_dyn:
                return self.local_dyn[expr.id]
            if expr.id in _BARE_DYNAMIC_KINDS:
                return _BARE_DYNAMIC_KINDS[expr.id]
            if expr.id in self.mod_meta.mod_dyn_aliases:
                return self.mod_meta.mod_dyn_aliases[expr.id]
            imp = self.mod_meta.imports.get(expr.id)
            if imp and imp[0] == "symbol":
                modpath, _, sym = imp[1].rpartition(".")
                if modpath in {"builtins", "__builtins__"} and sym in _BUILTIN_MODULE_DYNAMIC_ATTRS:
                    return _BUILTIN_MODULE_DYNAMIC_ATTRS[sym]
                if modpath in _IMPORTLIB_MODS and sym == "import_module":
                    return "import_module"
                if modpath == "importlib.util" and sym == "spec_from_file_location":
                    return "spec_from_file_location"
                if modpath == "runpy" and sym in {"run_path", "run_module"}:
                    return f"runpy.{sym}"
        elif isinstance(expr, ast.Attribute):
            # Track builtins.eval / __builtins__.exec / il.import_module / rp.run_path
            dotted = _dotted_name(expr)
            if dotted:
                parts = dotted.split(".")
                head = parts[0]
                tail = ".".join(parts[1:])
                imp = self.mod_meta.imports.get(head)
                resolved_mod = imp[1] if (imp and imp[0] == "module") else head
                if resolved_mod in {"builtins", "__builtins__"} and tail in _BUILTIN_MODULE_DYNAMIC_ATTRS:
                    return _BUILTIN_MODULE_DYNAMIC_ATTRS[tail]
                if resolved_mod in _IMPORTLIB_MODS and tail == "import_module":
                    return "import_module"
                if resolved_mod in {"importlib", "importlib.util"} and parts[-1] == "spec_from_file_location":
                    return "spec_from_file_location"
                if resolved_mod == "runpy" and parts[-1] in {"run_path", "run_module"}:
                    return f"runpy.{parts[-1]}"
            if expr.attr == "spec_from_file_location":
                return "spec_from_file_location"
            if expr.attr in {"run_path", "run_module"} and isinstance(expr.value, ast.Name) and expr.value.id == "runpy":
                return f"runpy.{expr.attr}"
        return None

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._add_mention(alias.name.split(".")[0], node.lineno)
            self._add_mention(alias.name.split(".")[-1], node.lineno)
            if alias.asname:
                self._add_mention(alias.asname, node.lineno)
            if alias.name in self.internal_modules:
                self.scope.imported_modules.append((alias.name, node.lineno))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = _resolve_relative_module(
            self.mod_meta.name, self.mod_meta.is_package, node.level, node.module
        )
        if base:
            self._add_mention(base.split(".")[0], node.lineno)
            self._add_mention(base.split(".")[-1], node.lineno)
            if base in self.internal_modules:
                self.scope.imported_modules.append((base, node.lineno))
        for alias in node.names:
            if alias.name != "*":
                self._add_mention(alias.name, node.lineno)
                if not base or base.split(".")[0] not in self.internal_modules:
                    self._add_bare_ident(alias.name, node.lineno)
            if alias.asname:
                self._add_mention(alias.asname, node.lineno)
            if base:
                sub = f"{base}.{alias.name}"
                if sub in self.internal_modules:
                    self.scope.imported_modules.append((sub, node.lineno))

    def visit_Assign(self, node: ast.Assign) -> None:
        self._assign_rhs_ids.add(id(node.value))
        rhs_ctor = (
            _dotted_name(node.value.func)
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, (ast.Name, ast.Attribute))
            else None
        )
        for t in node.targets:
            if isinstance(t, ast.Name):
                self._assign_lhs_ids.add(id(t))
                dk = self._dynamic_kind(node.value)
                if dk:
                    self.local_dyn[t.id] = dk
                if rhs_ctor:
                    self.scope.ctor_vars.setdefault(t.id, set()).add(rhs_ctor)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._assign_rhs_ids.add(id(node.value))
            rhs_ctor = (
                _dotted_name(node.value.func)
                if isinstance(node.value, ast.Call) and isinstance(node.value.func, (ast.Name, ast.Attribute))
                else None
            )
        else:
            rhs_ctor = None
        if node.value is not None and isinstance(node.target, ast.Name):
            self._assign_lhs_ids.add(id(node.target))
            dk = self._dynamic_kind(node.value)
            if dk:
                self.local_dyn[node.target.id] = dk
            if rhs_ctor:
                self.scope.ctor_vars.setdefault(node.target.id, set()).add(rhs_ctor)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dk = self._dynamic_kind(node.func)
        if dk:
            if dk in {"import_module", "__import__"}:
                const_mod = _const_str_arg(node, kw_names=("name",))
                if const_mod is not None:
                    self.scope.const_module_calls.append((const_mod, node.lineno))
                    self._add_mention(const_mod.split(".")[0], node.lineno)
                else:
                    self.scope.blockers.append((f"non-constant {dk}()", node.lineno))
            elif dk == "runpy.run_module":
                const_mod = _const_str_arg(node, kw_names=("mod_name",))
                if const_mod is not None:
                    self.scope.const_module_calls.append((const_mod, node.lineno))
                    self._add_mention(const_mod.split(".")[0], node.lineno)
                else:
                    self.scope.blockers.append(("non-constant runpy.run_module()", node.lineno))
            elif dk == "runpy.run_path":
                self.scope.blockers.append(("runpy.run_path()", node.lineno))
            else:
                self.scope.blockers.append((f"{dk}()", node.lineno))

        self._call_func_ids.add(id(node.func))
        # Record potential repo objects (Class() or var) passed to external calls
        callee_dot = _dotted_name(node.func)
        if callee_dot:
            self.scope.instantiated_or_subclassed.append(callee_dot)
        _skip_obj_call_names = {
            "isinstance", "issubclass", "hasattr", "callable", "type", "id", "dir",
            "str", "bytes", "bytearray", "int", "float", "bool", "list", "dict",
            "set", "frozenset", "tuple", "repr", "len", "sorted", "reversed",
            "enumerate", "zip", "range", "super",
        }
        if not (isinstance(node.func, ast.Name) and node.func.id in _skip_obj_call_names):
            arg_candidates: list[str] = []

            def _collect_obj_arg(expr: ast.AST, d: int = 0) -> None:
                if d > 3:
                    return
                if isinstance(expr, ast.Call) and isinstance(expr.func, (ast.Name, ast.Attribute)):
                    cn = _dotted_name(expr.func)
                    if cn:
                        arg_candidates.append(cn)
                elif isinstance(expr, ast.Name):
                    arg_candidates.append(expr.id)
                elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                    for elt in expr.elts:
                        _collect_obj_arg(elt, d + 1)
                elif isinstance(expr, ast.Dict):
                    for val in expr.values:
                        if val is not None:
                            _collect_obj_arg(val, d + 1)

            for a in node.args:
                _collect_obj_arg(a)
            for kw in node.keywords:
                _collect_obj_arg(kw.value)

            if arg_candidates:
                is_ext_hint = False
                if callee_dot:
                    head = callee_dot.split(".")[0]
                    imp = self.mod_meta.imports.get(head)
                    if imp and (
                        (imp[0] == "module" and imp[1] not in self.internal_modules)
                        or (imp[0] == "symbol" and imp[1].rpartition(".")[0] not in self.internal_modules)
                    ):
                        is_ext_hint = True
                elif isinstance(node.func, ast.Attribute):
                    is_ext_hint = True
                self.scope.obj_arg_calls.append((callee_dot or "", is_ext_hint, arg_candidates))

        # Track call target -> argument names so bare pkg passed to helper propagates R_pkg
        callee_short = None
        if isinstance(node.func, ast.Name):
            callee_short = node.func.id
        elif isinstance(node.func, ast.Attribute):
            callee_short = node.func.attr
        if callee_short:
            for a in node.args:
                if isinstance(a, ast.Name):
                    self.scope.call_arg_names.setdefault(callee_short, []).append((a.id, a.lineno))
            for kw in node.keywords:
                if kw.arg:
                    self._add_mention(kw.arg, getattr(kw.value, "lineno", node.lineno))
                if isinstance(kw.value, ast.Name):
                    self.scope.call_arg_names.setdefault(callee_short, []).append(
                        (kw.value.id, getattr(kw.value, "lineno", node.lineno))
                    )

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._attr_base_ids.add(id(node.value))
        if isinstance(node.value, ast.Name):
            base_name = node.value.id
            imp = self.mod_meta.imports.get(base_name)
            if imp:
                imp_kind, imp_target = imp
                top = imp_target.split(".")[0]
                if imp_kind == "module" and imp_target not in self.internal_modules:
                    self.scope.ext_attr_mentions.setdefault(top, {}).setdefault(node.attr, node.lineno)
                elif imp_kind == "symbol" and imp_target.rpartition(".")[0] not in self.internal_modules:
                    # Wait: only skip if known different external package method/submod when modpath external
                    modpath = imp_target.rpartition(".")[0]
                    if modpath:
                        self.scope.ext_attr_mentions.setdefault(modpath.split(".")[0], {}).setdefault(
                            node.attr, node.lineno
                        )
                else:
                    self.scope.attr_mentions.setdefault(node.attr, node.lineno)
            else:
                self.scope.attr_mentions.setdefault(node.attr, node.lineno)
        else:
            self.scope.attr_mentions.setdefault(node.attr, node.lineno)

        self._add_mention(node.attr, node.lineno)
        dk = self._dynamic_kind(node)
        if dk and id(node) not in self._call_func_ids and id(node) not in self._assign_rhs_ids and id(node) not in self._attr_base_ids:
            if dk != "runpy.run_module":
                self.scope.blockers.append((f"{dk} reference", node.lineno))
        dotted = _dotted_name(node)
        if dotted and id(node) not in self._attr_base_ids and id(node) not in self._call_func_ids:
            # Wait: check parent wasn't attribute base (already added before visit!)
            self._add_bare(dotted, node.lineno)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        self._add_mention(node.id, node.lineno)
        self._add_bare_ident(node.id, node.lineno)
        if (
            id(node) not in self._attr_base_ids
            and id(node) not in self._call_func_ids
            and id(node) not in self._assign_lhs_ids
        ):
            self._add_bare(node.id, node.lineno)
            if id(node) not in self._assign_rhs_ids:
                dk = self._dynamic_kind(node)
                if dk and dk != "runpy.run_module":
                    self.scope.blockers.append((f"{dk} reference", node.lineno))

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and len(node.value) < _SHORT_STRING_MAX_LEN:
            for word in _IDENT_WORD_RE.findall(node.value):
                self._add_mention(word, node.lineno)
                self.scope.string_words.setdefault(word, node.lineno)


def _strip_leading_docstring(nodes: list[ast.AST]) -> list[ast.AST]:
    if (
        nodes
        and isinstance(nodes[0], ast.Expr)
        and isinstance(nodes[0].value, ast.Constant)
        and isinstance(nodes[0].value.value, str)
    ):
        return nodes[1:]
    return nodes


class SafetyNet:
    """AST name-based second opinion guarding against false-negative `unreachable` verdicts."""

    def __init__(
        self,
        repo_root: str | Path,
        extra_entrypoints: Optional[list[str]] = None,
        include_test_docs: bool = False,
    ) -> None:
        self.repo_root = Path(repo_root)
        self.include_test_docs = include_test_docs
        self.extra_entrypoints = list(extra_entrypoints or [])
        self._pyproject_scripts = self._load_pyproject_scripts()

        self._modules: dict[str, _ModuleMeta] = {}
        self._scopes: dict[str, _ScopeInfo] = {}
        self._byname: dict[str, set[str]] = {}
        self._classes_by_mod_name: dict[tuple[str, str], _ScopeInfo] = {}
        self._classes_by_short: dict[str, list[_ScopeInfo]] = {}

        self._index_repo()
        self._entry_keys, self._reachable_keys = self._compute_reachable()

    def _load_pyproject_scripts(self) -> dict[str, str]:
        pyproject = self.repo_root / "pyproject.toml"
        if not pyproject.exists():
            return {}
        try:
            cfg = loads_toml(pyproject.read_text(encoding="utf-8"))
        except Exception:
            return {}
        scripts: dict[str, str] = {}
        proj = cfg.get("project", {})
        if isinstance(proj, dict) and isinstance(proj.get("scripts"), dict):
            scripts.update({str(k): str(v) for k, v in proj["scripts"].items()})
        poetry = cfg.get("tool", {}).get("poetry", {}) if isinstance(cfg.get("tool"), dict) else {}
        if isinstance(poetry, dict) and isinstance(poetry.get("scripts"), dict):
            scripts.update({str(k): str(v) for k, v in poetry["scripts"].items()})
        return scripts

    def _discover_files(self) -> list[tuple[Path, Path, str, bool, bool]]:
        found: list[tuple[Path, Path, str, bool, bool]] = []
        for file in sorted(self.repo_root.rglob("*.py")):
            if any(part in _SKIP_DIRS for part in file.parts):
                continue
            rel = file.relative_to(self.repo_root)
            in_td = is_test_or_docs_relpath(rel)
            parts = list(rel.with_suffix("").parts)
            is_pkg = file.name == "__init__.py"
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            mod = ".".join(parts) if parts else file.stem
            found.append((file, rel, mod, is_pkg, in_td))
        return found

    def _index_repo(self) -> None:
        files = self._discover_files()
        parsed_trees: list[tuple[Path, str, str, bool, bool, ast.Module]] = []
        internal_modules: set[str] = set()

        for file, rel, mod, is_pkg, in_td in files:
            try:
                tree = ast.parse(file.read_text(encoding="utf-8", errors="ignore"), filename=str(file))
            except Exception:
                continue
            internal_modules.add(mod)
            parsed_trees.append((rel, mod, str(rel), is_pkg, in_td, tree))

        # Pre-pass: extract per-module imports and top-level dynamic / module aliases
        for rel, mod, rel_str, is_pkg, in_td, tree in parsed_trees:
            meta = _ModuleMeta(
                name=mod,
                rel_file=rel_str,
                is_package=is_pkg,
                is_test_or_docs=in_td,
            )
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.asname:
                            meta.imports[alias.asname] = ("module", alias.name)
                        else:
                            meta.imports[alias.name.split(".")[0]] = ("module", alias.name)
                elif isinstance(node, ast.ImportFrom):
                    base = _resolve_relative_module(mod, is_pkg, node.level, node.module)
                    for alias in node.names:
                        if alias.name == "*":
                            if base:
                                meta.star_imports.append(base)
                            continue
                        bname = alias.asname or alias.name
                        target = f"{base}.{alias.name}" if base else alias.name
                        meta.imports[bname] = ("symbol", target)

            # Simple top-level dynamic aliases & value aliases (`run = exec`, `m = yaml`)
            for stmt in tree.body:
                targets: list[ast.Name] = []
                rhs: Optional[ast.AST] = None
                if isinstance(stmt, ast.Assign):
                    targets = [t for t in stmt.targets if isinstance(t, ast.Name)]
                    rhs = stmt.value
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                    targets = [stmt.target]
                    rhs = stmt.value
                if rhs is None or not targets:
                    continue
                rhs_dot = _dotted_name(rhs)
                if rhs_dot:
                    for t in targets:
                        meta.aliases.setdefault(t.id, []).append(rhs_dot)
                dk = _OwnScanner(meta, _ScopeInfo("", mod, "", "", rel_str, 1), {}, internal_modules)._dynamic_kind(rhs)
                if dk:
                    for t in targets:
                        meta.mod_dyn_aliases[t.id] = dk

            self._modules[mod] = meta

        # Propagate transitive dynamic aliases inside each module (2 passes for chains like a = exec; b = a)
        for mod, meta in self._modules.items():
            for _ in range(3):
                for lhs, rhss in meta.aliases.items():
                    if lhs in meta.mod_dyn_aliases:
                        continue
                    for rhs in rhss:
                        if rhs in meta.mod_dyn_aliases:
                            meta.mod_dyn_aliases[lhs] = meta.mod_dyn_aliases[rhs]
                            break

        # Build AST name-only scope graph
        for rel, mod, rel_str, is_pkg, in_td, tree in parsed_trees:
            meta = self._modules[mod]
            mod_key = f"{mod}:<module>"
            self._build_scope(
                nodes=list(tree.body),
                meta=meta,
                qual="",
                scope_key=mod_key,
                scope_name="<module>",
                lineno=1,
                cls_scope=None,
                decorators=[],
                extra_exprs=[],
                is_module=True,
                internal_modules=internal_modules,
            )

    def _build_scope(
        self,
        nodes: list[ast.stmt],
        meta: _ModuleMeta,
        qual: str,
        scope_key: str,
        scope_name: str,
        lineno: int,
        cls_scope: Optional[_ScopeInfo],
        decorators: list[ast.expr],
        extra_exprs: list[ast.expr],
        is_module: bool = False,
        is_class: bool = False,
        has_ext_base: bool = False,
        internal_modules: set[str] = frozenset(),
    ) -> _ScopeInfo:
        own: list[ast.AST] = [*decorators, *extra_exprs]
        registered_names: list[str] = []
        subclassed_bases: list[str] = []
        has_main_guard = False

        def walk(body: list[ast.AST]) -> None:
            nonlocal has_main_guard
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    n_qual = f"{qual}.{node.name}" if qual else node.name
                    n_key = f"{meta.name}:{n_qual}@{node.lineno}"
                    defaults: list[ast.expr] = list(node.args.defaults) + [
                        d for d in node.args.kw_defaults if d is not None
                    ]
                    own.extend(node.decorator_list)
                    for d_expr in defaults:
                        if any(isinstance(c, ast.Call) for c in ast.walk(d_expr)):
                            own.append(d_expr)
                    sub_scope = self._build_scope(
                        nodes=list(node.body),
                        meta=meta,
                        qual=n_qual,
                        scope_key=n_key,
                        scope_name=node.name,
                        lineno=node.lineno,
                        cls_scope=None,
                        decorators=list(node.decorator_list),
                        extra_exprs=defaults,
                        is_module=False,
                        is_class=False,
                        internal_modules=internal_modules,
                    )
                    if not meta.is_test_or_docs and _has_entrypoint_decorator(list(node.decorator_list)):
                        sub_scope.is_entrypoint = True
                    if cls_scope is not None:
                        cls_scope.class_methods.append((node.name, n_key))
                    if node.decorator_list and cls_scope is None:
                        registered_names.append(node.name)
                elif isinstance(node, ast.ClassDef):
                    c_qual = f"{qual}.{node.name}" if qual else node.name
                    c_key = f"{meta.name}:{c_qual}@{node.lineno}"
                    ext = any(
                        not (isinstance(b, ast.Name) and b.id == "object")
                        for b in node.bases
                    )
                    for kw in node.keywords:
                        if kw.arg == "metaclass":
                            ext = True
                    c_header: list[ast.expr] = [
                        *node.decorator_list,
                        *node.bases,
                        *[kw.value for kw in node.keywords],
                    ]
                    own.extend(c_header)
                    c_bases: list[str] = []
                    for b in node.bases:
                        bdot = _dotted_name(b)
                        if bdot and bdot != "object":
                            c_bases.append(bdot)
                            subclassed_bases.append(bdot)
                    c_info = _ScopeInfo(
                        key=c_key,
                        module=meta.name,
                        name=node.name,
                        qualname=c_qual,
                        rel_file=meta.rel_file,
                        lineno=node.lineno,
                        is_class=True,
                        is_test_or_docs=meta.is_test_or_docs,
                        class_has_ext_base=ext,
                        class_bases=c_bases,
                    )
                    self._build_scope(
                        nodes=list(node.body),
                        meta=meta,
                        qual=c_qual,
                        scope_key=c_key,
                        scope_name=node.name,
                        lineno=node.lineno,
                        cls_scope=c_info,
                        decorators=list(node.decorator_list),
                        extra_exprs=c_header,
                        is_module=False,
                        is_class=True,
                        has_ext_base=ext,
                        internal_modules=internal_modules,
                    )
                    registered_names.append(node.name)
                else:
                    if is_module and isinstance(node, ast.If) and _is_main_guard(node):
                        has_main_guard = True
                    kids = list(ast.iter_child_nodes(node))
                    if any(
                        isinstance(
                            c,
                            (
                                ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.ClassDef,
                                ast.stmt,
                                ast.excepthandler,
                            ),
                        )
                        for c in kids
                    ):
                        walk(kids)
                    else:
                        own.append(node)

        stripped_body = _strip_leading_docstring(list(nodes))
        walk(stripped_body)

        scope = cls_scope if (is_class and cls_scope is not None) else _ScopeInfo(
            key=scope_key,
            module=meta.name,
            name=scope_name,
            qualname=qual or "<module>",
            rel_file=meta.rel_file,
            lineno=lineno,
            is_module=is_module,
            is_class=is_class,
            is_entrypoint=bool(is_module and has_main_guard and not meta.is_test_or_docs),
            is_test_or_docs=meta.is_test_or_docs,
            class_has_ext_base=has_ext_base,
        )

        # Wait: when `_build_scope` runs for a ClassDef above, `c_info` was created before `_build_scope`;
        # copy populated `class_methods` onto `scope` and register in tables cleanly.
        if is_class and cls_scope is None:
            pass
        if is_class:
            # Find already-created child class_methods stored on the scope created at ClassDef
            pass

        scanner = _OwnScanner(meta, scope, meta.mod_dyn_aliases, internal_modules)
        for n in own:
            scanner.visit(n)
        for rn in registered_names:
            if rn not in scope.mentions:
                scope.mentions[rn] = lineno
        if subclassed_bases:
            scope.instantiated_or_subclassed.extend(subclassed_bases)

        # Register in SafetyNet tables
        self._scopes[scope.key] = scope
        meta.scope_keys.append(scope.key)
        # Do not let prod name-lookups jump accidentally into excluded test/docs definitions
        # unless include_test_docs is enabled.
        if not scope.is_module and (self.include_test_docs or not scope.is_test_or_docs):
            self._byname.setdefault(scope.name, set()).add(scope.key)
            if scope.is_class:
                self._classes_by_mod_name[(meta.name, scope.qualname)] = scope
                self._classes_by_short.setdefault(scope.name, []).append(scope)

        return scope

    def _resolve_entrypoints(self) -> set[str]:
        entries: set[str] = {
            k for k, sc in self._scopes.items() if sc.is_entrypoint
        }

        def _match_spec(raw: str) -> list[str]:
            spec = raw.strip()
            if ":" in spec:
                mod_part, fn_part = spec.split(":", 1)
                mod_part = mod_part.replace("\\", "/")
                if mod_part.endswith(".py"):
                    mod_part = mod_part[:-3]
                mod_part = mod_part.strip("/").replace("/", ".")
                if mod_part.endswith(".__init__"):
                    mod_part = mod_part[: -len(".__init__")]
                hits = [
                    k
                    for k, sc in self._scopes.items()
                    if sc.module in {mod_part, f"src.{mod_part}"}
                    and (sc.qualname == fn_part or (fn_part == "<module>" and sc.is_module))
                ]
                return hits
            # Plain function/module name
            hits = [
                k
                for k, sc in self._scopes.items()
                if not sc.is_module
                and (sc.qualname == spec or sc.name == spec)
                and (self.include_test_docs or not sc.is_test_or_docs)
            ]
            if not hits:
                for cand in (f"{spec}:<module>", f"src.{spec}:<module>"):
                    if cand in self._scopes:
                        hits.append(cand)
            return hits

        for script_target in self._pyproject_scripts.values():
            for k in _match_spec(script_target):
                sc = self._scopes[k]
                if self.include_test_docs or not sc.is_test_or_docs:
                    entries.add(k)

        for raw in self.extra_entrypoints:
            for k in _match_spec(raw):
                entries.add(k)

        return entries

    def _module_ancestors(self, mod: str) -> list[str]:
        if not mod:
            return []
        parts = mod.split(".")
        return [".".join(parts[:i]) for i in range(1, len(parts) + 1)]

    def _resolve_bare_to_internal_module(self, mod_name: str, sym: str) -> Optional[str]:
        if sym in self._modules:
            return sym
        meta = self._modules.get(mod_name)
        if not meta:
            return None
        imp = meta.imports.get(sym)
        if imp:
            kind, target = imp
            if kind == "module" and target in self._modules:
                return target
            if kind == "symbol":
                tmod, _, tsym = target.rpartition(".")
                full = f"{tmod}.{tsym}" if tmod else tsym
                if full in self._modules:
                    return full
        return None

    def _compute_reachable(self) -> tuple[set[str], set[str]]:
        entries = self._resolve_entrypoints()
        if not entries:
            return set(), set()

        todo: deque[str] = deque()
        for e in sorted(entries):
            todo.append(e)
            sc = self._scopes.get(e)
            if sc:
                for anc in self._module_ancestors(sc.module):
                    mk = f"{anc}:<module>"
                    if mk in self._scopes:
                        todo.append(mk)

        seen: set[str] = set()
        protocol_classes: set[str] = set()

        def _resolve_class_scopes(cur_mod: str, cname: str) -> list[_ScopeInfo]:
            out: list[_ScopeInfo] = []
            cmeta = self._modules.get(cur_mod)
            if (cur_mod, cname) in self._classes_by_mod_name:
                out.append(self._classes_by_mod_name[(cur_mod, cname)])
            elif "." in cname:
                head, _, tail = cname.partition(".")
                tmod = self._resolve_bare_to_internal_module(cur_mod, head)
                if tmod and (tmod, tail) in self._classes_by_mod_name:
                    out.append(self._classes_by_mod_name[(tmod, tail)])
            elif cmeta and cname in cmeta.imports and cmeta.imports[cname][0] == "symbol":
                tmod, _, tsym = cmeta.imports[cname][1].rpartition(".")
                if (tmod, tsym) in self._classes_by_mod_name:
                    out.append(self._classes_by_mod_name[(tmod, tsym)])
            elif cname in self._classes_by_short:
                out.extend(self._classes_by_short[cname])
            return out

        def _activate_protocol_class(cobj: _ScopeInfo) -> None:
            cls_todo = deque([cobj])
            while cls_todo:
                cur_c = cls_todo.popleft()
                if cur_c.key in protocol_classes:
                    continue
                protocol_classes.add(cur_c.key)
                if cur_c.key not in seen:
                    todo.append(cur_c.key)
                for m_name, m_key in cur_c.class_methods:
                    if m_name in _STDLIB_PROTOCOL_METHOD_NAMES and m_key not in seen:
                        todo.append(m_key)
                for base_name in cur_c.class_bases:
                    for parent_c in _resolve_class_scopes(cur_c.module, base_name):
                        if parent_c.key not in protocol_classes:
                            cls_todo.append(parent_c)

        while todo:
            k = todo.popleft()
            if k in seen:
                continue
            sc = self._scopes.get(k)
            if sc is None:
                continue
            seen.add(k)

            # 1. Imported repo modules + constant import_module/runpy.run_module targets
            for tmod, _ in sc.imported_modules:
                for anc in self._module_ancestors(tmod):
                    mk = f"{anc}:<module>"
                    if mk in self._scopes and mk not in seen:
                        todo.append(mk)
            for const_mod, _ in sc.const_module_calls:
                for candidate in (const_mod, f"{const_mod}.__main__"):
                    for anc in self._module_ancestors(candidate):
                        mk = f"{anc}:<module>"
                        if mk in self._scopes and mk not in seen:
                            todo.append(mk)

            # 2. Star-imported internal modules
            meta = self._modules.get(sc.module)
            if meta:
                for smod in meta.star_imports:
                    for anc in self._module_ancestors(smod):
                        mk = f"{anc}:<module>"
                        if mk in self._scopes and mk not in seen:
                            todo.append(mk)

            # 3. Any name mentioned (identifier, attr, arg, short-string word, defined class/decorated fn)
            for name in sc.mentions:
                for vk in self._byname.get(name, ()):
                    if vk not in seen:
                        todo.append(vk)

            # 4. If `sc` is a class, add special methods (or ALL methods if external base)
            if sc.is_class:
                for m_name, m_key in sc.class_methods:
                    if m_name.startswith("__") and m_name.endswith("__"):
                        if m_key not in seen:
                            todo.append(m_key)
                    elif sc.class_has_ext_base and m_key not in seen:
                        todo.append(m_key)

            # 4b. If reachable code instantiates or subclasses a repo class, stdlib-protocol method names
            #     become candidate targets (e.g., write, read, close, flush, run, emit, send, handle, update).
            for cname in sc.instantiated_or_subclassed:
                for cobj in _resolve_class_scopes(sc.module, cname):
                    _activate_protocol_class(cobj)

            # 5. If a repo module or class is itself passed/used as a bare value (`vars(plug)`, `getmembers(T)`),
            #    or a repo object is passed to an external call (`closing(C())`), add ALL its members!
            for callee_dot, is_ext_hint, arg_syms in sc.obj_arg_calls:
                callee_is_repo_ctor = bool(
                    callee_dot
                    and (
                        (sc.module, callee_dot) in self._classes_by_mod_name
                        or (
                            meta
                            and callee_dot in meta.imports
                            and meta.imports[callee_dot][0] == "symbol"
                            and (
                                meta.imports[callee_dot][1].rpartition(".")[0],
                                meta.imports[callee_dot][1].rpartition(".")[2],
                            )
                            in self._classes_by_mod_name
                        )
                    )
                )
                callee_is_internal_fn = bool(
                    callee_dot
                    and not is_ext_hint
                    and (
                        callee_dot.split(".")[-1] in self._byname
                        or (
                            meta
                            and callee_dot.split(".")[0] in meta.imports
                            and meta.imports[callee_dot.split(".")[0]][1].split(".")[0] in self._modules
                        )
                    )
                )
                if callee_is_repo_ctor or (callee_is_internal_fn and not is_ext_hint):
                    continue
                mod_sc = self._scopes.get(f"{sc.module}:<module>")
                for asym in arg_syms:
                    cand_cls_names = [
                        asym,
                        *sorted(sc.ctor_vars.get(asym, ())),
                        *sorted(mod_sc.ctor_vars.get(asym, ()) if mod_sc else ()),
                    ]
                    for cname in cand_cls_names:
                        cshort = cname.split(".")[-1]
                        cls_targets: list[_ScopeInfo] = []
                        if (sc.module, cname) in self._classes_by_mod_name:
                            cls_targets.append(self._classes_by_mod_name[(sc.module, cname)])
                        elif meta and cname.split(".")[0] in meta.imports:
                            ik, itgt = meta.imports[cname.split(".")[0]]
                            tmod, _, tsym = itgt.rpartition(".")
                            if (tmod, tsym) in self._classes_by_mod_name:
                                cls_targets.append(self._classes_by_mod_name[(tmod, tsym)])
                        elif cshort in self._classes_by_short:
                            cls_targets.extend(self._classes_by_short[cshort])
                        for cobj in cls_targets:
                            for _, m_key in cobj.class_methods:
                                if m_key not in seen:
                                    todo.append(m_key)

            for bval in sc.bare_values:
                target_mod = self._resolve_bare_to_internal_module(sc.module, bval)
                if target_mod and target_mod in self._modules:
                    if self.include_test_docs or not self._modules[target_mod].is_test_or_docs:
                        for mk in self._modules[target_mod].scope_keys:
                            if mk not in seen:
                                todo.append(mk)
                # Repo class passed as bare value -> all its methods
                cls_sc = self._classes_by_mod_name.get((sc.module, bval))
                if cls_sc:
                    for _, m_key in cls_sc.class_methods:
                        if m_key not in seen:
                            todo.append(m_key)
                elif meta and bval in meta.imports and meta.imports[bval][0] == "symbol":
                    tmod, _, tsym = meta.imports[bval][1].rpartition(".")
                    cls_sc2 = self._classes_by_mod_name.get((tmod, tsym))
                    if cls_sc2:
                        for _, m_key in cls_sc2.class_methods:
                            if m_key not in seen:
                                todo.append(m_key)
                elif bval in self._classes_by_short:
                    for cobj in self._classes_by_short[bval]:
                        for _, m_key in cobj.class_methods:
                            if m_key not in seen:
                                todo.append(m_key)

        return entries, seen

    def _module_touches_pkg(self, mod_name: str, pkg: str, visited: Optional[set[str]] = None) -> bool:
        """True if `mod_name` imports/mentions `pkg` or re-exports from a module that touches `pkg`."""
        visited = visited or set()
        if mod_name in visited:
            return False
        visited.add(mod_name)
        meta = self._modules.get(mod_name)
        if not meta:
            return False
        for _, target in meta.imports.values():
            if target.split(".")[0] == pkg:
                return True
        for k in meta.scope_keys:
            if k in self._reachable_keys and pkg in self._scopes[k].mentions:
                return True
        # Re-export propagation (`from compat import y` / `from compat import *`)
        for smod in meta.star_imports:
            if smod.split(".")[0] == pkg or (
                smod in self._modules and self._module_touches_pkg(smod, pkg, visited)
            ):
                return True
        for _, target in meta.imports.values():
            tmod = target if target in self._modules else target.rpartition(".")[0]
            tsym = None if target in self._modules else target.rpartition(".")[2]
            if tmod in self._modules:
                tmeta = self._modules[tmod]
                # Only propagate if `tmod` aliases or star-reexports `pkg` (not unrelated `util.ok` calls!)
                if tsym and tsym in tmeta.imports:
                    _, sub_t = tmeta.imports[tsym]
                    if sub_t.split(".")[0] == pkg:
                        return True
                if tsym and tsym in tmeta.aliases and any(pkg in r.split(".") for r in tmeta.aliases[tsym]):
                    return True
                if tmeta.star_imports and self._module_touches_pkg(tmod, pkg, visited):
                    return True
        return False

    def _scope_reaches_pkg(self, pkg: str) -> set[str]:
        """Reachable scopes that can hold/access `pkg` (without conflating unrelated modules)."""
        r_pkg: set[str] = set()
        pkg_mods = {m for m in self._modules if self._module_touches_pkg(m, pkg)}
        for k in self._reachable_keys:
            sc = self._scopes[k]
            if sc.module in pkg_mods or pkg in sc.mentions:
                r_pkg.add(k)
            elif any(cm.split(".")[0] == pkg for cm, _ in sc.const_module_calls):
                r_pkg.add(k)

        # Propagate if a `r_pkg` scope passes `pkg` or a `pkg`-alias bare value into another scope
        queue = deque(sorted(r_pkg))
        while queue:
            cur_k = queue.popleft()
            sc = self._scopes[cur_k]
            meta = self._modules.get(sc.module)
            pkg_local_names: set[str] = {pkg}
            if meta:
                for alias, (ikind, itgt) in meta.imports.items():
                    if itgt.split(".")[0] == pkg:
                        pkg_local_names.add(alias)
                    elif ikind == "symbol":
                        tmod, _, tsym = itgt.rpartition(".")
                        tmeta = self._modules.get(tmod)
                        if tmeta and (
                            (tsym in tmeta.imports and tmeta.imports[tsym][1].split(".")[0] == pkg)
                            or tmod in pkg_mods and any(pkg in r.split(".") for r in tmeta.aliases.get(tsym, ()))
                        ):
                            pkg_local_names.add(alias)
                for aname, rhss in meta.aliases.items():
                    if any(r.split(".")[0] in pkg_local_names for r in rhss):
                        pkg_local_names.add(aname)

            for callee_name, args in sc.call_arg_names.items():
                if any(aname in pkg_local_names for aname, _ in args):
                    for vk in self._byname.get(callee_name, ()):
                        if vk in self._reachable_keys and vk not in r_pkg:
                            r_pkg.add(vk)
                            queue.append(vk)
        return r_pkg

    def check_finding(self, finding: Finding) -> SafetyNetResult:
        """Return `UNREACHABLE` only if no dynamic blockers or `(pkg, sym)` name witnesses exist."""
        if not self._entry_keys:
            return SafetyNetResult(
                verdict=StaticVerdict.UNRESOLVED,
                reasons=["safety net found no entry point in repository"],
            )

        blocker_reasons: list[str] = []
        for k in sorted(self._reachable_keys):
            sc = self._scopes[k]
            for desc, line in sc.blockers:
                blocker_reasons.append(f"safety net: {desc} at {sc.rel_file}:{line}")
        if blocker_reasons:
            return SafetyNetResult(
                verdict=StaticVerdict.UNRESOLVED,
                reasons=list(dict.fromkeys(blocker_reasons)),
            )

        witness_reasons: list[str] = []
        for pkg, sym in _sink_specs(finding):
            r_pkg = self._scope_reaches_pkg(pkg)
            if not r_pkg:
                continue

            if sym is None:
                # Advisory specifies no symbol: require actual usage/escape of `pkg` (call/attr, bare value,
                # imported symbol reference, const import_module, or short string), not merely an unused `import pkg`.
                for k in sorted(r_pkg):
                    sc = self._scopes[k]
                    meta = self._modules.get(sc.module)
                    hit_line: Optional[int] = None
                    if pkg in sc.ext_attr_mentions and sc.ext_attr_mentions[pkg]:
                        hit_line = min(sc.ext_attr_mentions[pkg].values())
                    if hit_line is None and pkg in sc.bare_values:
                        hit_line = sc.bare_values[pkg]
                    if hit_line is None and pkg in sc.bare_ident_mentions:
                        hit_line = sc.bare_ident_mentions[pkg]
                    if hit_line is None and pkg in sc.string_words:
                        hit_line = sc.string_words[pkg]
                    if hit_line is None and meta:
                        # `from pkg import fn` where `fn` is actually used in `sc`
                        for alias, (ikind, itgt) in meta.imports.items():
                            if ikind == "symbol" and itgt.split(".")[0] == pkg:
                                if alias in sc.bare_ident_mentions:
                                    hit_line = sc.bare_ident_mentions[alias]
                                    break
                                if alias in sc.attr_mentions:
                                    hit_line = sc.attr_mentions[alias]
                                    break
                                for amap in sc.ext_attr_mentions.values():
                                    if alias in amap:
                                        hit_line = amap[alias]
                                        break
                                if hit_line is not None:
                                    break
                    if hit_line is None:
                        for cm, cline in sc.const_module_calls:
                            if cm.split(".")[0] == pkg:
                                hit_line = cline
                                break
                    if hit_line is not None:
                        witness_reasons.append(
                            f"safety net: package '{pkg}' used at {sc.rel_file}:{hit_line}"
                        )
                continue

            for k in sorted(r_pkg):
                sc = self._scopes[k]
                # Does scope `sc` mention `sym` outside unrelated external module attributes (like `json.load`)?
                hit_line: Optional[int] = None

                # Direct identifier (`load`), keyword arg (`load=...`), or short string (`'load'`)
                # Note: `mentions` also includes `ast.Attribute.attr`, so check attribution explicitly!
                meta = self._modules.get(sc.module)
                # Explicit unqualified or internal-module attr (`m.load`, `y.load`)
                if sym in sc.attr_mentions:
                    hit_line = sc.attr_mentions[sym]
                # External module attr matching `pkg` specifically (`yaml.load`)
                if hit_line is None and pkg in sc.ext_attr_mentions and sym in sc.ext_attr_mentions[pkg]:
                    hit_line = sc.ext_attr_mentions[pkg][sym]
                # Short string word (`globals()['load']` or `'yaml.load'`)
                if hit_line is None and sym in sc.string_words:
                    hit_line = sc.string_words[sym]
                # Bare identifier (`from yaml import load; load()`, `load = yaml.load; load()`, `kwarg=`)
                if hit_line is None and sym in sc.bare_ident_mentions:
                    imp_info = meta.imports.get(sym) if meta else None
                    # Disqualify ONLY if `sym` is explicitly imported from another external package (`from json import load`)
                    # or an internal module that does not re-export `pkg` (e.g. `from cookiecutter.replay import load`).
                    disqualified_imp = False
                    if imp_info and imp_info[0] == "symbol":
                        tmod, _, _ = imp_info[1].rpartition(".")
                        t_top = tmod.split(".")[0]
                        if tmod in self._modules:
                            if not self._module_touches_pkg(tmod, pkg):
                                disqualified_imp = True
                        elif t_top and t_top != pkg:
                            disqualified_imp = True
                    if not disqualified_imp:
                        hit_line = sc.bare_ident_mentions[sym]

                if hit_line is not None:
                    witness_reasons.append(
                        f"safety net: symbol '{sym}' reachable alongside '{pkg}' at {sc.rel_file}:{hit_line}"
                    )

        if witness_reasons:
            return SafetyNetResult(
                verdict=StaticVerdict.UNRESOLVED,
                reasons=list(dict.fromkeys(witness_reasons)),
            )

        return SafetyNetResult(verdict=StaticVerdict.UNREACHABLE, reasons=[])
