"""Build a `RepoIndex`: parse every module, capture defs / imports / call sites.

This is the pure-`ast` half of Tier 1. Call *resolution* (deciding whether a
call edge is internal, external/sink, dynamic, or unknown) happens in
`analyzer.py`, which needs the whole-repo view; here we only record raw calls
and the per-module facts resolution depends on.
"""

from __future__ import annotations

import ast
from pathlib import Path

from reachlm.static.model import FunctionInfo, ModuleInfo

# Builtins whose use signals reflection / dynamic dispatch we cannot resolve.
_DYNAMIC_BUILTINS = {"getattr", "setattr", "__import__", "eval", "exec"}

# Decorator attribute names that mark a function as a web entry point.
_ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "websocket"}
# Decorator attribute names that mark a CLI command entry point.
_CLI_ATTRS = {"command", "group"}

_SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules", "build", "dist"}


class _ModuleVisitor(ast.NodeVisitor):
    """Walk one module, populating a `ModuleInfo` and its `FunctionInfo`s."""

    def __init__(self, module: str, file: str):
        self.module = ModuleInfo(name=module, file=file)
        self.functions: dict[str, FunctionInfo] = {}
        # node_id -> raw ast.Call nodes (resolved later, repo-wide).
        self.raw_calls: dict[str, list[ast.Call]] = {}
        self._scope: list[str] = []
        self._func_stack: list[str] = []

    # --- imports -----------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.module.imports[alias.asname] = ("module", alias.name)
            else:
                top = alias.name.split(".")[0]
                self.module.imports[top] = ("module", alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue  # star imports are unresolvable by ast; jedi handles them
            bound = alias.asname or alias.name
            target = f"{base}.{alias.name}" if base else alias.name
            self.module.imports[bound] = ("symbol", target)

    # --- scopes ------------------------------------------------------------
    def _qualname(self, name: str) -> str:
        prefix = ".".join(self._scope)
        return f"{prefix}.{name}" if prefix else name

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scope.append(node.name)
        for stmt in node.body:
            self.visit(stmt)
        self._scope.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qual = self._qualname(node.name)
        node_id = f"{self.module.name}:{qual}"
        info = FunctionInfo(
            node_id=node_id,
            module=self.module.name,
            qualname=qual,
            lineno=node.lineno,
            end_lineno=node.end_lineno or node.lineno,
            file=self.module.file,
        )
        self._detect_entrypoint(node, info)
        self.functions[node_id] = info
        self.raw_calls[node_id] = []

        self._func_stack.append(node_id)
        self._scope.append(node.name)
        for stmt in node.body:  # body only — skip decorators/args/returns
            self.visit(stmt)
        self._scope.pop()
        self._func_stack.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    # --- calls & containers ------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        if self._func_stack:
            self.raw_calls[self._func_stack[-1]].append(node)
        self.generic_visit(node)  # descend into nested calls / args

    def _collect_names(self, elts) -> None:
        for elt in elts:
            if isinstance(elt, ast.Name):
                self.module.container_refs.add(elt.id)

    def visit_Dict(self, node: ast.Dict) -> None:
        self._collect_names([v for v in node.values if v is not None])
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        self._collect_names(node.elts)
        self.generic_visit(node)

    def visit_Set(self, node: ast.Set) -> None:
        self._collect_names(node.elts)
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self._collect_names(node.elts)
        self.generic_visit(node)

    # --- entry-point detection --------------------------------------------
    def _detect_entrypoint(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, info: FunctionInfo
    ) -> None:
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            attr = target.attr if isinstance(target, ast.Attribute) else None
            name = target.id if isinstance(target, ast.Name) else None
            if attr in _ROUTE_ATTRS or name in _ROUTE_ATTRS:
                info.is_entrypoint = True
                info.entrypoint_reason = f"web route (@…{attr or name})"
                return
            if attr in _CLI_ATTRS or name in _CLI_ATTRS:
                info.is_entrypoint = True
                info.entrypoint_reason = f"CLI command (@…{attr or name})"
                return


class RepoIndex:
    """Whole-repo index: modules, functions, and helper lookups."""

    def __init__(self) -> None:
        self.modules: dict[str, ModuleInfo] = {}
        self.functions: dict[str, FunctionInfo] = {}
        self.raw_calls: dict[str, list[ast.Call]] = {}
        # (module, local_name) -> node_id, for resolving names to internal defs.
        self.defs_by_local: dict[tuple[str, str], str] = {}

    @property
    def internal_modules(self) -> set[str]:
        return set(self.modules)

    def function_at(self, file: str, lineno: int) -> str | None:
        """Find the innermost function in `file` whose span contains `lineno`."""
        best: str | None = None
        best_span = None
        for fn in self.functions.values():
            if fn.file == file and fn.lineno <= lineno <= fn.end_lineno:
                span = fn.end_lineno - fn.lineno
                if best_span is None or span < best_span:
                    best, best_span = fn.node_id, span
        return best


def _module_name(repo_root: Path, file: Path) -> str:
    rel = file.relative_to(repo_root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else file.stem


def build_index(repo_root: str | Path) -> RepoIndex:
    """Parse all .py files under `repo_root` into a `RepoIndex`."""
    repo_root = Path(repo_root)
    index = RepoIndex()

    for file in sorted(repo_root.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in file.parts):
            continue
        module = _module_name(repo_root, file)
        info = ModuleInfo(name=module, file=str(file))
        try:
            tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
        except (SyntaxError, UnicodeDecodeError) as exc:
            info.parse_error = str(exc)
            index.modules[module] = info
            continue

        visitor = _ModuleVisitor(module, str(file))
        visitor.visit(tree)

        index.modules[module] = visitor.module
        for node_id, fn in visitor.functions.items():
            index.functions[node_id] = fn
            index.raw_calls[node_id] = visitor.raw_calls[node_id]
            index.defs_by_local[(fn.module, fn.qualname)] = node_id

    return index
