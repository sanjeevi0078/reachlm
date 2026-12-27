"""Build a `RepoIndex`: parse every module, capture defs / imports / call sites.

This is the pure-`ast` half of Tier 1. Call *resolution* (deciding whether a
call edge is internal, external/sink, dynamic, or unknown) happens in
`analyzer.py`, which needs the whole-repo view; here we only record raw calls
and the per-module facts resolution depends on.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Optional

from reachlm.compat import loads_toml
from reachlm.static.model import (
    AttrWrite,
    ClassInfo,
    FunctionInfo,
    FunctionSignature,
    ModuleInfo,
    SysModuleRead,
    TableDef,
    ValueRef,
    WithSite,
)

# Builtins whose use signals reflection / dynamic dispatch we cannot resolve.
_DYNAMIC_BUILTINS = {"getattr", "setattr", "__import__", "eval", "exec"}

# Decorator attribute names that mark a function as a web entry point.
_ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "websocket"}
# Decorator attribute names that mark a CLI command entry point.
_CLI_ATTRS = {"command", "group"}

_SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules", "build", "dist"}


def _source_slice(lines: list[str], start: int, end: int) -> str:
    if not lines or start < 1:
        return ""
    return "\n".join(lines[start - 1 : max(start, end)])


def _extract_signature(args: ast.arguments) -> FunctionSignature:
    pos_args = [*args.posonlyargs, *args.args]
    n_pos = len(pos_args)
    n_defaults = len(args.defaults)
    min_pos = max(0, n_pos - n_defaults)
    max_pos = None if args.vararg is not None else n_pos

    kwonly_req: set[str] = set()
    for kw, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is None:
            kwonly_req.add(kw.arg)

    keyword_accepting = {a.arg for a in args.args} | {a.arg for a in args.kwonlyargs}
    return FunctionSignature(
        param_names=[a.arg for a in pos_args] + [a.arg for a in args.kwonlyargs],
        keyword_accepting=keyword_accepting,
        kwonly_required=kwonly_req,
        min_positional=min_pos,
        max_positional=max_pos,
        has_vararg=args.vararg is not None,
        has_kwarg=args.kwarg is not None,
    )


def _resolve_relative_module(current_mod: str, is_package: bool, level: int, mod: str | None) -> str:
    if level == 0:
        return mod or ""
    parts = current_mod.split(".") if current_mod else []
    if not is_package and parts:
        parts = parts[:-1]
    pops = max(0, level - 1)
    if pops >= len(parts):
        base_parts: list[str] = []
    else:
        base_parts = parts[: len(parts) - pops]
    if mod:
        base_parts.extend(mod.split("."))
    return ".".join(base_parts)


def _expr_symbols(expr: ast.AST) -> list[str]:
    """Extract candidate symbol names / dotted names referenced in an AST expression."""
    out: list[str] = []

    def _walk(n: ast.AST) -> None:
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            parts: list[str] = []
            cur: ast.AST = n
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
                out.append(".".join(reversed(parts)))
                return
            _walk(n.value)
        elif isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            for e in n.elts:
                _walk(e)
        elif isinstance(n, ast.Dict):
            for v in n.values:
                if v is not None:
                    _walk(v)
        elif isinstance(n, ast.Call):
            for a in n.args:
                _walk(a)
            for kw in n.keywords:
                _walk(kw.value)
        elif isinstance(n, ast.IfExp):
            _walk(n.body)
            _walk(n.orelse)

    _walk(expr)
    return out


def _expr_dict_keys(expr: ast.AST) -> list[str]:
    keys: list[str] = []
    if isinstance(expr, ast.Dict):
        for k in expr.keys:
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                keys.append(k.value)
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "dict":
        for kw in expr.keywords:
            if kw.arg:
                keys.append(kw.arg)
    return keys


def _dotted_name(expr: ast.AST) -> str | None:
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


class _ModuleVisitor(ast.NodeVisitor):
    """Walk one module, populating a `ModuleInfo` and its `FunctionInfo`s."""

    def __init__(
        self,
        module: str,
        file: str,
        is_package: bool = False,
        source_lines: list[str] | None = None,
        raw_text: str = "",
    ):
        self.module = ModuleInfo(
            name=module,
            file=file,
            is_package=is_package,
            source_lines=source_lines or [],
            raw_text=raw_text,
        )
        self.module_node_id = f"{module}:<module>"
        module_fn = FunctionInfo(
            node_id=self.module_node_id,
            module=module,
            qualname="<module>",
            lineno=1,
            end_lineno=max(1, len(source_lines or [])),
            file=file,
            is_module_node=True,
        )
        self.functions: dict[str, FunctionInfo] = {self.module_node_id: module_fn}
        # node_id -> raw ast.Call nodes (resolved later, repo-wide).
        self.raw_calls: dict[str, list[ast.Call]] = {self.module_node_id: []}
        self.function_asts: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.decorator_calls: list[tuple[str, ast.AST]] = []  # (decorated_nid, decorator_expr)
        self._scope: list[str] = []
        self._class_stack: list[str] = []
        self._func_stack: list[str] = []
        self._param_stack: list[set[str]] = []
        self._call_func_ids: set[int] = set()
        self._const_getattr_targets: dict[int, str] = {}
        self._visited_attr_parts: set[int] = set()

    def _current_node_id(self) -> str:
        return self._func_stack[-1] if self._func_stack else self.module_node_id

    def _record_import_stmt(self, node: ast.stmt, bound_names: set[str], target_modules: list[str]) -> None:
        end = node.end_lineno or node.lineno
        src = _source_slice(self.module.source_lines, node.lineno, end)
        self.module.import_records.append((node.lineno, end, bound_names, src))
        cur = self._current_node_id()
        for tmod in target_modules:
            if tmod:
                self.module.import_edges.append((cur, tmod))

    # --- imports -----------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        bound: set[str] = set()
        targets: list[str] = []
        for alias in node.names:
            targets.append(alias.name)
            if alias.asname:
                self.module.imports[alias.asname] = ("module", alias.name)
                bound.add(alias.asname)
            else:
                top = alias.name.split(".")[0]
                self.module.imports[top] = ("module", alias.name)
                bound.add(top)
                bound.add(alias.name)
        self._record_import_stmt(node, bound, targets)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = _resolve_relative_module(self.module.name, self.module.is_package, node.level, node.module)
        bound: set[str] = set()
        targets: list[str] = [base] if base else []
        if base:
            bound.add(base.split(".")[0])
            bound.add(base)
        for alias in node.names:
            if alias.name == "*":
                if base:
                    self.module.star_imports.append(base)
                bound.add("*")
                continue  # star imports are opaque to ast import-map; jedi/overapprox handle them
            bname = alias.asname or alias.name
            target = f"{base}.{alias.name}" if base else alias.name
            self.module.imports[bname] = ("symbol", target)
            bound.add(bname)
            if base:
                targets.append(f"{base}.{alias.name}")
                self.module.import_from_sites.append(
                    (self._current_node_id(), base, alias.name, node.lineno)
                )
        self._record_import_stmt(node, bound, targets)

    # --- scopes ------------------------------------------------------------
    def _qualname(self, name: str) -> str:
        prefix = ".".join(self._scope)
        return f"{prefix}.{name}" if prefix else name

    def visit_If(self, node: ast.If) -> None:
        if not self._func_stack and _is_main_guard(node):
            self.module.has_main_block = True
            mod_fn = self.functions[self.module_node_id]
            mod_fn.is_entrypoint = True
            mod_fn.entrypoint_reason = "__main__ block"
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = []
        for b in node.bases:
            bases.extend(_expr_symbols(b))
        metaclass = None
        for kw in node.keywords:
            if kw.arg == "metaclass":
                metaclass = _dotted_name(kw.value)
        header_end = node.lineno
        if node.body:
            first = node.body[0]
            if first.lineno > node.lineno:
                header_end = first.lineno - 1
        header_src = _source_slice(self.module.source_lines, node.lineno, header_end)
        cls_qual = self._qualname(node.name)
        cls_info = ClassInfo(
            name=cls_qual,
            module=self.module.name,
            lineno=node.lineno,
            end_lineno=node.end_lineno or node.lineno,
            header_source=header_src,
            bases=bases,
            metaclass=metaclass,
        )
        self.module.classes[cls_qual] = cls_info
        self.module.class_creations.append((self._current_node_id(), cls_qual))
        for dec in node.decorator_list:
            self.visit(dec)
            self.module.value_refs.append(
                ValueRef(
                    node_id=self._current_node_id(),
                    lineno=node.lineno,
                    expr_name=cls_qual,
                    is_call_func=False,
                )
            )
        self._scope.append(node.name)
        self._class_stack.append(cls_qual)
        for stmt in node.body:
            self.visit(stmt)
        self._class_stack.pop()
        self._scope.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qual = self._qualname(node.name)
        node_id = f"{self.module.name}:{qual}"
        if node_id in self.functions:
            node_id = f"{self.module.name}:{qual}@{node.lineno}"
        dec_start = min((d.lineno for d in node.decorator_list), default=node.lineno)
        is_method = bool(self._class_stack and len(self._scope) == len(self._class_stack[-1].split(".")))
        cls_name = self._class_stack[-1] if is_method else None

        dec_names = []
        is_staticmethod = False
        is_classmethod = False
        is_property = False
        for dec in node.decorator_list:
            d_target = dec.func if isinstance(dec, ast.Call) else dec
            d_syms = _expr_symbols(d_target)
            for ds in d_syms:
                dec_names.append(ds)
                if ds == "staticmethod":
                    is_staticmethod = True
                elif ds == "classmethod":
                    is_classmethod = True
                elif ds == "property" or ds.endswith(".getter"):
                    is_property = True
                self.module.decorated_registries.setdefault(ds.split(".")[0], []).append(node_id)
                self.module.decorated_registries.setdefault(ds, []).append(node_id)
            self.decorator_calls.append((node_id, dec))
            if isinstance(dec, ast.Call):
                self.raw_calls[self._current_node_id()].append(dec)
            for ds in d_syms:
                if ds not in {"staticmethod", "classmethod", "property"}:
                    self.module.func_refs.add(qual)

        sig = _extract_signature(node.args)
        info = FunctionInfo(
            node_id=node_id,
            module=self.module.name,
            qualname=qual,
            lineno=node.lineno,
            end_lineno=node.end_lineno or node.lineno,
            file=self.module.file,
            decorators_start_lineno=dec_start,
            class_name=cls_name,
            is_method=is_method,
            is_staticmethod=is_staticmethod,
            is_classmethod=is_classmethod,
            signature=sig,
            decorators=dec_names,
        )
        self._detect_entrypoint(node, info)
        self.functions[node_id] = info
        self.raw_calls[node_id] = []
        self.function_asts[node_id] = node

        if cls_name and cls_name in self.module.classes:
            self.module.classes[cls_name].methods[node.name] = node_id
            if is_property:
                self.module.classes[cls_name].properties[node.name] = node_id

        self._func_stack.append(node_id)
        self._param_stack.append(set(sig.param_names))
        self._scope.append(node.name)
        for stmt in node.body:  # body only — skip decorators/args/returns
            self.visit(stmt)
        self._scope.pop()
        self._param_stack.pop()
        self._func_stack.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    # --- tables, calls, attr writes, with sites, sys.modules & value refs ---
    def _sys_modules_key(self, expr: ast.AST) -> tuple[bool, Optional[str], bool, bool]:
        """Return `(is_sys_modules_expr, const_key, is_self_name, is_dynamic)`."""
        def _is_sys_modules_obj(obj: ast.AST) -> bool:
            if isinstance(obj, ast.Attribute) and isinstance(obj.value, ast.Name):
                imp = self.module.imports.get(obj.value.id)
                if imp == ("module", "sys") and obj.attr == "modules":
                    return True
            if isinstance(obj, ast.Name):
                imp = self.module.imports.get(obj.id)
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

    def _record_attr_write(self, tgt: ast.Attribute, value: ast.AST, lineno: int) -> None:
        base_dotted = _dotted_name(tgt.value)
        rhs_dotted = _dotted_name(value)
        rhs_syms = _expr_symbols(value)
        cur_params = self._param_stack[-1] if self._param_stack else set()
        rhs_is_param = isinstance(value, ast.Name) and value.id in cur_params
        is_sm, sm_key, _, sm_dyn = self._sys_modules_key(value)
        cls_name = self._class_stack[-1] if self._class_stack else None
        self.module.attr_writes.append(
            AttrWrite(
                scope_node_id=self._current_node_id(),
                module=self.module.name,
                class_name=cls_name,
                base_dotted=base_dotted,
                attr_name=tgt.attr,
                rhs_dotted=rhs_dotted,
                rhs_symbols=rhs_syms,
                rhs_is_param=rhs_is_param,
                rhs_sys_modules_key=sm_key if is_sm else None,
                rhs_sys_modules_dynamic=sm_dyn if is_sm else False,
                lineno=lineno,
            )
        )

    def _record_table(self, name: str, value: ast.AST, node: ast.stmt) -> None:
        end = node.end_lineno or node.lineno
        src = _source_slice(self.module.source_lines, node.lineno, end)
        cls_name = self._class_stack[-1] if self._class_stack else None
        key = f"{cls_name}.{name}" if cls_name else name
        self.module.tables[key] = TableDef(
            name=key,
            module=self.module.name,
            lineno=node.lineno,
            end_lineno=end,
            symbols=_expr_symbols(value),
            literal_keys=_expr_dict_keys(value),
            source=src,
            class_name=cls_name,
        )
        if not self._func_stack and not self._class_stack:
            rhs = _dotted_name(value)
            if rhs:
                self.module.aliases.setdefault(name, []).append(rhs)

    def _record_class_body_refs(self, value: ast.AST) -> None:
        if not self._class_stack or self._func_stack:
            return
        cls_obj = self.module.classes.get(self._class_stack[-1])
        if cls_obj is None:
            return
        refs: list[str] = []
        if isinstance(value, ast.Call):
            fn = _dotted_name(value.func)
            if fn:
                refs.append(fn)
        refs.extend(_expr_symbols(value))
        for r in refs:
            if r and r not in cls_obj.body_refs:
                cls_obj.body_refs.append(r)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._record_class_body_refs(node.value)
        for tgt in node.targets:
            if isinstance(tgt, ast.Name) and not self._func_stack:
                self._record_table(tgt.id, node.value, node)
            elif isinstance(tgt, ast.Attribute):
                self._record_attr_write(tgt, node.value, node.lineno)
        for sym in _expr_symbols(node.value):
            self.module.func_refs.add(sym)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._record_class_body_refs(node.value)
            if isinstance(node.target, ast.Name) and not self._func_stack:
                self._record_table(node.target.id, node.value, node)
            elif isinstance(node.target, ast.Attribute):
                self._record_attr_write(node.target, node.value, node.lineno)
            for sym in _expr_symbols(node.value):
                self.module.func_refs.add(sym)
        self.generic_visit(node)

    def _visit_with(self, node: ast.With | ast.AsyncWith, is_async: bool) -> None:
        nid = self._current_node_id()
        for item in node.items:
            ctx = item.context_expr
            is_ctor = False
            dotted = _dotted_name(ctx)
            if isinstance(ctx, ast.Call):
                dotted = _dotted_name(ctx.func)
                is_ctor = True
            self.module.with_sites.append(
                WithSite(
                    node_id=nid,
                    lineno=node.lineno,
                    expr_dotted=dotted,
                    is_ctor_call=is_ctor,
                    is_async=is_async,
                )
            )
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        self._visit_with(node, is_async=False)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._visit_with(node, is_async=True)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        is_sm, sm_key, sm_self, sm_dyn = self._sys_modules_key(node)
        if is_sm:
            self.module.sys_module_reads.append(
                SysModuleRead(
                    node_id=self._current_node_id(),
                    lineno=node.lineno,
                    const_key=sm_key,
                    is_self_name=sm_self,
                    is_dynamic=sm_dyn,
                )
            )
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            for sym in _expr_symbols(node.value):
                self.module.func_refs.add(sym)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self.raw_calls[self._current_node_id()].append(node)
        if isinstance(node.func, (ast.Name, ast.Attribute)):
            self._call_func_ids.add(id(node.func))
        is_sm, sm_key, sm_self, sm_dyn = self._sys_modules_key(node)
        if is_sm:
            self.module.sys_module_reads.append(
                SysModuleRead(
                    node_id=self._current_node_id(),
                    lineno=node.lineno,
                    const_key=sm_key,
                    is_self_name=sm_self,
                    is_dynamic=sm_dyn,
                )
            )
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and isinstance(node.args[0], (ast.Name, ast.Attribute))
        ):
            self._const_getattr_targets[id(node.args[0])] = node.args[1].value
        # setattr(base, "attr", val) -> attribute write
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "setattr"
            and len(node.args) >= 3
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            synthetic_tgt = ast.Attribute(value=node.args[0], attr=node.args[1].value)
            self._record_attr_write(synthetic_tgt, node.args[2], node.lineno)
        for arg in node.args:
            for sym in _expr_symbols(arg):
                self.module.func_refs.add(sym)
        for kw in node.keywords:
            for sym in _expr_symbols(kw.value):
                self.module.func_refs.add(sym)
        self.generic_visit(node)  # descend into nested calls / args

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) not in self._visited_attr_parts and isinstance(
            getattr(node, "ctx", None), ast.Load
        ):
            dotted = _dotted_name(node)
            if dotted:
                const_attr = self._const_getattr_targets.get(id(node))
                cur: ast.AST = node.value
                while isinstance(cur, ast.Attribute):
                    self._visited_attr_parts.add(id(cur))
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    self._visited_attr_parts.add(id(cur))
                self.module.value_refs.append(
                    ValueRef(
                        node_id=self._current_node_id(),
                        lineno=node.lineno,
                        expr_name=f"{dotted}.{const_attr}" if const_attr else dotted,
                        is_call_func=id(node) in self._call_func_ids,
                    )
                )
            elif isinstance(node.value, ast.Call):
                ctor_name = _dotted_name(node.value.func)
                if ctor_name:
                    self.module.value_refs.append(
                        ValueRef(
                            node_id=self._current_node_id(),
                            lineno=node.lineno,
                            expr_name=f"{ctor_name}().{node.attr}",
                            is_call_func=id(node) in self._call_func_ids,
                        )
                    )
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if id(node) not in self._visited_attr_parts and isinstance(
            getattr(node, "ctx", None), ast.Load
        ):
            const_attr = self._const_getattr_targets.get(id(node))
            self.module.value_refs.append(
                ValueRef(
                    node_id=self._current_node_id(),
                    lineno=node.lineno,
                    expr_name=f"{node.id}.{const_attr}" if const_attr else node.id,
                    is_call_func=id(node) in self._call_func_ids,
                )
            )

    def _collect_names(self, elts) -> None:
        for elt in elts:
            if isinstance(elt, ast.Name):
                self.module.container_refs.add(elt.id)
                self.module.func_refs.add(elt.id)
            elif isinstance(elt, ast.Attribute):
                for sym in _expr_symbols(elt):
                    self.module.func_refs.add(sym)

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
        self.function_asts: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.decorator_calls: dict[str, list[tuple[str, ast.AST]]] = {}
        # (module, local_name) -> node_id, for resolving names to internal defs.
        self.defs_by_local: dict[tuple[str, str], str] = {}
        self.all_defs_by_local: dict[tuple[str, str], list[str]] = {}
        self.pyproject_scripts: dict[str, str] = {}
        self._funcs_by_file: dict[str, list[FunctionInfo]] = {}
        self.repo_short_names: set[str] = set()

    @property
    def internal_modules(self) -> set[str]:
        return set(self.modules)

    def function_at(self, file: str, lineno: int) -> str | None:
        """Find the innermost non-<module> function in `file` whose span contains `lineno`."""
        norm_file = str(Path(file).resolve())
        candidates = self._funcs_by_file.get(norm_file)
        if candidates is None:
            candidates = [fn for fn in self.functions.values() if not fn.is_module_node]
        best: str | None = None
        best_span = None
        for fn in candidates:
            if fn.is_module_node:
                continue
            if fn.lineno <= lineno <= fn.end_lineno:
                if candidates is self._funcs_by_file.get(norm_file) or str(Path(fn.file).resolve()) == norm_file:
                    span = fn.end_lineno - fn.lineno
                    if best_span is None or span < best_span:
                        best, best_span = fn.node_id, span
        return best


def _load_pyproject_scripts(repo_root: Path) -> dict[str, str]:
    pyproject = repo_root / "pyproject.toml"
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
    index.pyproject_scripts = _load_pyproject_scripts(repo_root)

    for file in sorted(repo_root.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in file.parts):
            continue
        module = _module_name(repo_root, file)
        is_package = file.name == "__init__.py"
        info = ModuleInfo(name=module, file=str(file), is_package=is_package)
        raw_text = ""
        try:
            raw_text = file.read_text(encoding="utf-8")
            tree = ast.parse(raw_text, filename=str(file))
        except (SyntaxError, UnicodeDecodeError) as exc:
            info.parse_error = str(exc)
            info.raw_text = raw_text
            index.modules[module] = info
            continue

        visitor = _ModuleVisitor(
            module,
            str(file),
            is_package=is_package,
            source_lines=raw_text.splitlines(),
            raw_text=raw_text,
        )
        visitor.visit(tree)

        index.modules[module] = visitor.module
        index.decorator_calls[module] = visitor.decorator_calls
        file_resolved = str(file.resolve())
        file_funcs: list[FunctionInfo] = []
        for node_id, fn in visitor.functions.items():
            index.functions[node_id] = fn
            index.raw_calls[node_id] = visitor.raw_calls[node_id]
            if node_id in visitor.function_asts:
                index.function_asts[node_id] = visitor.function_asts[node_id]
            if not fn.is_module_node:
                index.defs_by_local[(fn.module, fn.qualname)] = node_id
                index.all_defs_by_local.setdefault((fn.module, fn.qualname), []).append(node_id)
                index.repo_short_names.add(fn.qualname.split(".")[-1])
                file_funcs.append(fn)
        index._funcs_by_file[file_resolved] = file_funcs

    return index
