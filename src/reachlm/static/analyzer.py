"""Tier-1 reachability classifier.

Resolves the raw calls captured by `index.py` into a call graph, locates the
vulnerable sink for each finding, and runs BFS from entry points to classify
each finding as reachable / unreachable / unresolved.

Resolution order for a call: ast import-map first, then a best-effort jedi
`goto` fallback. When neither can attribute a call (and it is a reflection /
dispatch construct) the call is tagged DYNAMIC so the finding can land in
`unresolved` instead of a false-negative `unreachable`.
"""

from __future__ import annotations

import ast
import time
from collections import deque
from pathlib import Path
from typing import Optional

from reachlm.models import Finding, StaticVerdict, Tier1Result
from reachlm.static.index import RepoIndex, build_index
from reachlm.static.model import CallSite, RefKind
from reachlm.static.overapprox import (
    OverApproxGraph,
    ReachabilityOutcome,
    build_overapprox_graph,
    collect_finding_sinks,
    finding_sink_specs,
    import_name_for_package,
    resolve_graph_reachability,
    runtime_roots_for_entries,
)
from reachlm.static.slicer import EdgeContextSlice, MAX_CONTEXT_TOKENS, slice_candidate_edge
from reachlm.static.safety_net import SafetyNet, is_test_or_docs_relpath

_SAFE_BUILTINS_CALL = {
    "len",
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "tuple",
    "bytes",
    "print",
    "range",
    "enumerate",
    "zip",
    "sorted",
    "min",
    "max",
    "sum",
    "any",
    "all",
    "isinstance",
    "issubclass",
    "hasattr",
    "callable",
    "type",
    "repr",
    "open",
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

# dist-name -> import-name for the common mismatches (module-level sinks).
_IMPORT_OVERRIDES = {
    "pyyaml": "yaml",
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "scikit-learn": "sklearn",
    "msgpack-python": "msgpack",
    "attrs": "attr",
}


def _import_name(dist_name: str) -> str:
    return import_name_for_package(dist_name)


def _normalize_entry_spec(spec: str) -> str:
    """Normalize `--entry path/to/mod.py:func` or `module:func` to canonical id."""
    spec = spec.strip()
    if ":" in spec:
        mod_part, fn_part = spec.split(":", 1)
        mod_part = mod_part.replace("\\", "/")
        if mod_part.endswith(".py"):
            mod_part = mod_part[:-3]
        mod_part = mod_part.strip("/").replace("/", ".")
        if mod_part.endswith(".__init__"):
            mod_part = mod_part[: -len(".__init__")]
        return f"{mod_part}:{fn_part}"
    return spec


class _JediResolver:
    """Best-effort jedi resolution of a call site to an internal function node."""

    def __init__(
        self,
        repo_root: Path,
        index: RepoIndex,
        deadline: Optional[float] = None,
    ):
        self._index = index
        self._root = str(repo_root)
        self._root_resolved = str(Path(self._root).resolve())
        self._deadline = deadline
        self.timed_out = False
        self.timeout_reason = ""
        self._scripts: dict[str, object] = {}
        self._norm_paths: dict[str, str] = {}
        self._cache: dict[tuple[str, int, int, Optional[str]], Optional[str]] = {}
        self._possible_names: set[str] = set(index.repo_short_names)
        for mod in index.modules.values():
            self._possible_names.update(mod.aliases.keys())
        try:
            import jedi

            self._jedi = jedi
            self._project = jedi.Project(self._root)
        except Exception:  # pragma: no cover - jedi optional at runtime
            self._jedi = None
            self._project = None

    def _norm(self, path_str: str) -> str:
        res = self._norm_paths.get(path_str)
        if res is None:
            res = str(Path(path_str).resolve())
            self._norm_paths[path_str] = res
        return res

    def resolve(
        self, file: str, line: int, col: int, expected_name: Optional[str] = None
    ) -> Optional[str]:
        if self._jedi is None or self.timed_out:
            return None
        if expected_name and expected_name not in self._possible_names:
            return None
        norm_file = self._norm(file)
        cache_key = (norm_file, line, col, expected_name)
        if cache_key in self._cache:
            return self._cache[cache_key]
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self.timed_out = True
            self.timeout_reason = "static analysis timed out during Jedi resolution"
            return None
        result: Optional[str] = None
        try:
            script = self._scripts.get(norm_file)
            if script is None:
                script = self._jedi.Script(path=norm_file, project=self._project)
                self._scripts[norm_file] = script
            matches: list[str] = []
            for d in script.goto(line, col, follow_imports=True):
                if getattr(d, "type", None) != "function":
                    continue
                if expected_name and getattr(d, "name", None) != expected_name:
                    continue
                path = self._norm(str(d.module_path)) if d.module_path else None
                if path and path.startswith(self._root_resolved) and d.line:
                    nid = self._index.function_at(path, d.line)
                    if nid and nid not in matches:
                        matches.append(nid)
            if len(matches) == 1:
                result = matches[0]
        except Exception:
            result = None
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self.timed_out = True
            self.timeout_reason = "static analysis timed out during Jedi resolution"
        self._cache[cache_key] = result
        return result


class StaticAnalyzer:
    """Build the call graph for a repo and classify findings against it."""

    def __init__(
        self,
        repo_root: str | Path,
        extra_entrypoints: Optional[list[str]] = None,
        use_jedi: bool = True,
        timeout_seconds: Optional[float] = 30.0,
        include_test_docs: bool = False,
    ):
        self.repo_root = Path(repo_root)
        self.repo_root_resolved = self.repo_root.resolve()
        self.include_test_docs = include_test_docs
        self.timeout_seconds = timeout_seconds
        self._deadline: Optional[float] = (
            (time.monotonic() + timeout_seconds) if timeout_seconds is not None else None
        )
        self.index = build_index(self.repo_root)
        self._jedi = (
            _JediResolver(self.repo_root, self.index, deadline=self._deadline)
            if use_jedi
            else None
        )
        self._resolve_all_calls()
        init_timed_out = (
            self._deadline is not None and time.monotonic() >= self._deadline
        )

        # Entry points: auto-detected (routes/CLI/__main__), pyproject scripts, + caller-declared extras.
        # Test and docs folders are excluded from auto entry points by default.
        self.entry_nodes: set[str] = set()
        for fn in self.index.functions.values():
            if not fn.is_entrypoint:
                continue
            if not self.include_test_docs and self._in_test_or_docs(fn.file):
                fn.is_entrypoint = False
                fn.entrypoint_reason = None
                continue
            self.entry_nodes.add(fn.node_id)
        self._resolve_pyproject_entrypoints()
        self._resolve_extra_entrypoints(extra_entrypoints or [])

        self._overapprox_graph = build_overapprox_graph(
            self.index,
            self.entry_nodes,
            jedi_resolver=self._jedi,
            deadline=self._deadline,
        )
        if init_timed_out and not self._overapprox_graph.timed_out:
            self._overapprox_graph.timed_out = True
            self._overapprox_graph.timeout_reason = "static analysis timed out during call resolution"
        self.timed_out = bool(
            self._overapprox_graph.timed_out
            or (self._jedi is not None and self._jedi.timed_out)
            or init_timed_out
        )
        self._edges = self._build_edges()
        # Keep _reachable strictly on Precise (definite) edges for two-graph soundness
        # and backward-compatibility with Jedi star-import tests.
        self._reachable, self._distance, self._parent = self._bfs()
        self._overapprox_reachable = self._compute_overapprox_reachable()
        self._safety_net = SafetyNet(
            self.repo_root,
            extra_entrypoints=extra_entrypoints,
            include_test_docs=self.include_test_docs,
        )

    def _in_test_or_docs(self, file_path: str) -> bool:
        try:
            rel = Path(file_path).resolve().relative_to(self.repo_root_resolved)
        except Exception:
            return False
        return is_test_or_docs_relpath(rel)

    def _resolve_pyproject_entrypoints(self) -> None:
        for script_name, target in self.index.pyproject_scripts.items():
            norm = _normalize_entry_spec(target)
            matched = False
            for cand in (norm, f"src.{norm}"):
                if cand in self.index.functions:
                    fn = self.index.functions[cand]
                    if not self.include_test_docs and self._in_test_or_docs(fn.file):
                        continue
                    fn.is_entrypoint = True
                    fn.entrypoint_reason = f"console script ({script_name})"
                    self.entry_nodes.add(cand)
                    matched = True
            if not matched and ":" in norm:
                mod_part = norm.split(":", 1)[0]
                for mod_cand in (f"{mod_part}:<module>", f"src.{mod_part}:<module>"):
                    if mod_cand in self.index.functions:
                        fn = self.index.functions[mod_cand]
                        if not self.include_test_docs and self._in_test_or_docs(fn.file):
                            continue
                        fn.is_entrypoint = True
                        fn.entrypoint_reason = f"console script ({script_name})"
                        self.entry_nodes.add(mod_cand)

    def _resolve_extra_entrypoints(self, extra_entrypoints: list[str]) -> None:
        for raw in extra_entrypoints:
            norm = _normalize_entry_spec(raw)
            if not norm:
                continue
            if norm in self.index.functions:
                self.entry_nodes.add(norm)
                continue
            if f"src.{norm}" in self.index.functions:
                self.entry_nodes.add(f"src.{norm}")
                continue
            if f"{norm}:<module>" in self.index.functions:
                self.entry_nodes.add(f"{norm}:<module>")
                continue
            if f"src.{norm}:<module>" in self.index.functions:
                self.entry_nodes.add(f"src.{norm}:<module>")
                continue
            for fn in self.index.functions.values():
                if not fn.is_module_node and fn.qualname == norm:
                    self.entry_nodes.add(fn.node_id)

    def _compute_overapprox_reachable(self) -> set[str]:
        adj: dict[str, list[str]] = {}
        for edge in self._overapprox_graph.all_edges:
            adj.setdefault(edge.caller, []).append(edge.target)
        reached: set[str] = set()
        q: deque[str] = deque()
        for root in runtime_roots_for_entries(self.index, self.entry_nodes):
            if root not in reached:
                reached.add(root)
                q.append(root)
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt not in reached:
                    reached.add(nxt)
                    q.append(nxt)
        return reached

    # --- graph construction ------------------------------------------------
    def _resolve_all_calls(self) -> None:
        for node_id, fn in self.index.functions.items():
            if self._deadline is not None and time.monotonic() >= self._deadline:
                if self._jedi is not None:
                    self._jedi.timed_out = True
                    self._jedi.timeout_reason = "static analysis timed out during call resolution"
                break
            for call in self.index.raw_calls.get(node_id, []):
                fn.calls.append(self._resolve_call(call, fn.module, fn.file, fn.class_name))

    def _resolve_call(
        self, node: ast.Call, module: str, file: str, class_name: Optional[str] = None
    ) -> CallSite:
        minfo = self.index.modules[module]
        func = node.func
        line = getattr(func, "lineno", node.lineno)

        # --- dynamic-dispatch constructs (the deliberate blind-spot tagger) ---
        if isinstance(func, ast.Name) and func.id in {
            "getattr",
            "setattr",
            "__import__",
            "eval",
            "exec",
        }:
            return CallSite(RefKind.DYNAMIC, line, reason=f"{func.id}() reflection")
        if isinstance(func, ast.Attribute) and func.attr == "import_module":
            return CallSite(RefKind.DYNAMIC, line, reason="importlib.import_module()")
        if isinstance(func, ast.Subscript):
            return CallSite(
                RefKind.DYNAMIC, line, reason="subscript dispatch (container[...]())"
            )

        if isinstance(func, ast.Name):
            return self._resolve_name(func.id, minfo, file, func.lineno, func.col_offset)
        if isinstance(func, ast.Attribute):
            return self._resolve_attribute(func, minfo, file, class_name=class_name)
        return CallSite(RefKind.UNKNOWN, line)

    def _resolve_name(
        self, name: str, minfo, file: str, line: int, col: int
    ) -> CallSite:
        # Local def in the same module.
        nid = self.index.defs_by_local.get((minfo.name, name))
        if nid:
            return CallSite(RefKind.INTERNAL, line, target=nid)
        # Imported symbol.
        if name in minfo.imports:
            kind, target = minfo.imports[name]
            if kind == "symbol":
                modpath, _, sym = target.rpartition(".")
                inid = self.index.defs_by_local.get((modpath, sym)) or (
                    f"{modpath}:{sym}"
                    if f"{modpath}:{sym}" in self.index.functions
                    else None
                )
                if inid:
                    return CallSite(RefKind.INTERNAL, line, target=inid)
                return CallSite(
                    RefKind.EXTERNAL, line, module=modpath.split(".")[0], symbol=sym
                )
        # Class instantiation in same module / imports
        if name in minfo.classes:
            init_nid = self.index.defs_by_local.get((minfo.name, f"{name}.__init__"))
            if init_nid:
                return CallSite(RefKind.INTERNAL, line, target=init_nid)
            return CallSite(RefKind.UNKNOWN, line)
        # Jedi fallback: only when AST didn't find a safe builtin/class and target could exist in repo.
        if (
            self._jedi
            and not minfo.aliases.get(name)
            and name not in _SAFE_BUILTINS_CALL
            and (name in self.index.repo_short_names or minfo.star_imports)
        ):
            jnid = self._jedi.resolve(file, line, col, expected_name=name)
            if jnid:
                return CallSite(RefKind.INTERNAL, line, target=jnid)
        return CallSite(RefKind.UNKNOWN, line)

    def _resolve_attribute(
        self, func: ast.Attribute, minfo, file: str, class_name: Optional[str] = None
    ) -> CallSite:
        attr = func.attr
        base = func.value
        line = func.lineno

        if isinstance(base, ast.Name):
            if base.id in minfo.imports:
                kind, target = minfo.imports[base.id]
                if kind == "module":
                    inid = self.index.defs_by_local.get((target, attr)) or (
                        f"{target}:{attr}"
                        if f"{target}:{attr}" in self.index.functions
                        else None
                    )
                    if inid:
                        return CallSite(RefKind.INTERNAL, line, target=inid)
                    return CallSite(
                        RefKind.EXTERNAL, line, module=target.split(".")[0], symbol=attr
                    )
                # base is an imported symbol; a method call into its package.
                return CallSite(
                    RefKind.EXTERNAL, line, module=target.split(".")[0], symbol=attr
                )
            if base.id in {"self", "cls"} and class_name:
                mnid = self.index.defs_by_local.get((minfo.name, f"{class_name}.{attr}"))
                if mnid:
                    return CallSite(RefKind.INTERNAL, line, target=mnid)
                return CallSite(RefKind.UNKNOWN, line)
            # base is an unresolved variable/param — try jedi only on attr token if name exists in repo.
            if (
                self._jedi
                and base.id not in {"self", "cls"}
                and attr in self.index.repo_short_names
                and attr not in _STDLIB_VALUE_METHODS
                and func.end_lineno is not None
                and func.end_col_offset is not None
            ):
                attr_col = max(0, func.end_col_offset - len(attr))
                jnid = self._jedi.resolve(
                    file, func.end_lineno, attr_col, expected_name=attr
                )
                if jnid:
                    return CallSite(RefKind.INTERNAL, line, target=jnid)
            return CallSite(RefKind.UNKNOWN, line)

        # e.g. Template(...).render(...) — attribute on the result of a call.
        if (
            isinstance(base, ast.Call)
            and isinstance(base.func, ast.Name)
            and base.func.id in minfo.imports
        ):
            _, target = minfo.imports[base.func.id]
            return CallSite(
                RefKind.EXTERNAL, line, module=target.split(".")[0], symbol=attr
            )
        return CallSite(RefKind.UNKNOWN, line)

    def _build_edges(self) -> dict[str, set[str]]:
        edges: dict[str, set[str]] = {nid: set() for nid in self.index.functions}
        for edge in self._overapprox_graph.definite_edges:
            edges.setdefault(edge.caller, set()).add(edge.target)
        return edges

    def _bfs(self) -> tuple[set[str], dict[str, int], dict[str, Optional[str]]]:
        reachable: set[str] = set()
        distance: dict[str, int] = {}
        parent: dict[str, Optional[str]] = {}
        queue: deque[tuple[str, int]] = deque()
        for entry in runtime_roots_for_entries(self.index, self.entry_nodes):
            if entry in self.index.functions and entry not in reachable:
                reachable.add(entry)
                distance[entry] = 0
                parent[entry] = None
                queue.append((entry, 0))
        while queue:
            node, dist = queue.popleft()
            for nxt in self._edges.get(node, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    distance[nxt] = dist + 1
                    parent[nxt] = node
                    queue.append((nxt, dist + 1))
        return reachable, distance, parent

    def _path_to(self, node: str) -> list[str]:
        """Reconstruct the entry-point -> node path from BFS parent pointers."""
        chain: list[str] = []
        cur: Optional[str] = node
        while cur is not None:
            chain.append(cur)
            cur = self._parent.get(cur)
        return list(reversed(chain))

    # --- sink resolution & classification ---------------------------------
    def _sink_specs(self, finding: Finding) -> list[tuple[str, Optional[str]]]:
        """(import_module_top, symbol|None) pairs the finding's sink may match."""
        symbols = finding.advisory.affected_symbols
        if symbols:
            specs = []
            for s in symbols:
                mod, _, name = s.rpartition(".")
                specs.append((mod.split(".")[0] if mod else name, name or None))
            return specs
        return [(_import_name(finding.dependency.normalized_name()), None)]

    def _sink_functions(self, finding: Finding) -> list[str]:
        specs = self._sink_specs(finding)
        hits = []
        for nid, fn in self.index.functions.items():
            for call in fn.calls:
                if call.kind is not RefKind.EXTERNAL:
                    continue
                for mod, sym in specs:
                    if call.module == mod and (sym is None or call.symbol == sym):
                        hits.append(nid)
                        break
                else:
                    continue
                break
        return hits

    def _dynamic_modules(self) -> set[str]:
        """Modules of entry-reachable functions that contain dynamic dispatch."""
        mods = set()
        for nid in self._reachable:
            fn = self.index.functions[nid]
            if fn.has_dynamic:
                mods.add(fn.module)
        return mods

    def _dynamic_reasons(self, module: str) -> list[str]:
        reasons = []
        for nid in self._reachable:
            fn = self.index.functions[nid]
            if fn.module == module and fn.has_dynamic:
                for call in fn.calls:
                    if call.kind is RefKind.DYNAMIC:
                        reasons.append(f"{call.reason} at {Path(fn.file).name}:{call.lineno}")
        return reasons

    def _forced_unresolved_reasons(self, finding: Finding) -> list[str]:
        """Reasons that prevent proving `unreachable` even without a direct sink path."""
        reasons: list[str] = []
        specs = finding_sink_specs(finding)
        spec_mods = {m for m, _ in specs}
        spec_syms = {s for _, s in specs if s}
        dep_norm = finding.dependency.normalized_name()

        # 1. Relevant parse errors
        imported_targets = {
            target
            for mod_name, mod in self.index.modules.items()
            for caller_nid, target in mod.import_edges
            if caller_nid in self._overapprox_reachable
        }
        for mod_name, mod in self.index.modules.items():
            if not mod.parse_error:
                continue
            if not self.include_test_docs and self._in_test_or_docs(mod.file):
                is_imported = mod_name in imported_targets or any(t.startswith(f"{mod_name}.") for t in imported_targets)
                if not is_imported:
                    continue
            low = mod.raw_text.lower()
            mentions_dep = any(m.lower() in low for m in spec_mods) or dep_norm in low
            mentions_sym = any(s.lower() in low for s in spec_syms)
            is_imported = mod_name in imported_targets or any(t.startswith(f"{mod_name}.") for t in imported_targets)
            if is_imported or mentions_dep or mentions_sym or not self.entry_nodes:
                reasons.append(f"relevant file failed to parse ({Path(mod.file).name}: {mod.parse_error})")

        # 2. Star imports in entry-reachable modules that could supply the sink
        reachable_mods = {
            self.index.functions[nid].module
            for nid in self._overapprox_reachable
            if nid in self.index.functions
        }
        for mod_name in sorted(reachable_mods):
            mod = self.index.modules.get(mod_name)
            if not mod:
                continue
            for star_mod in mod.star_imports:
                star_top = star_mod.split(".")[0]
                if star_top in spec_mods:
                    reasons.append(
                        f"star import 'from {star_mod} import *' in {Path(mod.file).name} could supply vulnerable sink"
                    )
                elif star_mod not in self.index.modules:
                    # External star import: check if reachable nodes in this module contain matching unattributed calls/refs
                    has_unattr = any(
                        ref.expr_name.split(".")[0] not in mod.imports
                        and ref.expr_name.split(".")[0] not in _SAFE_BUILTINS_CALL
                        and (not spec_syms or ref.expr_name.split(".")[0] in spec_syms)
                        for ref in mod.value_refs
                        if ref.node_id in self._overapprox_reachable
                    )
                    if has_unattr:
                        reasons.append(
                            f"external star import 'from {star_mod} import *' in {Path(mod.file).name} could supply sink"
                        )
        return reasons

    def classify(self, finding: Finding) -> Tier1Result:
        """Classify `finding` using both Precise/Over-Approximate call graphs and the AST safety net."""
        sink_fns = self._sink_functions(finding)
        sinks = collect_finding_sinks(
            self.index, self._overapprox_graph, finding, definite_sink_nodes=sink_fns
        )
        forced = self._forced_unresolved_reasons(finding)
        outcome = resolve_graph_reachability(
            self._overapprox_graph,
            sink_functions=sorted(sinks.definite_sinks),
            pruned_edge_ids=set(),
            index=self.index,
            possible_sinks=sinks.possible_sinks,
            forced_reasons=forced,
        )
        if outcome.verdict is StaticVerdict.UNREACHABLE:
            sn = self._safety_net.check_finding(finding)
            if sn.verdict is not StaticVerdict.UNREACHABLE:
                scope_note = "calls happening inside third-party packages are outside the analysis"
                reasons = list(dict.fromkeys([*sn.reasons, scope_note]))
                return Tier1Result(
                    verdict=StaticVerdict.UNRESOLVED,
                    distance=None,
                    path=[],
                    unresolved_reasons=reasons,
                )
        return Tier1Result(
            verdict=outcome.verdict,
            distance=outcome.distance if outcome.verdict is StaticVerdict.REACHABLE else None,
            path=outcome.path if outcome.verdict is StaticVerdict.REACHABLE else [],
            unresolved_reasons=outcome.reasons,
        )

    def annotate(self, findings: list[Finding]) -> list[Finding]:
        """Set `tier1` on each finding in place using two-graph analysis."""
        for f in findings:
            f.tier1 = self.classify(f)
        return findings

    def relevant_functions(self, finding: Finding) -> dict[str, list[str]]:
        """Node ids Tier 2 should see for a finding: sinks, entry points, dynamic sites.

        Used to build targeted code slices for the LLM rather than whole files.
        """
        sinks_obj = collect_finding_sinks(
            self.index,
            self._overapprox_graph,
            finding,
            definite_sink_nodes=self._sink_functions(finding),
        )
        sinks = sorted(sinks_obj.definite_sinks | set(sinks_obj.possible_sinks))
        entrypoints = [n for n in self.entry_nodes if n in self.index.functions]
        dynamic_sites = sorted(
            {
                nid
                for nid in self._overapprox_reachable
                if nid in self.index.functions and self.index.functions[nid].has_dynamic
            }
            | {
                site.caller
                for site in self._overapprox_graph.unresolved_sites
                if site.caller in self._overapprox_reachable
            }
        )
        return {"sinks": sinks, "entrypoints": entrypoints, "dynamic_sites": dynamic_sites}

    def build_overapprox_graph(
        self, findings: Optional[list[Finding]] = None
    ) -> OverApproxGraph:
        """Return (or populate sink_map on) the two-graph structure."""
        if findings:
            self._overapprox_graph.sink_map = {
                f.key: sorted(
                    collect_finding_sinks(
                        self.index,
                        self._overapprox_graph,
                        f,
                        definite_sink_nodes=self._sink_functions(f),
                    ).definite_sinks
                )
                for f in findings
            }
        return self._overapprox_graph

    def resolve_reachability(
        self,
        finding: Finding,
        graph: Optional[OverApproxGraph] = None,
        pruned_edge_ids: Optional[set[str]] = None,
    ) -> ReachabilityOutcome:
        """Run two-graph BFS reachability over kept edges for one finding."""
        g = graph or self.build_overapprox_graph([finding])
        def_sinks = g.sink_map.get(finding.key) or self._sink_functions(finding)
        sinks = collect_finding_sinks(
            self.index, g, finding, definite_sink_nodes=def_sinks
        )
        return resolve_graph_reachability(
            g,
            sorted(sinks.definite_sinks),
            pruned_edge_ids=pruned_edge_ids,
            index=self.index,
            possible_sinks=sinks.possible_sinks,
            forced_reasons=self._forced_unresolved_reasons(finding),
        )

    def slice_candidate_edges(
        self,
        graph: Optional[OverApproxGraph] = None,
        max_tokens: int = MAX_CONTEXT_TOKENS,
        token_counter=None,
    ) -> list[EdgeContextSlice]:
        """Extract comment-free <= 2,048-token slices for all candidate edges."""
        g = graph or self.build_overapprox_graph()
        return [
            slice_candidate_edge(
                self.index,
                edge,
                repo_root=self.repo_root,
                max_tokens=max_tokens,
                token_counter=token_counter,
            )
            for edge in g.candidate_edges
        ]
