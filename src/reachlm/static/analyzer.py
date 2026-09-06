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
from collections import deque
from pathlib import Path
from typing import Optional

from reachlm.models import Finding, StaticVerdict, Tier1Result
from reachlm.static.index import RepoIndex, build_index
from reachlm.static.model import CallSite, RefKind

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
    norm = dist_name.replace("-", "_").lower()
    return _IMPORT_OVERRIDES.get(dist_name.lower(), norm)


class _JediResolver:
    """Best-effort jedi resolution of a call site to an internal function node."""

    def __init__(self, repo_root: Path, index: RepoIndex):
        self._index = index
        self._root = str(repo_root)
        self._scripts: dict[str, object] = {}
        try:
            import jedi

            self._jedi = jedi
            self._project = jedi.Project(self._root)
        except Exception:  # pragma: no cover - jedi optional at runtime
            self._jedi = None
            self._project = None

    def resolve(self, file: str, line: int, col: int) -> Optional[str]:
        if self._jedi is None:
            return None
        try:
            script = self._scripts.get(file)
            if script is None:
                script = self._jedi.Script(path=file, project=self._project)
                self._scripts[file] = script
            for d in script.goto(line, col, follow_imports=True):
                path = str(d.module_path) if d.module_path else None
                if path and path.startswith(self._root) and d.line:
                    nid = self._index.function_at(path, d.line)
                    if nid:
                        return nid
        except Exception:
            return None
        return None


class StaticAnalyzer:
    """Build the call graph for a repo and classify findings against it."""

    def __init__(
        self,
        repo_root: str | Path,
        extra_entrypoints: Optional[list[str]] = None,
        use_jedi: bool = True,
    ):
        self.repo_root = Path(repo_root)
        self.index = build_index(self.repo_root)
        self._jedi = _JediResolver(self.repo_root, self.index) if use_jedi else None
        self._resolve_all_calls()

        # Entry points: auto-detected (routes/CLI) + caller-declared extras.
        extras = set(extra_entrypoints or [])
        self.entry_nodes: set[str] = {
            fn.node_id for fn in self.index.functions.values() if fn.is_entrypoint
        }
        for fn in self.index.functions.values():
            if fn.node_id in extras or fn.qualname in extras:
                self.entry_nodes.add(fn.node_id)

        self._edges = self._build_edges()
        self._reachable, self._distance, self._parent = self._bfs()

    # --- graph construction ------------------------------------------------
    def _resolve_all_calls(self) -> None:
        for node_id, fn in self.index.functions.items():
            minfo = self.index.modules[fn.module]
            for call in self.index.raw_calls.get(node_id, []):
                fn.calls.append(self._resolve_call(call, fn.module, fn.file))

    def _resolve_call(self, node: ast.Call, module: str, file: str) -> CallSite:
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
            return self._resolve_attribute(func, minfo, file)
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
        # jedi fallback.
        if self._jedi:
            jnid = self._jedi.resolve(file, line, col)
            if jnid:
                return CallSite(RefKind.INTERNAL, line, target=jnid)
        return CallSite(RefKind.UNKNOWN, line)

    def _resolve_attribute(self, func: ast.Attribute, minfo, file: str) -> CallSite:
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
            # base is a local variable/param — try jedi, else unknown.
            if self._jedi:
                jnid = self._jedi.resolve(file, base.lineno, base.col_offset)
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
        for nid, fn in self.index.functions.items():
            for call in fn.calls:
                if call.kind is RefKind.INTERNAL and call.target:
                    edges[nid].add(call.target)
        return edges

    def _bfs(self) -> tuple[set[str], dict[str, int], dict[str, Optional[str]]]:
        reachable: set[str] = set()
        distance: dict[str, int] = {}
        parent: dict[str, Optional[str]] = {}
        queue: deque[tuple[str, int]] = deque()
        for entry in self.entry_nodes:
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

    def classify(self, finding: Finding) -> Tier1Result:
        sink_fns = self._sink_functions(finding)
        if not sink_fns:
            return Tier1Result(
                verdict=StaticVerdict.UNREACHABLE,
                unresolved_reasons=[
                    f"no call into '{finding.dependency.name}' found in repo"
                ],
            )

        # Reachable: any sink-containing function is reachable from an entry point.
        reachable_sinks = [s for s in sink_fns if s in self._reachable]
        if reachable_sinks:
            target = min(reachable_sinks, key=lambda s: self._distance[s])
            return Tier1Result(
                verdict=StaticVerdict.REACHABLE,
                distance=self._distance[target],
                path=self._path_to(target),
            )

        # No static path: is the sink plausibly reachable via dynamic dispatch?
        dyn_mods = self._dynamic_modules()
        container_refs = {
            ref
            for nid in self._reachable
            for ref in self.index.modules[self.index.functions[nid].module].container_refs
            if self.index.functions[nid].has_dynamic
        }
        for s in sink_fns:
            fn = self.index.functions[s]
            local_name = fn.qualname.split(".")[-1]
            if fn.module in dyn_mods or local_name in container_refs:
                return Tier1Result(
                    verdict=StaticVerdict.UNRESOLVED,
                    unresolved_reasons=self._dynamic_reasons(fn.module)
                    or ["dynamic dispatch may reach this sink"],
                )

        return Tier1Result(
            verdict=StaticVerdict.UNREACHABLE,
            unresolved_reasons=["no static or dynamic path from an entry point"],
        )

    def annotate(self, findings: list[Finding]) -> list[Finding]:
        """Set `tier1` on each finding in place and return the list."""
        for f in findings:
            f.tier1 = self.classify(f)
        return findings

    def relevant_functions(self, finding: Finding) -> dict[str, list[str]]:
        """Node ids Tier 2 should see for a finding: sinks, entry points, dynamic sites.

        Used to build targeted code slices for the LLM rather than whole files.
        """
        sinks = self._sink_functions(finding)
        entrypoints = [n for n in self.entry_nodes if n in self.index.functions]
        dynamic_sites = [
            nid for nid in self._reachable if self.index.functions[nid].has_dynamic
        ]
        return {"sinks": sinks, "entrypoints": entrypoints, "dynamic_sites": dynamic_sites}
