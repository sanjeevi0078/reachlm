"""Dynamic ground-truth confirmation.

A finding is `reachable` iff a **benign** trigger causes the vulnerable sink to
actually execute. Primary signal: a monkeypatch wrapper around the vulnerable
callable records whether (and from where) it was called. Cross-check: coverage.py
confirms whether the sink's source lines executed — and, for unreachable claims,
that they did NOT execute across the whole driver run.

This is `reachability`, not exploitation: the trigger uses safe inputs and we
only observe that the symbol ran. No exploit is ever produced.
"""

from __future__ import annotations

import importlib
import traceback
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class GroundTruth:
    reachable: bool  # primary: did the wrapped sink execute?
    sink_hits: int
    stack: list[str] = field(default_factory=list)  # call stack at first hit
    sink_source_covered: bool = False  # cross-check: did sink source lines run?
    source_file: Optional[str] = None
    notes: list[str] = field(default_factory=list)


def _resolve_callable(symbol_path: str):
    """Resolve 'pkg.mod.func' to (owner_object, attribute_name).

    Tries the longest importable module prefix, then walks attributes — so it
    works for both `yaml.load` (func on a module) and `pkg.Class.method`.
    """
    parts = symbol_path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        modname = ".".join(parts[:i])
        try:
            mod = importlib.import_module(modname)
        except ImportError:
            continue
        owner = mod
        for attr in parts[i:-1]:
            owner = getattr(owner, attr)
        return owner, parts[-1]
    raise ImportError(f"could not resolve sink callable: {symbol_path}")


def confirm(
    sink_symbol: str,
    trigger: Callable[[], object],
    source_module: Optional[str] = None,
) -> GroundTruth:
    """Run `trigger` with the sink instrumented and report whether it executed.

    `sink_symbol` is the dotted path to the vulnerable callable (e.g. "yaml.load").
    `source_module` (optional) is the importable module whose source file coverage
    cross-checks — defaults to the sink's owning module.
    """
    owner, attr = _resolve_callable(sink_symbol)
    original = getattr(owner, attr)
    state = {"hits": 0, "stack": []}

    def wrapper(*args, **kwargs):
        state["hits"] += 1
        if not state["stack"]:
            state["stack"] = [s.rstrip() for s in traceback.format_stack()[:-1]]
        return original(*args, **kwargs)

    notes: list[str] = []
    source_file: Optional[str] = None
    cov = None
    src_name = source_module or sink_symbol.rsplit(".", 1)[0]
    try:
        src_mod = importlib.import_module(src_name)
        source_file = getattr(src_mod, "__file__", None)
    except Exception as exc:  # noqa: BLE001
        notes.append(f"coverage source unavailable for {src_name}: {exc}")

    try:
        import coverage

        cov = coverage.Coverage(include=[source_file] if source_file else None)
    except Exception as exc:  # noqa: BLE001 - coverage is a cross-check, not required
        notes.append(f"coverage unavailable: {exc}")

    setattr(owner, attr, wrapper)
    if cov is not None:
        cov.start()
    try:
        trigger()
    finally:
        if cov is not None:
            cov.stop()
        setattr(owner, attr, original)  # always restore

    covered = False
    if cov is not None and source_file:
        executed = cov.get_data().lines(source_file) or []
        covered = len(executed) > 0

    return GroundTruth(
        reachable=state["hits"] > 0,
        sink_hits=state["hits"],
        stack=state["stack"],
        sink_source_covered=covered,
        source_file=source_file,
        notes=notes,
    )
