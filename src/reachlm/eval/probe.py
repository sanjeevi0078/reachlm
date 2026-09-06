"""Ground-truth probe — runs INSIDE a case's isolated venv as a STANDALONE
script (no reachlm import), so the venv only needs `coverage` + the (possibly
ancient) vulnerable package on a compatible Python.

Invoked: `python probe.py --repo DIR --trigger MOD --sink SYM [--source MOD]`.
Prints the GroundTruth as one JSON line to stdout.

The confirmation logic mirrors reachlm.eval.groundtruth.confirm (kept in sync
deliberately): the in-package copy is used for in-process unit tests; this copy
runs under whatever interpreter the vulnerable dependency requires.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import traceback


def _resolve_callable(symbol_path):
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
    raise ImportError("could not resolve sink callable: " + symbol_path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--trigger", required=True)
    ap.add_argument("--sink", required=True)
    ap.add_argument("--source", default=None)
    args = ap.parse_args()

    sys.path.insert(0, args.repo)
    owner, attr = _resolve_callable(args.sink)
    original = getattr(owner, attr)
    state = {"hits": 0, "stack": []}

    def wrapper(*a, **k):
        state["hits"] += 1
        if not state["stack"]:
            state["stack"] = [s.rstrip() for s in traceback.format_stack()[:-1]]
        return original(*a, **k)

    notes = []
    source_file = None
    src_name = args.source or args.sink.rsplit(".", 1)[0]
    try:
        source_file = getattr(importlib.import_module(src_name), "__file__", None)
    except Exception as exc:  # noqa: BLE001
        notes.append("coverage source unavailable: " + str(exc))

    cov = None
    try:
        import coverage

        cov = coverage.Coverage(include=[source_file] if source_file else None)
    except Exception as exc:  # noqa: BLE001
        notes.append("coverage unavailable: " + str(exc))

    trigger_mod = importlib.import_module(args.trigger)
    setattr(owner, attr, wrapper)
    if cov is not None:
        cov.start()
    try:
        trigger_mod.run()
    finally:
        if cov is not None:
            cov.stop()
        setattr(owner, attr, original)

    covered = False
    if cov is not None and source_file:
        covered = len(cov.get_data().lines(source_file) or []) > 0

    print(
        json.dumps(
            {
                "reachable": state["hits"] > 0,
                "sink_hits": state["hits"],
                "sink_source_covered": covered,
                "source_file": source_file,
                "stack": state["stack"],
                "notes": notes,
            }
        )
    )


if __name__ == "__main__":
    main()
