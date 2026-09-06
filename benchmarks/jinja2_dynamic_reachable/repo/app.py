"""Unresolved-but-reachable case: the vulnerable jinja2 sink is reached ONLY via
dynamic dispatch (dict-of-callables + getattr), which static analysis cannot
resolve. The benign trigger drives the dispatcher and the sink genuinely runs.

Late binding (`jinja2.Template`, not `from jinja2 import Template`) so the
ground-truth wrapper observes the call.
"""

import sys

import jinja2


def dispatch(name, data):
    # Dynamic dispatch — static analysis lands this in `unresolved`.
    handler = HANDLERS.get(name) or getattr(sys.modules[__name__], name, None)
    return handler(data) if handler else None


def render_report(data):
    return jinja2.Template("Hello {{ name }}").render(name=data)  # vulnerable sink


HANDLERS = {"report": render_report}
