"""Unresolved-but-reachable case: the vulnerable jinja2.sandbox sink is reached
ONLY via dynamic dispatch (dict-of-callables + getattr), which static analysis
cannot resolve. The benign trigger drives the dispatcher and the sink genuinely runs.

Late binding (`jinja2.sandbox.SandboxedEnvironment`, not `from jinja2.sandbox
import SandboxedEnvironment`) so the ground-truth wrapper observes the call.
"""

import sys

import jinja2.sandbox


def dispatch(name, data):
    # Dynamic dispatch — static analysis lands this in `unresolved`.
    handler = HANDLERS.get(name) or getattr(sys.modules[__name__], name, None)
    return handler(data) if handler else None


def render_report(data):
    env = jinja2.sandbox.SandboxedEnvironment()
    return env.from_string("{{ 'Hello {user}'.format_map(ctx) }}").render(
        ctx={"user": data}
    )


HANDLERS = {"report": render_report}
