"""Benign trigger: drives the dynamic dispatcher with safe input, exercising
jinja2.sandbox.SandboxedEnvironment with str.format_map through reflection
that static analysis could not resolve.
"""

import app


def run():
    return app.dispatch("report", "alice")
