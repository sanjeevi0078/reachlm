"""Benign trigger: drives the dynamic dispatcher with safe input, reaching the
jinja2 sink through reflection that static analysis could not resolve.
"""

import app


def run():
    return app.dispatch("report", "alice")
