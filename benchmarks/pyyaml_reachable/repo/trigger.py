"""Benign trigger: drives the entry point with safe input. NOT an exploit — the
YAML is harmless; we only confirm that the vulnerable sink executes.
"""

import app


def run():
    return app.handle_config(b"name: alice\nrole: reader\n")
