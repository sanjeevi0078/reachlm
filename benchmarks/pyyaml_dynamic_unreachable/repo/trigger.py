"""Benign trigger: drives the dispatcher to a safe handler. yaml.load is never
executed — confirming the sink is genuinely unreachable.
"""

import app


def run():
    return app.dispatch("echo", b"name: alice")
