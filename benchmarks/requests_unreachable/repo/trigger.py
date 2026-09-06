"""Benign trigger: exercises the real entry point. It never reaches requests,
so the sink's coverage stays at zero — confirming unreachability under the
provided driver.
"""

import app


def run():
    return app.handle("hello world")
