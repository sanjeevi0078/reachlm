"""Sample Flask app exercising all three Tier-1 reachability outcomes.

  - PyYAML : REACHABLE   — /config route -> config_loader.load_config -> yaml.load
  - Jinja2 : UNRESOLVED  — render_report is only invoked via the dynamic dispatcher
                           (getattr / dict-of-callables), which static analysis
                           cannot resolve -> must NOT be called "unreachable"
  - requests: UNREACHABLE — lives in helpers.fetch, never reached (see helpers.py)
"""

import sys

from flask import Flask, request
from jinja2 import Template

from config_loader import load_config

app = Flask(__name__)


@app.route("/config", methods=["POST"])
def upload_config():
    # Entry point with a clean static path to the PyYAML sink.
    return load_config(request.data)


def render_report(template, context):
    # SINK: jinja2 Template().render — only ever reached via dynamic dispatch below.
    return Template(template).render(context)


HANDLERS = {"config": load_config, "report": render_report}


@app.route("/dispatch/<name>", methods=["POST"])
def dispatch(name):
    # Dynamic dispatch: dict-of-callables + getattr reflection on this module.
    # Static analysis cannot prove which handler runs -> "unresolved".
    handler = HANDLERS.get(name) or getattr(sys.modules[__name__], name, None)
    return handler(request.data) if handler else ("not found", 404)
