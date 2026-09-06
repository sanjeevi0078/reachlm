"""Config loading helper. Holds the REACHABLE vulnerable sink (PyYAML)."""

import yaml


def load_config(raw):
    # SINK: yaml.load — reached statically from the /config route via app.upload_config.
    return yaml.load(raw)
