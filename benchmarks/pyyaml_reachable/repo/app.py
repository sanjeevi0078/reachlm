"""Reachable case: an untrusted entry point reaches yaml.load (CVE-2020-1747).

`handle_config` is the declared entry point; it calls `load_config`, which hits
the vulnerable sink. The benign trigger drives it with harmless YAML.
"""

import yaml


def handle_config(raw):
    # Untrusted entry point (declared in case.toml [static] entrypoints).
    return load_config(raw)


def load_config(raw):
    return yaml.load(raw)  # vulnerable sink
