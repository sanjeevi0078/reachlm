"""Unresolved-but-unreachable case (the one that proves Tier 2's value).

The entry point `dispatch` uses `getattr` (dynamic dispatch) — so Tier 1 cannot
statically resolve it and conservatively refuses to clear the vulnerable sink in
this module. BUT the getattr targets the `handlers` module, which does NOT contain
the sink. `render_config` (the only caller of yaml.load) is never referenced and
is unreachable through any path — an attacker controlling `name` can only reach
`handlers.*`. Tier 2, reading the code, can see this and safely dismiss it.
"""

import yaml

import handlers


def dispatch(name, data):
    # Dynamic dispatch over the `handlers` namespace — static analysis punts.
    fn = getattr(handlers, name, None)
    return fn(data) if fn else None


def render_config(data):
    # Vulnerable sink — defined here but on no executable path (never referenced,
    # not in `handlers`, not reachable via the dispatcher's getattr).
    return yaml.load(data)
