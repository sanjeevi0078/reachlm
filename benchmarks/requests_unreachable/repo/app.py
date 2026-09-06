"""Unreachable case: requests is a dependency but its vulnerable API is dead code.

The entry point `handle` never touches requests; `unused_fetch` (which does) is
never called from any executable path. CVE-2018-18074 is present but unreachable.
"""


def handle(text):
    # Untrusted entry point — does not use requests at all.
    return text.upper()
