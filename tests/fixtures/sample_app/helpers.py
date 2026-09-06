"""Standalone helpers. Holds the UNREACHABLE vulnerable sink (requests).

Nothing in the application imports or calls `fetch`, and it is not exposed to
the dynamic dispatcher in app.py — so the requests CVE is genuinely unreachable
(a transitively-present-but-unused dependency).
"""

import requests


def fetch(url):
    # SINK: requests.get — dead code, no entry point reaches it.
    return requests.get(url).text
