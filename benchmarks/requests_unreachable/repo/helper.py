"""Dead code: imports the vulnerable requests API but is never called."""

import requests


def unused_fetch(url):
    return requests.get(url).text  # vulnerable sink — on no executable path
