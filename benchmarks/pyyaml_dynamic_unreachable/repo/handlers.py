"""The only namespace the dispatcher's getattr can reach — all safe, no sink."""


def echo(data):
    return data


def upper(data):
    return data.decode().upper() if isinstance(data, bytes) else str(data).upper()
