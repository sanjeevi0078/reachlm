"""Python 3.10+ compatibility helpers."""

from __future__ import annotations


def loads_toml(text: str) -> dict:
    """Parse TOML text using stdlib `tomllib` (3.11+) or `tomli` (3.10)."""
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
        try:
            import tomli as tomllib  # type: ignore
        except ModuleNotFoundError as exc:  # pragma: no cover
            raise RuntimeError(
                "Parsing TOML needs Python 3.11+ (tomllib) or the "
                "'tomli' package installed."
            ) from exc
    return tomllib.loads(text)
