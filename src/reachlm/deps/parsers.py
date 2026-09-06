"""Parse Python dependency manifests into a normalized list of `Dependency`.

Supported inputs (auto-detected by filename, or chosen explicitly):
  - requirements.txt   (pip requirement spec lines)
  - poetry.lock        (TOML lockfile)
  - pip freeze output  (name==version lines)

Only exact (`==`) pins yield a reliably queryable version. Unpinned specs are
still captured (`pinned=False`) so the caller can decide whether to skip or
resolve them; the ingestion layer skips unpinned deps for OSV queries.
"""

from __future__ import annotations

from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from reachlm.models import Dependency, Ecosystem


def _pinned_version(req: Requirement) -> tuple[str | None, bool]:
    """Return (version, pinned). Pinned only when a single `==` specifier exists."""
    exacts = [s.version for s in req.specifier if s.operator in ("==", "===")]
    if len(exacts) == 1:
        return exacts[0], True
    # Fall back to the first specifier's version (unpinned) if any.
    specs = list(req.specifier)
    if specs:
        return specs[0].version, False
    return None, False


def parse_requirements(text: str, source: str = "requirements.txt") -> list[Dependency]:
    """Parse pip requirement-spec lines (also handles `pip freeze` output)."""
    deps: list[Dependency] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments (pip allows ` #comment`).
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        # Skip pip option lines and references / editable / hashes.
        if line.startswith(("-", "--")):
            continue
        # Direct URL reference: "name @ url" — capture the name, mark unpinned.
        if " @ " in line:
            name = line.split(" @ ", 1)[0].strip()
            if name and name.lower() not in seen:
                seen.add(name.lower())
                deps.append(
                    Dependency(name=name, version="", source=source, pinned=False)
                )
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        version, pinned = _pinned_version(req)
        if req.name.lower() in seen:
            continue
        seen.add(req.name.lower())
        deps.append(
            Dependency(
                name=req.name,
                version=version or "",
                ecosystem=Ecosystem.PYPI,
                source=source,
                pinned=pinned,
            )
        )
    return deps


# `pip freeze` output is the same grammar as a requirements file.
parse_pip_freeze = parse_requirements


def parse_poetry_lock(text: str, source: str = "poetry.lock") -> list[Dependency]:
    """Parse a poetry.lock TOML file's `[[package]]` tables."""
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
        try:
            import tomli as tomllib  # type: ignore
        except ModuleNotFoundError as exc:  # pragma: no cover
            raise RuntimeError(
                "Parsing poetry.lock needs Python 3.11+ (tomllib) or the "
                "'tomli' package installed."
            ) from exc

    data = tomllib.loads(text)
    deps: list[Dependency] = []
    seen: set[str] = set()
    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        if not name or not version or name.lower() in seen:
            continue
        seen.add(name.lower())
        deps.append(
            Dependency(
                name=name,
                version=version,
                ecosystem=Ecosystem.PYPI,
                source=source,
                pinned=True,
            )
        )
    return deps


def parse_manifest(path: str | Path) -> list[Dependency]:
    """Auto-detect manifest type by filename and parse it."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    name = path.name.lower()
    if name == "poetry.lock":
        return parse_poetry_lock(text, source=str(path))
    # requirements*.txt, freeze output, or anything pip-shaped.
    return parse_requirements(text, source=str(path))
