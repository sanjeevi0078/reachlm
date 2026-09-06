from pathlib import Path

from reachlm.deps import parse_pip_freeze, parse_poetry_lock, parse_requirements

FIXTURES = Path(__file__).parent / "fixtures"


def test_requirements_parses_pins_and_skips_options():
    text = """
    # a comment
    PyYAML==5.3.1
    Jinja2==2.10  # inline comment
    requests>=2.19.1
    flask[async]==2.0.1 ; python_version >= "3.8"
    -r other.txt
    --hash=sha256:deadbeef
    package @ https://example.com/pkg.whl
    """
    deps = {d.name.lower(): d for d in parse_requirements(text)}

    assert deps["pyyaml"].version == "5.3.1"
    assert deps["pyyaml"].pinned is True
    # >= specifier is captured but not treated as a reliable pin.
    assert deps["requests"].pinned is False
    # Extras + environment markers don't break name/version extraction.
    assert deps["flask"].version == "2.0.1"
    assert deps["flask"].pinned is True
    # Direct URL ref captured as unpinned; option lines skipped entirely.
    assert deps["package"].pinned is False
    assert "other.txt" not in deps


def test_requirements_dedupes_case_insensitively():
    deps = parse_requirements("PyYAML==5.3.1\npyyaml==5.3.1\n")
    assert len(deps) == 1


def test_pip_freeze_is_requirements_grammar():
    deps = {d.name.lower(): d for d in parse_pip_freeze("certifi==2024.2.2\nidna==3.6\n")}
    assert deps["certifi"].version == "2024.2.2"
    assert deps["idna"].pinned is True


def test_poetry_lock_parsing():
    text = (FIXTURES / "poetry_app" / "poetry.lock").read_text()
    deps = {d.normalized_name(): d for d in parse_poetry_lock(text)}
    assert deps["pyyaml"].version == "5.3.1"
    assert deps["jinja2"].version == "2.10"
    assert all(d.pinned for d in deps.values())
