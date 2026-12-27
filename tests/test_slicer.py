import ast
from pathlib import Path

from reachlm.static import MAX_CONTEXT_TOKENS, StaticAnalyzer, strip_comments_and_docstrings


def test_strip_comments_and_docstrings_preserves_code_and_strings():
    src = '''"""Module docstring should vanish."""
# top comment
NAME = "# keep hash inside literal string"

class Worker:
    """Class docstring should vanish."""

    def handle(self, text):
        """Method docstring (# with hash) should vanish."""
        # inline whole-line comment
        tag = "safe # literal"  # trailing comment
        if not text:
            return tag
        return text

def empty_documented():
    """Only a docstring inside function."""
'''
    stripped = strip_comments_and_docstrings(src)
    assert "vanish" not in stripped
    assert "top comment" not in stripped
    assert "trailing comment" not in stripped
    assert "inline whole-line comment" not in stripped
    assert '"# keep hash inside literal string"' in stripped
    assert '"safe # literal"' in stripped
    # Must remain syntactically valid Python (empty_documented got `pass`).
    ast.parse(stripped)


def test_slicer_extracts_call_site_imports_tables_and_candidate(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "import yaml\nimport os  # unused import\n\n"
        "def safe_parse(x):\n"
        '    """Benign parser."""\n'
        "    return {'ok': x}\n\n"
        "def risky_parse(x):\n"
        '    """DANGEROUS comment: never called!"""\n'
        "    # misleading comment\n"
        "    return yaml.load(x)\n"
    )
    (tmp_path / "main.py").write_text(
        "from helpers import safe_parse, risky_parse\n"
        "import json\n\n"
        "PARSERS = {'safe': safe_parse}\n"
        "UNRELATED = {'other': 1}\n\n"
        "def route(data):\n"
        '    """Route docstring."""\n'
        "    # Route comment\n"
        "    fn = PARSERS.get('safe')\n"
        "    return fn(data)\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["route"])
    graph = analyzer.build_overapprox_graph()
    slices = analyzer.slice_candidate_edges(graph, token_counter=lambda s: len(s.split()))
    assert len(slices) == 1
    sl = slices[0]
    assert sl.fits_budget is True
    assert "PARSERS" in sl.relevant_tables
    assert "UNRELATED" not in sl.relevant_tables
    assert "from helpers import safe_parse, risky_parse" in sl.relevant_imports
    assert "import json" not in sl.relevant_imports
    assert "DANGEROUS" not in sl.rendered_input
    assert "misleading comment" not in sl.rendered_input
    assert "Route docstring" not in sl.rendered_input
    assert "At this call site, can this candidate function be the one that runs?" in sl.rendered_input


def test_slicer_marks_over_budget_for_huge_function(tmp_path):
    filler = "\n".join(f"    v{i} = {i} + 1" for i in range(600))
    (tmp_path / "big.py").write_text(
        "def target(x):\n"
        f"{filler}\n"
        "    return x\n\n"
        "ROUTES = {'t': target}\n\n"
        "def dispatch(k, x):\n"
        "    fn = ROUTES[k]\n"
        "    return fn(x)\n"
    )
    analyzer = StaticAnalyzer(tmp_path, extra_entrypoints=["dispatch"])
    slices = analyzer.slice_candidate_edges(max_tokens=MAX_CONTEXT_TOKENS)
    assert len(slices) == 1
    assert slices[0].token_count > MAX_CONTEXT_TOKENS
    assert slices[0].fits_budget is False
