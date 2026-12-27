"""Comment- and docstring-stripped candidate-edge context slicer.

Extracts the exact Phase-6 / Phase-3 edge input:
  - call site
  - relevant imports
  - relevant module-level tables
  - enclosing function (with class header if method)
  - candidate function (with decorators / class header if method)
with all Python `#` comments and docstrings removed, capped at 2,048 tokens.
If the needed context does not fit within 2,048 tokens, `fits_budget` is False
so downstream scorers conservatively keep the edge.
"""

from __future__ import annotations

import ast
import glob
import io
import textwrap
import tokenize
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from reachlm.static.index import RepoIndex, _expr_symbols
from reachlm.static.model import CallGraphEdge

MAX_CONTEXT_TOKENS = 2048

EDGE_QUESTION_PROMPT = (
    "At this call site, can this candidate function be the one that runs? "
    "Answer `Y` or `N`."
)


@dataclass
class EdgeContextSlice:
    """Extracted prompt payload for scoring a single candidate edge."""

    edge_id: str
    caller: str
    target: str
    call_site: str
    relevant_imports: str
    relevant_tables: str
    enclosing_function: str
    candidate_function: str
    rendered_input: str
    token_count: int
    fits_budget: bool
    tokenizer_name: str
    metadata: dict[str, object] = field(default_factory=dict)


def _docstring_spans(source: str) -> list[tuple[int, int, bool]]:
    """Return sorted char-offset spans `(start_char, end_char, is_only_stmt)` for docstrings."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    line_starts = [0]
    for ln in lines:
        line_starts.append(line_starts[-1] + len(ln))

    def _to_offset(lineno: int, col_offset: int) -> int:
        # AST col_offset is UTF-8 byte offset within the line.
        line_text = lines[lineno - 1]
        prefix_bytes = line_text.encode("utf-8")[:col_offset]
        char_col = len(prefix_bytes.decode("utf-8"))
        return line_starts[lineno - 1] + char_col

    spans: list[tuple[int, int, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.body:
                continue
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
                and first.end_lineno is not None
                and first.end_col_offset is not None
            ):
                start = _to_offset(first.lineno, first.col_offset)
                end = _to_offset(first.end_lineno, first.end_col_offset)
                is_only = (len(node.body) == 1) and not isinstance(node, ast.Module)
                spans.append((start, end, is_only))
    spans.sort()
    return spans


def strip_comments_and_docstrings(source: str) -> str:
    """Remove Python docstrings and `#` comments while preserving executable code."""
    if not source.strip():
        return ""

    working = textwrap.dedent(source)
    try:
        spans = _docstring_spans(working)
        for start, end, is_only in reversed(spans):
            replacement = "pass" if is_only else ""
            working = working[:start] + replacement + working[end:]
    except SyntaxError:
        pass

    # Strip `#` comments using tokenize (ignores `#` inside string literals).
    lines = working.splitlines(keepends=True)
    line_starts = [0]
    for ln in lines:
        line_starts.append(line_starts[-1] + len(ln))

    comment_spans: list[tuple[int, int]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(working).readline):
            if tok.type == tokenize.COMMENT:
                s_off = line_starts[tok.start[0] - 1] + tok.start[1]
                e_off = line_starts[tok.end[0] - 1] + tok.end[1]
                comment_spans.append((s_off, e_off))
        for s_off, e_off in reversed(comment_spans):
            working = working[:s_off] + working[e_off:]
    except tokenize.TokenError:
        pass

    cleaned_lines: list[str] = []
    prev_blank = False
    for raw_line in working.splitlines():
        trimmed = raw_line.rstrip()
        if not trimmed.strip():
            if cleaned_lines and not prev_blank:
                cleaned_lines.append("")
                prev_blank = True
            continue
        cleaned_lines.append(trimmed)
        prev_blank = False

    while cleaned_lines and cleaned_lines[-1] == "":
        cleaned_lines.pop()

    result = "\n".join(cleaned_lines)
    # Remove accidental empty-statement lines where docstring removal left dangling blank line
    return result


def _identifiers_in_code(source: str) -> set[str]:
    names: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return names
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def _cached_qwen_tokenizer():
    """Return a cached Qwen2.5 `tokenizers.Tokenizer` if installed & cached, else None."""
    try:
        from tokenizers import Tokenizer
    except ImportError:
        return None

    hub = Path.home() / ".cache" / "huggingface" / "hub"
    patterns = [
        str(hub / "models--Qwen--Qwen2.5-Coder-*" / "snapshots" / "*" / "tokenizer.json"),
        str(hub / "models--mlx-community--Qwen2.5-*" / "snapshots" / "*" / "tokenizer.json"),
        str(hub / "models--Qwen--Qwen2.5-*" / "snapshots" / "*" / "tokenizer.json"),
    ]
    for pat in patterns:
        hits = sorted(glob.glob(pat))
        if hits:
            tok = Tokenizer.from_file(hits[-1])
            if not hasattr(tok, "encode") and hasattr(tok, "compile"):
                tok = tok.compile()
            return tok, Path(hits[-1]).parents[2].name
    return None


_DEFAULT_TOKENIZER_CACHE: Optional[tuple[object, str]] = None


def get_default_token_counter() -> tuple[Callable[[str], int], str]:
    """Return `(count_tokens_fn, tokenizer_name)`. Uses Qwen2.5 BPE if cached locally."""
    global _DEFAULT_TOKENIZER_CACHE
    if _DEFAULT_TOKENIZER_CACHE is None:
        cached = _cached_qwen_tokenizer()
        if cached is not None:
            _DEFAULT_TOKENIZER_CACHE = cached
        else:
            _DEFAULT_TOKENIZER_CACHE = (None, "approx_chars_div_3")
    tok, name = _DEFAULT_TOKENIZER_CACHE
    if tok is not None:
        return (lambda text: len(tok.encode(text).ids)), name
    # Conservative upper-bound fallback (~3 chars/token) so budget checks never undercount.
    return (lambda text: (len(text) + 2) // 3), name


def _extract_function_snippet(index: RepoIndex, node_id: str) -> str:
    fn = index.functions[node_id]
    mod = index.modules[fn.module]
    lines = mod.source_lines
    start = fn.decorators_start_lineno or fn.lineno
    body = "\n".join(lines[start - 1 : fn.end_lineno])
    stripped_body = strip_comments_and_docstrings(body)
    if fn.class_name and fn.class_name in mod.classes:
        cls = mod.classes[fn.class_name]
        header = strip_comments_and_docstrings(cls.header_source)
        if header:
            return f"{header}\n{stripped_body}"
    return stripped_body


def _relevant_imports_text(
    index: RepoIndex, mod_name: str, used_names: set[str]
) -> str:
    mod = index.modules[mod_name]
    if not mod.import_records:
        return ""
    lines: list[str] = []
    seen: set[str] = set()
    for _, _, bound_names, raw_src in mod.import_records:
        if "*" in bound_names or bool(bound_names & used_names):
            cleaned = strip_comments_and_docstrings(raw_src)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                lines.append(cleaned)
    return "\n".join(lines)


def _relevant_tables_text(
    index: RepoIndex,
    mod_name: str,
    used_names: set[str],
    candidate_short_names: set[str],
) -> str:
    mod = index.modules[mod_name]
    if not mod.tables:
        return ""
    lines: list[str] = []
    seen: set[str] = set()
    for tname, tdef in mod.tables.items():
        short_tname = tname.split(".")[-1]
        sym_shorts = {s.split(".")[-1] for s in tdef.symbols}
        if (
            short_tname in used_names
            or tname in used_names
            or bool(sym_shorts & candidate_short_names)
        ):
            cleaned = strip_comments_and_docstrings(tdef.source)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                lines.append(cleaned)
    return "\n".join(lines)


def _rel_file(repo_root: Optional[Path], file_path: str) -> str:
    if repo_root is None:
        return Path(file_path).name
    try:
        return str(Path(file_path).resolve().relative_to(repo_root.resolve()))
    except ValueError:
        return Path(file_path).name


def render_edge_prompt(
    call_site: str,
    relevant_imports: str,
    relevant_tables: str,
    enclosing_function: str,
    candidate_function: str,
) -> str:
    """Render the exact comment-free prompt text for the Y/N edge question."""
    sections = [
        f"### Call site\n{call_site}",
        (
            f"### Relevant imports\n```python\n{relevant_imports}\n```"
            if relevant_imports
            else "### Relevant imports\n(none)"
        ),
        (
            f"### Relevant module-level tables\n```python\n{relevant_tables}\n```"
            if relevant_tables
            else "### Relevant module-level tables\n(none)"
        ),
        f"### Enclosing function\n```python\n{enclosing_function}\n```",
        f"### Candidate function\n```python\n{candidate_function}\n```",
        f"### Question\n{EDGE_QUESTION_PROMPT}",
    ]
    return "\n\n".join(sections)


def slice_candidate_edge(
    index: RepoIndex,
    edge: CallGraphEdge,
    repo_root: Optional[Path] = None,
    max_tokens: int = MAX_CONTEXT_TOKENS,
    token_counter: Optional[Callable[[str], int]] = None,
) -> EdgeContextSlice:
    """Extract and token-budget one candidate edge context slice."""
    caller_fn = index.functions[edge.caller]
    cand_fn = index.functions[edge.target]

    enclosing_code = _extract_function_snippet(index, edge.caller)
    candidate_code = _extract_function_snippet(index, edge.target)
    clean_call_expr = strip_comments_and_docstrings(edge.call_expr) or edge.call_expr

    caller_rel = _rel_file(repo_root, caller_fn.file)
    cand_rel = _rel_file(repo_root, cand_fn.file)
    call_site_str = f"{caller_rel}:{edge.lineno} ({edge.caller}): `{clean_call_expr}`"

    caller_ids = _identifiers_in_code(enclosing_code)
    cand_ids = _identifiers_in_code(candidate_code)
    cand_shorts = {cand_fn.qualname.split(".")[-1], cand_fn.qualname}
    if cand_fn.class_name:
        cand_shorts.add(cand_fn.class_name.split(".")[-1])

    # Include tables in caller module (and candidate module if distinct), then refine used names.
    table_blocks: list[str] = []
    raw_tables: list[str] = []
    caller_tables = _relevant_tables_text(index, caller_fn.module, caller_ids, cand_shorts)
    if caller_tables:
        raw_tables.append(caller_tables)
        table_blocks.append(f"[{caller_rel}]\n{caller_tables}")
    cand_tables = ""
    if cand_fn.module != caller_fn.module:
        cand_tables = _relevant_tables_text(
            index, cand_fn.module, caller_ids | cand_ids, cand_shorts
        )
        if cand_tables:
            raw_tables.append(cand_tables)
            table_blocks.append(f"[{cand_rel}]\n{cand_tables}")
    relevant_tables = "\n\n".join(table_blocks)

    table_ids: set[str] = set()
    for tbl_src in raw_tables:
        table_ids.update(_identifiers_in_code(tbl_src))
    all_used = caller_ids | cand_ids | table_ids

    import_blocks: list[str] = []
    caller_imports = _relevant_imports_text(index, caller_fn.module, all_used)
    if caller_imports:
        import_blocks.append(f"[{caller_rel}]\n{caller_imports}")
    if cand_fn.module != caller_fn.module:
        cand_imports = _relevant_imports_text(index, cand_fn.module, all_used)
        if cand_imports:
            import_blocks.append(f"[{cand_rel}]\n{cand_imports}")
    relevant_imports = "\n\n".join(import_blocks)

    # Also format candidate header cleanly with its file/module path.
    cand_header = f"[{cand_rel} :: {cand_fn.qualname}]\n{candidate_code}"
    enc_header = f"[{caller_rel} :: {caller_fn.qualname}]\n{enclosing_code}"

    rendered = render_edge_prompt(
        call_site=call_site_str,
        relevant_imports=relevant_imports,
        relevant_tables=relevant_tables,
        enclosing_function=enc_header,
        candidate_function=cand_header,
    )

    if token_counter is None:
        counter_fn, tok_name = get_default_token_counter()
    else:
        counter_fn, tok_name = token_counter, "custom"

    tok_count = int(counter_fn(rendered))
    return EdgeContextSlice(
        edge_id=edge.edge_id,
        caller=edge.caller,
        target=edge.target,
        call_site=call_site_str,
        relevant_imports=relevant_imports,
        relevant_tables=relevant_tables,
        enclosing_function=enc_header,
        candidate_function=cand_header,
        rendered_input=rendered,
        token_count=tok_count,
        fits_budget=(tok_count <= max_tokens),
        tokenizer_name=tok_name,
        metadata={
            "pattern": edge.reason,
            "lineno": edge.lineno,
            "caller_file": caller_rel,
            "candidate_file": cand_rel,
        },
    )
