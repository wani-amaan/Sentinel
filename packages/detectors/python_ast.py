"""Syntax-aware AST analyzer for Python source files.

Language coverage note: This module analyzes Python only using the standard
library `ast` parser. Non-Python files fall back to signature, entropy, and
textual context analysis.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from sentinel_detectors.entropy import analyze_entropy


_SENSITIVE_IDENT_TERMS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "secret",
    "token",
    "password",
    "passwd",
    "private_key",
    "client_secret",
    "access_key",
    "auth_key",
    "signing_key",
    "credential",
)

_ENV_CALL_NAMES = frozenset({"getenv", "environ"})


@dataclass(slots=True, frozen=True)
class AstCandidate:
    """Credential-like string literal discovered via Python AST inspection."""

    variable_name: str
    raw_value: str
    line_number: int
    column_start: int
    column_end: int
    construct_type: str
    line_text: str
    is_concatenated: bool = False


@dataclass(slots=True, frozen=True)
class PythonAstResult:
    """Result of parsing a single Python file."""

    candidates: tuple[AstCandidate, ...]
    assignment_names_by_line: dict[int, str]
    env_lookup_lines: frozenset[int]
    parse_error: str | None = None


def _is_sensitive_name(name: str) -> bool:
    lower = name.lower().replace("-", "_")
    return any(term in lower for term in _SENSITIVE_IDENT_TERMS)


def _extract_string_expr(node: ast.AST) -> tuple[str | None, bool]:
    """Resolve plain string constants and literal string concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, _ = _extract_string_expr(node.left)
        right, _ = _extract_string_expr(node.right)
        if left is not None and right is not None:
            return left + right, True
    if isinstance(node, ast.JoinedStr):
        # F-strings containing dynamic expressions are not hardcoded literals.
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                return None, False
        return "".join(parts), False
    return None, False


def _is_env_lookup(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ("getenv", "get"):
            if func.attr == "getenv":
                return True
            if isinstance(func.value, ast.Attribute) and func.value.attr == "environ":
                return True
        if isinstance(func, ast.Name) and func.id in _ENV_CALL_NAMES:
            return True
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
            return True
        if isinstance(node.value, ast.Name) and node.value.id == "environ":
            return True
    return False


def _target_name(target: ast.AST) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
        if isinstance(target.slice.value, str):
            return target.slice.value
    return None


def analyze_python_source(source: str) -> PythonAstResult:
    """Parse Python source safely without executing it."""
    if not source:
        return PythonAstResult((), {}, frozenset())

    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return PythonAstResult(
            (),
            {},
            frozenset(),
            parse_error=f"SyntaxError at line {exc.lineno}: {exc.msg}",
        )

    lines = source.splitlines()
    candidates: list[AstCandidate] = []
    names_by_line: dict[int, str] = {}
    env_lines: set[int] = set()

    def line_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return ""

    def record_if_candidate(
        *,
        name: str,
        node: ast.AST,
        construct_type: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        names_by_line.setdefault(lineno, name)

        if _is_env_lookup(node):
            env_lines.add(lineno)
            return

        if isinstance(node, ast.Dict):
            for key_node, val_node in zip(node.keys, node.values):
                if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                    record_if_candidate(
                        name=f"{name}.{key_node.value}",
                        node=val_node,
                        construct_type="dict_entry",
                    )
            return

        if not _is_sensitive_name(name):
            return

        literal, is_concat = _extract_string_expr(node)
        if not literal or len(literal) < 12:
            return
        if _is_env_lookup(node):
            return

        col_start = getattr(node, "col_offset", 0) + 1
        col_end = getattr(node, "end_col_offset", col_start + len(literal)) + 1

        # Keep concatenated literals or candidates that meet basic entropy checks
        # so the correlator can score and explain them.
        ent = analyze_entropy(literal)
        if is_concat or ent.exceeds_threshold or len(literal) >= 20:
            candidates.append(
                AstCandidate(
                    variable_name=name,
                    raw_value=literal,
                    line_number=lineno,
                    column_start=col_start,
                    column_end=col_end,
                    construct_type=construct_type,
                    line_text=line_at(lineno),
                    is_concatenated=is_concat,
                )
            )

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                name = _target_name(target)
                if name:
                    record_if_candidate(
                        name=name,
                        node=node.value,
                        construct_type="assignment",
                    )
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            name = _target_name(node.target)
            if name:
                record_if_candidate(
                    name=name,
                    node=node.value,
                    construct_type="annotated_assignment",
                )
        elif isinstance(node, ast.Call):
            if _is_env_lookup(node):
                env_lines.add(getattr(node, "lineno", 1))
            for kw in node.keywords:
                if kw.arg:
                    record_if_candidate(
                        name=kw.arg,
                        node=kw.value,
                        construct_type="keyword_argument",
                    )

    return PythonAstResult(
        candidates=tuple(candidates),
        assignment_names_by_line=names_by_line,
        env_lookup_lines=frozenset(env_lines),
    )
