"""The scanner parser interface documents each abstract method (O104).

An abstract method body of `...` is an expression statement without effect, and
CodeQL reports it (py/ineffectual-statement). A docstring states the contract
instead and is not a statement CodeQL flags.
"""

from __future__ import annotations

import ast
from pathlib import Path

BASE = Path(__file__).resolve().parents[1] / "src" / "ascc" / "ingest" / "base.py"


def _abstract_methods() -> list[ast.FunctionDef]:
    tree = ast.parse(BASE.read_text(encoding="utf-8"))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any(isinstance(d, ast.Name) and d.id == "abstractmethod" for d in node.decorator_list)
    ]


def test_scanner_parser_keeps_its_three_abstract_methods() -> None:
    assert sorted(f.name for f in _abstract_methods()) == ["parse", "scanner_name", "sniff"]


def test_each_abstract_method_body_is_a_docstring_only() -> None:
    for func in _abstract_methods():
        assert len(func.body) == 1, func.name
        stmt = func.body[0]
        assert isinstance(stmt, ast.Expr), func.name
        assert isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str), func.name
        assert stmt.value.value.strip(), func.name
