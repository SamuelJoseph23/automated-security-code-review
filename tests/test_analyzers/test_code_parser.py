"""Tests for Tree-sitter CodeParser and complexity metrics."""

from src.analyzers.code_parser import TREE_SITTER_AVAILABLE, CodeParser


def test_compute_metrics_python() -> None:
    parser = CodeParser()
    code = (
        "def add(a, b):\n"
        "    if a > 0:\n"
        "        return a + b\n"
        "    return b\n"
    )
    metrics = parser.compute_metrics(code, "python")
    assert metrics["loc"] >= 4
    assert metrics["sloc"] >= 4
    assert metrics["function_count"] >= 1
    assert metrics["max_complexity"] >= 2


def test_treesitter_parses_multiple_languages() -> None:
    parser = CodeParser()
    if not TREE_SITTER_AVAILABLE:
        return
    assert parser.parse("eval(x)", "python") is not None
    assert parser.parse("document.body.innerHTML = x;", "javascript") is not None
    assert parser.parse("class A { void f() {} }", "java") is not None
    assert parser.parse("void f(char* s) { strcpy(b, s); }", "cpp") is not None
