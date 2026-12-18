"""Tests for Python AST analyzer and intra-procedural taint analysis."""

from src.detectors.ast_analyzer import ASTSecurityAnalyzer
from src.detectors.taint_analyzer import PythonTaintAnalyzer


def test_ast_analyzer_resets_state_between_files() -> None:
    analyzer = ASTSecurityAnalyzer()
    vuln_issues = analyzer.analyze("eval(user_input)\n")
    assert len(vuln_issues) >= 1

    clean_issues = analyzer.analyze("x = 1 + 2\nprint(x)\n")
    assert clean_issues == []


def test_taint_tracks_import_alias_and_propagation() -> None:
    code = (
        "from os import system as run_cmd\n"
        "def handler(user_input):\n"
        "    cmd = 'ping ' + user_input\n"
        "    run_cmd(cmd)\n"
    )
    findings = PythonTaintAnalyzer().analyze(code)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.cwe == "CWE-78"
    kinds = [step.kind for step in finding.trace]
    assert "source" in kinds
    assert "propagation" in kinds
    assert "sink" in kinds


def test_taint_cleared_by_sanitizer() -> None:
    code = (
        "import shlex, subprocess\n"
        "def handler(user_input):\n"
        "    safe = shlex.quote(user_input)\n"
        "    subprocess.run('ping ' + safe, shell=True)\n"
    )
    findings = PythonTaintAnalyzer().analyze(code)
    assert findings == []


def test_parameterized_sql_is_not_flagged_by_taint() -> None:
    code = (
        "def get_user(cursor, username):\n"
        "    cursor.execute('SELECT * FROM users WHERE name = ?', (username,))\n"
    )
    findings = PythonTaintAnalyzer().analyze(code)
    assert findings == []
