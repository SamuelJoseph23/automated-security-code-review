"""Tests for YAML-driven PatternBasedDetector."""

from src.detectors.pattern_detector import PatternBasedDetector


def test_pattern_detector_loads_yaml_rules() -> None:
    detector = PatternBasedDetector()
    assert "sql_injection" in detector.rules
    assert "command_injection" in detector.rules


def test_ignores_comment_only_lines() -> None:
    detector = PatternBasedDetector()
    code = "# cursor.execute(f'SELECT * FROM users WHERE id={x}')\nx = 42\n"
    assert detector.detect_vulnerabilities(code, "python") == []


def test_detects_python_sqli_and_reduces_parameterized_confidence() -> None:
    detector = PatternBasedDetector()
    vuln_code = 'cursor.execute(f"SELECT * FROM users WHERE name=\'{u}\'")\n'
    hits = detector.detect_vulnerabilities(vuln_code, "python")
    assert any(h.cwe == "CWE-89" for h in hits)

    safe_code = 'cursor.execute("SELECT * FROM users WHERE name = ?", (u,))\n'
    safe_hits = detector.detect_vulnerabilities(safe_code, "python")
    assert safe_hits == []
