"""Tests for HTML (XSS safety), SARIF 2.1.0, Markdown, and JSON reporters."""

import json
from pathlib import Path

from src.reporters.html_reporter import generate_html_report
from src.reporters.json_reporter import generate_json_report
from src.reporters.markdown_reporter import generate_markdown_report
from src.reporters.sarif_reporter import build_sarif_payload, generate_sarif_report


SAMPLE_RESULTS = [
    {
        "file": "app.py",
        "language": "python",
        "vulnerabilities": [
            {
                "rule_id": "CS-TAINT-XSS-001",
                "type": "Cross-Site Scripting (XSS)",
                "severity": "High",
                "line": 12,
                "column": 4,
                "file": "app.py",
                "code_snippet": "<script>alert('xss')</script>",
                "description": "Unsafe output <img src=x onerror=alert(1)>",
                "fix_recommendation": "Use html.escape()",
                "cwe": "CWE-79",
                "owasp": "A03:2021-Injection",
                "confidence": 0.9,
                "detection_method": "Taint Analysis",
                "detection_engines": ["Taint Analysis"],
                "fingerprint": "deadbeef1234",
                "taint_trace": [
                    {"line": 10, "symbol": "user_input", "code": "def f(user_input):", "kind": "source"},
                    {"line": 12, "symbol": "render", "code": "return user_input", "kind": "sink"},
                ],
            }
        ],
        "summary": {"total_vulnerabilities": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
    }
]


def test_html_reporter_escapes_xss_payloads(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    generate_html_report(SAMPLE_RESULTS, output_path=str(out))
    html_text = out.read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in html_text
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text


def test_sarif_reporter_structure_and_codeflows(tmp_path: Path) -> None:
    sarif_path = tmp_path / "out.sarif"
    generate_sarif_report(SAMPLE_RESULTS, output_path=str(sarif_path))
    payload = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "CodeShield"
    assert len(run["results"]) == 1
    assert "codeFlows" in run["results"][0]
    assert len(build_sarif_payload(SAMPLE_RESULTS)["runs"][0]["tool"]["driver"]["rules"]) == 1


def test_markdown_and_json_reporters(tmp_path: Path) -> None:
    md_path = tmp_path / "out.md"
    json_path = tmp_path / "out.json"
    generate_markdown_report(SAMPLE_RESULTS, output_path=str(md_path))
    generate_json_report(SAMPLE_RESULTS, output_path=str(json_path), sca_findings=[])
    assert "CWE-79" in md_path.read_text(encoding="utf-8")
    assert json.loads(json_path.read_text(encoding="utf-8"))["schema_version"] == "2.0.0"
