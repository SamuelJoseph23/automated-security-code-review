"""Integration tests for SecurityCodeAnalyzer orchestrator."""

from pathlib import Path

from src.analyzers.security_analyzer import SecurityCodeAnalyzer
from src.utils.file_utils import save_baseline


def test_severity_filtering_respected(tmp_path: Path) -> None:
    target = tmp_path / "sample.py"
    target.write_text(
        "import pickle\n"
        "def run(user_input):\n"
        "    eval(user_input)\n",
        encoding="utf-8",
    )

    analyzer = SecurityCodeAnalyzer(use_ml=False, use_bandit=False, min_severity="critical")
    result = analyzer.analyze_file(str(target))
    severities = {v["severity"] for v in result["vulnerabilities"]}
    assert "Critical" in severities
    assert "Medium" not in severities
    assert "Low" not in severities


def test_inline_suppression_and_baseline(tmp_path: Path) -> None:
    target = tmp_path / "suppressed.py"
    target.write_text(
        "# codeshield: ignore CWE-94 reason='verified constant expression'\n"
        "x = eval('1 + 1')\n"
        "import hashlib\n"
        "h = hashlib.md5(b'abc').hexdigest()\n",
        encoding="utf-8",
    )

    analyzer = SecurityCodeAnalyzer(use_ml=False, use_bandit=False, min_severity="low")
    first = analyzer.analyze_file(str(target))
    types = [v["type"] for v in first["vulnerabilities"]]
    assert "Arbitrary Code Execution" not in types
    assert "Weak Cryptography" in types
    assert first["summary"]["suppressed"] >= 1

    # Baseline suppresses remaining findings
    fps = [v["fingerprint"] for v in first["vulnerabilities"]]
    baseline_file = tmp_path / "baseline.json"
    save_baseline(str(baseline_file), fps)

    baselined_analyzer = SecurityCodeAnalyzer(
        use_ml=False, use_bandit=False, baseline_path=str(baseline_file)
    )
    second = baselined_analyzer.analyze_file(str(target))
    assert second["summary"]["total_vulnerabilities"] == 0


def test_directory_scans_all_supported_languages(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
    (tmp_path / "b.js").write_text("el.innerHTML = userInput;\n", encoding="utf-8")
    (tmp_path / "c.cpp").write_text("void f(char* s) { char b[8]; strcpy(b, s); }\n", encoding="utf-8")

    analyzer = SecurityCodeAnalyzer(use_ml=True, use_bandit=False)
    results = analyzer.analyze_directory(str(tmp_path))
    langs = {r["language"] for r in results}
    assert {"python", "javascript", "cpp"}.issubset(langs)
    for res in results:
        assert res["summary"]["total_vulnerabilities"] >= 1
