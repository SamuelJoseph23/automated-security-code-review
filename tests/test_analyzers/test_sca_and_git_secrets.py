"""Tests for SCAAnalyzer (dependency discovery & OSV query) and git history secret scanning."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from git import Repo

from src.analyzers.sca_analyzer import SCAAnalyzer
from src.detectors.secrets_detector import SecretsDetector


def test_sca_discovers_dependencies_and_parses_osv_response(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n# comment\nflask>=2.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "^4.17.20"}}', encoding="utf-8")

    sca = SCAAnalyzer()
    deps = sca.discover_dependencies(str(tmp_path))
    names = {(d.name, d.version, d.ecosystem) for d in deps}
    assert ("requests", "2.31.0", "PyPI") in names
    assert ("lodash", "4.17.20", "npm") in names

    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "results": [
            {"vulns": [{"id": "GHSA-test-0001", "summary": "Test PyPI vuln"}]},
            {"vulns": []},
        ]
    }
    mock_resp.raise_for_status.return_value = None

    with patch("src.analyzers.sca_analyzer.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.return_value = mock_resp
        vulns = sca.scan_directory(str(tmp_path))

    assert len(vulns) == 1
    assert vulns[0]["package"] == "requests"
    assert vulns[0]["id"] == "GHSA-test-0001"


def test_git_history_catches_deleted_secret(tmp_path: Path) -> None:
    repo = Repo.init(tmp_path)
    with repo.config_writer() as cw:
        cw.set_value("user", "name", "Tester")
        cw.set_value("user", "email", "tester@example.com")

    secret_file = tmp_path / "config.py"
    secret_file.write_text("x = 1\n", encoding="utf-8")
    repo.index.add(["config.py"])
    repo.index.commit("initial")

    secret_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    repo.index.add(["config.py"])
    repo.index.commit("accidentally commit aws key")

    secret_file.write_text("AWS_KEY = None\n", encoding="utf-8")
    repo.index.add(["config.py"])
    repo.index.commit("remove aws key")

    leaks = SecretsDetector().scan_git_history(str(tmp_path), max_commits=10)
    assert len(leaks) >= 1
    assert leaks[0]["cwe"] == "CWE-798"
