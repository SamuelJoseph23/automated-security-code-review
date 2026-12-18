"""Tests for FastAPI REST endpoints and Typer CLI commands."""

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from src.api import app
from src.cli import app as cli_app

client = TestClient(app)
runner = CliRunner()


def test_api_health_and_rules() -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    rules = client.get("/rules")
    assert rules.status_code == 200
    assert rules.json()["total_rule_groups"] >= 5


def test_api_scan_snippet_with_sarif() -> None:
    resp = client.post(
        "/scan/snippet",
        json={
            "code": "import os\ndef f(user_input):\n    os.system('ls ' + user_input)\n",
            "language": "python",
            "filename": "demo.py",
            "include_sarif": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["summary"]["total_vulnerabilities"] >= 1
    assert data["sarif"]["version"] == "2.1.0"


def test_api_scan_file_upload() -> None:
    resp = client.post(
        "/scan/file",
        files={"file": ("upload.py", b"import yaml\nyaml.load(raw)\n", "text/x-python")},
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["file"] == "upload.py"
    assert payload["summary"]["critical"] >= 1


def test_cli_scan_and_fail_on(tmp_path: Path) -> None:
    target = tmp_path / "vuln.py"
    target.write_text("import yaml\nyaml.load(data)\n", encoding="utf-8")
    out = tmp_path / "res.json"

    res = runner.invoke(
        cli_app,
        [
            "scan",
            str(target),
            "--output",
            str(out),
            "--format",
            "all",
            "--no-bandit",
            "--no-ml",
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 2
    assert out.exists()
    assert out.with_suffix(".sarif").exists()
    assert out.with_suffix(".md").exists()
    assert out.with_suffix(".html").exists()
