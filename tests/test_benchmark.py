"""Tests for the empirical ablation benchmark runner and external dataset loader."""

import json
from pathlib import Path

from benchmarks.evaluate import load_benchmark_cases, run_benchmark


def test_builtin_benchmark_runs_and_reports_honest_metrics(tmp_path: Path) -> None:
    out_md = tmp_path / "bench.md"
    report = run_benchmark(output_markdown_path=str(out_md))
    assert out_md.exists()
    assert "Youden Index" in report
    assert "Error Analysis" in report
    assert "GroupKFold" in report


def test_external_benchmark_jsonl_loader(tmp_path: Path) -> None:
    ds = tmp_path / "ext.jsonl"
    ds.write_text(
        json.dumps({"name": "c1", "language": "python", "code": "eval(x)\n", "is_vulnerable": True})
        + "\n"
        + json.dumps({"name": "c2", "language": "python", "code": "x = 1 + 2\n", "is_vulnerable": False})
        + "\n",
        encoding="utf-8",
    )
    cases = load_benchmark_cases(str(ds))
    assert len(cases) == 2
    assert cases[0].is_vulnerable is True
    assert cases[1].is_vulnerable is False
