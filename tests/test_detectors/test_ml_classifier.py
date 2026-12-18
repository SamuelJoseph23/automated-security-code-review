"""Tests for MLVulnerabilityClassifier training, evaluation, triage, and integrity."""

import json
from pathlib import Path

import pytest

from src.detectors.ml_classifier import MLVulnerabilityClassifier


def test_ml_train_cv_and_triage(tmp_path: Path) -> None:
    model_file = tmp_path / "triage.joblib"
    clf = MLVulnerabilityClassifier(model_path=str(model_file))
    corpus = clf.get_synthetic_training_data()
    metrics = clf.train(corpus)

    assert clf.is_trained is True
    assert metrics["samples"] == len(corpus)
    assert "GroupKFold" in metrics["cv_strategy"]
    assert 0.5 <= metrics["triage_f1"] <= 1.0

    vuln_triage = clf.triage('cursor.execute(f"SELECT * FROM users WHERE id={uid}")')
    safe_triage = clf.triage('cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))')
    assert vuln_triage["vulnerable_probability"] > safe_triage["vulnerable_probability"]

    clf.save_model(str(model_file))
    manifest = model_file.with_suffix(".sha256.json")
    assert model_file.exists() and manifest.exists()

    # Verify tamper detection rejects corrupted hash
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["sha256"] = "0" * 64
    manifest.write_text(json.dumps(data), encoding="utf-8")

    clf2 = MLVulnerabilityClassifier(model_path=str(model_file))
    with pytest.raises(ValueError):
        clf2.load_model(str(model_file))
