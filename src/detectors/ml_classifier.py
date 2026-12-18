"""Hybrid TF-IDF + structural security feature ML vulnerability triage classifier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupKFold, StratifiedKFold, cross_val_predict

from ..config import config
from ..utils.logger import get_logger
from .secrets_detector import shannon_entropy
from .training_corpus import get_balanced_training_corpus

logger = get_logger("ml_classifier")

SANITIZER_TOKENS = (
    "escape",
    "sanitize",
    "dompurify",
    "safe_load",
    "safeloader",
    "secure_filename",
    "shlex.quote",
    "preparedstatement",
    "shell=false",
    "literal_eval",
    "strncpy",
    "fgets",
    "getenv",
    "sha256",
    "?",
    "$1",
)

DANGEROUS_TOKENS = (
    "os.system",
    "shell=true",
    "eval(",
    "exec(",
    "innerhtml",
    "pickle.load",
    "yaml.load",
    "strcpy",
    "gets(",
    "sprintf",
    "md5",
    "sha1",
    "execute(",
    "executequery",
)


def extract_structural_features(snippets: List[str]) -> csr_matrix:
    """
    Compute domain-specific security features per snippet:
    [length, has_concat, has_fstring_or_interp, has_sanitizer, has_dangerous_sink,
     has_parameter_placeholder, max_string_entropy, has_env_lookup]
    """
    rows: List[List[float]] = []
    for code in snippets:
        lower = code.lower()
        has_concat = 1.0 if (" + " in code or " . " in code) else 0.0
        has_interp = 1.0 if ('f"' in code or "f'" in code or "${" in code or "#{" in code or "%s" in code) else 0.0
        has_sanitizer = 1.0 if any(tok in lower for tok in SANITIZER_TOKENS) else 0.0
        has_sink = 1.0 if any(tok in lower for tok in DANGEROUS_TOKENS) else 0.0
        has_param = 1.0 if ("?" in code or "$1" in code or ", (" in code) else 0.0
        has_env = 1.0 if ("getenv" in lower or "os.environ" in lower or "process.env" in lower) else 0.0
        entropy = shannon_entropy(code)
        rows.append(
            [
                min(len(code) / 200.0, 2.0),
                has_concat,
                has_interp,
                has_sanitizer,
                has_sink,
                has_param,
                entropy / 6.0,
                has_env,
            ]
        )
    return csr_matrix(np.array(rows, dtype=float))


class MLVulnerabilityClassifier:
    """
    Dual-stage ML classifier:
    1. Multi-class vulnerability type predictor (`type_classifier`)
    2. Binary vulnerable-vs-safe false-positive triage (`triage_classifier`)
    """

    def __init__(self, model_path: Optional[str] = None) -> None:
        self.model_path = model_path or config.ML_MODEL_PATH
        self.word_vectorizer = TfidfVectorizer(
            max_features=300,
            ngram_range=(1, 2),
            token_pattern=r"[A-Za-z_][A-Za-z0-9_]*|[=+%${}?]",
        )
        self.char_vectorizer = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 4),
            max_features=200,
        )
        self.type_classifier = RandomForestClassifier(
            n_estimators=150,
            max_depth=20,
            class_weight="balanced",
            random_state=42,
        )
        self.triage_classifier = LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        )
        self.is_trained = False
        self.evaluation_metrics: Dict[str, Any] = {}

    def _featurize(self, texts: List[str], fit: bool = False) -> csr_matrix:
        if fit:
            w_mat = self.word_vectorizer.fit_transform(texts)
            c_mat = self.char_vectorizer.fit_transform(texts)
        else:
            w_mat = self.word_vectorizer.transform(texts)
            c_mat = self.char_vectorizer.transform(texts)
        s_mat = extract_structural_features(texts)
        return hstack([w_mat, c_mat, s_mat]).tocsr()

    def train(self, training_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Train both type and binary false-positive triage models with CV evaluation."""
        texts = [str(sample["code"]) for sample in training_data]
        type_labels = [str(sample["vulnerability_type"]) for sample in training_data]
        binary_labels = [
            int(sample.get("is_vulnerable", 0 if sample["vulnerability_type"] == "safe" else 1))
            for sample in training_data
        ]
        groups = [str(sample.get("group", idx)) for idx, sample in enumerate(training_data)]

        X = self._featurize(texts, fit=True)

        # Group-aware (or stratified fallback) cross-validated evaluation
        metrics: Dict[str, Any] = {"samples": len(texts)}
        unique_groups = len(set(groups))
        n_splits = min(5, min(binary_labels.count(0), binary_labels.count(1)), unique_groups)
        if n_splits >= 2:
            if unique_groups >= n_splits and any("group" in s for s in training_data):
                cv_splitter = GroupKFold(n_splits=n_splits)
                oof_preds = cross_val_predict(
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                    X,
                    binary_labels,
                    groups=groups,
                    cv=cv_splitter,
                )
                cv_kind = f"GroupKFold({n_splits})"
            else:
                cv_splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
                oof_preds = cross_val_predict(
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                    X,
                    binary_labels,
                    cv=cv_splitter,
                )
                cv_kind = f"StratifiedKFold({n_splits})"
            tn = sum(1 for y, p in zip(binary_labels, oof_preds, strict=True) if y == 0 and p == 0)
            fp = sum(1 for y, p in zip(binary_labels, oof_preds, strict=True) if y == 0 and p == 1)
            fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
            metrics.update(
                {
                    "cv_strategy": cv_kind,
                    "cv_folds": n_splits,
                    "triage_accuracy": round(float(accuracy_score(binary_labels, oof_preds)), 4),
                    "triage_precision": round(float(precision_score(binary_labels, oof_preds, zero_division=0)), 4),
                    "triage_recall": round(float(recall_score(binary_labels, oof_preds, zero_division=0)), 4),
                    "triage_f1": round(float(f1_score(binary_labels, oof_preds, zero_division=0)), 4),
                    "false_positive_rate": round(float(fpr), 4),
                }
            )

        self.type_classifier.fit(X, type_labels)
        self.triage_classifier.fit(X, binary_labels)
        self.is_trained = True
        self.evaluation_metrics = metrics
        logger.info(f"ML triage model trained on {len(texts)} samples: {metrics}")
        return metrics

    def predict(self, code_snippet: str) -> Tuple[str, float]:
        """Legacy-compatible predict returning (predicted_type, vulnerable_probability)."""
        triage = self.triage(code_snippet)
        return (triage["predicted_type"], triage["vulnerable_probability"])

    def triage(self, code_snippet: str) -> Dict[str, Any]:
        """Predict vulnerability class and binary vulnerable probability for FP triage."""
        if not self.is_trained:
            return {
                "predicted_type": "unknown",
                "type_confidence": 0.0,
                "vulnerable_probability": 0.5,
                "triage_verdict": "unclassified",
            }

        X = self._featurize([code_snippet], fit=False)
        type_pred = str(self.type_classifier.predict(X)[0])
        type_probs = self.type_classifier.predict_proba(X)[0]
        type_conf = float(np.max(type_probs))

        triage_probs = self.triage_classifier.predict_proba(X)[0]
        classes = list(self.triage_classifier.classes_)
        vuln_prob = float(triage_probs[classes.index(1)]) if 1 in classes else 0.5

        verdict = "confirmed" if vuln_prob >= 0.45 else "likely_false_positive"
        return {
            "predicted_type": type_pred,
            "type_confidence": round(type_conf, 3),
            "vulnerable_probability": round(vuln_prob, 3),
            "triage_verdict": verdict,
        }

    def save_model(self, path: Optional[str] = None) -> None:
        """Persist trained pipeline with joblib + SHA-256 integrity manifest."""
        target = Path(path or self.model_path)
        if target.suffix == ".pkl":
            target = target.with_suffix(".joblib")
        target.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "word_vectorizer": self.word_vectorizer,
            "char_vectorizer": self.char_vectorizer,
            "type_classifier": self.type_classifier,
            "triage_classifier": self.triage_classifier,
            "is_trained": self.is_trained,
            "evaluation_metrics": self.evaluation_metrics,
        }
        joblib.dump(payload, target, compress=3)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest = target.with_suffix(".sha256.json")
        manifest.write_text(
            json.dumps({"artifact": target.name, "sha256": digest, "metrics": self.evaluation_metrics}, indent=2),
            encoding="utf-8",
        )

    def load_model(self, path: Optional[str] = None) -> bool:
        """Verify SHA-256 manifest if present and load joblib bundle safely."""
        target = Path(path or self.model_path)
        if target.suffix == ".pkl" and not target.exists():
            target = target.with_suffix(".joblib")

        if not target.exists():
            logger.info(f"No saved ML model at {target}; will train balanced baseline corpus.")
            return False

        manifest = target.with_suffix(".sha256.json")
        if manifest.exists():
            expected = json.loads(manifest.read_text(encoding="utf-8")).get("sha256")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if expected and actual != expected:
                raise ValueError(f"Integrity verification failed for ML artifact: {target}")

        data = joblib.load(target)
        self.word_vectorizer = data["word_vectorizer"]
        self.char_vectorizer = data["char_vectorizer"]
        self.type_classifier = data["type_classifier"]
        self.triage_classifier = data["triage_classifier"]
        self.is_trained = bool(data.get("is_trained", True))
        self.evaluation_metrics = data.get("evaluation_metrics", {})
        logger.info(f"Loaded ML triage model from {target}")
        return True

    def get_synthetic_training_data(self) -> List[Dict[str, Any]]:
        """Return balanced vulnerable + safe corpus."""
        return get_balanced_training_corpus()
