"""Empirical ablation benchmark suite evaluating Precision, Recall, F1, FPR, and Latency."""

from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from src.analyzers.security_analyzer import SecurityCodeAnalyzer
from src.detectors.pattern_detector import PatternBasedDetector


@dataclass(frozen=True)
class BenchmarkCase:
    name: str
    language: str
    ext: str
    code: str
    is_vulnerable: bool
    expected_cwe: str = ""


BENCHMARK_CASES: List[BenchmarkCase] = [
    # --- Vulnerable Python cases (including multi-step taint & comments) ---
    BenchmarkCase(
        "py_taint_sqli_fstring",
        "python",
        ".py",
        "def f(username, cursor):\n    q = f'SELECT * FROM users WHERE name={username}'\n    cursor.execute(q)\n",
        True,
        "CWE-89",
    ),
    BenchmarkCase(
        "py_taint_cmdi_alias",
        "python",
        ".py",
        "from os import system as run_cmd\ndef f(user_input):\n    cmd = 'ping ' + user_input\n    run_cmd(cmd)\n",
        True,
        "CWE-78",
    ),
    BenchmarkCase(
        "py_taint_path_traversal",
        "python",
        ".py",
        "def read_doc(filename):\n    p = '/srv/data/' + filename\n    return open(p, 'r').read()\n",
        True,
        "CWE-22",
    ),
    BenchmarkCase(
        "py_yaml_unsafe",
        "python",
        ".py",
        "import yaml\ndef parse(data):\n    return yaml.load(data)\n",
        True,
        "CWE-502",
    ),
    BenchmarkCase(
        "py_weak_md5",
        "python",
        ".py",
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        True,
        "CWE-327",
    ),
    BenchmarkCase(
        "py_subprocess_shell",
        "python",
        ".py",
        "import subprocess\ndef run(user_input):\n    subprocess.run('echo ' + user_input, shell=True)\n",
        True,
        "CWE-78",
    ),
    BenchmarkCase(
        "py_eval_rce",
        "python",
        ".py",
        "def calc(user_input):\n    return eval(user_input)\n",
        True,
        "CWE-94",
    ),
    BenchmarkCase(
        "py_hardcoded_secret",
        "python",
        ".py",
        "API_KEY = 'sk-live_99887766554433221100aabb'\n",
        True,
        "CWE-798",
    ),
    # --- Safe / Patched Python cases (testing False Positive Rate) ---
    BenchmarkCase(
        "py_safe_parameterized_sql",
        "python",
        ".py",
        "def f(username, cursor):\n    cursor.execute('SELECT * FROM users WHERE name = ?', (username,))\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_shlex_subprocess",
        "python",
        ".py",
        "import shlex, subprocess\ndef f(user_input):\n    subprocess.run(['ping', '-c', '1', shlex.quote(user_input)], shell=False)\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_basename_open",
        "python",
        ".py",
        "import os\ndef read_doc(filename):\n    safe = os.path.basename(filename)\n    return open(safe, 'r').read()\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_yaml_safeload",
        "python",
        ".py",
        "import yaml\ndef parse(data):\n    return yaml.safe_load(data)\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_sha256",
        "python",
        ".py",
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.sha256(pw.encode()).hexdigest()\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_env_secret",
        "python",
        ".py",
        "import os\nAPI_KEY = os.getenv('API_KEY')\n",
        False,
    ),
    BenchmarkCase(
        "py_safe_comment_only",
        "python",
        ".py",
        "# Never call os.system(user_input) or eval(user_input) or yaml.load(x)\nx = 1 + 1\n",
        False,
    ),
    # --- Multi-language cases (JS, Java, C++) ---
    BenchmarkCase(
        "js_xss_innerhtml",
        "javascript",
        ".js",
        "function show(x) { document.getElementById('a').innerHTML = x; }\n",
        True,
        "CWE-79",
    ),
    BenchmarkCase(
        "js_safe_textcontent",
        "javascript",
        ".js",
        "function show(x) { document.getElementById('a').textContent = x; }\n",
        False,
    ),
    BenchmarkCase(
        "java_sqli_concat",
        "java",
        ".java",
        'class A { void q(Statement s, String u) { s.executeQuery("SELECT * FROM t WHERE x=" + u); } }\n',
        True,
        "CWE-89",
    ),
    BenchmarkCase(
        "java_safe_prepared",
        "java",
        ".java",
        'class A { void q(Connection c, String u) { PreparedStatement ps = c.prepareStatement("SELECT * FROM t WHERE x=?"); } }\n',
        False,
    ),
    BenchmarkCase(
        "cpp_strcpy_overflow",
        "cpp",
        ".cpp",
        "void f(char* s) { char b[16]; strcpy(b, s); }\n",
        True,
        "CWE-120",
    ),
    BenchmarkCase(
        "cpp_safe_strncpy",
        "cpp",
        ".cpp",
        "void f(char* s) { char b[16]; strncpy(b, s, sizeof(b) - 1); }\n",
        False,
    ),
]


def _score_predictions(y_true: List[bool], y_pred: List[bool], elapsed_s: float) -> Dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if (not t) and p)
    tn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if (not t) and (not p))
    fn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and (not p))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    ms_per_file = (elapsed_s * 1000.0) / max(1, len(y_true))

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "ms_per_file": round(ms_per_file, 2),
    }


def run_benchmark(output_markdown_path: str | None = "BENCHMARKS.md") -> str:
    """Run ablation study across Pattern-Only, AST+Taint+Tree-sitter, and Hybrid+ML Triage."""
    y_true = [c.is_vulnerable for c in BENCHMARK_CASES]

    # 1. Pattern-Only baseline
    pat_detector = PatternBasedDetector()
    t0 = time.perf_counter()
    pat_preds = [
        len(pat_detector.detect_vulnerabilities(c.code, c.language)) > 0
        for c in BENCHMARK_CASES
    ]
    pat_metrics = _score_predictions(y_true, pat_preds, time.perf_counter() - t0)

    # 2. Full SAST (Pattern + AST/Taint + Tree-sitter + Secrets, without ML triage filter)
    sast_analyzer = SecurityCodeAnalyzer(
        use_ml=False, use_bandit=False, use_treesitter=True, use_remediation=False
    )
    t1 = time.perf_counter()
    sast_preds: List[bool] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for case in BENCHMARK_CASES:
            fpath = Path(tmpdir) / f"{case.name}{case.ext}"
            fpath.write_text(case.code, encoding="utf-8")
            res = sast_analyzer.analyze_file(str(fpath))
            sast_preds.append(len(res.get("vulnerabilities", [])) > 0)
    sast_metrics = _score_predictions(y_true, sast_preds, time.perf_counter() - t1)

    # 3. Hybrid SAST + ML Triage (filters alerts where ML triage marks likely_false_positive)
    hybrid_analyzer = SecurityCodeAnalyzer(
        use_ml=True, use_bandit=False, use_treesitter=True, use_remediation=False
    )
    t2 = time.perf_counter()
    hybrid_preds: List[bool] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for case in BENCHMARK_CASES:
            fpath = Path(tmpdir) / f"{case.name}{case.ext}"
            fpath.write_text(case.code, encoding="utf-8")
            res = hybrid_analyzer.analyze_file(str(fpath))
            confirmed = [
                v
                for v in res.get("vulnerabilities", [])
                if (v.get("ml_triage") or {}).get("triage_verdict", "confirmed") == "confirmed"
                or v.get("taint_trace")
                or "Secrets" in v.get("detection_method", "")
            ]
            hybrid_preds.append(len(confirmed) > 0)
    hybrid_metrics = _score_predictions(y_true, hybrid_preds, time.perf_counter() - t2)

    ml_cv = (
        hybrid_analyzer.ml_classifier.evaluation_metrics
        if hybrid_analyzer.ml_classifier
        else {}
    )

    rows = [
        ("Pattern Matching Only", pat_metrics),
        ("Pattern + AST/Taint + Tree-sitter + Secrets", sast_metrics),
        ("Hybrid SAST + ML False-Positive Triage", hybrid_metrics),
    ]

    md_lines = [
        "# CodeShield Empirical Ablation Benchmarks",
        "",
        f"Evaluated on **{len(BENCHMARK_CASES)}** labeled vulnerable & safe/patched test cases "
        "(Python, JavaScript, Java, C++).",
        "",
        "| Engine Configuration | Precision | Recall | F1 Score | False Positive Rate | Avg Latency (ms/file) | TP / FP / TN / FN |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for label, m in rows:
        md_lines.append(
            f"| {label} | {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.2%} | "
            f"{m['fpr']:.2%} | {m['ms_per_file']} ms | "
            f"{m['tp']} / {m['fp']} / {m['tn']} / {m['fn']} |"
        )

    if ml_cv:
        md_lines.extend(
            [
                "",
                "## ML Triage Cross-Validation Metrics",
                "",
                f"- **Samples:** {ml_cv.get('samples')}",
                f"- **CV Folds:** {ml_cv.get('cv_folds')}",
                f"- **Accuracy:** {ml_cv.get('triage_accuracy')}",
                f"- **Precision:** {ml_cv.get('triage_precision')}",
                f"- **Recall:** {ml_cv.get('triage_recall')}",
                f"- **F1 Score:** {ml_cv.get('triage_f1')}",
                f"- **False Positive Rate:** {ml_cv.get('false_positive_rate')}",
            ]
        )

    report = "\n".join(md_lines) + "\n"
    if output_markdown_path:
        Path(output_markdown_path).write_text(report, encoding="utf-8")
    return report


if __name__ == "__main__":
    print(run_benchmark())
