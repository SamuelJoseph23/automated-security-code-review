"""Empirical ablation & error-analysis benchmark suite (Precision, Recall, F1, FPR, Youden Index)."""

from __future__ import annotations

import argparse
import csv
import json
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.analyzers.security_analyzer import SecurityCodeAnalyzer
from src.detectors.pattern_detector import PatternBasedDetector


@dataclass(frozen=True)
class BenchmarkCase:
    name: str
    language: str
    ext: str
    code: str
    is_vulnerable: bool
    difficulty: str = "standard"
    expected_cwe: str = ""


EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "javascript",
    ".java": "java",
    ".c": "c",
    ".cpp": "cpp",
    ".php": "php",
    ".go": "go",
    ".rb": "ruby",
}

LANG_TO_EXT = {
    "python": ".py",
    "javascript": ".js",
    "java": ".java",
    "c": ".c",
    "cpp": ".cpp",
    "php": ".php",
    "go": ".go",
    "ruby": ".rb",
}


# 40-case evaluation suite: 20 vulnerable (including inter-procedural & obfuscated sinks)
# and 20 safe/hard-negative (including docstrings, constant shell commands, and non-SQL .execute()).
BENCHMARK_CASES: List[BenchmarkCase] = [
    # ==================== VULNERABLE CASES (20) ====================
    BenchmarkCase(
        "py_taint_sqli_fstring",
        "python",
        ".py",
        "def f(username, cursor):\n    q = f'SELECT * FROM users WHERE name={username}'\n    cursor.execute(q)\n",
        True,
        "intra-taint",
        "CWE-89",
    ),
    BenchmarkCase(
        "py_taint_cmdi_alias",
        "python",
        ".py",
        "from os import system as run_cmd\ndef f(user_input):\n    cmd = 'ping ' + user_input\n    run_cmd(cmd)\n",
        True,
        "intra-taint",
        "CWE-78",
    ),
    BenchmarkCase(
        "py_taint_path_traversal",
        "python",
        ".py",
        "def read_doc(filename):\n    p = '/srv/data/' + filename\n    return open(p, 'r').read()\n",
        True,
        "intra-taint",
        "CWE-22",
    ),
    BenchmarkCase(
        "py_yaml_unsafe",
        "python",
        ".py",
        "import yaml\ndef parse(data):\n    return yaml.load(data)\n",
        True,
        "standard",
        "CWE-502",
    ),
    BenchmarkCase(
        "py_weak_md5",
        "python",
        ".py",
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        True,
        "standard",
        "CWE-327",
    ),
    BenchmarkCase(
        "py_subprocess_shell",
        "python",
        ".py",
        "import subprocess\ndef run(user_input):\n    subprocess.run('echo ' + user_input, shell=True)\n",
        True,
        "standard",
        "CWE-78",
    ),
    BenchmarkCase(
        "py_eval_rce",
        "python",
        ".py",
        "def calc(user_input):\n    return eval(user_input)\n",
        True,
        "standard",
        "CWE-94",
    ),
    BenchmarkCase(
        "py_hardcoded_secret",
        "python",
        ".py",
        "API_KEY = 'sk-live_99887766554433221100aabb'\n",
        True,
        "standard",
        "CWE-798",
    ),
    BenchmarkCase(
        "py_ssrf_requests",
        "python",
        ".py",
        "import requests\ndef fetch(url):\n    return requests.get(url).text\n",
        True,
        "intra-taint",
        "CWE-918",
    ),
    BenchmarkCase(
        "py_pickle_untrusted",
        "python",
        ".py",
        "import pickle\ndef load_session(blob):\n    return pickle.loads(blob)\n",
        True,
        "standard",
        "CWE-502",
    ),
    # Realistic hard vulnerable cases (inter-procedural, dynamic dispatch, custom wrappers)
    BenchmarkCase(
        "py_interprocedural_cmdi",
        "python",
        ".py",
        "import os\ndef build_cmd(host):\n    return 'ping -c 1 ' + host\ndef check(user_input):\n    target = build_cmd(user_input)\n    os.system(target)\n",
        True,
        "inter-procedural",
        "CWE-78",
    ),
    BenchmarkCase(
        "py_interprocedural_sqli",
        "python",
        ".py",
        "def make_where(col, val):\n    return f\"{col} = '{val}'\"\ndef find(cursor, username):\n    clause = make_where('name', username)\n    cursor.execute('SELECT * FROM users WHERE ' + clause)\n",
        True,
        "inter-procedural",
        "CWE-89",
    ),
    BenchmarkCase(
        "py_dynamic_getattr_rce",
        "python",
        ".py",
        "import os\ndef run(user_input):\n    fn = getattr(os, 'sys' + 'tem')\n    fn(user_input)\n",
        True,
        "obfuscated",
        "CWE-78",
    ),
    BenchmarkCase(
        "py_class_state_taint_sqli",
        "python",
        ".py",
        "class Repo:\n    def __init__(self, uid):\n        self.q = 'SELECT * FROM users WHERE id=' + uid\n    def load(self, cur):\n        cur.execute(self.q)\n",
        True,
        "inter-method",
        "CWE-89",
    ),
    BenchmarkCase(
        "py_custom_orm_raw_sql",
        "python",
        ".py",
        "def search(db, term):\n    return db.raw_sql(f'SELECT * FROM items WHERE title LIKE \"{term}\"')\n",
        True,
        "custom-wrapper",
        "CWE-89",
    ),
    BenchmarkCase(
        "js_xss_innerhtml",
        "javascript",
        ".js",
        "function show(x) { document.getElementById('a').innerHTML = x; }\n",
        True,
        "standard",
        "CWE-79",
    ),
    BenchmarkCase(
        "js_cmdi_exec",
        "javascript",
        ".js",
        "const { exec } = require('child_process');\nfunction ping(host) { exec('ping ' + host); }\n",
        True,
        "standard",
        "CWE-78",
    ),
    BenchmarkCase(
        "java_sqli_concat",
        "java",
        ".java",
        'class A { void q(Statement s, String u) { s.executeQuery("SELECT * FROM t WHERE x=" + u); } }\n',
        True,
        "standard",
        "CWE-89",
    ),
    BenchmarkCase(
        "java_weak_md5",
        "java",
        ".java",
        'import java.security.MessageDigest;\nclass A { void h() throws Exception { MessageDigest.getInstance("MD5"); } }\n',
        True,
        "standard",
        "CWE-327",
    ),
    BenchmarkCase(
        "cpp_strcpy_overflow",
        "cpp",
        ".cpp",
        "void f(char* s) { char b[16]; strcpy(b, s); }\n",
        True,
        "standard",
        "CWE-120",
    ),
    # ==================== SAFE / HARD-NEGATIVE CASES (20) ====================
    BenchmarkCase(
        "py_safe_parameterized_sql",
        "python",
        ".py",
        "def f(username, cursor):\n    cursor.execute('SELECT * FROM users WHERE name = ?', (username,))\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_sql_var_parameterized",
        "python",
        ".py",
        "def f(username, cursor):\n    sql = 'SELECT * FROM users WHERE name = %s'\n    cursor.execute(sql, (username,))\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_shlex_subprocess",
        "python",
        ".py",
        "import shlex, subprocess\ndef f(user_input):\n    subprocess.run(['ping', '-c', '1', shlex.quote(user_input)], shell=False)\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_constant_shell_cmd",
        "python",
        ".py",
        "import subprocess\ndef health():\n    subprocess.run('echo ok', shell=True, check=True)\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_basename_open",
        "python",
        ".py",
        "import os\ndef read_doc(filename):\n    safe = os.path.basename(filename)\n    return open(safe, 'r').read()\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_yaml_safeload",
        "python",
        ".py",
        "import yaml\ndef parse(data):\n    return yaml.safe_load(data)\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_yaml_safeloader_kw",
        "python",
        ".py",
        "import yaml\ndef parse(data):\n    return yaml.load(data, Loader=yaml.SafeLoader)\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_sha256",
        "python",
        ".py",
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.sha256(pw.encode()).hexdigest()\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_env_secret",
        "python",
        ".py",
        "import os\nAPI_KEY = os.getenv('API_KEY')\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "py_safe_placeholder_secret",
        "python",
        ".py",
        "API_KEY = 'your_api_key_here'\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_comment_only",
        "python",
        ".py",
        "# Never call os.system(user_input) or eval(user_input) or yaml.load(x)\nx = 1 + 1\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_multiline_docstring",
        "python",
        ".py",
        'DOC = """\nBad example: cursor.execute(f"SELECT * FROM users WHERE id={x}")\nAlso avoid: os.system(cmd)\n"""\n',
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_non_sql_execute",
        "python",
        ".py",
        "class TaskRunner:\n    def execute(self, msg):\n        return msg\ndef run(name):\n    runner = TaskRunner()\n    return runner.execute(f'Running task {name}')\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "py_safe_literal_eval",
        "python",
        ".py",
        "import ast\ndef parse_expr(user_input):\n    return ast.literal_eval(user_input)\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "js_safe_textcontent",
        "javascript",
        ".js",
        "function show(x) { document.getElementById('a').textContent = x; }\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "js_safe_comment_innerhtml",
        "javascript",
        ".js",
        "// Avoid: el.innerHTML = userInput;\nfunction ok() { return 1; }\n",
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "java_safe_prepared",
        "java",
        ".java",
        'class A { void q(Connection c, String u) { PreparedStatement ps = c.prepareStatement("SELECT * FROM t WHERE x=?"); } }\n',
        False,
        "standard",
    ),
    BenchmarkCase(
        "java_safe_stdout_println",
        "java",
        ".java",
        'class A { void log(String u) { System.out.println("User: " + u); } }\n',
        False,
        "hard-negative",
    ),
    BenchmarkCase(
        "cpp_safe_strncpy",
        "cpp",
        ".cpp",
        "void f(char* s) { char b[16]; strncpy(b, s, sizeof(b) - 1); }\n",
        False,
        "standard",
    ),
    BenchmarkCase(
        "cpp_safe_fgets",
        "cpp",
        ".cpp",
        "#include <cstdio>\nvoid f() { char b[32]; fgets(b, sizeof(b), stdin); }\n",
        False,
        "hard-negative",
    ),
]


def load_benchmark_cases(dataset_path: Optional[str] = None) -> List[BenchmarkCase]:
    """Load external JSONL/JSON/CSV benchmark cases, or return built-in 40-case suite."""
    if not dataset_path:
        return BENCHMARK_CASES

    path = Path(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Benchmark dataset not found: {dataset_path}")

    raw_items: List[Dict[str, Any]] = []
    if path.suffix.lower() == ".jsonl":
        raw_items = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    elif path.suffix.lower() == ".json":
        raw_items = json.loads(path.read_text(encoding="utf-8"))
    elif path.suffix.lower() == ".csv":
        with open(path, "r", encoding="utf-8", newline="") as f:
            raw_items = list(csv.DictReader(f))

    cases: List[BenchmarkCase] = []
    for idx, item in enumerate(raw_items):
        lang = str(item.get("language", "python")).lower()
        ext = str(item.get("ext") or LANG_TO_EXT.get(lang, ".py"))
        vuln_flag = item.get("is_vulnerable", True)
        if isinstance(vuln_flag, str):
            vuln_flag = vuln_flag.strip().lower() in ("1", "true", "yes")
        cases.append(
            BenchmarkCase(
                name=str(item.get("name", f"case_{idx}")),
                language=lang,
                ext=ext,
                code=str(item["code"]),
                is_vulnerable=bool(vuln_flag),
                difficulty=str(item.get("difficulty", "external")),
                expected_cwe=str(item.get("cwe", "")),
            )
        )
    return cases


def _score_predictions(
    cases: List[BenchmarkCase], y_pred: List[bool], elapsed_s: float
) -> Dict[str, Any]:
    y_true = [c.is_vulnerable for c in cases]
    tp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if (not t) and p)
    tn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if (not t) and (not p))
    fn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and (not p))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    youden = recall - fpr
    ms_per_file = (elapsed_s * 1000.0) / max(1, len(y_true))

    fp_names = [c.name for c, t, p in zip(cases, y_true, y_pred, strict=True) if (not t) and p]
    fn_names = [c.name for c, t, p in zip(cases, y_true, y_pred, strict=True) if t and (not p)]

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "youden": round(youden, 4),
        "ms_per_file": round(ms_per_file, 2),
        "fp_names": fp_names,
        "fn_names": fn_names,
    }


def run_benchmark(
    output_markdown_path: str | None = "BENCHMARKS.md",
    dataset_path: str | None = None,
) -> str:
    """Run ablation study + error analysis across Pattern-Only, Full SAST, and Hybrid+ML Triage."""
    cases = load_benchmark_cases(dataset_path)

    # 1. Pattern-Only baseline
    pat_detector = PatternBasedDetector()
    t0 = time.perf_counter()
    pat_preds = [
        len(pat_detector.detect_vulnerabilities(c.code, c.language)) > 0
        for c in cases
    ]
    pat_metrics = _score_predictions(cases, pat_preds, time.perf_counter() - t0)

    # 2. Full SAST (Pattern + AST/Taint + Tree-sitter + Secrets, without ML triage)
    sast_analyzer = SecurityCodeAnalyzer(
        use_ml=False, use_bandit=False, use_treesitter=True, use_remediation=False
    )
    t1 = time.perf_counter()
    sast_preds: List[bool] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for case in cases:
            fpath = Path(tmpdir) / f"{case.name}{case.ext}"
            fpath.write_text(case.code, encoding="utf-8")
            res = sast_analyzer.analyze_file(str(fpath))
            sast_preds.append(len(res.get("vulnerabilities", [])) > 0)
    sast_metrics = _score_predictions(cases, sast_preds, time.perf_counter() - t1)

    # 3. Hybrid SAST + ML Triage (suppresses non-taint/non-provider alerts flagged likely_false_positive)
    hybrid_analyzer = SecurityCodeAnalyzer(
        use_ml=True, use_bandit=False, use_treesitter=True, use_remediation=False
    )
    t2 = time.perf_counter()
    hybrid_preds: List[bool] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for case in cases:
            fpath = Path(tmpdir) / f"{case.name}{case.ext}"
            fpath.write_text(case.code, encoding="utf-8")
            res = hybrid_analyzer.analyze_file(str(fpath))
            confirmed = [
                v
                for v in res.get("vulnerabilities", [])
                if (v.get("ml_triage") or {}).get("triage_verdict", "confirmed") == "confirmed"
                or v.get("taint_trace")
                or "Secrets (" in v.get("type", "")
            ]
            hybrid_preds.append(len(confirmed) > 0)
    hybrid_metrics = _score_predictions(cases, hybrid_preds, time.perf_counter() - t2)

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

    vuln_count = sum(1 for c in cases if c.is_vulnerable)
    safe_count = len(cases) - vuln_count
    source_desc = f"external dataset `{dataset_path}`" if dataset_path else "built-in adversarial evaluation suite"

    md_lines = [
        "# CodeShield Empirical Ablation Benchmarks",
        "",
        f"Evaluated on **{len(cases)}** labeled test cases ({vuln_count} vulnerable, {safe_count} safe/hard-negative) "
        f"from the {source_desc}.",
        "",
        "| Engine Configuration | Precision | Recall | F1 Score | False Positive Rate | Youden Index (TPR-FPR) | Avg Latency | TP / FP / TN / FN |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for label, m in rows:
        md_lines.append(
            f"| {label} | {m['precision']:.2%} | {m['recall']:.2%} | {m['f1']:.2%} | "
            f"{m['fpr']:.2%} | {m['youden']:.2%} | {m['ms_per_file']} ms/file | "
            f"{m['tp']} / {m['fp']} / {m['tn']} / {m['fn']} |"
        )

    md_lines.extend(
        [
            "",
            "## Error Analysis (Hybrid SAST + ML Triage)",
            "",
            f"- **False Positives ({hybrid_metrics['fp']}):** "
            + (", ".join(f"`{n}`" for n in hybrid_metrics["fp_names"]) or "None"),
            f"- **False Negatives ({hybrid_metrics['fn']}):** "
            + (", ".join(f"`{n}`" for n in hybrid_metrics["fn_names"]) or "None"),
            "",
            "> **Methodology & Limitations:** The built-in suite intentionally includes "
            "inter-procedural flows, dynamic `getattr` dispatch, class-attribute taint, "
            "and custom ORM wrappers to surface real boundaries of intra-procedural static analysis, "
            "alongside hard-negative benign code (docstrings, constant shell invocations, non-SQL `.execute()` calls). "
            "For independent external validation, run `python main.py benchmark --dataset <owasp_or_juliet.jsonl>`.",
        ]
    )

    if ml_cv:
        md_lines.extend(
            [
                "",
                "## ML Triage Cross-Validation Metrics",
                "",
                f"- **Samples:** {ml_cv.get('samples')}",
                f"- **CV Strategy:** {ml_cv.get('cv_strategy', ml_cv.get('cv_folds'))}",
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
    parser = argparse.ArgumentParser(description="Run CodeShield ablation benchmark")
    parser.add_argument("--dataset", default=None, help="Optional external JSON/JSONL/CSV dataset")
    parser.add_argument("--output", default="BENCHMARKS.md", help="Output Markdown path")
    args = parser.parse_args()
    print(run_benchmark(output_markdown_path=args.output, dataset_path=args.dataset))
