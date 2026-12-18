# CodeShield Empirical Ablation Benchmarks

Evaluated on **40** labeled test cases (20 vulnerable, 20 safe/hard-negative) from the built-in adversarial evaluation suite.

| Engine Configuration | Precision | Recall | F1 Score | False Positive Rate | Youden Index (TPR-FPR) | Avg Latency | TP / FP / TN / FN |
|---|---:|---:|---:|---:|---:|---:|---|
| Pattern Matching Only | 76.92% | 50.00% | 60.61% | 15.00% | 35.00% | 0.08 ms/file | 10 / 3 / 17 / 10 |
| Pattern + AST/Taint + Tree-sitter + Secrets | 84.21% | 80.00% | 82.05% | 15.00% | 65.00% | 4.28 ms/file | 16 / 3 / 17 / 4 |
| Hybrid SAST + ML False-Positive Triage | 84.21% | 80.00% | 82.05% | 15.00% | 65.00% | 13.39 ms/file | 16 / 3 / 17 / 4 |

## Error Analysis (Hybrid SAST + ML Triage)

- **False Positives (3):** `py_safe_constant_shell_cmd`, `py_safe_multiline_docstring`, `py_safe_non_sql_execute`
- **False Negatives (4):** `py_dynamic_getattr_rce`, `py_class_state_taint_sqli`, `py_custom_orm_raw_sql`, `js_cmdi_exec`

> **Methodology & Limitations:** The built-in suite intentionally includes inter-procedural flows, dynamic `getattr` dispatch, class-attribute taint, and custom ORM wrappers to surface real boundaries of intra-procedural static analysis, alongside hard-negative benign code (docstrings, constant shell invocations, non-SQL `.execute()` calls). For independent external validation, run `python main.py benchmark --dataset <owasp_or_juliet.jsonl>`.

## ML Triage Cross-Validation Metrics

- **Samples:** 83
- **CV Strategy:** GroupKFold(5)
- **Accuracy:** 0.7349
- **Precision:** 0.7391
- **Recall:** 0.7727
- **F1 Score:** 0.7556
- **False Positive Rate:** 0.3077
