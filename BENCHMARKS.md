# CodeShield Empirical Ablation Benchmarks

Evaluated on **21** labeled vulnerable & safe/patched test cases (Python, JavaScript, Java, C++).

| Engine Configuration | Precision | Recall | F1 Score | False Positive Rate | Avg Latency (ms/file) | TP / FP / TN / FN |
|---|---:|---:|---:|---:|---:|---|
| Pattern Matching Only | 100.00% | 54.55% | 70.59% | 0.00% | 0.11 ms | 6 / 0 / 10 / 5 |
| Pattern + AST/Taint + Tree-sitter + Secrets | 100.00% | 100.00% | 100.00% | 0.00% | 4.31 ms | 11 / 0 / 10 / 0 |
| Hybrid SAST + ML False-Positive Triage | 100.00% | 100.00% | 100.00% | 0.00% | 10.48 ms | 11 / 0 / 10 / 0 |

## ML Triage Cross-Validation Metrics

- **Samples:** 75
- **CV Folds:** 5
- **Accuracy:** 0.84
- **Precision:** 0.8478
- **Recall:** 0.8864
- **F1 Score:** 0.8667
- **False Positive Rate:** 0.2258
