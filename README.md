# CodeShield — Multi-Engine Automated Security Code Review

**CodeShield** is a hybrid static application security testing (SAST), intra-procedural taint analysis, secrets auditing, dependency CVE (SCA), and ML false-positive triage platform built for CI/CD pipelines and security engineering workflows.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-brightgreen.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## Core Capabilities

- **Intra-Procedural Python Taint & Dataflow Engine** (`src/detectors/taint_analyzer.py`)
  - Tracks `Import` and `ImportFrom` aliases (`from os import system as run_cmd`), untrusted sources (`input()`, `sys.argv`, `request.*`), variable/f-string/`+`/`.format()` propagation, sanitizer clearing (`shlex.quote`, `html.escape`, `secure_filename`, parameterized SQL), and sensitive sinks.
  - Emits full **source -> propagation -> sink** traces exported in JSON, HTML, Markdown, and SARIF `codeFlows`.
- **Multi-Language Tree-sitter AST Queries** (`src/detectors/treesitter_analyzer.py`)
  - Parses real ASTs for **Python, JavaScript/TypeScript, Java, and C/C++** using S-expression queries, eliminating false positives from comments and inert string literals.
- **YAML-Driven Pattern Engine & Bandit Integration** (`configs/vulnerability_patterns.yaml`, `configs/severity_rules.yaml`)
  - Configurable multi-language rules mapped to **CWE** and **OWASP Top 10 (2021)**, merged with Bandit results via multi-engine consensus deduplication.
- **High-Signal Secrets & Git History Auditing** (`src/detectors/secrets_detector.py`)
  - Combines provider token signatures (AWS, GitHub, Stripe, Slack, JWT, Private Keys) with **Shannon entropy** filtering, automatic secret redaction in reports, and `GitPython` commit-history scanning (`--scan-history`).
- **Software Composition Analysis (OSV.dev)** (`src/analyzers/sca_analyzer.py`)
  - Parses pinned dependencies (`requirements.txt`, `package.json`) and queries the **OSV.dev** batch API for known CVEs/GHSAs.
- **Hybrid ML False-Positive Triage** (`src/detectors/ml_classifier.py`)
  - Combines word & character n-gram TF-IDF with domain security features (sanitizer presence, parameterization placeholders, interpolation operators, Shannon entropy), trained on balanced vulnerable vs. patched pairs with **SHA-256 integrity-verified** `joblib` persistence.
- **Deterministic Auto-Remediation & Verification** (`src/detectors/remediation_engine.py`)
  - Generates unified `diff` patches for deterministic fixes (`yaml.load` -> `yaml.safe_load`, `hashlib.md5` -> `hashlib.sha256`, `shell=True` -> `shell=False`, `.innerHTML` -> `.textContent`, `gets()` -> `fgets()`) and re-parses Python ASTs to verify syntactic validity.
- **Standards-Compliant Reporting & CI/CD Gating**
  - **SARIF 2.1.0** (with `codeFlows`) for GitHub Code Scanning, XSS-safe **Jinja2 autoescaped HTML**, **Markdown** PR summaries, **JSON**, inline `# codeshield: ignore` suppressions, baseline fingerprinting, `--diff` PR-only scanning, and `--fail-on` severity gates.
- **REST API, Streamlit Workbench & Docker**
  - FastAPI service (`src/api.py`), interactive Streamlit dashboard (`dashboard.py`), and containerized execution (`Dockerfile`).

---

## Architecture

```
Source / Repo / Git Diff
   │
   ├──► YAML Pattern Engine ──────────┐
   ├──► Tree-sitter AST Queries ──────┤
   ├──► Python AST + Taint Engine ────┼──► Consensus Deduplication
   ├──► Secrets + Shannon Entropy ────┤      & Suppression / Baseline
   └──► Bandit (Python) ──────────────┘             │
                                                    ▼
                                       Hybrid ML Triage + Auto-Fix Diff
                                                    │
         ┌──────────────┬──────────────┬────────────┴────────────┐
         ▼              ▼              ▼                         ▼
    SARIF 2.1.0    HTML (Jinja2)   Markdown / JSON        FastAPI / Streamlit
```

---

## Quick Start

### Installation

```bash
git clone https://github.com/SamuelJoseph23/automated-security-code-review.git
cd automated-security-code-review

python -m venv venv
# Windows: venv\Scripts\activate | Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### CLI Usage

```bash
# Scan a directory and generate JSON, SARIF 2.1.0, Markdown, and HTML reports
python main.py scan examples/vulnerable_code/ --output reports/scan.json --format all

# Fail CI build if any High or Critical findings remain
python main.py scan src/ --severity medium --fail-on high

# PR diff-only scan + OSV.dev dependency audit + git history secret scan
python main.py scan . --diff HEAD~1 --sca --scan-history --format sarif -o reports/pr.sarif

# Train & cross-validate the hybrid ML triage model (or supply --dataset path/to/cvefixes.jsonl)
python main.py train-ml

# Run empirical ablation benchmarks (writes BENCHMARKS.md)
python main.py benchmark

# Start FastAPI microservice
python main.py serve --host 0.0.0.0 --port 8000
```

### Interactive Dashboard & Docker

```bash
# Launch Streamlit dashboard
streamlit run dashboard.py

# Or run via Docker
docker build -t codeshield:latest .
docker run -p 8000:8000 codeshield:latest
```

---

## Testing & Empirical Benchmarks

Run the full test suite and linting checks:

```bash
pytest --cov=src --cov-report=term-missing
ruff check src tests benchmarks
bandit -r src -ll -q
```

See [BENCHMARKS.md](BENCHMARKS.md) for the reproducible 40-case adversarial ablation study comparing **Pattern Matching Only** vs. **Pattern + AST/Taint + Tree-sitter + Secrets** vs. **Hybrid SAST + ML Triage** (Precision, Recall, F1, False Positive Rate, Youden Index, explicit FP/FN error analysis, and `GroupKFold` ML cross-validation). You can also evaluate against external datasets (e.g., OWASP Benchmark, NIST Juliet, or CVEfixes JSONL):

```bash
python main.py benchmark --dataset path/to/benchmark.jsonl
```

---

## Inline Suppressions & Baselines

Suppress a reviewed finding inline:

```python
# codeshield: ignore CWE-94 reason="Evaluates static internal config literal"
val = eval("1 + 2")
```

Or snapshot an existing repository baseline:

```bash
python main.py scan . --write-baseline .codeshield-baseline.json
python main.py scan . --baseline .codeshield-baseline.json --fail-on high
```

---

## License

MIT License — developed by Samuel Joseph ([@SamuelJoseph23](https://github.com/SamuelJoseph23)).
