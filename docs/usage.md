# CodeShield Usage Guide

## Table of Contents

- [Command Line Interface](#command-line-interface)
- [REST API Service](#rest-api-service)
- [Web Dashboard](#web-dashboard)
- [Suppressions & Baselines](#suppressions--baselines)
- [Empirical Benchmarks & ML Training](#empirical-benchmarks--ml-training)

---

## Command Line Interface

CodeShield exposes subcommands via `python main.py` (or `security-scan` after `pip install -e .`):

### `scan`

```bash
python main.py scan TARGET [OPTIONS]
```

**Key Options:**
- `--output, -o TEXT`: Base output path (default: `scan_results.json`)
- `--format, -f [json|sarif|markdown|all]`: Report format(s) to emit (default: `json`)
- `--severity, -s [low|medium|high|critical]`: Minimum severity to include (default: `low`)
- `--fail-on [low|medium|high|critical]`: Exit with code `2` if any active finding meets or exceeds this severity (CI gate)
- `--html / --no-html`: Toggle standalone Jinja2 HTML report generation (default: enabled)
- `--diff TEXT`: Scan only files modified relative to a git ref (e.g., `HEAD~1`, `origin/main`)
- `--scan-history`: Audit recent git commit diffs for leaked secrets
- `--sca`: Query OSV.dev for known CVEs in pinned `requirements.txt` / `package.json` dependencies
- `--baseline TEXT`: Path to baseline fingerprint JSON to suppress accepted legacy findings
- `--write-baseline TEXT`: Save current findings as a baseline JSON file
- `--ml / --no-ml`: Toggle ML false-positive triage annotations
- `--bandit / --no-bandit`: Toggle Bandit execution on Python files
- `--verbose, -v`: Enable debug logging

**Examples:**

```bash
# Scan an example directory and emit JSON, SARIF 2.1.0, Markdown, and HTML
python main.py scan examples/vulnerable_code/ -o reports/audit.json --format all

# CI gate: fail PR build if High or Critical issues exist in changed files
python main.py scan . --diff HEAD~1 --fail-on high --format sarif -o reports/pr.sarif

# Full AppSec audit: SAST + OSV.dev dependency CVEs + git commit history secrets
python main.py scan . --sca --scan-history --format markdown -o reports/full_audit.md
```

---

## REST API Service

Start the FastAPI microservice:

```bash
python main.py serve --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

**Endpoints:**
- `GET /health` — Service health check
- `GET /rules` — Active YAML detection rules with CWE/OWASP metadata
- `POST /scan/snippet` — Scan an inline code snippet (supports `include_sarif: true`)
- `POST /scan/file` — Upload a source file (512 KB cap) for scanning

Example request:
```bash
curl -X POST http://127.0.0.1:8000/scan/snippet \
  -H "Content-Type: application/json" \
  -d '{"code":"import yaml\nyaml.load(raw)","language":"python","include_sarif":true}'
```

---

## Web Dashboard

Launch the Streamlit workbench:

```bash
streamlit run dashboard.py
```

The dashboard includes three tabs:
1. **Source Code Scanner**: Upload `.py`, `.js`, `.ts`, `.java`, `.c`, `.cpp`, `.php`, `.go`, `.rb` files, inspect severity charts, view taint traces & AST-verified unified-diff patches, and download JSON, SARIF 2.1.0, or Markdown reports.
2. **SCA & Git Secrets**: Run OSV.dev dependency audits and scan local git commit history for leaked credentials.
3. **ML Triage Metrics**: Train and inspect 5-fold stratified cross-validation metrics on the hybrid triage classifier.

---

## Suppressions & Baselines

### Inline Suppression
Suppress an intentional or verified false positive on the same line or the preceding line:

```python
# codeshield: ignore CWE-94 reason="Static internal config expression"
result = eval("2 + 2")
```

### Repository Baseline
Snapshot existing technical debt without hiding newly introduced vulnerabilities:

```bash
python main.py scan src/ --write-baseline .codeshield-baseline.json
python main.py scan src/ --baseline .codeshield-baseline.json --fail-on high
```

---

## Empirical Benchmarks & ML Training

```bash
# Train & cross-validate the ML triage model (uses balanced corpus by default, or --dataset path/to/data.jsonl)
python main.py train-ml

# Run ablation benchmark and regenerate BENCHMARKS.md
python main.py benchmark
```
