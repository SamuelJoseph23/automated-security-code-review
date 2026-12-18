# CodeShield Architecture Documentation

## Overview

CodeShield employs a **multi-layered static analysis and empirical ML triage architecture** designed to maximize vulnerability recall while minimizing false positives. All analysis executes locally (except optional OSV.dev dependency CVE lookups).

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         User & CI Interface Layer                       │
├──────────────────────┬──────────────────────────┬───────────────────────┤
│   CLI (Typer/Rich)   │  REST API (FastAPI)      │  Workbench (Streamlit)│
└──────────────────────┴──────────────────────────┴───────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         SecurityCodeAnalyzer                            │
│                    (Orchestration & Deduplication)                      │
├──────────────────┬──────────────────┬─────────────────┬─────────────────┤
│  Pattern Engine  │ Tree-sitter AST  │ Python AST +    │ Secrets +       │
│  (YAML Rules)    │ Queries (.py/js/ │ Taint Analyzer  │ Shannon Entropy │
│                  │ java/c/cpp)      │ (Source->Sink)  │ & Git History   │
└──────────────────┴──────────────────┴─────────────────┴─────────────────┘
         │                                                       │
         ▼                                                       ▼
┌──────────────────┐                               ┌─────────────────────┐
│ Bandit (Python)  │                               │ OSV.dev SCA Scanner │
└──────────────────┘                               └─────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│             Post-Processing, Suppression & Remediation Layer            │
│  • Multi-engine consensus deduplication & CWE/OWASP normalization       │
│  • Inline `# codeshield: ignore` & SHA-256 baseline fingerprinting      │
│  • Hybrid ML false-positive triage (TF-IDF + structural security feats) │
│  • Deterministic unified-diff patch generation & AST verification       │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                            Reporter Layer                               │
│       SARIF 2.1.0 (codeFlows)  │  Jinja2 HTML (Autoescaped)  │ MD/JSON  │
└─────────────────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. SecurityCodeAnalyzer (`src/analyzers/security_analyzer.py`)
Coordinates per-file and directory/diff scans:
- Detects language via `Config.detect_language()` across Python, JavaScript/TypeScript, Java, C/C++, PHP, Go, and Ruby.
- Executes Pattern, Secrets/Entropy, Tree-sitter AST, Python AST + Taint, and Bandit engines.
- Normalizes all outputs to `Finding` (`src/models.py`) with CWE and OWASP Top 10 (2021) mappings from `configs/severity_rules.yaml`.
- Deduplicates overlapping detections on `(file, line, CWE/type)`, merging engine lists, preserving taint traces, and boosting multi-engine consensus confidence.
- Applies inline `# codeshield: ignore` annotations, baseline fingerprints, minimum severity filtering, ML triage scoring, and automated remediation diffs.

### 2. Python Intra-Procedural Taint Analyzer (`src/detectors/taint_analyzer.py`)
Models **Source → Propagation → Sanitizer → Sink** flows inside module and function scopes:
- **Import Alias Resolution**: Tracks `import mod as alias` and `from mod import fn as alias`.
- **Sources**: `input()`, `sys.argv`, `os.environ`, web request attributes (`request.args`, `request.form`, `request.json`, etc.), and untrusted handler parameters.
- **Propagation**: Variable assignments, augmented assignments, binary concatenation (`+`, `%`), f-strings (`ast.JoinedStr`), and `.format()` calls.
- **Sanitizers**: Clears taint upon encountering `shlex.quote`, `html.escape`, `markupsafe.escape`, `os.path.basename`, `secure_filename`, or parameterized SQL bindings.
- **Sinks**: `os.system`, `os.popen`, `subprocess.*(shell=True)`, `eval`, `exec`, `execute`/`executemany`, `open`, `requests.get/post`, and `urllib.request.urlopen`.

### 3. Tree-sitter Multi-Language Analyzer (`src/detectors/treesitter_analyzer.py`) & `CodeParser` (`src/analyzers/code_parser.py`)
- Uses `tree-sitter` grammars (`python`, `javascript`, `java`, `cpp`) and S-expression queries to detect structural vulnerabilities without false positives from comments or inert string literals.
- Computes LOC, SLOC, and cyclomatic complexity metrics via `radon`.

### 4. YAML Pattern Engine (`src/detectors/pattern_detector.py`)
- Loads rules dynamically from `configs/vulnerability_patterns.yaml` (no hardcoded rule duplication).
- Skips comment-only lines and applies confidence penalties when safe idioms (e.g., `SafeLoader`, `DOMPurify`, `PreparedStatement`, `strncpy`) appear.

### 5. Secrets & Git History Detector (`src/detectors/secrets_detector.py`)
- Matches high-confidence provider signatures (AWS, GitHub, Stripe, Slack, Private Keys, JWT) and generic assignments filtered by placeholder exclusion and **Shannon entropy**.
- Redacts detected secret values in all emitted snippets (`AKIA****MPLE`).
- Audits historical commits via `GitPython` (`--scan-history`) to catch deleted secrets.

### 6. Software Composition Analysis (`src/analyzers/sca_analyzer.py`)
- Discovers pinned dependencies in `requirements*.txt` (PyPI) and `package.json` (npm) and queries the **OSV.dev** batch API (`https://api.osv.dev/v1/querybatch`) for known advisories.

### 7. Hybrid ML False-Positive Triage (`src/detectors/ml_classifier.py`)
- Trained on a balanced vulnerable-vs-patched corpus (`src/detectors/training_corpus.py`) or external JSON/JSONL/CSV datasets.
- Combines word n-gram TF-IDF, character n-gram TF-IDF, and 8 structural security features (concatenation, interpolation, sanitizer presence, sink presence, parameterization placeholders, env lookups, Shannon entropy, snippet length).
- Persisted via `joblib` alongside a **SHA-256 integrity manifest** (`.sha256.json`) verified before deserialization.

### 8. Deterministic Remediation Engine (`src/detectors/remediation_engine.py`)
- Generates unified `diff` patches for deterministic fixes (e.g., `yaml.load` → `yaml.safe_load`, `hashlib.md5/sha1` → `hashlib.sha256`, `subprocess(..., shell=True)` → `shell=False`, `.innerHTML` → `.textContent`, `gets()` → `fgets()`).
- Re-parses patched Python source with `ast.parse()` to mark syntactic verification status.

### 9. Reporting Layer (`src/reporters/`)
- **SARIF 2.1.0** (`sarif_reporter.py`): Emits OASIS-compliant SARIF with rule metadata, CWE/OWASP tags, fingerprints, and `codeFlows` for taint traces.
- **HTML** (`html_reporter.py`): Uses Jinja2 with strict `autoescape=True` to prevent stored XSS from scanned payloads.
- **Markdown** (`markdown_reporter.py`) & **JSON** (`json_reporter.py`): Structured summaries for PR comments and automation.
