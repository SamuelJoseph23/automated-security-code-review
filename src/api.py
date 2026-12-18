"""FastAPI microservice exposing CodeShield analysis, SARIF export, and rule discovery."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from .analyzers.security_analyzer import SecurityCodeAnalyzer
from .config import config
from .detectors.pattern_detector import PatternBasedDetector
from .reporters.sarif_reporter import build_sarif_payload

MAX_CODE_BYTES = 512 * 1024  # 512 KB cap to prevent DoS

LANG_TO_EXT = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "java": ".java",
    "c": ".c",
    "cpp": ".cpp",
    "php": ".php",
    "go": ".go",
    "ruby": ".rb",
}

app = FastAPI(
    title="CodeShield Security Review API",
    version="2.0.0",
    description="Multi-engine SAST, taint analysis, secrets detection, and ML triage service.",
)


class SnippetScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=MAX_CODE_BYTES)
    language: str = Field(default="python")
    filename: Optional[str] = Field(default=None)
    use_ml: bool = Field(default=True)
    min_severity: str = Field(default="low")
    include_sarif: bool = Field(default=False)


def _get_analyzer(use_ml: bool, min_severity: str) -> SecurityCodeAnalyzer:
    return SecurityCodeAnalyzer(
        use_ml=use_ml,
        min_severity=min_severity,
        use_bandit=False,
    )


@app.get("/health")
def health_check() -> Dict[str, str]:
    """Liveness probe."""
    return {"status": "ok", "service": "codeshield", "version": "2.0.0"}


@app.get("/rules")
def list_rules() -> Dict[str, Any]:
    """Return active YAML vulnerability detection rules."""
    detector = PatternBasedDetector()
    return {
        "total_rule_groups": len(detector.rules),
        "rules": {
            key: {
                "rule_id": val.get("rule_id"),
                "type": val.get("type"),
                "severity": val.get("severity"),
                "cwe": val.get("cwe"),
                "owasp": val.get("owasp"),
            }
            for key, val in detector.rules.items()
        },
    }


@app.post("/scan/snippet")
def scan_snippet(req: SnippetScanRequest) -> Dict[str, Any]:
    """Scan an inline source code snippet."""
    ext = LANG_TO_EXT.get(req.language.lower())
    if not ext:
        raise HTTPException(status_code=400, detail=f"Unsupported language: {req.language}")

    safe_name = Path(req.filename or f"snippet{ext}").name
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_file = Path(tmpdir) / safe_name
        tmp_file.write_text(req.code, encoding="utf-8")
        analyzer = _get_analyzer(req.use_ml, req.min_severity)
        result = analyzer.analyze_file(str(tmp_file))

    result["file"] = safe_name
    for vuln in result.get("vulnerabilities", []):
        vuln["file"] = safe_name

    if req.include_sarif:
        result["sarif"] = build_sarif_payload(result)
    return result


@app.post("/scan/file")
async def scan_uploaded_file(
    file: UploadFile = File(...),
    use_ml: bool = Query(True),
    min_severity: str = Query("low"),
    include_sarif: bool = Query(False),
) -> Dict[str, Any]:
    """Scan an uploaded source code file securely inside a temporary directory."""
    safe_name = Path(file.filename or "upload.py").name
    ext = Path(safe_name).suffix.lower()
    if ext not in config.get_supported_extensions():
        raise HTTPException(status_code=400, detail=f"Unsupported file extension: {ext}")

    raw = await file.read()
    if len(raw) > MAX_CODE_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 512 KB limit.")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_file = Path(tmpdir) / safe_name
        tmp_file.write_bytes(raw)
        analyzer = _get_analyzer(use_ml, min_severity)
        result = analyzer.analyze_file(str(tmp_file))

    result["file"] = safe_name
    for vuln in result.get("vulnerabilities", []):
        vuln["file"] = safe_name

    if include_sarif:
        result["sarif"] = build_sarif_payload(result)
    return result
