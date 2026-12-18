"""JSON report generator for CodeShield scan results."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Union


def generate_json_report(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    output_path: str = "scan_results.json",
    sca_findings: List[Dict[str, Any]] | None = None,
    git_secrets: List[Dict[str, Any]] | None = None,
) -> Path:
    """Write normalized scan results to JSON, supporting single-file or multi-file outputs."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    if sca_findings is not None or git_secrets is not None:
        files = scan_results if isinstance(scan_results, list) else [scan_results]
        payload: Any = {
            "schema_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "files": files,
            "dependency_vulnerabilities": sca_findings or [],
            "git_history_secrets": git_secrets or [],
        }
    else:
        payload = scan_results

    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
