"""OASIS SARIF 2.1.0 report generator for GitHub Code Scanning and IDE integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Union

SARIF_SCHEMA_URI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
}

SEVERITY_TO_SECURITY_SCORE = {
    "Critical": "9.5",
    "High": "7.8",
    "Medium": "5.3",
    "Low": "2.5",
}


def build_sarif_payload(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    tool_version: str = "2.0.0",
) -> Dict[str, Any]:
    """Convert CodeShield scan results into an OASIS SARIF 2.1.0 dictionary."""
    file_results = scan_results if isinstance(scan_results, list) else [scan_results]

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for file_res in file_results:
        file_uri = Path(file_res.get("file", "unknown")).as_posix()
        for vuln in file_res.get("vulnerabilities", []):
            rule_id = vuln.get("rule_id") or vuln.get("type", "CS-GENERIC")
            severity = vuln.get("severity", "Medium")
            cwe = vuln.get("cwe", "")
            owasp = vuln.get("owasp", "")

            if rule_id not in rules_by_id:
                tags = ["security"]
                if cwe:
                    tags.append(f"external/cwe/{cwe.lower()}")
                if owasp:
                    tags.append(f"owasp/{owasp}")

                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": vuln.get("type", rule_id).replace(" ", ""),
                    "shortDescription": {"text": vuln.get("type", rule_id)},
                    "fullDescription": {
                        "text": vuln.get("description") or vuln.get("type", rule_id)
                    },
                    "help": {
                        "text": vuln.get("fix_recommendation", "Review and remediate."),
                    },
                    "properties": {
                        "tags": tags,
                        "security-severity": SEVERITY_TO_SECURITY_SCORE.get(severity, "5.0"),
                    },
                }

            line_num = max(1, int(vuln.get("line", 1) or 1))
            col_num = max(1, int(vuln.get("column", 0) or 0) + 1)

            result_entry: Dict[str, Any] = {
                "ruleId": rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(severity, "warning"),
                "message": {
                    "text": (
                        f"{vuln.get('description', '')} "
                        f"[{cwe or 'No CWE'}] "
                        f"Fix: {vuln.get('fix_recommendation', '')}"
                    ).strip()
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_uri},
                            "region": {
                                "startLine": line_num,
                                "startColumn": col_num,
                                "snippet": {"text": vuln.get("code_snippet", "")},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": vuln.get("fingerprint", "")
                },
            }

            taint_trace = vuln.get("taint_trace") or []
            if taint_trace:
                thread_locs = []
                for step in taint_trace:
                    step_line = max(1, int(step.get("line", 1) or 1))
                    thread_locs.append(
                        {
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": file_uri},
                                    "region": {"startLine": step_line},
                                },
                                "message": {
                                    "text": f"[{step.get('kind', 'step')}] {step.get('symbol', '')}: {step.get('code', '')}"
                                },
                            }
                        }
                    )
                result_entry["codeFlows"] = [
                    {"threadFlows": [{"locations": thread_locs}]}
                ]

            sarif_results.append(result_entry)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeShield",
                        "version": tool_version,
                        "informationUri": "https://github.com/SamuelJoseph23/automated-security-code-review",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def generate_sarif_report(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    output_path: str = "scan_results.sarif",
) -> Path:
    """Serialize scan results to a SARIF 2.1.0 file."""
    payload = build_sarif_payload(scan_results)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
