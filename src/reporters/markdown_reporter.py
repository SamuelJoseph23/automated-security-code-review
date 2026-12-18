"""Markdown report generator tailored for GitHub PR summaries and documentation."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Union


def build_markdown_report(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    sca_findings: List[Dict[str, Any]] | None = None,
    git_secrets: List[Dict[str, Any]] | None = None,
) -> str:
    """Render scan results into a clean GitHub-flavored Markdown security summary."""
    file_results = scan_results if isinstance(scan_results, list) else [scan_results]

    all_vulns: List[Dict[str, Any]] = []
    for res in file_results:
        fname = res.get("file", "unknown")
        for v in res.get("vulnerabilities", []):
            item = dict(v)
            item.setdefault("file", fname)
            all_vulns.append(item)

    counts = {
        "Critical": sum(1 for v in all_vulns if v.get("severity") == "Critical"),
        "High": sum(1 for v in all_vulns if v.get("severity") == "High"),
        "Medium": sum(1 for v in all_vulns if v.get("severity") == "Medium"),
        "Low": sum(1 for v in all_vulns if v.get("severity") == "Low"),
    }

    lines = [
        "# CodeShield Security Review Summary",
        "",
        f"- **Files Scanned:** {len(file_results)}",
        f"- **Total Findings:** {len(all_vulns)} "
        f"(Critical: {counts['Critical']}, High: {counts['High']}, "
        f"Medium: {counts['Medium']}, Low: {counts['Low']})",
        "",
    ]

    if not all_vulns:
        lines.append("No static security vulnerabilities detected.")
    else:
        lines.extend(
            [
                "## Findings",
                "",
                "| Severity | Rule | Type | Location | CWE | Engines | ML Triage |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for v in all_vulns:
            loc = f"`{Path(v.get('file', '')).name}:{v.get('line', '?')}`"
            engines = ", ".join(v.get("detection_engines") or [v.get("detection_method", "")])
            triage = v.get("ml_triage") or {}
            triage_str = (
                f"{triage.get('triage_verdict', 'n/a')} ({triage.get('vulnerable_probability', '')})"
                if triage
                else "n/a"
            )
            lines.append(
                f"| **{v.get('severity', 'Low')}** | `{v.get('rule_id', '')}` | "
                f"{v.get('type', '')} | {loc} | {v.get('cwe', '-')} | {engines} | {triage_str} |"
            )

        patched = [v for v in all_vulns if v.get("patch")]
        if patched:
            lines.extend(["", "## Suggested Remediation Patches", ""])
            for v in patched[:10]:
                patch = v["patch"]
                lines.append(
                    f"### {v.get('type')} (`{Path(v.get('file', '')).name}:{v.get('line')}`)"
                )
                lines.append(f"{patch.get('description', '')} (AST verified: `{patch.get('verified')}`)")
                lines.append("```diff")
                lines.append(patch.get("unified_diff", "").rstrip())
                lines.append("```")
                lines.append("")

    if sca_findings:
        lines.extend(["", "## Dependency Vulnerabilities (OSV.dev)", ""])
        for dep in sca_findings:
            if dep.get("status") == "offline_or_error":
                lines.append(f"- *{dep.get('detail')}*")
            else:
                lines.append(
                    f"- **{dep.get('package')}=={dep.get('version')}** ({dep.get('id')}): {dep.get('summary')}"
                )

    if git_secrets:
        lines.extend(["", "## Git Commit History Secret Leaks", ""])
        for leak in git_secrets:
            lines.append(
                f"- Commit `{leak.get('commit')}` in `{leak.get('file')}`: "
                f"**{leak.get('type')}** (entropy={leak.get('entropy')})"
            )

    return "\n".join(lines) + "\n"


def generate_markdown_report(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    output_path: str = "scan_results.md",
    sca_findings: List[Dict[str, Any]] | None = None,
    git_secrets: List[Dict[str, Any]] | None = None,
) -> Path:
    """Write Markdown security summary to `output_path`."""
    content = build_markdown_report(
        scan_results, sca_findings=sca_findings, git_secrets=git_secrets
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return out
