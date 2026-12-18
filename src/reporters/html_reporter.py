"""XSS-safe Jinja2 HTML report generator for CodeShield scan results."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Union

from jinja2 import Environment, select_autoescape

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>CodeShield Security Scan Report</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); max-width: 1200px; margin: 0 auto; padding: 24px; line-height: 1.5; }
    .header { background: var(--card); border: 1px solid var(--border); padding: 24px; border-radius: 10px; margin-bottom: 24px; }
    .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; margin-top: 16px; }
    .stat-card { background: #0f172a; padding: 14px; border-radius: 8px; text-align: center; border: 1px solid var(--border); }
    .stat-value { font-size: 26px; font-weight: 700; color: #38bdf8; }
    .stat-label { font-size: 13px; color: var(--muted); }
    .vuln-card { background: var(--card); border: 1px solid var(--border); border-left: 5px solid #64748b; border-radius: 8px; margin-bottom: 16px; overflow: hidden; }
    .vuln-card.critical { border-left-color: #ef4444; }
    .vuln-card.high { border-left-color: #f97316; }
    .vuln-card.medium { border-left-color: #eab308; }
    .vuln-card.low { border-left-color: #22c55e; }
    .vuln-header { padding: 12px 18px; background: rgba(15,23,42,0.6); border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .badge { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; color: #fff; }
    .badge.critical { background: #dc2626; }
    .badge.high { background: #ea580c; }
    .badge.medium { background: #ca8a04; }
    .badge.low { background: #16a34a; }
    .tag { background: #334155; color: #e2e8f0; padding: 2px 8px; border-radius: 4px; font-size: 12px; }
    .vuln-body { padding: 18px; }
    pre { background: #020617; color: #f8fafc; padding: 12px; border-radius: 6px; overflow-x: auto; border: 1px solid var(--border); font-size: 13px; }
    .fix-box { background: rgba(56,189,248,0.08); border-left: 3px solid #38bdf8; padding: 10px 14px; border-radius: 4px; margin-top: 10px; }
    .trace-list { margin: 8px 0; padding-left: 20px; color: #cbd5e1; font-size: 13px; }
  </style>
</head>
<body>
  <div class="header">
    <h1>CodeShield Security Code Review Report</h1>
    <p style="color: var(--muted);">Generated {{ generated_at }} UTC</p>
    <div class="summary-grid">
      <div class="stat-card"><div class="stat-value">{{ total_files }}</div><div class="stat-label">Files Scanned</div></div>
      <div class="stat-card"><div class="stat-value">{{ total_issues }}</div><div class="stat-label">Total Findings</div></div>
      <div class="stat-card"><div class="stat-value" style="color:#ef4444">{{ counts.Critical }}</div><div class="stat-label">Critical</div></div>
      <div class="stat-card"><div class="stat-value" style="color:#f97316">{{ counts.High }}</div><div class="stat-label">High</div></div>
      <div class="stat-card"><div class="stat-value" style="color:#eab308">{{ counts.Medium }}</div><div class="stat-label">Medium</div></div>
      <div class="stat-card"><div class="stat-value" style="color:#22c55e">{{ counts.Low }}</div><div class="stat-label">Low</div></div>
    </div>
  </div>

  {% if not vulnerabilities %}
    <div class="header"><h3>No vulnerabilities found</h3><p>All analyzed files passed enabled security checks.</p></div>
  {% else %}
    {% for v in vulnerabilities %}
      {% set sev_cls = (v.severity | lower) %}
      <div class="vuln-card {{ sev_cls }}">
        <div class="vuln-header">
          <span class="badge {{ sev_cls }}">{{ v.severity | upper }}</span>
          <strong>{{ v.type }}</strong>
          <span class="tag">{{ v.rule_id }}</span>
          {% if v.cwe %}<span class="tag">{{ v.cwe }}</span>{% endif %}
          {% if v.owasp %}<span class="tag">{{ v.owasp }}</span>{% endif %}
          {% if v.ml_triage %}<span class="tag">ML: {{ v.ml_triage.triage_verdict }} ({{ v.ml_triage.vulnerable_probability }})</span>{% endif %}
        </div>
        <div class="vuln-body">
          <p><strong>Location:</strong> <code>{{ v.file }}:{{ v.line }}</code> | <strong>Engines:</strong> {{ (v.detection_engines or [v.detection_method]) | join(', ') }} | <strong>Confidence:</strong> {{ v.confidence }}</p>
          <p>{{ v.description }}</p>
          {% if v.code_snippet %}
            <pre><code>{{ v.code_snippet }}</code></pre>
          {% endif %}
          {% if v.taint_trace %}
            <p><strong>Intra-Procedural Taint Trace:</strong></p>
            <ol class="trace-list">
              {% for step in v.taint_trace %}
                <li><strong>[{{ step.kind | upper }}]</strong> Line {{ step.line }} (<code>{{ step.symbol }}</code>): <code>{{ step.code }}</code></li>
              {% endfor %}
            </ol>
          {% endif %}
          <div class="fix-box"><strong>Remediation:</strong> {{ v.fix_recommendation or 'Review manually.' }}</div>
          {% if v.patch %}
            <p style="margin-top:10px;"><strong>Suggested Patch (AST verified: {{ v.patch.verified }}):</strong></p>
            <pre><code>{{ v.patch.unified_diff }}</code></pre>
          {% endif %}
        </div>
      </div>
    {% endfor %}
  {% endif %}
</body>
</html>
"""

_JINJA_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))


def generate_html_report(
    scan_results: Union[Dict[str, Any], List[Dict[str, Any]]],
    output_path: str = "scan_results.html",
) -> Path:
    """Render an autoescaped, XSS-safe standalone HTML security report."""
    file_results = scan_results if isinstance(scan_results, list) else [scan_results]
    all_vulns: List[Dict[str, Any]] = []

    for res in file_results:
        fname = res.get("file", "Unknown")
        for vuln in res.get("vulnerabilities", []):
            item = dict(vuln)
            item.setdefault("file", fname)
            if "code_snippet" not in item and "code" in item:
                item["code_snippet"] = item["code"]
            if "fix_recommendation" not in item and "recommendation" in item:
                item["fix_recommendation"] = item["recommendation"]
            all_vulns.append(item)

    counts = {
        "Critical": sum(1 for v in all_vulns if v.get("severity") == "Critical"),
        "High": sum(1 for v in all_vulns if v.get("severity") == "High"),
        "Medium": sum(1 for v in all_vulns if v.get("severity") == "Medium"),
        "Low": sum(1 for v in all_vulns if v.get("severity") == "Low"),
    }

    template = _JINJA_ENV.from_string(HTML_TEMPLATE)
    rendered = template.render(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        total_files=len(file_results),
        total_issues=len(all_vulns),
        counts=counts,
        vulnerabilities=all_vulns,
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rendered, encoding="utf-8")
    return out
