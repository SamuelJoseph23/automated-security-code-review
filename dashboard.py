"""CodeShield interactive Streamlit security workbench."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.analyzers.sca_analyzer import SCAAnalyzer
from src.analyzers.security_analyzer import SecurityCodeAnalyzer
from src.detectors.ml_classifier import MLVulnerabilityClassifier
from src.detectors.secrets_detector import SecretsDetector
from src.reporters.markdown_reporter import build_markdown_report
from src.reporters.sarif_reporter import build_sarif_payload


def render_code_scanner_tab(use_ml: bool, severity_filter: list[str]) -> None:
    uploaded_file = st.file_uploader(
        "Upload Source Code File",
        type=["py", "js", "ts", "java", "c", "cpp", "php", "go", "rb"],
    )
    if uploaded_file is None:
        st.info("Upload a source code file to run SAST, taint analysis, secrets, and ML triage.")
        return

    file_ext = Path(uploaded_file.name).suffix.lower() or ".py"
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", suffix=file_ext, delete=False
        ) as tmp:
            tmp.write(uploaded_file.getbuffer())
            tmp_path = tmp.name

        analyzer = SecurityCodeAnalyzer(use_ml=use_ml)
        with st.spinner("Running multi-engine security analysis..."):
            results = analyzer.analyze_file(tmp_path)

        results["file"] = Path(uploaded_file.name).name
        for v in results.get("vulnerabilities", []):
            v["file"] = results["file"]

        if "error" in results:
            st.error(f"Analysis Failed: {results['error']}")
            return

        summary = results.get("summary", {})
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Total Findings", summary.get("total_vulnerabilities", 0))
        c2.metric("Critical", summary.get("critical", 0))
        c3.metric("High", summary.get("high", 0))
        c4.metric("Medium", summary.get("medium", 0))
        c5.metric("Low", summary.get("low", 0))

        vulns = results.get("vulnerabilities", [])
        if not vulns:
            st.success("Clean scan! No vulnerabilities detected.")
            return

        df = pd.DataFrame(vulns)
        df_filtered = (
            df[df["severity"].isin(severity_filter)]
            if "severity" in df.columns
            else df
        )

        if df_filtered.empty:
            st.info("No vulnerabilities match the selected severity filters.")
            return

        ch1, ch2 = st.columns(2)
        with ch1:
            fig_sev = px.pie(
                df_filtered,
                names="severity",
                title="Findings by Severity",
                hole=0.4,
                color="severity",
                color_discrete_map={
                    "Critical": "#ef4444",
                    "High": "#f97316",
                    "Medium": "#eab308",
                    "Low": "#22c55e",
                },
            )
            st.plotly_chart(fig_sev, use_container_width=True)
        with ch2:
            fig_type = px.bar(df_filtered, x="type", title="Findings by Category")
            st.plotly_chart(fig_type, use_container_width=True)

        st.subheader("Detailed Findings")
        cols = [
            c
            for c in [
                "rule_id",
                "type",
                "severity",
                "line",
                "cwe",
                "detection_method",
                "confidence",
                "fix_recommendation",
            ]
            if c in df_filtered.columns
        ]
        st.dataframe(df_filtered[cols], use_container_width=True, hide_index=True)

        # Taint traces & remediation diffs
        st.subheader("Taint Flows & Auto-Remediation Patches")
        for idx, v in enumerate(vulns):
            if v.get("severity") not in severity_filter:
                continue
            trace = v.get("taint_trace") or []
            patch = v.get("patch")
            triage = v.get("ml_triage")
            if trace or patch or triage:
                with st.expander(
                    f"[{v.get('severity')}] {v.get('type')} at line {v.get('line')}"
                ):
                    if triage:
                        st.caption(
                            f"ML Triage: {triage.get('triage_verdict')} "
                            f"(p_vuln={triage.get('vulnerable_probability')}, "
                            f"class={triage.get('predicted_type')})"
                        )
                    if trace:
                        st.markdown("**Intra-procedural Taint Trace:**")
                        for step in trace:
                            st.code(
                                f"[{step['kind'].upper()}] Line {step['line']} ({step['symbol']}): {step['code']}",
                                language="text",
                            )
                    if patch:
                        st.markdown(
                            f"**Suggested Patch** (AST verified: `{patch.get('verified')}`): "
                            f"{patch.get('description')}"
                        )
                        st.code(patch.get("unified_diff", ""), language="diff")

        # Export buttons
        st.subheader("Export Reports")
        dl1, dl2, dl3 = st.columns(3)
        dl1.download_button(
            "Download JSON",
            data=json.dumps(results, indent=2),
            file_name="codeshield_report.json",
            mime="application/json",
        )
        dl2.download_button(
            "Download SARIF 2.1.0",
            data=json.dumps(build_sarif_payload(results), indent=2),
            file_name="codeshield_report.sarif",
            mime="application/json",
        )
        dl3.download_button(
            "Download Markdown",
            data=build_markdown_report(results),
            file_name="codeshield_report.md",
            mime="text/markdown",
        )

        st.subheader("Source Code Inspector")
        code_content = Path(tmp_path).read_text(encoding="utf-8", errors="replace")
        lang_map = {
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".java": "java",
            ".c": "c",
            ".cpp": "cpp",
        }
        st.code(code_content, language=lang_map.get(file_ext, "python"), line_numbers=True)

    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


def render_sca_and_git_tab() -> None:
    st.subheader("Repository SCA (OSV.dev) & Git Commit Secret Audit")
    repo_dir = st.text_input("Local Repository Path", value=".")
    c1, c2 = st.columns(2)
    if c1.button("Run Dependency CVE Audit (OSV.dev)"):
        with st.spinner("Querying OSV.dev..."):
            sca_results = SCAAnalyzer().scan_directory(repo_dir)
        if not sca_results:
            st.success("No known dependency vulnerabilities found (or no pinned manifests).")
        else:
            st.dataframe(pd.DataFrame(sca_results), use_container_width=True)

    if c2.button("Scan Git Commit History for Secrets"):
        with st.spinner("Auditing git history..."):
            leaks = SecretsDetector().scan_git_history(repo_dir, max_commits=50)
        if not leaks:
            st.success("No leaked secrets detected in recent commits.")
        else:
            st.warning(f"Found {len(leaks)} potential historical secret leak(s):")
            st.dataframe(pd.DataFrame(leaks), use_container_width=True)


def render_ml_metrics_tab() -> None:
    st.subheader("Hybrid ML False-Positive Triage Model")
    st.markdown(
        "Combines word + character n-gram TF-IDF with domain-specific security "
        "features (sanitizers, interpolation operators, parameterization placeholders, Shannon entropy)."
    )
    if st.button("Train & Cross-Validate on Balanced Corpus"):
        clf = MLVulnerabilityClassifier()
        metrics = clf.train(clf.get_synthetic_training_data())
        clf.save_model()
        st.json(metrics)


def main() -> None:
    st.set_page_config(
        page_title="CodeShield Security Workbench",
        page_icon="shield",
        layout="wide",
    )
    st.title("CodeShield - Automated Security Code Review")
    st.caption("Taint Analysis | Tree-sitter AST | Secrets & Entropy | OSV.dev SCA | ML Triage | SARIF 2.1.0")

    st.sidebar.header("Scan Configuration")
    use_ml = st.sidebar.checkbox("Enable ML Triage Classifier", value=True)
    severity_filter = st.sidebar.multiselect(
        "Filter Severity",
        ["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )

    tab1, tab2, tab3 = st.tabs(
        ["Source Code Scanner", "SCA & Git Secrets", "ML Triage Metrics"]
    )
    with tab1:
        render_code_scanner_tab(use_ml=use_ml, severity_filter=severity_filter)
    with tab2:
        render_sca_and_git_tab()
    with tab3:
        render_ml_metrics_tab()


if __name__ == "__main__":
    main()
