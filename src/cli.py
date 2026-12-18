"""CodeShield CLI providing SAST, taint analysis, SCA, SARIF export, ML training, and API serving."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .analyzers.sca_analyzer import SCAAnalyzer
from .analyzers.security_analyzer import SecurityCodeAnalyzer
from .config import config
from .detectors.ml_classifier import MLVulnerabilityClassifier
from .detectors.secrets_detector import SecretsDetector
from .detectors.training_corpus import get_balanced_training_corpus, load_external_corpus
from .models import Severity
from .reporters.html_reporter import generate_html_report
from .reporters.json_reporter import generate_json_report
from .reporters.markdown_reporter import generate_markdown_report
from .reporters.sarif_reporter import generate_sarif_report
from .utils.file_utils import save_baseline
from .utils.logger import setup_logger

app = typer.Typer(
    help="CodeShield - Automated Security Code Review & AppSec CLI",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(
    target_path: str = typer.Argument(..., help="File or directory to scan"),
    output: str = typer.Option(
        config.DEFAULT_REPORT_OUTPUT, "--output", "-o", help="Base output path for reports"
    ),
    report_format: str = typer.Option(
        "json", "--format", "-f", help="Report format: json | sarif | markdown | all"
    ),
    severity: str = typer.Option(
        config.DEFAULT_MIN_SEVERITY,
        "--severity",
        "-s",
        help="Minimum severity level (low, medium, high, critical)",
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Exit non-zero if any finding meets/exceeds severity (low|medium|high|critical)",
    ),
    generate_html: bool = typer.Option(
        config.GENERATE_HTML_DEFAULT, "--html/--no-html", help="Generate HTML report"
    ),
    diff: Optional[str] = typer.Option(
        None, "--diff", help="Scan only files changed vs git ref (e.g. HEAD~1)"
    ),
    scan_history: bool = typer.Option(
        False, "--scan-history", help="Audit git commit history for leaked secrets"
    ),
    sca: bool = typer.Option(
        False, "--sca", help="Check pinned dependencies against OSV.dev CVE database"
    ),
    baseline: Optional[str] = typer.Option(
        None, "--baseline", help="Path to baseline suppression JSON"
    ),
    write_baseline: Optional[str] = typer.Option(
        None, "--write-baseline", help="Write current findings as baseline fingerprints"
    ),
    use_ml: bool = typer.Option(True, "--ml/--no-ml", help="Enable ML false-positive triage"),
    use_bandit: bool = typer.Option(True, "--bandit/--no-bandit", help="Enable Bandit for Python"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
) -> None:
    """Run multi-engine security analysis on source code."""
    log_level = "DEBUG" if verbose else "INFO"
    logger = setup_logger("security_analyzer", level=log_level)

    target = Path(target_path)
    if not target.exists():
        console.print(f"[bold red]Error:[/bold red] Path '{target_path}' does not exist.")
        raise typer.Exit(code=1)

    console.print(Panel.fit(f"CodeShield Scan: [bold]{target}[/bold]", border_style="cyan"))

    try:
        analyzer = SecurityCodeAnalyzer(
            use_ml=use_ml,
            min_severity=severity,
            use_bandit=use_bandit,
            baseline_path=baseline,
        )

        if target.is_dir():
            results = analyzer.scan_directory(str(target), diff_ref=diff)
        else:
            results = [analyzer.scan_file(str(target))]

        sca_findings = SCAAnalyzer().scan_directory(str(target)) if sca else None
        git_secrets = SecretsDetector().scan_git_history(str(target)) if scan_history else None

        if write_baseline:
            fps: List[str] = [
                v.get("fingerprint", "")
                for res in results
                for v in res.get("vulnerabilities", [])
                if v.get("fingerprint")
            ]
            save_baseline(write_baseline, fps)
            console.print(f"[cyan]Baseline written ({len(fps)} fingerprints):[/cyan] {write_baseline}")

        out_path = Path(output)
        fmt = report_format.lower().strip()

        if fmt in ("json", "all"):
            json_path = out_path if fmt == "json" else out_path.with_suffix(".json")
            generate_json_report(
                results,
                output_path=str(json_path),
                sca_findings=sca_findings,
                git_secrets=git_secrets,
            )
            console.print(f"[green]JSON report saved:[/green] {json_path}")

        if fmt in ("sarif", "all"):
            sarif_path = out_path if (fmt == "sarif" and out_path.suffix == ".sarif") else out_path.with_suffix(".sarif")
            generate_sarif_report(results, output_path=str(sarif_path))
            console.print(f"[green]SARIF 2.1.0 report saved:[/green] {sarif_path}")

        if fmt in ("markdown", "md", "all"):
            md_path = out_path if (fmt in ("markdown", "md") and out_path.suffix == ".md") else out_path.with_suffix(".md")
            generate_markdown_report(
                results,
                output_path=str(md_path),
                sca_findings=sca_findings,
                git_secrets=git_secrets,
            )
            console.print(f"[green]Markdown report saved:[/green] {md_path}")

        if generate_html:
            html_path = out_path.with_suffix(".html")
            generate_html_report(results, output_path=str(html_path))
            console.print(f"[green]HTML report saved:[/green] {html_path}")

        # Rich summary table
        all_vulns = [v for r in results for v in r.get("vulnerabilities", [])]
        table = Table(title="Scan Summary")
        table.add_column("Metric", style="bold")
        table.add_column("Count", justify="right")
        table.add_row("Files Scanned", str(len(results)))
        table.add_row("Total Active Findings", str(len(all_vulns)))
        table.add_row("Critical", str(sum(1 for v in all_vulns if v.get("severity") == "Critical")))
        table.add_row("High", str(sum(1 for v in all_vulns if v.get("severity") == "High")))
        table.add_row("Medium", str(sum(1 for v in all_vulns if v.get("severity") == "Medium")))
        table.add_row("Low", str(sum(1 for v in all_vulns if v.get("severity") == "Low")))
        if sca_findings is not None:
            vuln_deps = [d for d in sca_findings if d.get("id")]
            table.add_row("Dependency CVEs (OSV)", str(len(vuln_deps)))
        if git_secrets is not None:
            table.add_row("Git History Secret Leaks", str(len(git_secrets)))
        console.print(table)

        if fail_on:
            threshold = Severity.from_str(fail_on)
            breaching = [
                v for v in all_vulns if Severity.from_str(v.get("severity")).rank >= threshold.rank
            ]
            if breaching:
                console.print(
                    f"[bold red]CI Gate Failed:[/bold red] {len(breaching)} finding(s) >= {threshold.value}"
                )
                raise typer.Exit(code=2)

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Scan failed:[/bold red] {exc}")
        logger.exception("Scan failed with exception")
        raise typer.Exit(code=1) from exc


@app.command("train-ml")
def train_ml(
    dataset: Optional[str] = typer.Option(
        None, "--dataset", "-d", help="Optional external JSON/JSONL/CSV dataset path"
    ),
    output_model: Optional[str] = typer.Option(
        None, "--output", "-o", help="Output path for trained joblib model"
    ),
) -> None:
    """Train and cross-validate the hybrid ML false-positive triage classifier."""
    corpus = load_external_corpus(dataset) if dataset else get_balanced_training_corpus()
    clf = MLVulnerabilityClassifier(model_path=output_model)
    metrics = clf.train(corpus)
    clf.save_model(output_model)

    table = Table(title="ML Triage Cross-Validation Metrics")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    for k, v in metrics.items():
        table.add_row(str(k), str(v))
    console.print(table)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", help="Bind port"),
) -> None:
    """Start the FastAPI CodeShield REST scanning service."""
    import uvicorn

    uvicorn.run("src.api:app", host=host, port=port, reload=False)


@app.command()
def benchmark(
    output: str = typer.Option(
        "BENCHMARKS.md", "--output", "-o", help="Write Markdown benchmark report"
    ),
    dataset: Optional[str] = typer.Option(
        None, "--dataset", "-d", help="Optional external JSON/JSONL/CSV benchmark dataset"
    ),
) -> None:
    """Run empirical ablation benchmark (Regex vs AST+Taint vs Hybrid+ML)."""
    from benchmarks.evaluate import run_benchmark

    report_md = run_benchmark(output_markdown_path=output, dataset_path=dataset)
    console.print(Panel.fit(f"Benchmark complete -> [bold]{output}[/bold]", border_style="green"))
    console.print(report_md)


def main() -> None:
    """Entry point for CLI."""
    app()


if __name__ == "__main__":
    main()
