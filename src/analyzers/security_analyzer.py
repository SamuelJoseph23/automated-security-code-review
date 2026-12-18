"""Integrated multi-engine security code analyzer orchestrating SAST, taint, secrets, and ML triage."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ..config import config
from ..detectors.ast_analyzer import ASTSecurityAnalyzer
from ..detectors.ml_classifier import MLVulnerabilityClassifier
from ..detectors.pattern_detector import PatternBasedDetector
from ..detectors.remediation_engine import RemediationEngine
from ..detectors.secrets_detector import SecretsDetector
from ..detectors.treesitter_analyzer import TreeSitterSecurityAnalyzer
from ..models import Finding, Severity
from ..utils.config import load_yaml_config
from ..utils.file_utils import (
    compute_finding_fingerprint,
    extract_line_suppressions,
    get_git_changed_files,
    load_baseline,
)
from ..utils.logger import get_logger
from .code_parser import CodeParser
from .sca_analyzer import SCAAnalyzer


class SecurityCodeAnalyzer:
    """Integrated multi-layered security analyzer with consensus deduplication and triage."""

    def __init__(
        self,
        use_ml: bool = True,
        min_severity: str = "low",
        use_bandit: bool = True,
        use_treesitter: bool = True,
        use_remediation: bool = True,
        baseline_path: Optional[str] = None,
    ) -> None:
        self.logger = get_logger(__name__)
        self.min_severity = Severity.from_str(min_severity)
        self.use_bandit = use_bandit
        self.use_treesitter = use_treesitter
        self.use_remediation = use_remediation

        self.severity_rules = load_yaml_config(config.SEVERITY_CONFIG)
        self.cwe_to_owasp: Dict[str, str] = self.severity_rules.get("cwe_to_owasp", {})
        self.bandit_map: Dict[str, Dict[str, str]] = self.severity_rules.get("bandit_cwe_map", {})

        self.code_parser = CodeParser()
        self.pattern_detector = PatternBasedDetector()
        self.ast_analyzer = ASTSecurityAnalyzer()
        self.ts_analyzer = TreeSitterSecurityAnalyzer(self.code_parser) if use_treesitter else None
        self.secrets_detector = SecretsDetector()
        self.remediation_engine = RemediationEngine() if use_remediation else None
        self.sca_analyzer = SCAAnalyzer()
        self.baseline_fingerprints: Set[str] = (
            load_baseline(baseline_path) if baseline_path else set()
        )

        self.ml_classifier: Optional[MLVulnerabilityClassifier] = None
        if use_ml:
            self.ml_classifier = MLVulnerabilityClassifier()
            try:
                loaded = self.ml_classifier.load_model()
                if not loaded:
                    corpus = self.ml_classifier.get_synthetic_training_data()
                    self.ml_classifier.train(corpus)
                    self.ml_classifier.save_model()
            except Exception as exc:
                self.logger.warning(f"ML initialization fallback ({exc}); training fresh model")
                corpus = self.ml_classifier.get_synthetic_training_data()
                self.ml_classifier.train(corpus)

    def analyze_file(self, file_path: str) -> Dict[str, Any]:
        """Analyze a single source file across all applicable detection engines."""
        started = time.perf_counter()
        path = Path(file_path)
        language = self._detect_language(path)
        if not language:
            return {"error": f"Unsupported file type: {path.suffix}", "file": str(file_path)}

        try:
            code = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            return {"error": f"Could not read file: {exc}", "file": str(file_path)}

        raw_findings: List[Finding] = []
        engines_used: Set[str] = set()

        # 1. Pattern-based detection (YAML rules)
        engines_used.add("Pattern Matching")
        for v in self.pattern_detector.detect_vulnerabilities(code, language):
            cwe = v.cwe
            raw_findings.append(
                Finding(
                    rule_id=v.rule_id,
                    type=v.type,
                    severity=Severity.from_str(v.severity),
                    line=v.line,
                    file=str(file_path),
                    language=language,
                    code_snippet=v.code_snippet,
                    description=v.description,
                    exploit_scenario=v.exploit_scenario,
                    fix_recommendation=v.fix_recommendation,
                    cwe=cwe,
                    owasp=v.owasp or self.cwe_to_owasp.get(cwe, ""),
                    confidence=v.confidence,
                    detection_method="Pattern Matching",
                    detection_engines=["Pattern Matching"],
                )
            )

        # 2. High-signal secrets & entropy detection
        engines_used.add("Secrets & Entropy")
        for sec in self.secrets_detector.detect(code):
            raw_findings.append(
                Finding(
                    rule_id=sec.rule_id,
                    type=sec.type,
                    severity=Severity.from_str(sec.severity),
                    line=sec.line,
                    file=str(file_path),
                    language=language,
                    code_snippet=sec.code_snippet,
                    description=sec.description,
                    fix_recommendation=sec.fix_recommendation,
                    cwe=sec.cwe,
                    owasp=sec.owasp,
                    confidence=sec.confidence,
                    detection_method="Secrets & Entropy",
                    detection_engines=["Secrets & Entropy"],
                )
            )

        # 3. Tree-sitter structural AST queries (multi-language)
        if self.ts_analyzer is not None:
            ts_issues = self.ts_analyzer.analyze(code, language)
            if ts_issues:
                engines_used.add("Tree-sitter AST")
            for issue in ts_issues:
                raw_findings.append(
                    Finding(
                        rule_id=issue.rule_id,
                        type=issue.type,
                        severity=Severity.from_str(issue.severity),
                        line=issue.line,
                        column=issue.column,
                        file=str(file_path),
                        language=language,
                        code_snippet=issue.code_snippet,
                        description=issue.description,
                        fix_recommendation=issue.fix_recommendation,
                        cwe=issue.cwe,
                        owasp=issue.owasp or self.cwe_to_owasp.get(issue.cwe, ""),
                        confidence=issue.confidence,
                        detection_method="Tree-sitter AST",
                        detection_engines=["Tree-sitter AST"],
                    )
                )

        # 4. Python AST + Intra-Procedural Taint Analysis
        if language == "python":
            engines_used.add("AST & Taint Analysis")
            for issue in self.ast_analyzer.analyze(code):
                method_name = "Taint Analysis" if issue.taint_trace else "AST Analysis"
                raw_findings.append(
                    Finding(
                        rule_id=issue.rule_id,
                        type=issue.type,
                        severity=Severity.from_str(issue.severity),
                        line=issue.line_number,
                        file=str(file_path),
                        language=language,
                        code_snippet=issue.context,
                        description=issue.description,
                        fix_recommendation=issue.fix_recommendation,
                        cwe=issue.cwe,
                        owasp=issue.owasp or self.cwe_to_owasp.get(issue.cwe, ""),
                        confidence=issue.confidence,
                        detection_method=method_name,
                        detection_engines=[method_name],
                        taint_trace=issue.taint_trace,
                    )
                )

            # 5. Bandit integration
            if self.use_bandit:
                bandit_hits = self._run_bandit(file_path)
                if bandit_hits:
                    engines_used.add("Bandit")
                raw_findings.extend(bandit_hits)

        # Deduplicate overlapping findings across engines on same line & CWE/type
        findings = self._deduplicate_findings(raw_findings)

        # Apply inline `# codeshield: ignore` & baseline suppressions
        inline_suppressions = extract_line_suppressions(code)
        active_findings: List[Finding] = []
        suppressed_count = 0

        for f in findings:
            f.fingerprint = compute_finding_fingerprint(
                f.file, f.rule_id, f.line, f.code_snippet
            )
            if f.fingerprint in self.baseline_fingerprints:
                f.suppressed = True
                f.suppression_reason = "Suppressed by baseline"
                suppressed_count += 1
                continue

            if f.line in inline_suppressions:
                ids, reason = inline_suppressions[f.line]
                if ids is None or f.cwe.upper() in ids or f.rule_id.upper() in ids:
                    f.suppressed = True
                    f.suppression_reason = reason
                    suppressed_count += 1
                    continue

            # Severity filter
            if f.severity.rank < self.min_severity.rank:
                continue

            # ML Triage annotation
            if self.ml_classifier and self.ml_classifier.is_trained and f.code_snippet:
                f.ml_triage = self.ml_classifier.triage(f.code_snippet)

            # Automated deterministic remediation diff
            if self.remediation_engine is not None:
                f.patch = self.remediation_engine.suggest_patch(f, code, str(file_path))

            active_findings.append(f)

        metrics = self.code_parser.compute_metrics(code, language)
        metrics["scan_duration_seconds"] = round(time.perf_counter() - started, 4)

        summary = {
            "total_vulnerabilities": len(active_findings),
            "critical": sum(1 for f in active_findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in active_findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in active_findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in active_findings if f.severity == Severity.LOW),
            "suppressed": suppressed_count,
        }

        return {
            "file": str(file_path),
            "language": language,
            "vulnerabilities": [f.to_legacy_dict() for f in active_findings],
            "summary": summary,
            "metrics": metrics,
            "engines_used": sorted(engines_used),
        }

    def analyze_directory(
        self,
        directory: str,
        extensions: Optional[List[str]] = None,
        diff_ref: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Analyze all supported files (or only git-changed files if `diff_ref` is given)."""
        allowed_exts = set(extensions or config.get_supported_extensions())
        root = Path(directory)

        if diff_ref:
            candidates = get_git_changed_files(directory, diff_ref)
            files_to_scan = [
                f for f in candidates if f.suffix.lower() in allowed_exts and not self._should_skip(f)
            ]
        else:
            files_to_scan = sorted(
                {
                    f
                    for ext in allowed_exts
                    for f in root.rglob(f"*{ext}")
                    if f.is_file() and not self._should_skip(f)
                }
            )

        self.logger.info(f"Scanning {len(files_to_scan)} file(s) in {directory}")
        return [self.analyze_file(str(fp)) for fp in files_to_scan]

    def scan_file(self, file_path: str) -> Dict[str, Any]:
        """CLI-compatible alias for analyze_file."""
        return self.analyze_file(file_path)

    def scan_directory(
        self,
        directory: str,
        extensions: Optional[List[str]] = None,
        diff_ref: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """CLI-compatible alias for analyze_directory."""
        return self.analyze_directory(directory, extensions=extensions, diff_ref=diff_ref)

    def _run_bandit(self, file_path: str) -> List[Finding]:
        """Run Bandit static analysis tool and normalize findings."""
        try:
            proc = subprocess.run(
                ["bandit", "-f", "json", "-q", file_path],
                capture_output=True,
                text=True,
                timeout=config.BANDIT_TIMEOUT,
            )
            if not proc.stdout:
                return []
            data = json.loads(proc.stdout)
            findings: List[Finding] = []
            for issue in data.get("results", []):
                test_id = issue.get("test_id", "B000")
                mapped = self.bandit_map.get(test_id, {})
                cwe = mapped.get("cwe") or (
                    f"CWE-{issue['issue_cwe']['id']}" if issue.get("issue_cwe") else ""
                )
                findings.append(
                    Finding(
                        rule_id=f"BANDIT-{test_id}",
                        type=mapped.get("type", test_id),
                        severity=Severity.from_str(issue.get("issue_severity")),
                        line=int(issue.get("line_number", 0)),
                        file=str(file_path),
                        language="python",
                        code_snippet=str(issue.get("code", "")).strip(),
                        description=str(issue.get("issue_text", "")),
                        fix_recommendation=f"Refer to Bandit {test_id} / {cwe or 'security best practices'}.",
                        cwe=cwe,
                        owasp=self.cwe_to_owasp.get(cwe, ""),
                        confidence=0.85
                        if str(issue.get("issue_confidence", "")).upper() == "HIGH"
                        else 0.65,
                        detection_method="Bandit",
                        detection_engines=["Bandit"],
                    )
                )
            return findings
        except FileNotFoundError:
            self.logger.debug("Bandit executable not found in PATH.")
        except subprocess.TimeoutExpired:
            self.logger.warning(f"Bandit scan timed out after {config.BANDIT_TIMEOUT}s")
        except Exception as exc:
            self.logger.warning(f"Bandit scan failed: {exc}")
        return []

    def _deduplicate_findings(self, findings: List[Finding]) -> List[Finding]:
        """
        Merge overlapping detections on the same line and CWE/type, preserving
        taint traces, highest severity/confidence, and multi-engine consensus.
        """
        merged: Dict[tuple, Finding] = {}
        for f in findings:
            key = (f.file, f.line, f.cwe or f.type)
            if key not in merged:
                merged[key] = f
                continue
            existing = merged[key]
            for eng in f.detection_engines:
                if eng not in existing.detection_engines:
                    existing.detection_engines.append(eng)
            if f.severity.rank > existing.severity.rank:
                existing.severity = f.severity
            # Consensus boost when multiple independent engines agree
            existing.confidence = min(1.0, round(max(existing.confidence, f.confidence) + 0.05, 2))
            if f.taint_trace and not existing.taint_trace:
                existing.taint_trace = f.taint_trace
                existing.detection_method = "Taint Analysis"
            if len(f.fix_recommendation) > len(existing.fix_recommendation):
                existing.fix_recommendation = f.fix_recommendation
            if not existing.exploit_scenario and f.exploit_scenario:
                existing.exploit_scenario = f.exploit_scenario

        return sorted(merged.values(), key=lambda x: (-x.severity.rank, x.line))

    def _detect_language(self, path: Path) -> Optional[str]:
        return config.detect_language(path.suffix.lower())

    def _should_skip(self, file_path: Path) -> bool:
        skip_dirs = config.get_skip_directories()
        return any(part in skip_dirs for part in file_path.parts)
