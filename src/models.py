"""Normalized data models for CodeShield security analysis results."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Canonical vulnerability severity levels."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @classmethod
    def from_str(cls, value: Optional[str]) -> "Severity":
        """Normalize arbitrary severity strings (e.g., Bandit 'HIGH') to canonical Severity."""
        if not value:
            return cls.LOW
        normalized = value.strip().lower()
        mapping = {
            "critical": cls.CRITICAL,
            "crit": cls.CRITICAL,
            "high": cls.HIGH,
            "error": cls.HIGH,
            "medium": cls.MEDIUM,
            "med": cls.MEDIUM,
            "warning": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.LOW,
            "note": cls.LOW,
        }
        return mapping.get(normalized, cls.LOW)

    @property
    def rank(self) -> int:
        """Numeric rank for comparison/filtering (higher = more severe)."""
        ranks = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return ranks[self]


class TaintStep(BaseModel):
    """A single node in an intra-procedural taint propagation path."""

    line: int
    column: int = 0
    symbol: str
    code: str
    kind: Literal["source", "propagation", "sanitizer", "sink"]


class RemediationPatch(BaseModel):
    """Automated remediation suggestion as a unified diff."""

    description: str
    unified_diff: str
    verified: bool = False
    automated: bool = False


class Finding(BaseModel):
    """Normalized security finding emitted across all detection engines."""

    rule_id: str
    type: str
    severity: Severity
    line: int
    end_line: Optional[int] = None
    column: int = 0
    file: str = ""
    language: str = ""
    code_snippet: str = ""
    description: str
    exploit_scenario: str = ""
    fix_recommendation: str = ""
    cwe: str = ""
    owasp: str = ""
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    detection_method: str
    detection_engines: List[str] = Field(default_factory=list)
    taint_trace: List[TaintStep] = Field(default_factory=list)
    ml_triage: Optional[Dict[str, Any]] = None
    patch: Optional[RemediationPatch] = None
    suppressed: bool = False
    suppression_reason: Optional[str] = None
    fingerprint: str = ""

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Serialize finding to a JSON-friendly dictionary compatible with legacy consumers."""
        data = self.model_dump(mode="json")
        # Provide aliases expected by older templates/scripts
        data["code"] = self.code_snippet
        data["recommendation"] = self.fix_recommendation
        if self.ml_triage:
            data["ml_prediction"] = self.ml_triage.get("predicted_type")
            data["ml_confidence"] = self.ml_triage.get("vulnerable_probability")
        return data


class ScanSummary(BaseModel):
    """Aggregated statistics across a scan."""

    total_files: int = 0
    total_vulnerabilities: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    suppressed_count: int = 0
    scan_duration_seconds: float = 0.0
    engines_used: List[str] = Field(default_factory=list)


class FileScanResult(BaseModel):
    """Analysis result for a single source file."""

    file: str
    language: str = "unknown"
    vulnerabilities: List[Finding] = Field(default_factory=list)
    summary: Dict[str, int] = Field(default_factory=dict)
    metrics: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None


class ProjectScanReport(BaseModel):
    """Top-level report covering source scan, SCA dependencies, and git secret history."""

    schema_version: str = "2.0.0"
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    target: str = ""
    summary: ScanSummary = Field(default_factory=ScanSummary)
    files: List[FileScanResult] = Field(default_factory=list)
    dependency_vulnerabilities: List[Dict[str, Any]] = Field(default_factory=list)
    git_history_secrets: List[Dict[str, Any]] = Field(default_factory=list)
