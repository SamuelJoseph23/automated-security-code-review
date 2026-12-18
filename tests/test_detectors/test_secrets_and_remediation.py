"""Tests for SecretsDetector (entropy & redaction) and RemediationEngine."""

from src.detectors.remediation_engine import RemediationEngine
from src.detectors.secrets_detector import SecretsDetector, shannon_entropy
from src.models import Finding, Severity


def test_secrets_detector_skips_placeholders_and_redacts_real_tokens() -> None:
    detector = SecretsDetector()
    code = (
        'api_key = "your_api_key_here"\n'
        'aws_id = "AKIAIOSFODNN7EXAMPLE"\n'
        'gh = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890"\n'
    )
    findings = detector.detect(code)
    assert len(findings) == 2
    assert all("your_api_key_here" not in f.code_snippet for f in findings)
    assert all("****" in f.code_snippet for f in findings)
    assert shannon_entropy("aB9$kLm2!pQr8&zX") > shannon_entropy("aaaaaaaaaa")


def test_remediation_engine_generates_verified_diff() -> None:
    code = "import yaml\ndef load_cfg(raw):\n    return yaml.load(raw)\n"
    finding = Finding(
        rule_id="CS-AST-DESER-002",
        type="Insecure Deserialization",
        severity=Severity.CRITICAL,
        line=3,
        file="cfg.py",
        language="python",
        code_snippet="return yaml.load(raw)",
        description="Unsafe yaml.load",
        cwe="CWE-502",
        detection_method="AST Analysis",
    )
    patch = RemediationEngine().suggest_patch(finding, code, "cfg.py")
    assert patch is not None
    assert patch.verified is True
    assert "-    return yaml.load(raw)" in patch.unified_diff
    assert "+    return yaml.safe_load(raw)" in patch.unified_diff
