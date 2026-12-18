"""YAML-driven regex pattern vulnerability detector with comment/safe-pattern filtering."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List

from ..config import config
from ..utils.config import load_yaml_config


@dataclass
class Vulnerability:
    type: str
    severity: str
    line: int
    code_snippet: str
    description: str
    exploit_scenario: str
    fix_recommendation: str
    cwe: str
    confidence: float
    rule_id: str = "CS-PAT-001"
    owasp: str = ""


COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--")


class PatternBasedDetector:
    """
    YAML-configurable pattern-based vulnerability detection engine.
    Supports Python, Java, JavaScript/TypeScript, C/C++, PHP, Go, and Ruby.
    """

    def __init__(self, rules_path: str | None = None) -> None:
        self.rules_path = rules_path or config.PATTERN_CONFIG
        self.rules = self._load_rules()

    def _load_rules(self) -> Dict[str, Dict[str, Any]]:
        yaml_data = load_yaml_config(self.rules_path)
        yaml_rules = yaml_data.get("rules", {})
        if isinstance(yaml_rules, dict) and yaml_rules:
            return yaml_rules
        return self._default_rules()

    def _default_rules(self) -> Dict[str, Dict[str, Any]]:
        return {
            "sql_injection": {
                "rule_id": "CS-PAT-SQLI-001",
                "type": "SQL Injection",
                "severity": "Critical",
                "cwe": "CWE-89",
                "owasp": "A03:2021-Injection",
                "description": "SQL injection risk via unsafe query string construction.",
                "exploit": "Attacker can inject SQL via string concatenation or formatting.",
                "fix": "Use parameterized queries or prepared statements.",
                "patterns": {
                    "python": [
                        r'execute\s*\(\s*["\'].*?%s.*?["\']\s*%',
                        r'execute\s*\(\s*f["\'].*?\{.*?\}.*?["\']',
                        r'execute\s*\(\s*["\'][^"\']*["\']\s*\+',
                    ],
                    "java": [r'execute(?:Query|Update)\s*\(\s*["\'].*?\+'],
                    "javascript": [r'\.query\s*\(\s*(?:["\'].*?\+|`.*?\$\{)'],
                },
            },
            "command_injection": {
                "rule_id": "CS-PAT-CMDI-001",
                "type": "Command Injection",
                "severity": "Critical",
                "cwe": "CWE-78",
                "owasp": "A03:2021-Injection",
                "description": "OS command execution detected.",
                "exploit": "Attacker can execute arbitrary system commands.",
                "fix": "Pass argument arrays with shell=False and allowlist inputs.",
                "patterns": {
                    "python": [
                        r"os\.system\s*\(",
                        r"subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True",
                    ],
                    "javascript": [r"child_process\.exec\s*\("],
                    "java": [r"Runtime\.getRuntime\(\)\.exec\s*\("],
                    "c": [r"\bsystem\s*\(", r"\bpopen\s*\("],
                    "cpp": [r"\bsystem\s*\(", r"\bpopen\s*\("],
                },
            },
        }

    def detect_vulnerabilities(
        self, code: str, language: str = "python"
    ) -> List[Vulnerability]:
        """Detect vulnerabilities for a given language while ignoring comment-only lines."""
        vulnerabilities: List[Vulnerability] = []
        lines = code.splitlines()
        lang_key = language.lower()
        seen = set()

        for vuln_key, rule in self.rules.items():
            patterns_by_lang = rule.get("patterns", {})
            if isinstance(patterns_by_lang, dict):
                patterns = patterns_by_lang.get(lang_key, [])
                if not patterns and lang_key == "typescript":
                    patterns = patterns_by_lang.get("javascript", [])
            elif isinstance(patterns_by_lang, list):
                patterns = patterns_by_lang
            else:
                patterns = []

            if not patterns:
                continue

            for line_num, raw_line in enumerate(lines, start=1):
                stripped = raw_line.strip()
                if not stripped or stripped.startswith(COMMENT_PREFIXES):
                    continue

                for pattern in patterns:
                    try:
                        match = re.search(pattern, raw_line, re.IGNORECASE)
                    except re.error:
                        continue
                    if not match:
                        continue

                    confidence = self._calculate_confidence(raw_line, vuln_key)
                    if confidence <= 0.35:
                        continue

                    rule_id = rule.get("rule_id", f"CS-PAT-{vuln_key.upper()}")
                    dedup_key = (rule_id, line_num)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)

                    vulnerabilities.append(
                        Vulnerability(
                            rule_id=rule_id,
                            type=rule.get("type", vuln_key.replace("_", " ").title()),
                            severity=rule.get("severity", "Medium"),
                            line=line_num,
                            code_snippet=stripped,
                            description=rule.get("description", ""),
                            exploit_scenario=rule.get("exploit", ""),
                            fix_recommendation=rule.get("fix", ""),
                            cwe=rule.get("cwe", ""),
                            owasp=rule.get("owasp", ""),
                            confidence=confidence,
                        )
                    )
                    break

        return vulnerabilities

    def _calculate_confidence(self, line: str, vuln_type: str) -> float:
        """Score match confidence and penalize safe/sanitized idioms."""
        confidence = 0.65
        lower = line.lower()

        risk_keywords = {
            "sql_injection": ("execute", "query", "select", "insert", "update", "delete", "sprintf"),
            "command_injection": ("system", "shell", "exec", "popen", "spawn", "runtime"),
            "xss": ("innerhtml", "outerhtml", "document.write", "dangerouslysetinnerhtml", "html_safe"),
            "buffer_overflow": ("strcpy", "gets", "strcat", "sprintf", "scanf", "memcpy"),
            "weak_crypto": ("md5", "sha1", "des", "rc4", "ecb"),
            "path_traversal": ("open", "readfile", "sendfile", "include", "require"),
            "insecure_deserialization": ("pickle", "yaml", "unserialize", "readobject", "xmldecoder"),
            "ssrf": ("requests.", "urlopen", "curl_init", "fetch(", "axios."),
        }
        for kw in risk_keywords.get(vuln_type, ()):
            if kw in lower:
                confidence += 0.1

        safe_indicators = (
            "safeloader",
            "safe_load",
            "dompurify",
            "htmlspecialchars",
            "html.escape",
            "shlex.quote",
            "secure_filename",
            "preparedstatement",
            "strncpy",
            "strncat",
            "snprintf",
            "fgets",
        )
        if vuln_type == "sql_injection" and ("?" in line or ", (" in line):
            confidence -= 0.4
        for indicator in safe_indicators:
            if indicator in lower:
                confidence -= 0.35

        return round(min(max(confidence, 0.0), 1.0), 2)
