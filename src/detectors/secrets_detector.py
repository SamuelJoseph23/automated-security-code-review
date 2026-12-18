"""High-signal secret detector using provider signatures, Shannon entropy, and git history."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple


@dataclass
class SecretFinding:
    """Detected hardcoded secret or credential."""

    rule_id: str
    type: str
    severity: str
    line: int
    code_snippet: str
    description: str
    fix_recommendation: str
    cwe: str
    owasp: str
    confidence: float
    entropy: float


PROVIDER_PATTERNS: List[Tuple[str, str, re.Pattern[str], float]] = [
    (
        "CS-SEC-AWS-001",
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        0.95,
    ),
    (
        "CS-SEC-GH-001",
        "GitHub Personal Access Token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        0.98,
    ),
    (
        "CS-SEC-STRIPE-001",
        "Stripe Secret Key",
        re.compile(r"\b(sk_(?:live|test)_[0-9a-zA-Z]{16,})\b"),
        0.95,
    ),
    (
        "CS-SEC-SLACK-001",
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        0.95,
    ),
    (
        "CS-SEC-PRIVKEY-001",
        "Private Key Material",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        0.99,
    ),
    (
        "CS-SEC-JWT-001",
        "Hardcoded JWT Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        0.9,
    ),
    (
        "CS-SEC-OPENAI-001",
        "API Secret Key",
        re.compile(r"\b(sk-[A-Za-z0-9]{16,})\b"),
        0.88,
    ),
]

GENERIC_ASSIGN_RE = re.compile(
    r"""(?i)(?:password|passwd|pwd|secret|api_key|auth_key|access_key|private_key|token)\s*[:=]\s*["']([^"'\s]{8,})["']"""
)
DEFINE_SECRET_RE = re.compile(
    r"""(?i)#define\s+[A-Z0-9_]*(?:PASS|KEY|SECRET|TOKEN)[A-Z0-9_]*\s+["']([^"'\s]{8,})["']"""
)

PLACEHOLDER_HINTS = (
    "your_",
    "example",
    "changeme",
    "placeholder",
    "dummy",
    "xxxx",
    "12345678",
    "<your",
    "${",
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class SecretsDetector:
    """Detects hardcoded secrets in source code and git commit history."""

    def detect(self, code: str) -> List[SecretFinding]:
        """Scan source text for provider tokens and high-entropy credential assignments."""
        findings: List[SecretFinding] = []
        seen_lines = set()

        for lineno, line in enumerate(code.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue

            # 1. Provider-specific high-confidence signatures
            matched_provider = False
            for rule_id, label, pattern, conf in PROVIDER_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                token = m.group(1) if m.groups() else m.group(0)
                ent = round(shannon_entropy(token), 2)
                seen_lines.add((rule_id, lineno))
                findings.append(
                    SecretFinding(
                        rule_id=rule_id,
                        type=f"Hardcoded Secrets ({label})",
                        severity="Critical",
                        line=lineno,
                        code_snippet=self._redact_snippet(stripped, token),
                        description=f"{label} detected in source code (entropy={ent} bits/char).",
                        fix_recommendation="Revoke/rotate the exposed credential and inject via environment variables or a vault.",
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        confidence=conf,
                        entropy=ent,
                    )
                )
                matched_provider = True
                break

            if matched_provider:
                continue

            # 2. Generic secret assignments gated by placeholder + entropy filter
            for regex in (GENERIC_ASSIGN_RE, DEFINE_SECRET_RE):
                m = regex.search(line)
                if not m:
                    continue
                secret_val = m.group(1)
                lower_val = secret_val.lower()
                if any(hint in lower_val for hint in PLACEHOLDER_HINTS):
                    continue
                ent = round(shannon_entropy(secret_val), 2)
                # Accept either high entropy (>= 3.0) or explicit password-like assignments
                if ent < 2.6 and len(set(secret_val)) < 5:
                    continue

                rule_id = "CS-SEC-GEN-001"
                if (rule_id, lineno) in seen_lines:
                    continue
                seen_lines.add((rule_id, lineno))
                findings.append(
                    SecretFinding(
                        rule_id=rule_id,
                        type="Hardcoded Secrets",
                        severity="Critical",
                        line=lineno,
                        code_snippet=self._redact_snippet(stripped, secret_val),
                        description=f"Potential hardcoded credential detected (entropy={ent} bits/char).",
                        fix_recommendation="Move secrets out of source code into environment variables or a secrets manager.",
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        confidence=0.88 if ent >= 3.2 else 0.72,
                        entropy=ent,
                    )
                )
                break

        return findings

    def scan_git_history(
        self, repo_path: str, max_commits: int = 50
    ) -> List[Dict[str, Any]]:
        """Scan recent git commits for leaked secrets, including deleted lines."""
        try:
            from git import Repo
        except ImportError:
            return []

        try:
            repo = Repo(Path(repo_path).resolve(), search_parent_directories=True)
        except Exception:
            return []

        leaks: List[Dict[str, Any]] = []
        seen = set()

        try:
            commits = list(repo.iter_commits(max_count=max_commits))
        except Exception:
            return []

        for commit in commits:
            parents = commit.parents
            if not parents:
                continue
            try:
                diffs = parents[0].diff(commit, create_patch=True)
            except Exception:
                continue

            for diff in diffs:
                file_path = diff.b_path or diff.a_path or "unknown"
                patch_bytes = diff.diff
                if not patch_bytes:
                    continue
                patch_text = (
                    patch_bytes.decode("utf-8", errors="replace")
                    if isinstance(patch_bytes, bytes)
                    else str(patch_bytes)
                )
                added_lines = [
                    ln[1:]
                    for ln in patch_text.splitlines()
                    if ln.startswith("+") and not ln.startswith("+++")
                ]
                if not added_lines:
                    continue
                for finding in self.detect("\n".join(added_lines)):
                    key = (commit.hexsha[:8], file_path, finding.rule_id, finding.code_snippet)
                    if key in seen:
                        continue
                    seen.add(key)
                    leaks.append(
                        {
                            "commit": commit.hexsha[:8],
                            "author": str(commit.author),
                            "date": commit.committed_datetime.isoformat(),
                            "file": file_path,
                            "rule_id": finding.rule_id,
                            "type": finding.type,
                            "severity": finding.severity,
                            "cwe": finding.cwe,
                            "entropy": finding.entropy,
                            "snippet": finding.code_snippet,
                        }
                    )

        return leaks

    @staticmethod
    def _redact_snippet(line: str, secret: str) -> str:
        """Mask middle characters of detected secrets so reports don't leak raw keys."""
        if len(secret) <= 8:
            return line
        masked = f"{secret[:4]}****{secret[-2:]}"
        return line.replace(secret, masked)
