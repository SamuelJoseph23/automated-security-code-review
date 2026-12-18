"""Python AST security analyzer combining structural checks and taint analysis."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, List, Set

from ..models import TaintStep
from .secrets_detector import PLACEHOLDER_HINTS, shannon_entropy
from .taint_analyzer import PythonTaintAnalyzer


@dataclass
class SecurityIssue:
    type: str
    severity: str
    line_number: int
    description: str
    context: str
    rule_id: str = "CS-AST-001"
    cwe: str = ""
    owasp: str = ""
    fix_recommendation: str = ""
    confidence: float = 0.85
    taint_trace: List[TaintStep] = field(default_factory=list)


class ASTSecurityAnalyzer(ast.NodeVisitor):
    """AST-based vulnerability detection and taint tracking for Python."""

    def __init__(self) -> None:
        self.issues: List[SecurityIssue] = []
        self.imported_modules: Set[str] = set()
        self.aliases: Dict[str, str] = {}
        self.taint_analyzer = PythonTaintAnalyzer()

    def analyze(self, code: str) -> List[SecurityIssue]:
        """Analyze Python code using AST + intra-procedural taint analysis."""
        # Reset per-file state so findings never leak across directory scans
        self.issues = []
        self.imported_modules = set()
        self.aliases = {}

        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            return [
                SecurityIssue(
                    rule_id="CS-AST-SYNTAX",
                    type="Syntax Error",
                    severity="Low",
                    line_number=exc.lineno or 0,
                    description=f"Syntax error: {exc}",
                    context="",
                    confidence=1.0,
                )
            ]

        self.visit(tree)

        # Merge taint findings (deduplicating against direct structural hits on same line/type)
        existing_keys = {(i.line_number, i.type) for i in self.issues}
        for taint_finding in self.taint_analyzer.analyze(code):
            key = (taint_finding.line, taint_finding.type)
            if key in existing_keys:
                # Attach taint trace to existing structural finding if present
                for issue in self.issues:
                    if (issue.line_number, issue.type) == key and not issue.taint_trace:
                        issue.taint_trace = taint_finding.trace
                        issue.confidence = max(issue.confidence, taint_finding.confidence)
                continue

            self.issues.append(
                SecurityIssue(
                    rule_id=taint_finding.rule_id,
                    type=taint_finding.type,
                    severity=taint_finding.severity,
                    line_number=taint_finding.line,
                    description=taint_finding.description,
                    context=taint_finding.code_snippet,
                    cwe=taint_finding.cwe,
                    owasp=taint_finding.owasp,
                    fix_recommendation=taint_finding.fix_recommendation,
                    confidence=taint_finding.confidence,
                    taint_trace=taint_finding.trace,
                )
            )

        return self.issues

    def visit_Import(self, node: ast.Import) -> None:
        """Track imported modules and aliases."""
        for alias in node.names:
            self.imported_modules.add(alias.name)
            local = alias.asname or alias.name
            self.aliases[local] = alias.name
            if alias.name in {"pickle", "marshal"}:
                self.issues.append(
                    SecurityIssue(
                        rule_id="CS-AST-IMP-001",
                        type="Potentially Dangerous Import",
                        severity="Medium",
                        line_number=node.lineno,
                        description=f"Import of '{alias.name}' - unsafe for untrusted data",
                        context=ast.unparse(node),
                        cwe="CWE-502",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        fix_recommendation="Prefer JSON or schema-validated serialization.",
                        confidence=0.6,
                    )
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Track `from module import symbol as alias` imports."""
        if node.module:
            self.imported_modules.add(node.module)
            for alias in node.names:
                local = alias.asname or alias.name
                self.aliases[local] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Analyze function calls for structural security anti-patterns."""
        func_name = self._get_func_name(node.func)

        if func_name in {"eval", "exec", "__import__"}:
            self.issues.append(
                SecurityIssue(
                    rule_id="CS-AST-RCE-001",
                    type="Arbitrary Code Execution",
                    severity="Critical",
                    line_number=node.lineno,
                    description=f"Use of {func_name}() can execute arbitrary code",
                    context=ast.unparse(node),
                    cwe="CWE-94",
                    owasp="A03:2021-Injection",
                    fix_recommendation="Use ast.literal_eval() for literals or avoid dynamic evaluation.",
                    confidence=0.9,
                )
            )

        if func_name in {
            "subprocess.call",
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.check_output",
        }:
            for keyword in node.keywords:
                if (
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                ):
                    self.issues.append(
                        SecurityIssue(
                            rule_id="CS-AST-CMDI-001",
                            type="Command Injection",
                            severity="Critical",
                            line_number=node.lineno,
                            description=f"{func_name}() invoked with shell=True",
                            context=ast.unparse(node),
                            cwe="CWE-78",
                            owasp="A03:2021-Injection",
                            fix_recommendation="Pass command arguments as a list with shell=False.",
                            confidence=0.92,
                        )
                    )

        if func_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            self.issues.append(
                SecurityIssue(
                    rule_id="CS-AST-DESER-001",
                    type="Insecure Deserialization",
                    severity="Critical",
                    line_number=node.lineno,
                    description=f"{func_name}() can execute arbitrary code on untrusted payloads",
                    context=ast.unparse(node),
                    cwe="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    fix_recommendation="Replace with json.loads() or signed/validated formats.",
                    confidence=0.9,
                )
            )

        if func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self.issues.append(
                    SecurityIssue(
                        rule_id="CS-AST-DESER-002",
                        type="Insecure Deserialization",
                        severity="Critical",
                        line_number=node.lineno,
                        description="yaml.load() without SafeLoader permits arbitrary object instantiation",
                        context=ast.unparse(node),
                        cwe="CWE-502",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        fix_recommendation="Use yaml.safe_load() instead of yaml.load().",
                        confidence=0.95,
                    )
                )

        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            self.issues.append(
                SecurityIssue(
                    rule_id="CS-AST-CRYPTO-001",
                    type="Weak Cryptography",
                    severity="High",
                    line_number=node.lineno,
                    description=f"Weak hash algorithm {func_name}() detected",
                    context=ast.unparse(node),
                    cwe="CWE-327",
                    owasp="A02:2021-Cryptographic Failures",
                    fix_recommendation="Use hashlib.sha256() or Argon2/bcrypt for password hashing.",
                    confidence=0.88,
                )
            )

        tail = func_name.split(".")[-1] if "." in func_name else func_name
        if tail in {"execute", "executemany"} and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(first_arg, ast.Call)
                and isinstance(first_arg.func, ast.Attribute)
                and first_arg.func.attr == "format"
            ):
                self.issues.append(
                    SecurityIssue(
                        rule_id="CS-AST-SQLI-001",
                        type="SQL Injection",
                        severity="Critical",
                        line_number=node.lineno,
                        description="SQL query uses dynamic string formatting instead of parameterized queries",
                        context=ast.unparse(node),
                        cwe="CWE-89",
                        owasp="A03:2021-Injection",
                        fix_recommendation="Use parameterized queries with placeholders (?, %s).",
                        confidence=0.92,
                    )
                )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        """Check for hardcoded secrets in variable assignments."""
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.lower()
                if any(
                    keyword in var_name
                    for keyword in ("password", "passwd", "secret", "api_key", "token")
                ):
                    if (
                        isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                        and len(node.value.value) > 5
                    ):
                        secret_val = node.value.value
                        if any(hint in secret_val.lower() for hint in PLACEHOLDER_HINTS):
                            continue
                        if shannon_entropy(secret_val) < 2.6 and len(set(secret_val)) < 5:
                            continue
                        self.issues.append(
                            SecurityIssue(
                                rule_id="CS-AST-SECRET-001",
                                type="Hardcoded Secrets",
                                severity="Critical",
                                line_number=node.lineno,
                                description=f"Hardcoded credential assigned to '{target.id}'",
                                context=ast.unparse(node),
                                cwe="CWE-798",
                                owasp="A07:2021-Identification and Authentication Failures",
                                fix_recommendation="Load secrets from environment variables or a secrets manager.",
                                confidence=0.88,
                            )
                        )
        self.generic_visit(node)

    def _get_func_name(self, node: ast.AST) -> str:
        """Extract resolved function name from call node using tracked aliases."""
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            value = self._get_func_name(node.value)
            if value:
                full = f"{value}.{node.attr}"
                return self.aliases.get(full, full)
            return node.attr
        return ""
