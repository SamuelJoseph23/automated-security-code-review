"""Tree-sitter AST query-based security analyzer for Python, JS/TS, Java, and C/C++."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from ..analyzers.code_parser import CodeParser, TREE_SITTER_AVAILABLE

if TREE_SITTER_AVAILABLE:
    import tree_sitter


@dataclass
class TreeSitterIssue:
    """Finding detected via Tree-sitter structural AST query."""

    rule_id: str
    type: str
    severity: str
    line: int
    column: int
    code_snippet: str
    description: str
    fix_recommendation: str
    cwe: str
    owasp: str
    confidence: float


@dataclass(frozen=True)
class _TSRule:
    rule_id: str
    type: str
    severity: str
    cwe: str
    owasp: str
    query: str
    description: str
    fix: str
    confidence: float = 0.85


TS_RULES: Dict[str, List[_TSRule]] = {
    "javascript": [
        _TSRule(
            rule_id="CS-TS-JS-XSS-001",
            type="Cross-Site Scripting (XSS)",
            severity="High",
            cwe="CWE-79",
            owasp="A03:2021-Injection",
            query="""
            (assignment_expression
              left: (member_expression
                property: (property_identifier) @prop
                (#match? @prop "^(innerHTML|outerHTML)$"))
              right: (_) @rhs) @match
            """,
            description="Direct assignment to innerHTML/outerHTML can execute injected scripts.",
            fix="Use textContent/innerText or sanitize HTML with DOMPurify.sanitize().",
        ),
        _TSRule(
            rule_id="CS-TS-JS-RCE-001",
            type="Arbitrary Code Execution",
            severity="Critical",
            cwe="CWE-94",
            owasp="A03:2021-Injection",
            query="""
            (call_expression
              function: (identifier) @fn
              (#match? @fn "^(eval|Function)$")) @match
            """,
            description="Dynamic code evaluation via eval()/Function() detected in AST.",
            fix="Remove eval()/Function() and parse structured data using JSON.parse().",
        ),
        _TSRule(
            rule_id="CS-TS-JS-CMDI-001",
            type="Command Injection",
            severity="Critical",
            cwe="CWE-78",
            owasp="A03:2021-Injection",
            query="""
            (call_expression
              function: (member_expression
                property: (property_identifier) @prop
                (#match? @prop "^(exec|execSync)$"))) @match
            """,
            description="Shell command execution via child_process.exec/execSync detected.",
            fix="Use execFile/spawn with an explicit argument array and shell: false.",
        ),
        _TSRule(
            rule_id="CS-TS-JS-SQLI-001",
            type="SQL Injection",
            severity="Critical",
            cwe="CWE-89",
            owasp="A03:2021-Injection",
            query="""
            (call_expression
              function: (member_expression
                property: (property_identifier) @prop
                (#eq? @prop "query"))
              arguments: (arguments
                [(binary_expression) (template_string)] @arg)) @match
            """,
            description="Dynamic SQL string/template literal passed to .query().",
            fix="Use parameterized placeholders ($1, ?) with separate parameter arrays.",
        ),
    ],
    "java": [
        _TSRule(
            rule_id="CS-TS-JAVA-SQLI-001",
            type="SQL Injection",
            severity="Critical",
            cwe="CWE-89",
            owasp="A03:2021-Injection",
            query="""
            (method_invocation
              name: (identifier) @method
              (#match? @method "^(executeQuery|executeUpdate|execute|createNativeQuery)$")
              arguments: (argument_list (binary_expression) @arg)) @match
            """,
            description="SQL query built via string concatenation passed to Statement execution.",
            fix="Use PreparedStatement with bound parameters instead of concatenated SQL.",
        ),
        _TSRule(
            rule_id="CS-TS-JAVA-CMDI-001",
            type="Command Injection",
            severity="Critical",
            cwe="CWE-78",
            owasp="A03:2021-Injection",
            query="""
            (method_invocation
              name: (identifier) @method
              (#eq? @method "exec")
              arguments: (argument_list (_) @arg)) @match
            """,
            description="OS process execution via Runtime.exec() detected.",
            fix="Use ProcessBuilder with a fixed command array and validate untrusted arguments.",
        ),
        _TSRule(
            rule_id="CS-TS-JAVA-CRYPTO-001",
            type="Weak Cryptography",
            severity="High",
            cwe="CWE-327",
            owasp="A02:2021-Cryptographic Failures",
            query="""
            (method_invocation
              name: (identifier) @method
              (#eq? @method "getInstance")
              arguments: (argument_list
                (string_literal) @alg
                (#match? @alg "(MD5|SHA-?1|DES|RC4|ECB)"))) @match
            """,
            description="Weak or broken cryptographic algorithm requested via getInstance().",
            fix="Use SHA-256/SHA-512 for hashing and AES/GCM/NoPadding for encryption.",
        ),
    ],
    "cpp": [
        _TSRule(
            rule_id="CS-TS-CPP-MEM-001",
            type="Buffer Overflow",
            severity="Critical",
            cwe="CWE-120",
            owasp="A06:2021-Vulnerable and Outdated Components",
            query="""
            (call_expression
              function: (identifier) @fn
              (#match? @fn "^(strcpy|strcat|gets|sprintf|vsprintf)$")) @match
            """,
            description="Unbounded C string/memory function prone to buffer overflow.",
            fix="Replace with bounded alternatives (strncpy/strlcpy, snprintf, fgets).",
        ),
        _TSRule(
            rule_id="CS-TS-CPP-CMDI-001",
            type="Command Injection",
            severity="Critical",
            cwe="CWE-78",
            owasp="A03:2021-Injection",
            query="""
            (call_expression
              function: (identifier) @fn
              (#match? @fn "^(system|popen)$")) @match
            """,
            description="Shell command execution via system()/popen() detected in C/C++ AST.",
            fix="Use execve()/posix_spawn() with explicit argument vectors rather than a shell.",
        ),
    ],
}
TS_RULES["c"] = TS_RULES["cpp"]


class TreeSitterSecurityAnalyzer:
    """Runs structural AST queries via Tree-sitter, ignoring comments and inert literals."""

    def __init__(self, parser: CodeParser | None = None) -> None:
        self.parser = parser or CodeParser()

    def analyze(self, code: str, language: str) -> List[TreeSitterIssue]:
        """Analyze `code` for `language` using Tree-sitter S-expression queries."""
        if not TREE_SITTER_AVAILABLE:
            return []

        lang_key = language.lower()
        rules = TS_RULES.get(lang_key)
        if not rules:
            return []

        ts_lang = self.parser.get_language(lang_key)
        tree = self.parser.parse(code, lang_key)
        if ts_lang is None or tree is None:
            return []

        lines = code.splitlines()
        issues: List[TreeSitterIssue] = []
        seen = set()

        for rule in rules:
            try:
                query = tree_sitter.Query(ts_lang, rule.query)
                cursor = tree_sitter.QueryCursor(query)
                captures = cursor.captures(tree.root_node)
            except Exception:
                continue

            matched_nodes = captures.get("match", [])
            for node in matched_nodes:
                line_num = node.start_point[0] + 1
                col_num = node.start_point[1]
                dedup_key = (rule.rule_id, line_num)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                snippet = (
                    lines[line_num - 1].strip()
                    if 1 <= line_num <= len(lines)
                    else node.text.decode("utf-8", errors="replace")
                )
                issues.append(
                    TreeSitterIssue(
                        rule_id=rule.rule_id,
                        type=rule.type,
                        severity=rule.severity,
                        line=line_num,
                        column=col_num,
                        code_snippet=snippet,
                        description=rule.description,
                        fix_recommendation=rule.fix,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        confidence=rule.confidence,
                    )
                )

        return issues
