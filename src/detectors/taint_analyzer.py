"""Intra-procedural Python AST taint and dataflow analyzer."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from ..models import TaintStep


@dataclass
class TaintFinding:
    """Finding produced by the intra-procedural taint engine."""

    rule_id: str
    type: str
    severity: str
    line: int
    column: int
    code_snippet: str
    description: str
    exploit_scenario: str
    fix_recommendation: str
    cwe: str
    owasp: str
    confidence: float
    trace: List[TaintStep] = field(default_factory=list)


SOURCE_CALLS: Set[str] = {
    "input",
    "raw_input",
    "request.args.get",
    "request.form.get",
    "request.values.get",
    "request.headers.get",
    "request.cookies.get",
    "request.get_json",
    "request.get_data",
    "os.getenv",
    "os.environ.get",
}

SOURCE_ATTRIBUTES: Set[str] = {
    "sys.argv",
    "os.environ",
    "request.args",
    "request.form",
    "request.json",
    "request.data",
    "request.values",
    "request.headers",
    "request.cookies",
    "request.query_params",
    "request.path_params",
}

SANITIZER_CALLS: Dict[str, Set[str]] = {
    "command_injection": {"shlex.quote", "shlex.split", "int", "float", "bool"},
    "sql_injection": {"int", "float", "bool"},
    "xss": {"html.escape", "markupsafe.escape", "bleach.clean", "cgi.escape"},
    "path_traversal": {
        "os.path.basename",
        "werkzeug.utils.secure_filename",
        "secure_filename",
        "int",
    },
    "ssrf": {"urllib.parse.quote"},
}

SINK_SPECS: Dict[str, Dict[str, str]] = {
    "os.system": {
        "rule_id": "CS-TAINT-CMDI-001",
        "category": "command_injection",
        "type": "Command Injection",
        "severity": "Critical",
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into os.system(), enabling arbitrary OS command execution.",
        "exploit": "An attacker controlling the input source can append shell operators (;, &&, |) to run arbitrary commands.",
        "fix": "Replace os.system() with subprocess.run([...], shell=False) and sanitize arguments with shlex.quote() or allowlists.",
    },
    "os.popen": {
        "rule_id": "CS-TAINT-CMDI-002",
        "category": "command_injection",
        "type": "Command Injection",
        "severity": "Critical",
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into os.popen(), enabling arbitrary OS command execution.",
        "exploit": "Attacker-controlled strings are interpreted by the system shell.",
        "fix": "Use subprocess.run([...], shell=False, capture_output=True) instead of os.popen().",
    },
    "subprocess.call": {
        "rule_id": "CS-TAINT-CMDI-003",
        "category": "command_injection",
        "type": "Command Injection",
        "severity": "Critical",
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into subprocess.call() with shell=True.",
        "exploit": "Shell invocation evaluates metacharacters in tainted arguments.",
        "fix": "Pass a list of arguments and set shell=False.",
    },
    "subprocess.run": {
        "rule_id": "CS-TAINT-CMDI-004",
        "category": "command_injection",
        "type": "Command Injection",
        "severity": "Critical",
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into subprocess.run() with shell=True.",
        "exploit": "Shell invocation evaluates metacharacters in tainted arguments.",
        "fix": "Pass a list of arguments and set shell=False.",
    },
    "subprocess.Popen": {
        "rule_id": "CS-TAINT-CMDI-005",
        "category": "command_injection",
        "type": "Command Injection",
        "severity": "Critical",
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into subprocess.Popen() with shell=True.",
        "exploit": "Shell invocation evaluates metacharacters in tainted arguments.",
        "fix": "Pass a list of arguments and set shell=False.",
    },
    "eval": {
        "rule_id": "CS-TAINT-RCE-001",
        "category": "command_injection",
        "type": "Arbitrary Code Execution",
        "severity": "Critical",
        "cwe": "CWE-94",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into eval(), allowing arbitrary Python code execution.",
        "exploit": "Attacker can supply crafted Python expressions such as __import__('os').system(...).",
        "fix": "Use ast.literal_eval() for literals or a safe expression parser.",
    },
    "exec": {
        "rule_id": "CS-TAINT-RCE-002",
        "category": "command_injection",
        "type": "Arbitrary Code Execution",
        "severity": "Critical",
        "cwe": "CWE-94",
        "owasp": "A03:2021-Injection",
        "description": "Tainted data flows into exec(), allowing arbitrary Python code execution.",
        "exploit": "Attacker can execute arbitrary Python statements.",
        "fix": "Eliminate dynamic exec() calls and dispatch via an explicit allowlist of functions.",
    },
    "execute": {
        "rule_id": "CS-TAINT-SQLI-001",
        "category": "sql_injection",
        "type": "SQL Injection",
        "severity": "Critical",
        "cwe": "CWE-89",
        "owasp": "A03:2021-Injection",
        "description": "Tainted input reaches SQL execute() without parameterization.",
        "exploit": "Attacker can alter SQL query logic via quotes or UNION/boolean payloads.",
        "fix": "Use parameterized placeholders: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
    },
    "executemany": {
        "rule_id": "CS-TAINT-SQLI-002",
        "category": "sql_injection",
        "type": "SQL Injection",
        "severity": "Critical",
        "cwe": "CWE-89",
        "owasp": "A03:2021-Injection",
        "description": "Tainted input reaches SQL executemany() query string.",
        "exploit": "Attacker can inject SQL commands via formatted query strings.",
        "fix": "Keep SQL query string constant and supply values as parameter tuples.",
    },
    "open": {
        "rule_id": "CS-TAINT-PATH-001",
        "category": "path_traversal",
        "type": "Path Traversal",
        "severity": "High",
        "cwe": "CWE-22",
        "owasp": "A01:2021-Broken Access Control",
        "description": "Tainted input reaches file open() without path canonicalization or sanitization.",
        "exploit": "Attacker can use '../' traversal sequences to read or write arbitrary files.",
        "fix": "Sanitize filenames with os.path.basename() / secure_filename() and verify Path.resolve() stays inside the base directory.",
    },
    "requests.get": {
        "rule_id": "CS-TAINT-SSRF-001",
        "category": "ssrf",
        "type": "Server-Side Request Forgery (SSRF)",
        "severity": "High",
        "cwe": "CWE-918",
        "owasp": "A10:2021-Server-Side Request Forgery",
        "description": "Tainted URL reaches requests.get(), enabling potential SSRF.",
        "exploit": "Attacker can target internal services or cloud metadata endpoints (169.254.169.254).",
        "fix": "Validate scheme/hostname against an allowlist and block private IP ranges.",
    },
    "requests.post": {
        "rule_id": "CS-TAINT-SSRF-002",
        "category": "ssrf",
        "type": "Server-Side Request Forgery (SSRF)",
        "severity": "High",
        "cwe": "CWE-918",
        "owasp": "A10:2021-Server-Side Request Forgery",
        "description": "Tainted URL reaches requests.post(), enabling potential SSRF.",
        "exploit": "Attacker can pivot outbound requests to internal endpoints.",
        "fix": "Enforce URL allowlists and disable automatic redirects.",
    },
    "urllib.request.urlopen": {
        "rule_id": "CS-TAINT-SSRF-003",
        "category": "ssrf",
        "type": "Server-Side Request Forgery (SSRF)",
        "severity": "High",
        "cwe": "CWE-918",
        "owasp": "A10:2021-Server-Side Request Forgery",
        "description": "Tainted URL reaches urllib.request.urlopen().",
        "exploit": "Attacker can issue arbitrary HTTP/file requests from the server.",
        "fix": "Restrict allowed schemes to https and validate target hosts against an allowlist.",
    },
}

UNTRUSTED_PARAM_HINTS: Set[str] = {
    "user_input",
    "username",
    "user_id",
    "filename",
    "filepath",
    "file_path",
    "path",
    "url",
    "target_url",
    "cmd",
    "command",
    "query",
    "expression",
    "payload",
    "data",
    "body",
    "param",
    "request",
    "bio",
    "html",
}


class PythonTaintAnalyzer:
    """
    Performs intra-procedural taint analysis across module and function scopes.

    Tracks import aliases (`import subprocess as sp`, `from os import system as s`),
    taint sources, variable assignments/string formatting propagation, sanitizer
    clearing, and sensitive sink invocations.
    """

    def __init__(self) -> None:
        self._aliases: Dict[str, str] = {}
        self._lines: List[str] = []
        self._findings: List[TaintFinding] = []

    def analyze(self, code: str) -> List[TaintFinding]:
        """Run taint analysis on Python source code and return TaintFinding list."""
        self._aliases = {}
        self._lines = code.splitlines()
        self._findings = []

        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []

        # Collect module-level import aliases first
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    self._aliases[local_name] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    self._aliases[local_name] = f"{node.module}.{alias.name}"

        # Analyze module-level statements outside function defs
        module_env: Dict[str, List[TaintStep]] = {}
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(stmt, dict(module_env))
            else:
                self._analyze_stmt(stmt, module_env)

        return self._findings

    def _get_line(self, lineno: int) -> str:
        if 1 <= lineno <= len(self._lines):
            return self._lines[lineno - 1].strip()
        return ""

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self._aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            if base:
                full = f"{base}.{node.attr}"
                return self._aliases.get(full, full)
            return node.attr
        return ""

    def _analyze_function(
        self,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        parent_env: Dict[str, List[TaintStep]],
    ) -> None:
        env: Dict[str, List[TaintStep]] = dict(parent_env)

        # Treat web-handler / user-input-named parameters as initial taint sources
        for arg in list(func.args.args) + list(func.args.kwonlyargs):
            arg_lower = arg.arg.lower()
            if arg_lower in UNTRUSTED_PARAM_HINTS or any(
                hint in arg_lower for hint in ("input", "user", "query", "file", "url", "cmd")
            ):
                env[arg.arg] = [
                    TaintStep(
                        line=func.lineno,
                        column=arg.col_offset,
                        symbol=arg.arg,
                        code=self._get_line(func.lineno),
                        kind="source",
                    )
                ]

        for stmt in func.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(stmt, dict(env))
            else:
                self._analyze_stmt(stmt, env)

    def _analyze_stmt(
        self, stmt: ast.AST, env: Dict[str, List[TaintStep]]
    ) -> None:
        if isinstance(stmt, ast.Assign):
            trace = self._expr_taint(stmt.value, env)
            self._inspect_calls_in_expr(stmt.value, env)
            for target in stmt.targets:
                for var_name in self._extract_target_names(target):
                    if trace:
                        prop_step = TaintStep(
                            line=stmt.lineno,
                            column=stmt.col_offset,
                            symbol=var_name,
                            code=self._get_line(stmt.lineno),
                            kind="propagation",
                        )
                        env[var_name] = trace + [prop_step]
                    else:
                        # Reassigned with safe/sanitized value: clear taint
                        env.pop(var_name, None)

        elif isinstance(stmt, ast.AugAssign):
            self._inspect_calls_in_expr(stmt.value, env)
            if isinstance(stmt.target, ast.Name):
                var_name = stmt.target.id
                rhs_trace = self._expr_taint(stmt.value, env)
                if rhs_trace:
                    existing = env.get(var_name, [])
                    env[var_name] = (existing or rhs_trace) + [
                        TaintStep(
                            line=stmt.lineno,
                            column=stmt.col_offset,
                            symbol=var_name,
                            code=self._get_line(stmt.lineno),
                            kind="propagation",
                        )
                    ]

        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self._inspect_calls_in_expr(stmt.value, env)
            if isinstance(stmt.target, ast.Name):
                trace = self._expr_taint(stmt.value, env)
                if trace:
                    env[stmt.target.id] = trace + [
                        TaintStep(
                            line=stmt.lineno,
                            column=stmt.col_offset,
                            symbol=stmt.target.id,
                            code=self._get_line(stmt.lineno),
                            kind="propagation",
                        )
                    ]
                else:
                    env.pop(stmt.target.id, None)

        elif isinstance(stmt, ast.Expr):
            self._inspect_calls_in_expr(stmt.value, env)

        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            self._inspect_calls_in_expr(stmt.value, env)

        elif isinstance(stmt, ast.With):
            for item in stmt.items:
                self._inspect_calls_in_expr(item.context_expr, env)
                if item.optional_vars:
                    trace = self._expr_taint(item.context_expr, env)
                    for var_name in self._extract_target_names(item.optional_vars):
                        if trace:
                            env[var_name] = trace
            for child in stmt.body:
                self._analyze_stmt(child, env)

        elif isinstance(stmt, ast.If):
            self._inspect_calls_in_expr(stmt.test, env)
            for child in stmt.body + stmt.orelse:
                self._analyze_stmt(child, env)

        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            for child in stmt.body + stmt.orelse:
                self._analyze_stmt(child, env)

        elif isinstance(stmt, ast.Try):
            for child in stmt.body + stmt.orelse + stmt.finalbody:
                self._analyze_stmt(child, env)
            for handler in stmt.handlers:
                for child in handler.body:
                    self._analyze_stmt(child, env)

    def _extract_target_names(self, target: ast.AST) -> List[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names: List[str] = []
            for elt in target.elts:
                names.extend(self._extract_target_names(elt))
            return names
        return []

    def _expr_taint(
        self, expr: ast.AST, env: Dict[str, List[TaintStep]], category: Optional[str] = None
    ) -> List[TaintStep]:
        """Return taint trace if `expr` evaluates to tainted data; empty list if untainted/sanitized."""
        if isinstance(expr, ast.Constant):
            return []

        if isinstance(expr, ast.Name):
            if expr.id in env:
                return list(env[expr.id])
            resolved = self._resolve_name(expr)
            if resolved in SOURCE_ATTRIBUTES:
                return [
                    TaintStep(
                        line=expr.lineno,
                        column=expr.col_offset,
                        symbol=resolved,
                        code=self._get_line(expr.lineno),
                        kind="source",
                    )
                ]
            return []

        if isinstance(expr, ast.Attribute):
            resolved = self._resolve_name(expr)
            if resolved in SOURCE_ATTRIBUTES or resolved.startswith("request."):
                return [
                    TaintStep(
                        line=expr.lineno,
                        column=expr.col_offset,
                        symbol=resolved,
                        code=self._get_line(expr.lineno),
                        kind="source",
                    )
                ]
            return self._expr_taint(expr.value, env, category)

        if isinstance(expr, ast.Subscript):
            base_resolved = self._resolve_name(expr.value)
            if base_resolved in SOURCE_ATTRIBUTES or base_resolved.startswith("request."):
                return [
                    TaintStep(
                        line=expr.lineno,
                        column=expr.col_offset,
                        symbol=base_resolved,
                        code=self._get_line(expr.lineno),
                        kind="source",
                    )
                ]
            return self._expr_taint(expr.value, env, category)

        if isinstance(expr, ast.Call):
            func_name = self._resolve_name(expr.func)
            # Check explicit sanitizers
            all_sanitizers = (
                SANITIZER_CALLS.get(category, set())
                if category
                else set().union(*SANITIZER_CALLS.values())
            )
            if func_name in all_sanitizers or any(
                func_name.endswith(f".{s}") for s in ("quote", "escape", "secure_filename")
            ):
                return []

            # Check explicit taint sources
            if func_name in SOURCE_CALLS or func_name.startswith("request."):
                return [
                    TaintStep(
                        line=expr.lineno,
                        column=expr.col_offset,
                        symbol=func_name,
                        code=self._get_line(expr.lineno),
                        kind="source",
                    )
                ]

            # Propagate taint through string methods like `.format(...)`, `.strip()`, `.join(...)`
            if isinstance(expr.func, ast.Attribute):
                obj_taint = self._expr_taint(expr.func.value, env, category)
                if obj_taint:
                    return obj_taint
            for arg in expr.args:
                arg_taint = self._expr_taint(arg, env, category)
                if arg_taint:
                    return arg_taint
            for kw in expr.keywords:
                kw_taint = self._expr_taint(kw.value, env, category)
                if kw_taint:
                    return kw_taint
            return []

        if isinstance(expr, ast.BinOp):
            left = self._expr_taint(expr.left, env, category)
            if left:
                return left
            return self._expr_taint(expr.right, env, category)

        if isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                if isinstance(val, ast.FormattedValue):
                    inner = self._expr_taint(val.value, env, category)
                    if inner:
                        return inner
            return []

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                inner = self._expr_taint(elt, env, category)
                if inner:
                    return inner
            return []

        return []

    def _inspect_calls_in_expr(
        self, expr: ast.AST, env: Dict[str, List[TaintStep]]
    ) -> None:
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                self._check_sink_call(node, env)

    def _check_sink_call(
        self, call: ast.Call, env: Dict[str, List[TaintStep]]
    ) -> None:
        func_name = self._resolve_name(call.func)
        # Match direct names (e.g., os.system) or method tail (e.g., cursor.execute -> execute)
        spec_key: Optional[str] = None
        if func_name in SINK_SPECS:
            spec_key = func_name
        else:
            tail = func_name.split(".")[-1] if "." in func_name else func_name
            if tail in ("execute", "executemany"):
                spec_key = tail

        if spec_key is None:
            return

        spec = SINK_SPECS[spec_key]
        category = spec["category"]

        # subprocess.* only triggers shell command injection when shell=True
        if spec_key.startswith("subprocess."):
            shell_true = any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in call.keywords
            )
            if not shell_true:
                return

        # Parameterized SQL: execute("SELECT ... WHERE x=?", (param,)) -> safe
        if spec_key in ("execute", "executemany") and call.args:
            first_arg = call.args[0]
            if isinstance(first_arg, ast.Constant) and len(call.args) >= 2:
                return

        # Inspect positional + keyword arguments for taint reaching sink
        for arg in call.args[:1] if spec_key in ("execute", "executemany", "open") else call.args:
            trace = self._expr_taint(arg, env, category=category)
            if trace:
                sink_step = TaintStep(
                    line=call.lineno,
                    column=call.col_offset,
                    symbol=func_name,
                    code=self._get_line(call.lineno),
                    kind="sink",
                )
                full_trace = self._dedup_trace(trace + [sink_step])
                self._findings.append(
                    TaintFinding(
                        rule_id=spec["rule_id"],
                        type=spec["type"],
                        severity=spec["severity"],
                        line=call.lineno,
                        column=call.col_offset,
                        code_snippet=self._get_line(call.lineno) or ast.unparse(call),
                        description=spec["description"],
                        exploit_scenario=spec["exploit"],
                        fix_recommendation=spec["fix"],
                        cwe=spec["cwe"],
                        owasp=spec["owasp"],
                        confidence=0.92,
                        trace=full_trace,
                    )
                )
                return

    @staticmethod
    def _dedup_trace(steps: List[TaintStep]) -> List[TaintStep]:
        seen: Set[Tuple[int, str, str]] = set()
        deduped: List[TaintStep] = []
        for step in steps:
            key = (step.line, step.symbol, step.kind)
            if key not in seen:
                seen.add(key)
                deduped.append(step)
        return deduped
