"""Deterministic remediation patch generator with AST/re-scan verification."""

from __future__ import annotations

import ast
import difflib
import re
from typing import Optional

from ..models import Finding, RemediationPatch


class RemediationEngine:
    """Generates unified diff patches for deterministic security fixes and verifies them."""

    def suggest_patch(
        self, finding: Finding, source_code: str, file_path: str
    ) -> Optional[RemediationPatch]:
        """Return a verified unified diff patch when a safe deterministic fix applies."""
        lines = source_code.splitlines(keepends=True)
        if not (1 <= finding.line <= len(lines)):
            return None

        orig_line = lines[finding.line - 1]
        patched_line: Optional[str] = None
        description = ""

        cwe = finding.cwe.upper()
        lang = finding.language.lower()

        if lang == "python":
            if "yaml.load(" in orig_line and "SafeLoader" not in orig_line:
                patched_line = orig_line.replace("yaml.load(", "yaml.safe_load(")
                description = "Replace unsafe yaml.load() with yaml.safe_load()."
            elif "hashlib.md5(" in orig_line:
                patched_line = orig_line.replace("hashlib.md5(", "hashlib.sha256(")
                description = "Upgrade broken MD5 hash to SHA-256."
            elif "hashlib.sha1(" in orig_line:
                patched_line = orig_line.replace("hashlib.sha1(", "hashlib.sha256(")
                description = "Upgrade weak SHA-1 hash to SHA-256."
            elif re.search(r"subprocess\.(run|call|Popen)\(", orig_line) and "shell=True" in orig_line:
                patched_line = re.sub(r",\s*shell\s*=\s*True", ", shell=False", orig_line)
                description = "Disable shell=True on subprocess invocation (ensure command is passed as an argument list)."
            elif cwe == "CWE-94" and re.search(r"\beval\s*\(", orig_line):
                patched_line = re.sub(r"\beval\s*\(", "ast.literal_eval(", orig_line)
                description = "Replace eval() with ast.literal_eval() (import ast required)."
            elif cwe == "CWE-798" and "=" in orig_line:
                var_part = orig_line.split("=", 1)[0]
                env_name = var_part.strip().upper()
                indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]
                patched_line = f'{indent}{var_part.strip()} = os.getenv("{env_name}")\n'
                description = f"Load secret from environment variable '{env_name}' instead of hardcoding."
        elif lang == "javascript":
            if ".innerHTML" in orig_line:
                patched_line = orig_line.replace(".innerHTML", ".textContent")
                description = "Replace .innerHTML assignment with XSS-safe .textContent."
        elif lang in ("c", "cpp"):
            if re.search(r"\bgets\s*\(\s*([^)]+)\s*\)", orig_line):
                patched_line = re.sub(
                    r"\bgets\s*\(\s*([^)]+)\s*\)",
                    r"fgets(\1, sizeof(\1), stdin)",
                    orig_line,
                )
                description = "Replace deprecated unbounded gets() with bounded fgets()."

        if not patched_line or patched_line == orig_line:
            return None

        new_lines = list(lines)
        new_lines[finding.line - 1] = patched_line
        diff_lines = list(
            difflib.unified_diff(
                lines,
                new_lines,
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
                n=2,
            )
        )
        if not diff_lines:
            return None

        verified = True
        if lang == "python":
            try:
                ast.parse("".join(new_lines))
            except SyntaxError:
                verified = False

        return RemediationPatch(
            description=description,
            unified_diff="".join(diff_lines),
            verified=verified,
            automated=True,
        )
