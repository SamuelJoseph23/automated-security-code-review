"""Multi-language code parser (Tree-sitter) and static code complexity metrics."""

from __future__ import annotations

from typing import Any, Dict, Optional

try:
    import tree_sitter
    import tree_sitter_cpp
    import tree_sitter_java
    import tree_sitter_javascript
    import tree_sitter_python

    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False

try:
    from radon.complexity import cc_visit
    from radon.raw import analyze as radon_raw_analyze

    RADON_AVAILABLE = True
except ImportError:
    RADON_AVAILABLE = False


class CodeParser:
    """Provides Tree-sitter parse trees across languages and complexity metrics."""

    def __init__(self) -> None:
        self._languages: Dict[str, Any] = {}
        self._parsers: Dict[str, Any] = {}
        if TREE_SITTER_AVAILABLE:
            lang_modules = {
                "python": tree_sitter_python,
                "javascript": tree_sitter_javascript,
                "java": tree_sitter_java,
                "cpp": tree_sitter_cpp,
                "c": tree_sitter_cpp,
            }
            for name, mod in lang_modules.items():
                try:
                    lang = tree_sitter.Language(mod.language())
                    self._languages[name] = lang
                    self._parsers[name] = tree_sitter.Parser(lang)
                except Exception:
                    continue

    def get_language(self, language: str) -> Optional[Any]:
        """Return compiled Tree-sitter Language object if supported."""
        return self._languages.get(language.lower())

    def parse(self, code: str, language: str) -> Optional[Any]:
        """Parse source code into a Tree-sitter Tree."""
        parser = self._parsers.get(language.lower())
        if parser is None:
            return None
        return parser.parse(code.encode("utf-8", errors="replace"))

    def compute_metrics(self, code: str, language: str) -> Dict[str, Any]:
        """Compute structural & complexity metrics (LOC, SLOC, cyclomatic complexity)."""
        lines = code.splitlines()
        metrics: Dict[str, Any] = {
            "loc": len(lines),
            "sloc": sum(1 for ln in lines if ln.strip()),
            "avg_complexity": 0.0,
            "max_complexity": 0,
            "function_count": 0,
        }
        if language == "python" and RADON_AVAILABLE:
            try:
                raw = radon_raw_analyze(code)
                metrics["loc"] = raw.loc
                metrics["sloc"] = raw.sloc
                metrics["comments"] = raw.comments
            except Exception:
                pass
            try:
                blocks = cc_visit(code)
                if blocks:
                    complexities = [b.complexity for b in blocks]
                    metrics["function_count"] = len(blocks)
                    metrics["avg_complexity"] = round(
                        sum(complexities) / len(complexities), 2
                    )
                    metrics["max_complexity"] = max(complexities)
            except Exception:
                pass
        return metrics
