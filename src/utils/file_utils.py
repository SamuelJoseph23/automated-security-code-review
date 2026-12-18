"""File discovery, inline suppression, baseline handling, and git-diff helpers."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SUPPRESSION_RE = re.compile(
    r"(?:#|//)\s*codeshield:\s*ignore(?:\s+([A-Za-z0-9_,-]+))?(?:\s+reason=[\"']([^\"']+)[\"'])?",
    re.IGNORECASE,
)


def extract_line_suppressions(code: str) -> Dict[int, Tuple[Optional[Set[str]], str]]:
    """
    Parse inline `# codeshield: ignore [CWE-89,RULE_ID] reason="..."` comments.

    A comment on line N suppresses matching findings on line N or line N+1.
    """
    suppressions: Dict[int, Tuple[Optional[Set[str]], str]] = {}
    for lineno, line in enumerate(code.splitlines(), start=1):
        match = SUPPRESSION_RE.search(line)
        if not match:
            continue
        raw_ids = match.group(1)
        reason = match.group(2) or "Suppressed via inline annotation"
        ids = (
            {token.strip().upper() for token in raw_ids.split(",") if token.strip()}
            if raw_ids
            else None
        )
        suppressions[lineno] = (ids, reason)
        # Allow annotation on the line immediately preceding a finding
        if lineno + 1 not in suppressions:
            suppressions[lineno + 1] = (ids, reason)
    return suppressions


def compute_finding_fingerprint(
    file_path: str, rule_id: str, line: int, code_snippet: str
) -> str:
    """Create a stable fingerprint for deduplication and baseline matching."""
    norm_file = Path(file_path).as_posix()
    payload = f"{norm_file}|{rule_id}|{code_snippet.strip()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def load_baseline(baseline_path: str) -> Set[str]:
    """Load suppressed finding fingerprints from a baseline JSON file."""
    path = Path(baseline_path)
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return set(data.get("fingerprints", []))
    except Exception:
        return set()


def save_baseline(baseline_path: str, fingerprints: List[str]) -> None:
    """Persist suppressed finding fingerprints to a baseline JSON file."""
    path = Path(baseline_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": "1.0",
        "fingerprints": sorted(set(fingerprints)),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def get_git_changed_files(repo_dir: str, base_ref: str = "HEAD~1") -> List[Path]:
    """Return paths of files modified compared to `base_ref` using GitPython."""
    try:
        from git import Repo
    except ImportError:
        return []

    repo_path = Path(repo_dir).resolve()
    try:
        repo = Repo(repo_path, search_parent_directories=True)
        root = Path(repo.working_tree_dir or repo_path)
        diff_index = repo.commit(base_ref).diff(None)
        changed: List[Path] = []
        for diff in diff_index:
            rel = diff.b_path or diff.a_path
            if rel:
                candidate = root / rel
                if candidate.exists() and candidate.is_file():
                    changed.append(candidate)
        return changed
    except Exception:
        return []
