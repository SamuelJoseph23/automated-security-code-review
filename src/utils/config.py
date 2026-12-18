"""YAML configuration and rule-loading helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def resolve_project_path(relative_or_abs: str) -> Path:
    """Resolve a path relative to the repository root if not already absolute."""
    path = Path(relative_or_abs)
    if path.is_absolute():
        return path
    return PROJECT_ROOT / path


def load_yaml_config(path_str: str) -> Dict[str, Any]:
    """Load a YAML file safely, returning an empty dict if missing or empty."""
    path = resolve_project_path(path_str)
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return data if isinstance(data, dict) else {}
