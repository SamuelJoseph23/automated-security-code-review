"""Software Composition Analysis (SCA) using the OSV.dev vulnerability database."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import httpx


@dataclass
class DependencySpec:
    """Parsed third-party dependency."""

    name: str
    version: str
    ecosystem: str
    manifest: str


REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)")


class SCAAnalyzer:
    """Parses dependency manifests and queries OSV.dev for known CVEs/GHSAs."""

    OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

    def __init__(self, timeout: float = 8.0) -> None:
        self.timeout = timeout

    def discover_dependencies(self, target_dir: str) -> List[DependencySpec]:
        """Extract pinned dependencies from requirements.txt and package.json."""
        root = Path(target_dir)
        if root.is_file():
            root = root.parent

        deps: List[DependencySpec] = []

        for req_file in root.rglob("requirements*.txt"):
            if any(p in req_file.parts for p in ("venv", ".venv", "node_modules", ".git")):
                continue
            for raw in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.split("#", 1)[0].strip()
                match = REQ_LINE_RE.match(line)
                if match:
                    deps.append(
                        DependencySpec(
                            name=match.group(1),
                            version=match.group(2),
                            ecosystem="PyPI",
                            manifest=str(req_file),
                        )
                    )

        for pkg_file in root.rglob("package.json"):
            if any(p in pkg_file.parts for p in ("node_modules", ".git", "venv")):
                continue
            try:
                data = json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            for section in ("dependencies", "devDependencies"):
                block = data.get(section, {})
                if not isinstance(block, dict):
                    continue
                for pkg_name, raw_ver in block.items():
                    clean_ver = str(raw_ver).lstrip("^~>=< ")
                    if re.match(r"^\d+\.\d+", clean_ver):
                        deps.append(
                            DependencySpec(
                                name=pkg_name,
                                version=clean_ver,
                                ecosystem="npm",
                                manifest=str(pkg_file),
                            )
                        )

        return deps

    def scan_directory(self, target_dir: str) -> List[Dict[str, Any]]:
        """Query OSV.dev batch API for discovered pinned dependencies."""
        deps = self.discover_dependencies(target_dir)
        if not deps:
            return []

        queries = [
            {
                "version": dep.version,
                "package": {"name": dep.name, "ecosystem": dep.ecosystem},
            }
            for dep in deps
        ]

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(self.OSV_BATCH_URL, json={"queries": queries})
                resp.raise_for_status()
                payload = resp.json()
        except Exception as exc:
            return [
                {
                    "status": "offline_or_error",
                    "detail": f"OSV.dev query skipped: {exc}",
                    "checked_dependencies": len(deps),
                }
            ]

        vulnerabilities: List[Dict[str, Any]] = []
        results = payload.get("results", [])
        for dep, res in zip(deps, results, strict=False):
            for vuln in res.get("vulns", []):
                vulnerabilities.append(
                    {
                        "package": dep.name,
                        "version": dep.version,
                        "ecosystem": dep.ecosystem,
                        "manifest": dep.manifest,
                        "id": vuln.get("id", "UNKNOWN"),
                        "aliases": vuln.get("aliases", []),
                        "summary": vuln.get("summary", "Known vulnerability in dependency."),
                    }
                )

        return vulnerabilities
