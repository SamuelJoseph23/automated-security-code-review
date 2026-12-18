"""Example path traversal vulnerabilities (vulnerable vs safe)."""

import os


def read_user_file_vulnerable(filename: str) -> str:
    target = "/var/uploads/" + filename
    with open(target, "r", encoding="utf-8") as handle:
        return handle.read()


def read_user_file_safe(filename: str) -> str:
    safe_name = os.path.basename(filename)
    target = os.path.join("/var/uploads", safe_name)
    with open(target, "r", encoding="utf-8") as handle:
        return handle.read()
