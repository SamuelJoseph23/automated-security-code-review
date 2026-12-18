"""Example command injection vulnerabilities (vulnerable vs safe)."""

import os
import shlex
import subprocess


def ping_host_vulnerable(user_input: str) -> None:
    cmd = "ping -c 1 " + user_input
    os.system(cmd)


def run_shell_vulnerable(target: str) -> None:
    subprocess.call(f"ls -la {target}", shell=True)


def ping_host_safe(user_input: str) -> None:
    subprocess.run(["ping", "-c", "1", shlex.quote(user_input)], shell=False, check=True)
