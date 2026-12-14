from __future__ import annotations

import subprocess
from pathlib import Path


class CommandError(RuntimeError):
    pass


def run(args: list[str], *, check: bool = True, env: dict | None = None):
    result = subprocess.run(args, capture_output=True, text=True, env=env)
    if check and result.returncode != 0:
        tail = (result.stderr or result.stdout).strip().splitlines()[-8:]
        raise CommandError(
            f"{' '.join(args[:6])} ... exited with {result.returncode}:\n  "
            + "\n  ".join(tail)
        )
    return result


class Docker:
    """docker CLI, optionally pointed at the SUT host through a context."""

    def __init__(self, context: str = ""):
        self.base = ["docker"] + (["--context", context] if context else [])

    def __call__(self, *args: str, check: bool = True):
        return run(self.base + list(args), check=check)

    def compose(self, compose_file: Path, *args: str, check: bool = True):
        return self("compose", "-f", str(compose_file), *args, check=check)
