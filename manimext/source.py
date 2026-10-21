"""Extract source listings without maintaining presentation copies."""

from pathlib import Path
from textwrap import dedent


def region(path: Path, name: str) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    begin = next(i for i, line in enumerate(lines) if f"video:{name}:start" in line)
    finish = next(i for i, line in enumerate(lines) if f"video:{name}:end" in line)
    if finish <= begin:
        raise ValueError(f"Reversed source region: {path}:{name}")
    return dedent("\n".join(lines[begin + 1 : finish])).strip("\n")
