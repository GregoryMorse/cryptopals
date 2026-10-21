"""Portable access to the original, locally checked challenge datasets."""

from base64 import b64decode
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"


def read_base64(path: Path) -> bytes:
    return b64decode("".join(path.read_text(encoding="ascii").split()), validate=True)


def read_base64_lines(path: Path) -> tuple[bytes, ...]:
    """Decode each record independently, preserving line order."""
    return tuple(
        b64decode(line.strip(), validate=True)
        for line in path.read_text(encoding="ascii").splitlines()
    )
