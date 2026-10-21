"""Machine-specific tools live outside the portable video plan."""

import json
import os
import shutil
from pathlib import Path

from manimext.plan import ROOT


def local_settings() -> dict:
    path = ROOT / "config.local.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def configured_tool(key: str) -> str | None:
    value = (
        os.environ.get("MANIMEXT_" + key.upper())
        or os.environ.get("CRYPTOPALS_" + key.upper())
        or local_settings().get(key)
    )
    if not value:
        return None
    path = Path(value).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Configured {key} does not exist: {path}")
    return str(path)


def latex_directory() -> Path | None:
    configured = configured_tool("latex")
    if configured:
        return Path(configured).parent
    found = shutil.which("latex")
    if found:
        return Path(found).parent
    home = Path.home()
    candidates = [
        home / "AppData/Local/Programs/MiKTeX/miktex/bin/x64/latex.exe",
        home / "AppData/Local/MiKTeX/miktex/bin/x64/latex.exe",
        Path("C:/Program Files/MiKTeX/miktex/bin/x64/latex.exe"),
        Path("C:/Program Files/MiKTeX 2.9/miktex/bin/x64/latex.exe"),
    ]
    for path in candidates:
        if path.is_file():
            return path.parent
    portable = next((ROOT / ".tools/tex").glob("**/bin/windows/latex.exe"), None)
    return portable.parent if portable else None
