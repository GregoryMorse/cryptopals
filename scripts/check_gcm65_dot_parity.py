"""Kernel-check the manual Challenge 65 bit-count/dot-product refinement."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from check_fault66_full_runs import check_audit, compile_lean, register_sources

LEAN = Path(__file__).resolve().parents[1] / "lean"
SOURCE = LEAN / "GCM65DotParity.lean"
AUDIT = LEAN / "AuditGCM65DotParity.lean"


def main() -> None:
    env = os.environ.copy()
    user_elan = Path.home() / ".elan"
    if user_elan.is_dir():
        env["ELAN_HOME"] = str(user_elan)
    lean_binary = subprocess.run(
        ["elan", "which", "lean"], cwd=LEAN, env=env,
        capture_output=True, text=True, encoding="utf-8", check=True,
    ).stdout.strip()
    paths = sorted((LEAN / ".lake/packages").glob("*/.lake/build/lib/lean"))
    paths.append(LEAN / ".lake/build/lib/lean")
    env["LEAN_PATH"] = os.pathsep.join(map(str, paths))
    compile_lean(SOURCE, env, lean_binary)
    count = check_audit(AUDIT, compile_lean(AUDIT, env, lean_binary))
    added = register_sources({SOURCE: "", AUDIT: ""})
    print(f"GCM65 dot parity: {count} axiom endpoints; {added} Lake targets")


if __name__ == "__main__":
    main()
